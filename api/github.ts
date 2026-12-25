import { archiveReviews } from "../src/summaries.js";
import { childrenOf, readStack } from "../src/stack.js";
import { selected } from "../src/policy.js";
import { waitUntil } from "@vercel/functions";
import { verify } from "@octokit/webhooks-methods";
import { federationConfig } from "../src/anthropic.js";
import { getApp } from "../src/github.js";
import { runReview } from "../src/review.js";
import { routeEvent } from "../src/webhook.js";

export const MAX_DURATION_S = 800;

export function GET() {
  // Health check: says which kinds of credentials are configured, never their values.
  const status = {
    endpoint: "ApprovaBot webhook; GitHub sends POSTs here",
    installation_defaults: {
      reviews:
        process.env.APPROVABOT_REVIEW_REPOS?.split(",").includes("*") ?? false,
      auto_merge:
        process.env.APPROVABOT_AUTO_MERGE_REPOS?.split(",").includes("*") ??
        false,
      gemini_gateway:
        process.env.APPROVABOT_REVIEW_ORDER?.split(",").includes(
          "gemini:gateway",
        ) ?? false,
    },
    github_app: Boolean(
      process.env.GITHUB_APP_ID &&
      process.env.GITHUB_APP_PRIVATE_KEY &&
      process.env.GITHUB_WEBHOOK_SECRET,
    ),
    engine: process.env.PROVIDERS
      ? "portable"
      : process.env.APPROVABOT_REVIEW_ORDER
        ? "mixed"
        : "sandbox",
    anthropic: federationConfig(process.env)
      ? "federation"
      : process.env.ANTHROPIC_API_KEY
        ? "api"
        : "none",
    openai: process.env.OPENAI_IDENTITY_PROVIDER_ID
      ? "federation"
      : process.env.OPENAI_API_KEY
        ? "api"
        : "none",
  };
  return Response.json(status);
}

export async function POST(request: Request): Promise<Response> {
  const secret = process.env.GITHUB_WEBHOOK_SECRET;
  if (!secret) return new Response("not configured", { status: 503 });

  const body = await request.text();
  const signature = request.headers.get("x-hub-signature-256") ?? "";
  if (!signature || !(await verify(secret, body, signature))) {
    return new Response("bad signature", { status: 401 });
  }

  const event = request.headers.get("x-github-event") ?? "";
  const delivery = request.headers.get("x-github-delivery") ?? "";
  const payload = JSON.parse(body);
  const { app, appId, slug } = await getApp();
  const job = routeEvent(event, payload, { appId, slug });
  // A push to a lower branch changes its direct children's comparison even
  // when their own head commits do not move. Draft parents count as bases.
  if (
    event === "pull_request" &&
    ["opened", "reopened", "synchronize", "closed"].includes(payload.action) &&
    payload.installation?.id &&
    payload.pull_request?.head?.ref &&
    payload.pull_request.head.repo?.full_name ===
      payload.repository?.full_name &&
    payload.pull_request.head.ref !== payload.repository.default_branch
  ) {
    const owner = payload.repository.owner.login,
      repo = payload.repository.name,
      installationId = payload.installation.id;
    const order = selected(process.env.APPROVABOT_REVIEW_REPOS, owner, repo)
      ? process.env.APPROVABOT_REVIEW_ORDER
      : undefined;
    if (order && !process.env.PROVIDERS)
      waitUntil(
        (async () => {
          const client = await app.getInstallationOctokit(installationId);
          const layers = await client.paginate(client.rest.pulls.list, {
            owner,
            repo,
            state: "open",
            base: payload.pull_request.head.ref,
            per_page: 100,
          });
          const children = childrenOf(payload.pull_request, layers);
          if (payload.pull_request.stack) {
            const stack = await readStack(
              client,
              owner,
              repo,
              payload.pull_request.number,
            );
            if (stack)
              for (const layer of stack.layers.slice(stack.index + 1)) {
                if (
                  layer.state === "OPEN" &&
                  !layer.isDraft &&
                  !children.includes(layer.number)
                )
                  children.push(layer.number);
              }
          }
          await Promise.allSettled(
            children.map((pull) =>
              runReview({
                app,
                slug,
                owner,
                repo,
                installationId,
                pull,
                order,
                trigger: "stack parent " + payload.action,
                deadlineMs: Date.now() + (MAX_DURATION_S - 20) * 1000,
                autoMerge: selected(
                  process.env.APPROVABOT_AUTO_MERGE_REPOS,
                  owner,
                  repo,
                ),
              }),
            ),
          );
        })().catch(() => console.warn("Could not refresh dependent PRs")),
      );
  }
  const listed = (key: string) =>
    job && selected(process.env[key], job.owner, job.repo);
  const order = listed("APPROVABOT_REVIEW_REPOS")
    ? process.env.APPROVABOT_REVIEW_ORDER
    : undefined;
  if (job?.summaries && (!order || process.env.PROVIDERS))
    return new Response("ignored", { status: 202 });
  if (!job || (job.replyTo && !process.env.PROVIDERS && !order))
    return new Response("ignored", { status: 202 });

  const started = Date.now();
  const log = (msg: string, extra: Record<string, unknown> = {}) =>
    console.log(
      JSON.stringify({
        msg,
        delivery,
        repo: `${job.owner}/${job.repo}`,
        pull: job.pull,
        trigger: job.trigger,
        ...extra,
      }),
    );

  waitUntil(
    (async () => {
      if (job.commentId) {
        const octokit = await app.getInstallationOctokit(job.installationId);
        await octokit.rest.reactions
          .createForIssueComment({
            owner: job.owner,
            repo: job.repo,
            comment_id: job.commentId,
            content: "eyes",
          })
          .catch(() => {});
      }
      // Reformat existing App summaries only. No model calls, checks,
      // approvals, thread mutations or auto-merge changes.
      if (job.summaries) {
        const client = await app.getInstallationOctokit(job.installationId);
        const stack =
          job.summaries === "stack"
            ? await readStack(client, job.owner, job.repo, job.pull)
            : null;
        for (const number of stack?.layers.map((l) => l.number) ?? [job.pull]) {
          const result = await archiveReviews(
            client,
            job.owner,
            job.repo,
            number,
            slug,
          );
          log("review summaries", { number, ...result });
        }
        return;
      }
      if (
        job.commentId &&
        order &&
        !process.env.PROVIDERS &&
        /@(?:approvabot|[a-z0-9-]+)\s+(?:re-?)?review\s+stack\s*$/i.test(
          payload.comment.body.trim(),
        )
      ) {
        const client = await app.getInstallationOctokit(job.installationId);
        const stack = await readStack(client, job.owner, job.repo, job.pull);
        if (stack) {
          let cursor = 0;
          const layers = stack.layers.filter(
            (layer) => layer.state === "OPEN" && !layer.isDraft,
          );
          const worker = async () => {
            while (cursor < layers.length) {
              const layer = layers[cursor++]!;
              const outcome = await runReview({
                app,
                installationId: job.installationId,
                slug,
                owner: job.owner,
                repo: job.repo,
                pull: layer.number,
                order,
                autoMerge: Boolean(listed("APPROVABOT_AUTO_MERGE_REPOS")),
                trigger: "stack review",
                deadlineMs: started + (MAX_DURATION_S - 15) * 1000,
                log,
              });
              log("stack layer", {
                number: layer.number,
                status: outcome.status,
              });
            }
          };
          await Promise.all(
            Array.from({ length: Math.min(3, layers.length) }, worker),
          );
          return;
        }
      }
      const outcome = await runReview({
        app,
        installationId: job.installationId,
        slug,
        owner: job.owner,
        repo: job.repo,
        pull: job.pull,
        autoMerge:
          !process.env.PROVIDERS &&
          Boolean(listed("APPROVABOT_AUTO_MERGE_REPOS")),
        order,
        advisoryOrder: process.env.PROVIDERS,
        replyTo: job.replyTo,
        trigger: job.trigger,
        deadlineMs: started + (MAX_DURATION_S - 15) * 1000,
        log,
      });
      log("done", outcome as unknown as Record<string, unknown>);
    })().catch((err) =>
      log("unhandled error", {
        error: err.request ? "GitHub request failed" : err.message,
      }),
    ),
  );
  return new Response("accepted", { status: 202 });
}
