import { review } from "../portable/review.mjs";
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
    github_app: Boolean(process.env.GITHUB_APP_ID && process.env.GITHUB_APP_PRIVATE_KEY && process.env.GITHUB_WEBHOOK_SECRET),
    engine: process.env.PROVIDERS ? "portable" : process.env.APPROVABOT_REVIEW_ORDER ? "mixed" : "sandbox",
    anthropic: federationConfig(process.env) ? "federation" : process.env.ANTHROPIC_API_KEY ? "api" : "none",
    openai: process.env.OPENAI_IDENTITY_PROVIDER_ID ? "federation" : process.env.OPENAI_API_KEY ? "api" : "none",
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
  const listed = (key:string) => job && process.env[key]?.split(",").map(s=>s.trim()).includes(job.owner+"/"+job.repo);
  const order = listed("APPROVABOT_REVIEW_REPOS") ? process.env.APPROVABOT_REVIEW_ORDER : undefined;
  if (!job || (job.replyTo && !process.env.PROVIDERS && !order)) return new Response("ignored", { status: 202 });

  const started = Date.now();
  const log = (msg: string, extra: Record<string, unknown> = {}) =>
    console.log(JSON.stringify({ msg, delivery, repo: `${job.owner}/${job.repo}`, pull: job.pull, trigger: job.trigger, ...extra }));

  waitUntil(
    (async () => {
      if (job.commentId) {
        const octokit = await app.getInstallationOctokit(job.installationId);
        await octokit.rest.reactions
          .createForIssueComment({ owner: job.owner, repo: job.repo, comment_id: job.commentId, content: "eyes" })
          .catch(() => {});
      }
      if (process.env.PROVIDERS) {
        const client = await app.getInstallationOctokit(job.installationId);
        const result = await review(client, { owner: job.owner, repo: job.repo, pull_number: job.pull }, {
          order: process.env.PROVIDERS, login: slug, replyTo: job.replyTo,
        });
        log("portable review", { status: result.status, provider: result.provider });
        return;
      }
      const outcome = await runReview({
        app, installationId: job.installationId, slug, owner: job.owner, repo: job.repo, pull: job.pull,
        autoMerge:Boolean(listed("APPROVABOT_AUTO_MERGE_REPOS")),order,replyTo:job.replyTo,
        trigger: job.trigger, deadlineMs: started + (MAX_DURATION_S - 15) * 1000, log,
      });
      log("done", outcome as unknown as Record<string, unknown>);
    })().catch((err) => log("unhandled error", { error: err.request ? "GitHub request failed" : err.message })),
  );
  return new Response("accepted", { status: 202 });
}
