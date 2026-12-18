import { waitUntil } from "@vercel/functions";
import { verify } from "@octokit/webhooks-methods";
import { credentialMode } from "../src/claude.js";
import { getApp } from "../src/github.js";
import { runReview } from "../src/review.js";
import { routeEvent } from "../src/webhook.js";

export const MAX_DURATION_S = 300;

export function GET() {
  // Health check: says which kinds of credentials are configured, never their values.
  const status = {
    endpoint: "ApprovaBot webhook; GitHub sends POSTs here",
    github_app: Boolean(process.env.GITHUB_APP_ID && process.env.GITHUB_APP_PRIVATE_KEY && process.env.GITHUB_WEBHOOK_SECRET),
    anthropic: credentialMode(),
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
  if (!job) return new Response("ignored", { status: 202 });

  const started = Date.now();
  const log = (msg: string, extra: Record<string, unknown> = {}) =>
    console.log(JSON.stringify({ msg, delivery, repo: `${job.owner}/${job.repo}`, pull: job.pull, trigger: job.trigger, ...extra }));

  waitUntil(
    (async () => {
      const octokit = await app.getInstallationOctokit(job.installationId);
      if (job.commentId) {
        await octokit.rest.reactions
          .createForIssueComment({ owner: job.owner, repo: job.repo, comment_id: job.commentId, content: "eyes" })
          .catch(() => {});
      }
      const outcome = await runReview({
        octokit,
        appId,
        slug,
        owner: job.owner,
        repo: job.repo,
        pull: job.pull,
        force: job.force,
        trigger: job.trigger,
        deadlineMs: started + (MAX_DURATION_S - 25) * 1000,
        log,
      });
      log("done", outcome as unknown as Record<string, unknown>);
    })().catch((err) => log("unhandled error", { error: String(err?.stack ?? err) })),
  );
  return new Response("accepted", { status: 202 });
}
