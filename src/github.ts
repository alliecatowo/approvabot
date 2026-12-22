import { App, Octokit } from "octokit";

/**
 * GitHub's secondary rate limit ("temporarily blocked from content creation") hits when many
 * pull requests open at once. Wait as long as GitHub asks (retry-after, or the throttling
 * plugin's 60s default) and try again, up to 3 times, rather than dropping the review.
 * Waits over 2 minutes are not retried, so a run stays well inside the function's time limit.
 */
export const RATE_LIMIT_RETRIES = 3;
export const RATE_LIMIT_MAX_WAIT_S = 120;

export function retryRateLimited(retryAfter: number, retryCount: number): boolean {
  return retryCount < RATE_LIMIT_RETRIES && retryAfter <= RATE_LIMIT_MAX_WAIT_S;
}

const onLimit = (kind: string) => (retryAfter: number, options: { method?: string; url?: string; request: { retryCount: number } }) => {
  const retry = retryRateLimited(retryAfter, options.request.retryCount);
  console.log(JSON.stringify({ msg: `github ${kind} rate limit`, request: `${options.method} ${options.url}`, retryAfter, attempt: options.request.retryCount + 1, retry }));
  return retry;
};

export const ThrottledOctokit = Octokit.defaults({
  throttle: { onRateLimit: onLimit("primary"), onSecondaryRateLimit: onLimit("secondary") },
});

let cached: { app: App; appId: number; slug: string } | null = null;

function privateKey(): string {
  const raw = process.env.GITHUB_APP_PRIVATE_KEY ?? "";
  if (raw.includes("-----BEGIN")) return raw.replace(/\\n/g, "\n");
  return Buffer.from(raw, "base64").toString("utf8");
}

export async function getApp(): Promise<{ app: App; appId: number; slug: string }> {
  if (cached) return cached;
  const appId = Number(process.env.GITHUB_APP_ID);
  if (!appId) throw new Error("GITHUB_APP_ID is not set");
  const app = new App({ appId, privateKey: privateKey(), Octokit: ThrottledOctokit });
  let slug = process.env.GITHUB_APP_SLUG;
  if (!slug) {
    const { data } = await app.octokit.request("GET /app");
    slug = data?.slug ?? "approvabot";
  }
  cached = { app, appId, slug };
  return cached;
}
