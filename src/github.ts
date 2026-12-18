import { App } from "octokit";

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
  const app = new App({ appId, privateKey: privateKey() });
  let slug = process.env.GITHUB_APP_SLUG;
  if (!slug) {
    const { data } = await app.octokit.request("GET /app");
    slug = data?.slug ?? "approvabot";
  }
  cached = { app, appId, slug };
  return cached;
}
