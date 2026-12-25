#!/usr/bin/env node
// One-time setup: creates the ApprovaBot GitHub App from a manifest and stores its
// credentials straight into Vercel environment variables. Secrets never touch the
// terminal, a file, or the clipboard: GitHub hands them to this local process, which
// pipes them into `vercel env add`.
//
// Usage: node scripts/setup.mjs --url https://<deployment-domain> [--name ApprovaBot] [--scope <team>] [--org <github-org>]
// Requires the Vercel CLI, logged in, with this directory linked to the project (`vercel link`).
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { parseArgs } from "node:util";

const { values: args } = parseArgs({
  options: {
    url: { type: "string" },
    name: { type: "string", default: "ApprovaBot" },
    scope: { type: "string" },
    org: { type: "string" },
    port: { type: "string", default: "3457" },
    "no-open": { type: "boolean", default: false },
  },
});
if (!args.url) {
  console.error("Pass --url with the production URL of the Vercel deployment, e.g. --url https://approvabot.vercel.app");
  process.exit(2);
}
const appUrl = args.url.replace(/\/$/, "");
const port = Number(args.port);
const local = `http://127.0.0.1:${port}`;
const state = randomBytes(16).toString("hex");
const scopeArgs = args.scope ? ["--scope", args.scope] : [];

const manifest = {
  name: args.name,
  url: appUrl,
  description: "Pull request reviews by Claude. Approves or requests changes, and turns on auto-merge when it approves.",
  hook_attributes: { url: `${appUrl}/api/github`, active: true },
  redirect_url: `${local}/callback`,
  public: false,
  // contents: write is what makes the App's approvals count toward required reviews and lets it
  // turn on auto-merge. workflows: write lets those merges land when a PR changes .github/workflows.
  // ApprovaBot never pushes: the only token it hands to the sandbox is narrowed to contents: read.
  default_permissions: { checks: "write", contents: "write", pull_requests: "write", issues: "write", metadata: "read", workflows: "write" },
  default_events: ["pull_request", "pull_request_review_comment", "issue_comment", "check_run", "check_suite"],
};

function vercel(argv, input) {
  return new Promise((resolve, reject) => {
    const child = spawn("vercel", [...argv, ...scopeArgs], { stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    if (input !== undefined) child.stdin.end(input);
    child.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(`vercel ${argv.slice(0, 3).join(" ")} failed (exit ${code})`))));
  });
}

async function storeSecret(name, value) {
  // Value goes in on stdin only; never logged.
  await vercel(["env", "add", name, "--environment", "production", "--type", "secret", "--force", "--yes"], value);
  console.log(`  stored ${name} in Vercel (production, secret)`);
}

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
const page = (body) => `<!doctype html><meta charset="utf-8"><title>ApprovaBot setup</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem}input{width:100%;padding:.5rem;font:inherit}button{margin-top:1rem;padding:.6rem 1rem;font:inherit;font-weight:600;background:#1f883d;color:#fff;border:0;border-radius:6px}</style>${body}`;

const ghNew = args.org
  ? `https://github.com/organizations/${encodeURIComponent(args.org)}/settings/apps/new`
  : "https://github.com/settings/apps/new";

let finished = false;
const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", local);
  try {
    if (req.method === "GET" && url.pathname === "/") {
      if (url.searchParams.get("s") !== state) return void res.writeHead(403).end("Open the link printed by the setup script.");
      res.writeHead(200, { "content-type": "text/html" }).end(
        page(`<h1>Create ${esc(args.name)}</h1>
<p>This creates a private GitHub App on your account whose webhook points at <code>${esc(appUrl)}</code>. Its private key and webhook secret go straight from GitHub into Vercel; you never see or copy them. Claude access is set up separately with Workload Identity Federation (see docs/vercel-wif.md).</p>
<form method="post" action="/start?s=${state}">
<button>Continue to GitHub</button></form>`),
      );
      return;
    }
    if (req.method === "POST" && url.pathname === "/start") {
      if (url.searchParams.get("s") !== state) return void res.writeHead(403).end();
      res.writeHead(200, { "content-type": "text/html" }).end(
        page(`<p>Opening GitHub…</p><form id="f" method="post" action="${ghNew}?state=${state}">
<input type="hidden" name="manifest" value="${esc(JSON.stringify(manifest))}"><noscript><button>Continue</button></noscript></form>
<script>document.getElementById("f").submit()</script>`),
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/callback") {
      const code = url.searchParams.get("code");
      if (url.searchParams.get("state") !== state || !code || finished) return void res.writeHead(400).end("Invalid or repeated callback.");
      finished = true;
      const r = await fetch(`https://api.github.com/app-manifests/${encodeURIComponent(code)}/conversions`, {
        method: "POST",
        headers: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" },
      });
      if (!r.ok) throw new Error(`GitHub manifest conversion failed: HTTP ${r.status}`);
      const appData = await r.json();
      console.log(`Created GitHub App "${appData.name}" (id ${appData.id}, slug ${appData.slug}).`);
      await storeSecret("GITHUB_APP_PRIVATE_KEY", appData.pem);
      await storeSecret("GITHUB_WEBHOOK_SECRET", appData.webhook_secret);
      await vercel(["env", "add", "GITHUB_APP_ID", "--environment", "production", "--type", "config", "--force", "--yes"], String(appData.id));
      await vercel(["env", "add", "GITHUB_APP_SLUG", "--environment", "production", "--type", "config", "--force", "--yes"], appData.slug);
      console.log("  stored GITHUB_APP_ID and GITHUB_APP_SLUG");
      console.log("Redeploying so the new variables take effect…");
      await vercel(["deploy", "--prod", "--yes"]);
      const install = `${appData.html_url}/installations/new`;
      console.log(`Done. Install it: ${install}`);
      res.writeHead(302, { location: install }).end();
      setTimeout(() => process.exit(0), 500);
      return;
    }
    res.writeHead(404).end();
  } catch (err) {
    console.error(String(err.message ?? err));
    res.writeHead(500, { "content-type": "text/plain" }).end(`Setup failed: ${err.message}. Check the terminal.`);
    if (finished) setTimeout(() => process.exit(1), 500);
  }
});

server.listen(port, "127.0.0.1", () => {
  const link = `${local}/?s=${state}`;
  console.log(`Open ${link} in the browser where you are signed in to GitHub.`);
  if (!args["no-open"]) spawn(process.platform === "darwin" ? "open" : "xdg-open", [link], { stdio: "ignore" }).on("error", () => {});
});
