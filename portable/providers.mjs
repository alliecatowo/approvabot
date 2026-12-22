import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Anthropic from "@anthropic-ai/sdk";
import { oidcFederationProvider } from "@anthropic-ai/sdk/lib/credentials/oidc-federation";
import OpenAI from "openai";

const required = (name) => {
  if (!process.env[name]) throw new Error("Missing " + name);
  return process.env[name];
};

async function identity(audience) {
  if (process.env.VERCEL === "1") {
    const { getVercelOidcToken } = await import("@vercel/functions/oidc");
    return getVercelOidcToken();
  }
  const url = new URL(required("ACTIONS_ID_TOKEN_REQUEST_URL"));
  url.searchParams.set("audience", required(audience));
  const res = await fetch(url, {
    headers: {
      Authorization: "Bearer " + required("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
    },
    signal: AbortSignal.timeout(10000),
    redirect: "error",
  });
  if (!res.ok) throw new Error("OIDC unavailable");
  return (await res.json()).value;
}

export function exhausted(error) {
  return (
    error.status === 429 ||
    ([400, 402, 403].includes(error.status) &&
      /credit balance is too low|insufficient_quota|billing_hard_limit_reached/i.test(
        error.message,
      ))
  );
}

export async function ordered(order, invoke) {
  const names = order.split(",").map((s) => s.trim());
  if (
    new Set(names).size !== names.length ||
    names.some((n) => !["claude", "codex"].includes(n))
  )
    throw new Error("Invalid provider order");
  for (const name of names) {
    try {
      return { provider: name, output: await invoke(name) };
    } catch (error) {
      if (!exhausted(error))
        throw new Error(
          name +
            " failed. Check credentials, model and connectivity" +
            (Number.isInteger(error.status)
              ? " (HTTP " + error.status + ")"
              : ""),
        );
      console.warn(name + " quota or rate limit reached");
    }
  }
  throw new Error("All configured providers exhausted");
}

// OAuth stays with the vendor CLI. No GitHub or other provider credentials in the child.
async function cli(claude, prompt) {
  const oauth = claude ? required("CLAUDE_CODE_OAUTH_TOKEN") : undefined;
  const cwd = await mkdtemp(join(tmpdir(), "approvabot-"));
  const env = { PATH: process.env.PATH, HOME: claude ? cwd : process.env.HOME };
  if (claude) env.CLAUDE_CODE_OAUTH_TOKEN = oauth;
  const bin = claude
    ? fileURLToPath(new URL("../node_modules/.bin/claude", import.meta.url))
    : "codex";
  const args = claude
    ? [
        "-p",
        "--tools",
        "",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--output-format",
        "json",
      ]
    : [
        "exec",
        "--ephemeral",
        "--ignore-user-config",
        "--skip-git-repo-check",
        "--sandbox",
        "read-only",
        "--disable",
        "shell_tool",
        "-",
      ];
  try {
    return await new Promise((resolve, reject) => {
      const child = execFile(
        bin,
        args,
        { cwd, env, timeout: 150000, maxBuffer: 2 ** 20 },
        (err, stdout, stderr) => {
          if (err || (claude && stdout.includes('"is_error":true'))) {
            if (
              /credit balance is too low|usage limit reached|rate_limit_error|insufficient_quota|you.ve hit your usage limit/i.test(
                stdout + stderr,
              )
            )
              return reject({ status: 429 });
            return reject(err || new Error("Claude CLI failed"));
          }
          try {
            resolve(claude ? JSON.parse(stdout).result : stdout);
          } catch (e) {
            reject(e);
          }
        },
      );
      child.stdin.on("error", () => {});
      child.stdin.end(prompt);
    });
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}

export async function generate(name, prompt) {
  const claude = name === "claude";
  const auth = process.env[claude ? "CLAUDE_AUTH" : "CODEX_AUTH"] || "api";
  if (auth === "oauth") return cli(claude, prompt);
  if (!["api", "wif"].includes(auth)) throw new Error("Unknown auth");
  const options = { maxRetries: 0, timeout: 150000 };
  if (claude) {
    const credentials =
      auth === "api"
        ? { apiKey: required("ANTHROPIC_API_KEY") }
        : {
            apiKey: null,
            authToken: (
              await oidcFederationProvider({
                identityTokenProvider: () => identity("ANTHROPIC_AUDIENCE"),
                federationRuleId: required("ANTHROPIC_FEDERATION_RULE_ID"),
                organizationId: required("ANTHROPIC_ORGANIZATION_ID"),
                serviceAccountId:
                  process.env.ANTHROPIC_SERVICE_ACCOUNT_ID || undefined,
                workspaceId: process.env.ANTHROPIC_WORKSPACE_ID || undefined,
                baseURL: "https://api.anthropic.com",
                fetch,
              })()
            ).token,
          };
    const result = await new Anthropic({
      ...options,
      ...credentials,
    }).messages.create({
      model: process.env.CLAUDE_MODEL || "claude-sonnet-5-5",
      max_tokens: 8192,
      messages: [{ role: "user", content: prompt }],
    });
    return result.content
      .filter((c) => c.type === "text")
      .map((c) => c.text)
      .join("");
  }
  const credentials =
    auth === "api"
      ? { apiKey: required("OPENAI_API_KEY") }
      : {
          workloadIdentity: {
            identityProviderId: required("OPENAI_IDENTITY_PROVIDER_ID"),
            serviceAccountId: required("OPENAI_SERVICE_ACCOUNT_ID"),
            provider: {
              tokenType: "id",
              getToken: () => identity("OPENAI_AUDIENCE"),
            },
          },
        };
  const response = await new OpenAI({
    ...options,
    ...credentials,
  }).responses.create({
    model: process.env.CODEX_MODEL || "gpt-5.2-codex",
    input: prompt,
    store: false,
  });
  if (response.status !== "completed") throw new Error("Incomplete response");
  return response.output_text;
}
