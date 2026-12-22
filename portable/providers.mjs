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

// Labels select a suffix on a fixed set of credential variables. They never
// select arbitrary secret names or change the provider's API endpoint.
function slot(spec) {
  const match =
    /^(claude|codex|gemini)(?::(api|oauth|wif|gateway)(?::([A-Z][A-Z0-9_]{0,39}))?)?$/.exec(
      spec,
    );
  if (!match) throw new Error("Invalid provider order");
  const [, provider, mode, label] = match;
  const auth = mode || process.env[provider.toUpperCase() + "_AUTH"] || "api";
  if (
    !["api", "wif", "oauth", "gateway"].includes(auth) ||
    (auth === "gateway" && (provider !== "gemini" || label)) ||
    (provider !== "claude" && auth === "oauth" && label)
  )
    throw new Error("Invalid provider order");
  const key = (name) => (label ? name + "_" + label : name);
  return { provider, auth, key, id: [provider, auth, label].join(":") };
}

export async function ordered(order, invoke) {
  const names = order.split(",").map((s) => s.trim());
  const slots = names.map(slot);
  if (
    new Set(slots.map((s) => s.id)).size !== slots.length ||
    slots.length > 12
  )
    throw new Error("Invalid provider order");
  for (const [index, name] of names.entries()) {
    try {
      return { provider: slots[index].provider, output: await invoke(name) };
    } catch (error) {
      if (
        !exhausted(error) &&
        [
          "model_not_found",
          "invalid_api_key",
          "insufficient_permissions",
          "account_deactivated",
          "unsupported_country_region_territory",
        ].includes(error.code)
      )
        throw new Error(name + " failed (" + error.code + ")");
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
async function cli(claude, prompt, key, timeout) {
  const local =
    claude &&
    process.env.APPROVABOT_LOCAL_CLI === "1" &&
    !process.env.GITHUB_ACTIONS &&
    !process.env.VERCEL &&
    key("CLAUDE_CODE_OAUTH_TOKEN") === "CLAUDE_CODE_OAUTH_TOKEN" &&
    !process.env.CLAUDE_CODE_OAUTH_TOKEN;
  const oauth =
    claude && !local ? required(key("CLAUDE_CODE_OAUTH_TOKEN")) : undefined;
  const cwd = await mkdtemp(join(tmpdir(), "approvabot-"));
  const env = {
    PATH: process.env.PATH,
    HOME: claude && !local ? cwd : process.env.HOME,
  };
  if (oauth) env.CLAUDE_CODE_OAUTH_TOKEN = oauth;
  const bin = local
    ? "claude"
    : claude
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
        { cwd, env, timeout, maxBuffer: 2 ** 20 },
        (err, stdout, stderr) => {
          if (err || (claude && stdout.includes('"is_error":true'))) {
            if (
              /credit balance is too low|usage limit reached|you.ve hit your limit|rate_limit_error|insufficient_quota|you.ve hit your usage limit/i.test(
                stdout + stderr,
              )
            )
              return reject({ status: 429 });
            return reject(err || new Error("Claude CLI failed"));
          }
          try {
            if (claude) {
              const report = JSON.parse(stdout);
              if (
                report.is_error ||
                report.permission_denials?.length ||
                report.subtype !== "success"
              )
                return reject(new Error("Incomplete Claude CLI response"));
              return resolve(report.result);
            }
            resolve(stdout);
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

export async function generate(name, prompt, deadline = Date.now() + 150000) {
  const timeout = Math.min(150000, deadline - Date.now());
  if (timeout < 1000) throw new Error("Review deadline exceeded");
  const signal = AbortSignal.timeout(timeout);

  const { provider, auth, key } = slot(name);
  const claude = provider === "claude";

  const options = {
    maxRetries: 0,
    timeout,
    fetch: (url, options = {}) =>
      fetch(url, {
        ...options,
        signal: options.signal
          ? AbortSignal.any([signal, options.signal])
          : signal,
      }),
  };
  if (provider === "gemini") {
    const { gemini } = await import("./gemini.mjs");
    return gemini({ auth, key, required, identity, prompt, options });
  }
  if (auth === "oauth") return cli(claude, prompt, key, timeout);
  if (claude) {
    const credentials =
      auth === "api"
        ? { apiKey: required(key("ANTHROPIC_API_KEY")) }
        : {
            apiKey: null,
            authToken: (
              await oidcFederationProvider({
                identityTokenProvider: () =>
                  identity(key("ANTHROPIC_AUDIENCE")),
                federationRuleId: required(key("ANTHROPIC_FEDERATION_RULE_ID")),
                organizationId: required(key("ANTHROPIC_ORGANIZATION_ID")),
                serviceAccountId:
                  process.env[key("ANTHROPIC_SERVICE_ACCOUNT_ID")] || undefined,
                workspaceId:
                  process.env[key("ANTHROPIC_WORKSPACE_ID")] || undefined,
                baseURL: "https://api.anthropic.com",
                fetch: (url, opts) =>
                  fetch(url, { ...opts, signal: AbortSignal.timeout(10000) }),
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
    if (result.stop_reason !== "end_turn")
      throw new Error("Incomplete Claude response");
    return result.content
      .filter((c) => c.type === "text")
      .map((c) => c.text)
      .join("");
  }
  const credentials =
    auth === "api"
      ? { apiKey: required(key("OPENAI_API_KEY")) }
      : {
          workloadIdentity: {
            identityProviderId: required(key("OPENAI_IDENTITY_PROVIDER_ID")),
            serviceAccountId: required(key("OPENAI_SERVICE_ACCOUNT_ID")),
            provider: {
              tokenType: "id",
              getToken: () => identity(key("OPENAI_AUDIENCE")),
            },
          },
        };
  const response = await new OpenAI({
    ...options,
    ...credentials,
    organization: process.env[key("OPENAI_ORGANIZATION")] || null,
    project: process.env[key("OPENAI_PROJECT")] || null,
  }).responses.create({
    model: process.env.CODEX_MODEL || "gpt-6.2-sol",
    input: prompt,
    store: false,
  });
  if (response.status !== "completed") throw new Error("Incomplete response");
  return response.output_text;
}
