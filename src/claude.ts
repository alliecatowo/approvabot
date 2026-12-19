import Anthropic from "@anthropic-ai/sdk";
import { oidcFederationProvider } from "@anthropic-ai/sdk/lib/credentials/oidc-federation";
import { getVercelOidcToken } from "@vercel/functions/oidc";
import { betaZodOutputFormat } from "@anthropic-ai/sdk/helpers/beta/zod";
import { z } from "zod";
import { MODELS, type ModelId } from "./config.js";
import { MERGE_PROMPT, SYSTEM_PROMPT } from "./prompt.js";

export const Finding = z.object({
  path: z.string(),
  line: z.number().int(),
  start_line: z.number().int().nullable(),
  side: z.enum(["RIGHT", "LEFT"]),
  severity: z.enum(["critical", "high", "medium", "low"]),
  title: z.string(),
  body: z.string(),
  suggestion: z.string().nullable(),
});
export type Finding = z.infer<typeof Finding>;

export const ReviewOutput = z.object({
  summary: z.string(),
  findings: z.array(Finding),
});
export type ReviewOutput = z.infer<typeof ReviewOutput>;

const MergeOutput = z.object({
  summary: z.string(),
  /** Indices into the candidate list, most severe first. Duplicates and noise are left out. */
  keep: z.array(z.number().int()),
});

export interface Usage {
  model: string;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  costUsd: number;
}

export class ReviewError extends Error {}

export type Effort = "low" | "medium" | "high" | "xhigh";
type ContentBlock = { type: "text"; text: string; cache_control?: { type: "ephemeral" } };

let defaultClient: Anthropic | null = null;
const client = () => (defaultClient ??= makeClient());

/**
 * Prefer Workload Identity Federation: Vercel's OIDC token for this deployment is exchanged
 * for a short-lived Anthropic token, so no Anthropic secret is stored anywhere. An
 * ANTHROPIC_API_KEY in the environment is used only when federation isn't configured.
 */
export function makeClient(env: NodeJS.ProcessEnv = process.env): Anthropic {
  const federation = federationConfig(env);
  if (federation) {
    return new Anthropic({
      maxRetries: 2,
      credentials: oidcFederationProvider({
        identityTokenProvider: async () => {
          const token = await getVercelOidcToken();
          logClaimsOnce(token);
          return token;
        },
        ...federation,
        baseURL: env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com",
        fetch,
      }),
    });
  }
  if (!env.ANTHROPIC_API_KEY) {
    throw new ReviewError(
      "No Anthropic credentials: set the ANTHROPIC_FEDERATION_RULE_ID, ANTHROPIC_ORGANIZATION_ID and ANTHROPIC_SERVICE_ACCOUNT_ID variables in Vercel (or, as a fallback, ANTHROPIC_API_KEY).",
    );
  }
  return new Anthropic({ maxRetries: 2, apiKey: env.ANTHROPIC_API_KEY });
}

let claimsLogged = false;
/** Logs the identity token's routing claims (never the token) so a rule mismatch is easy to diagnose. */
function logClaimsOnce(token: string) {
  if (claimsLogged) return;
  claimsLogged = true;
  try {
    const c = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8"));
    console.log(JSON.stringify({ msg: "oidc identity", iss: c.iss, sub: c.sub, aud: c.aud, project_id: c.project_id, environment: c.environment, has_jti: "jti" in c }));
  } catch {
    console.log(JSON.stringify({ msg: "oidc identity", error: "token is not a JWT" }));
  }
}

export function federationConfig(env: NodeJS.ProcessEnv) {
  const federationRuleId = env.ANTHROPIC_FEDERATION_RULE_ID;
  const organizationId = env.ANTHROPIC_ORGANIZATION_ID;
  if (!federationRuleId || !organizationId) return null;
  return {
    federationRuleId,
    organizationId,
    serviceAccountId: env.ANTHROPIC_SERVICE_ACCOUNT_ID || undefined,
    workspaceId: env.ANTHROPIC_WORKSPACE_ID || undefined,
  };
}

export function credentialMode(env: NodeJS.ProcessEnv = process.env): "federation" | "api_key" | "none" {
  return federationConfig(env) ? "federation" : env.ANTHROPIC_API_KEY ? "api_key" : "none";
}

async function structuredCall<T extends z.ZodType>(args: {
  model: ModelId;
  effort: Effort;
  system: string;
  content: ContentBlock[];
  schema: T;
  signal?: AbortSignal;
}): Promise<{ output: z.infer<T>; usage: Usage }> {
  // Thinking is left at the model default (adaptive). Overloaded (529) and rate-limit
  // errors are retried by the SDK.
  const stream = client().beta.messages.stream(
    {
      model: args.model,
      max_tokens: 16_000,
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      output_config: { effort: args.effort, format: betaZodOutputFormat(args.schema) },
      system: [{ type: "text", text: args.system }],
      messages: [{ role: "user", content: args.content }],
    },
    { signal: args.signal },
  );
  const message = await stream.finalMessage();
  if (message.stop_reason === "refusal") throw new ReviewError("Claude declined to review this pull request.");
  if (message.stop_reason === "max_tokens") throw new ReviewError("The review ran out of output tokens before finishing.");
  const output = message.parsed_output as z.infer<T> | null;
  if (!output) throw new ReviewError("Claude returned a review that did not match the expected format.");
  return { output, usage: toUsage(message.model, args.model, message.usage) };
}

function toUsage(served: string, requested: ModelId, u: Anthropic.Beta.BetaUsage): Usage {
  const price = MODELS[(served in MODELS ? served : requested) as ModelId];
  const usage: Usage = {
    model: served,
    inputTokens: u.input_tokens,
    outputTokens: u.output_tokens,
    cacheReadTokens: u.cache_read_input_tokens ?? 0,
    cacheWriteTokens: u.cache_creation_input_tokens ?? 0,
    costUsd: 0,
  };
  usage.costUsd =
    (usage.inputTokens * price.input + usage.outputTokens * price.output + usage.cacheReadTokens * price.cacheRead + usage.cacheWriteTokens * price.cacheWrite) /
    1_000_000;
  return usage;
}

export function addUsage(a: Usage, b: Usage): Usage {
  return {
    model: a.model === b.model ? a.model : `${a.model} + ${b.model}`,
    inputTokens: a.inputTokens + b.inputTokens,
    outputTokens: a.outputTokens + b.outputTokens,
    cacheReadTokens: a.cacheReadTokens + b.cacheReadTokens,
    cacheWriteTokens: a.cacheWriteTokens + b.cacheWriteTokens,
    costUsd: a.costUsd + b.costUsd,
  };
}

/** One reviewer call over one chunk of the PR. */
export function reviewWithClaude(args: { model: ModelId; effort: Effort; filesBlock: string; taskBlock: string; signal?: AbortSignal; cache?: boolean }) {
  return structuredCall({
    model: args.model,
    effort: args.effort,
    system: SYSTEM_PROMPT,
    // File contents first and cached: a re-run on the same commit reuses them.
    content: [
      { type: "text", text: `<files>\n${args.filesBlock}\n</files>`, ...(args.cache === false ? {} : { cache_control: { type: "ephemeral" as const } }) },
      { type: "text", text: args.taskBlock },
    ],
    schema: ReviewOutput,
    signal: args.signal,
  });
}

/**
 * Merge findings from several reviewers of one split PR. The orchestrator sees only the
 * findings, never the code, and can only keep or drop them: it cannot invent or move one.
 */
export async function mergeFindings(args: {
  model: ModelId;
  prTitle: string;
  summaries: string[];
  findings: Finding[];
  maxFindings: number;
  signal?: AbortSignal;
}): Promise<{ output: ReviewOutput; usage: Usage }> {
  const listing = args.findings
    .map((f, i) => `[${i}] ${f.severity} ${f.path}:${f.line} — ${f.title}\n${f.body}`)
    .join("\n\n");
  const { output, usage } = await structuredCall({
    model: args.model,
    effort: "medium",
    system: MERGE_PROMPT,
    content: [
      {
        type: "text",
        text: `<pr_title>${args.prTitle}</pr_title>\n<reviewer_summaries>\n${args.summaries.join("\n---\n")}\n</reviewer_summaries>\n<candidates>\n${listing}\n</candidates>\nKeep at most ${args.maxFindings}.`,
      },
    ],
    schema: MergeOutput,
    signal: args.signal,
  });
  const seen = new Set<number>();
  const kept = output.keep.filter((i) => Number.isInteger(i) && i >= 0 && i < args.findings.length && !seen.has(i) && seen.add(i));
  return { output: { summary: output.summary, findings: kept.map((i) => args.findings[i]!) }, usage };
}
