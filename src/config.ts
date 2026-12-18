import { parse } from "yaml";
import { z } from "zod";

export const MODELS = {
  "claude-opus-5-5": { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 5 },
  "claude-sonnet-5-5": { input: 2, output: 10, cacheRead: 0.1, cacheWrite: 2.5 },
} as const;
export type ModelId = keyof typeof MODELS;

/** Sonnet reviews; Opus only merges findings when a big PR is split across several Sonnet reviewers. */
export const DEFAULT_MODEL: ModelId = "claude-sonnet-5-5";
export const DEFAULT_ORCHESTRATOR: ModelId = "claude-opus-5-5";

const RepoConfig = z.object({
  enabled: z.boolean().default(true),
  model: z.enum(Object.keys(MODELS) as [ModelId, ...ModelId[]]).optional(),
  effort: z.enum(["low", "medium", "high", "xhigh"]).default("high"),
  instructions: z.string().max(4000).default(""),
  ignore: z.array(z.string()).default([]),
  review_drafts: z.boolean().default(false),
  orchestrator_model: z.enum(Object.keys(MODELS) as [ModelId, ...ModelId[]]).nullable().optional(),
  max_findings: z.number().int().min(1).max(25).default(8),
  /** Context per reviewer call. */
  max_context_tokens: z.number().int().min(20_000).max(400_000).default(150_000),
  /** Big PRs are split across up to this many parallel reviewers; anything beyond is reported as not reviewed. */
  max_reviewers: z.number().int().min(1).max(6).default(4),
});
export type RepoConfig = z.infer<typeof RepoConfig>;

export const CONFIG_PATH = ".github/approvabot.yml";

/** Parse `.github/approvabot.yml`. Invalid config never blocks a review: we fall back to defaults and say why. */
export function parseConfig(text: string | null): { config: RepoConfig; warning?: string } {
  if (!text) return { config: RepoConfig.parse({}) };
  try {
    const raw = parse(text) ?? {};
    const result = RepoConfig.safeParse(raw);
    if (result.success) return { config: result.data };
    const issue = result.error.issues[0];
    return {
      config: RepoConfig.parse({}),
      warning: `Ignored ${CONFIG_PATH}: ${issue?.path.join(".") || "root"} ${issue?.message ?? "is invalid"}`,
    };
  } catch (err) {
    return { config: RepoConfig.parse({}), warning: `Ignored ${CONFIG_PATH}: ${(err as Error).message}` };
  }
}

export function resolveModel(config: RepoConfig, env: NodeJS.ProcessEnv = process.env): ModelId {
  if (config.model) return config.model;
  const fromEnv = env.APPROVABOT_MODEL;
  if (fromEnv && fromEnv in MODELS) return fromEnv as ModelId;
  return DEFAULT_MODEL;
}

export function resolveOrchestrator(config: RepoConfig, env: NodeJS.ProcessEnv = process.env): ModelId | null {
  if (config.orchestrator_model !== undefined) return config.orchestrator_model;
  const fromEnv = env.APPROVABOT_ORCHESTRATOR_MODEL;
  if (fromEnv === "none") return null;
  if (fromEnv && fromEnv in MODELS) return fromEnv as ModelId;
  return DEFAULT_ORCHESTRATOR;
}
