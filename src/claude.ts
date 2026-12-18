import Anthropic from "@anthropic-ai/sdk";
import { betaZodOutputFormat } from "@anthropic-ai/sdk/helpers/beta/zod";
import { z } from "zod";
import { MODELS, type ModelId } from "./config.js";
import { SYSTEM_PROMPT } from "./prompt.js";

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

export interface Usage {
  model: string;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  costUsd: number;
}

export class ReviewError extends Error {}

export async function reviewWithClaude(args: {
  model: ModelId;
  effort: "low" | "medium" | "high" | "xhigh";
  filesBlock: string;
  taskBlock: string;
  signal?: AbortSignal;
  client?: Anthropic;
}): Promise<{ output: ReviewOutput; usage: Usage }> {
  const client = args.client ?? new Anthropic();
  const stream = client.beta.messages.stream(
    {
      model: args.model,
      max_tokens: 32_000,
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      thinking: { type: "adaptive" },
      output_config: { effort: args.effort, format: betaZodOutputFormat(ReviewOutput) },
      system: [{ type: "text", text: SYSTEM_PROMPT }],
      messages: [
        {
          role: "user",
          content: [
            // File contents first and cached: a re-run on the same commit reuses them.
            { type: "text", text: `<files>\n${args.filesBlock}\n</files>`, cache_control: { type: "ephemeral" } },
            { type: "text", text: args.taskBlock },
          ],
        },
      ],
    },
    { signal: args.signal },
  );
  const message = await stream.finalMessage();

  if (message.stop_reason === "refusal") {
    throw new ReviewError("Claude declined to review this pull request.");
  }
  if (message.stop_reason === "max_tokens") {
    throw new ReviewError("The review ran out of output tokens before finishing.");
  }
  const output = message.parsed_output;
  if (!output) throw new ReviewError("Claude returned a review that did not match the expected format.");

  const u = message.usage;
  const served = (message.model in MODELS ? message.model : args.model) as ModelId;
  const price = MODELS[served];
  const usage: Usage = {
    model: message.model,
    inputTokens: u.input_tokens,
    outputTokens: u.output_tokens,
    cacheReadTokens: u.cache_read_input_tokens ?? 0,
    cacheWriteTokens: u.cache_creation_input_tokens ?? 0,
    costUsd: 0,
  };
  usage.costUsd =
    (usage.inputTokens * price.input +
      usage.outputTokens * price.output +
      usage.cacheReadTokens * price.cacheRead +
      usage.cacheWriteTokens * price.cacheWrite) /
    1_000_000;
  return { output, usage };
}
