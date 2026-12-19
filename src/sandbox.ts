import { Sandbox } from "@vercel/sandbox";

export const MODEL = "claude-sonnet-5-5";
const CLAUDE_CODE = "@anthropic-ai/claude-code@2.1.353";
const CLAUDE = "/tmp/claude-code/node_modules/.bin/claude";
const REPO = "/vercel/sandbox/repo";
// File tools only. Bash stays limited to what Claude Code itself recognises as read-only
// (it rejects forms like `find -exec` or `git diff --output`); we add no Bash rules.
const READ_ONLY_TOOLS = ["Read", "Grep", "Glob"];

export interface Finding {
  path: string;
  line: number;
  severity: "important" | "pre-existing" | "nit";
  title: string;
  body: string;
}
export interface ReviewResult {
  summary: string;
  findings: Finding[];
  /** Numbers (1-based) of the earlier open comments that are still a problem. */
  still_open: number[];
  /** Claude Code's review as it wrote it. */
  report?: string;
  /** What both Claude Code runs cost, as Claude Code reports it. */
  costUsd?: number;
}

// The shape we ask Claude Code to return its review in, so we can post inline comments.
const SCHEMA = {
  type: "object",
  properties: {
    summary: { type: "string", description: "One or two sentences on what the change does and whether it is sound." },
    findings: {
      type: "array",
      items: {
        type: "object",
        properties: {
          path: { type: "string", description: "File path relative to the repository root" },
          line: { type: "integer", description: "Line number in the new version of the file" },
          severity: { type: "string", enum: ["important", "pre-existing", "nit"] },
          title: { type: "string", description: "One-line statement of the problem" },
          body: { type: "string", description: "Why it is a problem and how to fix it" },
        },
        required: ["path", "line", "severity", "title", "body"],
      },
    },
    still_open: {
      type: "array",
      items: { type: "integer" },
      description: "Numbers of the earlier open comments whose problem is still present at this commit",
    },
  },
  required: ["summary", "findings", "still_open"],
};

/**
 * Review a pull request with stock Claude Code inside a Vercel Sandbox.
 *
 * The sandbox clones the PR head and installs Claude Code, then egress is locked to
 * api.anthropic.com. Credentials (a read-only, single-repository GitHub token for the
 * clone, then a short-lived Claude token) are added by the platform's network proxy,
 * so the PR code and the agent can never read them.
 */
export async function reviewInSandbox(args: {
  repoUrl: string;
  readToken: string;
  headSha: string;
  baseSha: string;
  claudeToken: string;
  deadlineMs: number;
  /** Comments from earlier runs that are still unresolved on the PR, as "path:line title". */
  openComments: string[];
}): Promise<ReviewResult> {
  const remaining = () => args.deadlineMs - Date.now();
  // Credentials are added by the sandbox's network proxy on the way out, so no token is
  // ever readable inside the sandbox: first a read-only GitHub token for the clone,
  // later the Claude token.
  const basic = Buffer.from(`x-access-token:${args.readToken}`).toString("base64");
  const sandbox = await Sandbox.create({
    image: "vercel/sandbox/node:24",
    resources: { vcpus: 2 },
    timeout: Math.max(60_000, remaining()),
    networkPolicy: {
      allow: {
        "github.com": [{ transform: [{ headers: { authorization: `Basic ${basic}` } }] }],
        "registry.npmjs.org": [],
      },
    },
  });
  try {
    await must(sandbox, "git", ["clone", "--quiet", "--no-checkout", args.repoUrl, REPO]);
    await must(sandbox, "git", ["-C", REPO, "checkout", "--quiet", "--detach", args.headSha]);
    await must(sandbox, "npm", ["install", "--prefix", "/tmp/claude-code", "--no-audit", "--no-fund", CLAUDE_CODE]);
    await sandbox.updateNetworkPolicy({
      allow: {
        "api.anthropic.com": [
          // The credential is added only to model requests; anything else gets no credential.
          { match: { method: ["POST"], path: { startsWith: "/v1/messages" } }, transform: [{ headers: { authorization: `Bearer ${args.claudeToken}` } }] },
        ],
      },
    });

    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), Math.max(10_000, remaining() - 5_000));
    const claude = async (args: string[]) => {
      const run = await sandbox.runCommand({
        cmd: CLAUDE,
        args: [
          ...args,
          "--model", MODEL,
          "--output-format", "json",
          "--permission-mode", "dontAsk",
          // Reading and searching only, so text in the PR can't steer the agent into running
          // commands that would use the Claude API through the proxy.
          "--allowedTools", ...READ_ONLY_TOOLS,
          "--disallowedTools", "Edit", "Write", "NotebookEdit", "WebFetch", "WebSearch",
          // Built-in defaults only: the PR's own .claude settings, hooks and MCP servers are not loaded.
          "--setting-sources", "user",
        ],
        env: {
          ANTHROPIC_AUTH_TOKEN: "set-by-the-sandbox-network-proxy",
          CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
          DISABLE_UPDATES: "1",
          CI: "1",
        },
        cwd: REPO,
        signal: abort.signal,
      });
      return { stdout: await run.stdout(), stderr: await run.stderr(), exitCode: run.exitCode };
    };
    const claudeOrTimeout = async (args: string[]) => {
      try {
        return await claude(args);
      } catch (err) {
        if (abort.signal.aborted) throw new Error("The review ran past the time limit (about 13 minutes for the whole review) and was stopped. Large pull requests can hit this; comment `@approvabot review` to try again.");
        throw err;
      }
    };
    try {
      // 1. Claude Code's own code review, unchanged.
      const review = await claudeOrTimeout(["-p", `/code-review ${args.baseSha}..${args.headSha}`]);
      const report = resultText(review.stdout, review.exitCode, review.stderr);
      // 2. Same session: restate that report as data we can post as inline comments.
      const structured = await claudeOrTimeout([
        "--continue", "-p",
        restatePrompt(args.openComments),
        "--json-schema", JSON.stringify(SCHEMA),
      ]);
      const costUsd = [review.stdout, structured.stdout].reduce((n, out) => n + costOf(out), 0);
      return { ...parseResult(structured.stdout, structured.exitCode, structured.stderr, args.openComments.length), report, costUsd };
    } finally {
      clearTimeout(timer);
    }
  } finally {
    await sandbox.stop().catch(() => {});
  }
}

async function must(sandbox: Sandbox, cmd: string, args: string[]) {
  const r = await sandbox.runCommand(cmd, args);
  if (r.exitCode !== 0) throw new Error(`${cmd} ${args[0]} failed in the sandbox: ${(await r.stderr()).slice(-500)}`);
}

export function restatePrompt(openComments: string[]): string {
  const lines = [
    "Restate the review you just gave as structured output. Include each finding as reported, with no new ones. If you reported none, return an empty findings list.",
  ];
  if (openComments.length) {
    lines.push(
      "",
      "These comments from an earlier review are still open on the pull request. Check each against the code at this commit. In still_open, list the number of every comment whose problem is still present; leave out only those that are fixed. Leave out of findings anything one of these comments already covers.",
      ...openComments.map((c, i) => `${i + 1}. ${c}`),
    );
  } else {
    lines.push("Return an empty still_open list.");
  }
  return lines.join("\n");
}

function costOf(stdout: string): number {
  try {
    return Number(JSON.parse(stdout).total_cost_usd) || 0;
  } catch {
    return 0;
  }
}

function resultText(stdout: string, exitCode: number | null, stderr: string): string {
  let json: { is_error?: boolean; result?: string } | undefined;
  try {
    json = JSON.parse(stdout);
  } catch {
    throw new Error(`Claude Code exited ${exitCode} without a result: ${(stderr || stdout).slice(-500)}`);
  }
  if (json?.is_error || typeof json?.result !== "string") throw new Error(`Claude Code did not finish the review: ${String(json?.result ?? stderr).slice(0, 500)}`);
  return json.result;
}

export function parseResult(stdout: string, exitCode: number | null, stderr = "", openCount = 0): ReviewResult {
  let json: { is_error?: boolean; result?: string; structured_output?: ReviewResult } | undefined;
  try {
    json = JSON.parse(stdout);
  } catch {
    throw new Error(`Claude Code exited ${exitCode} without a result: ${(stderr || stdout).slice(-500)}`);
  }
  if (json?.is_error || !json?.structured_output) {
    throw new Error(`Claude Code did not finish the review: ${String(json?.result ?? stderr).slice(0, 500)}`);
  }
  const out = json.structured_output;
  // Anything not listed here is resolved as fixed, so a bad list must fail the run.
  const stillOpen: unknown = out.still_open;
  if (!Array.isArray(stillOpen) || !stillOpen.every((n) => Number.isInteger(n) && n >= 1 && n <= openCount)) {
    throw new Error(`Claude Code returned an invalid still_open list for ${openCount} earlier comments: ${String(JSON.stringify(stillOpen)).slice(0, 200)}`);
  }
  return {
    summary: String(out.summary ?? ""),
    findings: Array.isArray(out.findings) ? out.findings : [],
    still_open: stillOpen,
  };
}
