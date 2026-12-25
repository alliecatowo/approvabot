import { it, expect, vi } from "vitest";
import { ordered, generate } from "../portable/providers.mjs";
import { plan, review } from "../portable/review.mjs";

const target = { owner: "a", repo: "b", pull_number: 1 };
const file = {
  filename: "f",
  patch: "@@ -1 +1 @@\n-old\n+fixed",
  additions: 1,
  deletions: 1,
};
const result = {
  complete: true,
  reviewedFiles: 1,
  summary: "OK",
  findings: [],
  decisions: [],
};
function fixture() {
  const pr = {
    state: "open",
    changed_files: 1,
    head: { sha: "abc", repo: { full_name: "a/b" } },
    base: { sha: "base" },
  };
  const threads = [],
    reviews = [];
  const pulls = {
    get: vi.fn(async () => ({ data: pr })),
    listFiles: "files",
    listReviews: "reviews",
    createReview: vi.fn(async (r) =>
      reviews.push({ ...r, user: { login: "github-actions[bot]" } }),
    ),
    createReplyForReviewComment: vi.fn(),
  };
  const client = {
    rest: {
      pulls,
      repos: {
        compareCommitsWithBasehead: vi.fn(async () => ({
          data: { status: "ahead", files: [file] },
        })),
      },
    },
    paginate: async (method) => (method === "files" ? [file] : reviews),
    graphql: vi.fn(async () => ({
      repository: {
        pullRequest: { reviewThreads: { pageInfo: {}, nodes: threads } },
      },
    })),
  };
  return { client, pulls, threads, pr };
}
it.each([
  { status: 429 },
  { status: 400, message: "Credit balance is too low" },
])("falls through once on %o", async (error) => {
  const { client, pulls } = fixture();
  const invoke = vi
    .fn()
    .mockRejectedValueOnce(error)
    .mockResolvedValue(JSON.stringify(result));
  const opts = { order: "claude,codex", invoke };
  expect(await review(client, target, opts)).toMatchObject({
    provider: "codex",
  });
  expect(await review(client, target, opts)).toEqual({ status: "duplicate" });
  expect(invoke.mock.calls.map((c) => c[0])).toEqual(["claude", "codex"]);
  expect(pulls.createReview).toHaveBeenCalledTimes(1);
  expect(pulls.createReview.mock.calls[0][0].body).toContain("codex · abc");
});
it("stops on invalid credentials without exposing the error", async () => {
  const call = vi.fn().mockRejectedValue({ status: 401, message: "secret" });
  await expect(ordered("codex,claude", call)).rejects.toThrow(
    "codex failed. Check credentials, model and connectivity (HTTP 401)",
  );
  expect(call).toHaveBeenCalledTimes(1);
  await expect(ordered("codex,codex", call)).rejects.toThrow(
    "Invalid provider",
  );
});
it("rejects unanchored comments and stale reviews before publication", async () => {
  const { client, pulls, pr } = fixture();
  const opts = {
    order: "claude",
    invoke: async () =>
      JSON.stringify({
        ...result,
        findings: [{ path: "f", line: 5, body: "issue" }],
      }),
  };
  await expect(review(client, target, opts)).rejects.toThrow("Unanchored");
  opts.invoke = async () => {
    pr.head.sha = "new";
    return JSON.stringify(result);
  };
  await expect(review(client, target, opts)).rejects.toThrow("Stale");
  expect(pulls.createReview).not.toHaveBeenCalled();
});
it.each([
  ["+fixed", true],
  ["1", true],
  [1, true],
  ["2", false],
  ["+unrelated", false],
  ["", false],
])(
  "replies but requires new evidence %s to resolve",
  async (evidence, resolve) => {
    const { client, pulls, threads } = fixture();
    threads.push({
      id: "T",
      path: "f",
      line: 1,
      comments: {
        pageInfo: {},
        nodes: [
          {
            databaseId: 7,
            author: { login: "github-actions" },
            body: "<!-- approvabot:v3:finding -->\nissue",
            commit: { oid: "abc" },
            originalCommit: { oid: "old" },
          },
          { databaseId: 8, author: { login: "owner" }, body: "fixed?" },
        ],
      },
    });
    const invoke = async () =>
      JSON.stringify({
        ...result,
        decisions: [{ id: "T", fixed: true, evidence, reason: "answer" }],
      });
    await review(client, target, { order: "claude", replyTo: 7, invoke });
    expect(pulls.createReplyForReviewComment).toHaveBeenCalledOnce();
    expect(
      client.graphql.mock.calls.some(([q]) => q.startsWith("mutation")),
    ).toBe(resolve);
  },
);
it("ignores replies on unrelated threads", async () => {
  const { client } = fixture();
  expect(
    await review(client, target, { order: "claude", replyTo: 123 }),
  ).toEqual({ status: "ignored" });
});
it("uses both API adapters without retrying a rate limit", async () => {
  vi.stubEnv("ANTHROPIC_API_KEY", "dummy");
  vi.stubEnv("OPENAI_API_KEY", "dummy");
  const send = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json(
        { error: { type: "rate_limit_error", message: "slow down" } },
        { status: 429 },
      ),
    )
    .mockResolvedValueOnce(
      Response.json({
        object: "response",
        status: "completed",
        output: [
          { type: "message", content: [{ type: "output_text", text: "OK" }] },
        ],
      }),
    );
  vi.stubGlobal("fetch", send);
  try {
    expect(
      await ordered("claude,codex", (name) => generate(name, "test")),
    ).toEqual({ provider: "codex", output: "OK" });
    expect(send).toHaveBeenCalledTimes(2);
  } finally {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});

it.each(["claude", "codex"])("exchanges GitHub OIDC for %s", async (name) => {
  for (const key of [
    "ANTHROPIC_FEDERATION_RULE_ID",
    "ANTHROPIC_ORGANIZATION_ID",
    "OPENAI_SERVICE_ACCOUNT_ID",
    "OPENAI_IDENTITY_PROVIDER_ID",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ANTHROPIC_AUDIENCE",
    "OPENAI_AUDIENCE",
  ])
    vi.stubEnv(key, "dummy");
  vi.stubEnv(
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "https://example.invalid/token?x=1",
  );
  vi.stubEnv("VERCEL", "0");
  vi.stubEnv("CLAUDE_AUTH", "wif");
  vi.stubEnv("CODEX_AUTH", "wif");
  const send = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ value: "id_token" }))
    .mockResolvedValueOnce(
      Response.json({ access_token: "short", expires_in: 600 }),
    )
    .mockResolvedValueOnce(
      Response.json(
        name === "claude"
          ? { stop_reason: "end_turn", content: [{ type: "text", text: "OK" }] }
          : {
              object: "response",
              status: "completed",
              output: [
                {
                  type: "message",
                  content: [{ type: "output_text", text: "OK" }],
                },
              ],
            },
      ),
    );
  vi.stubGlobal("fetch", send);
  try {
    expect(await generate(name, "test")).toBe("OK");
    expect(String(send.mock.calls[0][0])).toContain("audience=dummy");
    expect(send).toHaveBeenCalledTimes(3);
  } finally {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});

it("tries multiple key slots in order and does not disclose slot labels in public attribution", async () => {
  const send = vi.fn();
  for (const key of [
    "ANTHROPIC_API_KEY_A",
    "ANTHROPIC_API_KEY_B",
    "OPENAI_API_KEY_ORG",
    "OPENAI_API_KEY_PERSONAL",
  ]) {
    vi.stubEnv(key, key);
    send.mockResolvedValueOnce(
      key.endsWith("PERSONAL")
        ? Response.json({
            object: "response",
            status: "completed",
            output: [
              {
                type: "message",
                content: [{ type: "output_text", text: "OK" }],
              },
            ],
          })
        : Response.json(
            { error: { type: "rate_limit_error", message: "quota" } },
            { status: 429 },
          ),
    );
  }
  vi.stubGlobal("fetch", send);
  try {
    expect(
      await ordered(
        "claude:api:A,claude:api:B,codex:api:ORG,codex:api:PERSONAL",
        (name) => generate(name, "test"),
      ),
    ).toEqual({ provider: "codex", output: "OK" });
    expect(
      send.mock.calls.map(([, opts]) => {
        const h = new Headers(opts.headers);
        return h.get("x-api-key") || h.get("authorization");
      }),
    ).toEqual([
      "Bearer ANTHROPIC_API_KEY_A",
      "Bearer ANTHROPIC_API_KEY_B",
      "Bearer OPENAI_API_KEY_ORG",
      "Bearer OPENAI_API_KEY_PERSONAL",
    ]);
  } finally {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});
it("supports distinct federated identities and OAuth in one chain", async () => {
  const attempt = vi
    .fn()
    .mockRejectedValueOnce({ status: 429 })
    .mockRejectedValueOnce({ status: 429 })
    .mockResolvedValue("done");
  expect(
    await ordered("codex:wif:TEAM,codex:wif:BACKUP,codex:oauth", attempt),
  ).toEqual({ provider: "codex", output: "done" });
  expect(attempt).toHaveBeenCalledTimes(3);
  await expect(ordered("claude:api,claude", attempt)).rejects.toThrow(
    "Invalid provider order",
  );
});

it("rejects a superseded source check before inference", async () => {
  const { client } = fixture();
  const invoke = vi.fn();
  for (const expected of [{ expectedHead: "other" }, { expectedBase: "other" }])
    await expect(
      review(client, target, { ...expected, order: "claude", invoke }),
    ).rejects.toThrow("Superseded");
  expect(invoke).not.toHaveBeenCalled();
});

it("keeps distinct defects on one line even with an existing thread", () => {
  const a = { path: "f", line: 1, body: "one" };
  const input = JSON.stringify({
    complete: true,
    reviewedFiles: 1,
    summary: "issues",
    findings: [a, a, { ...a, body: "two" }],
    decisions: [{ id: "T", fixed: false, reason: "still open" }],
  });
  expect(
    plan(input, [file], [{ id: "T", path: "f", line: 1 }], "abc").comments,
  ).toHaveLength(2);
});

it("rejects parseable truncated Claude output and expired attempts", async () => {
  vi.stubEnv("ANTHROPIC_API_KEY", "dummy");
  const send = vi.fn().mockResolvedValueOnce(
    Response.json({
      stop_reason: "max_tokens",
      content: [{ type: "text", text: JSON.stringify(result) }],
    }),
  );
  vi.stubGlobal("fetch", send);
  try {
    await expect(generate("claude", "test")).rejects.toThrow(
      "Incomplete Claude",
    );
    await expect(generate("claude", "test", Date.now() - 1)).rejects.toThrow(
      "deadline",
    );
    expect(send).toHaveBeenCalledTimes(1);
  } finally {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});
it("anchors deleted files on the old side", () => {
  const deleted = {
    filename: "f",
    status: "removed",
    patch: "@@ -1 +0,0 @@\n-gone",
  };
  const output = JSON.stringify({
    ...result,
    findings: [{ path: "f", line: 1, body: "restore this" }],
  });
  expect(plan(output, [deleted], [], "abc").comments[0].side).toBe("LEFT");
});
it.each([
  ["QUOTA_EXCEEDED", true],
  ["PERMISSION_DENIED", false],
])(
  "classifies Gemini %s without exposing the response",
  async (reason, expected) => {
    const { gemini } = await import("../portable/gemini.mjs");
    const { exhausted } = await import("../portable/providers.mjs");
    const fetch = async () =>
      Response.json(
        { error: { details: [{ reason }], message: "private" } },
        { status: 403 },
      );
    const err = await gemini({
      auth: "api",
      key: (x) => x,
      required: () => "example",
      options: { fetch },
    }).catch((e) => e);
    expect(err.message).not.toContain("private");
    expect(exhausted(err)).toBe(expected);
  },
);
