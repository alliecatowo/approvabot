import { it, expect, vi } from "vitest";
import { adjudicate, followUp } from "../portable/quality.mjs";
import { assess } from "../portable/review.mjs";
const thread = {
  id: "t",
  path: "x.rs",
  important: true,
  needsReply: true,
  title: "Finding",
};
const comment = { path: "x.rs", body: "marker\nConcern.", line: 1 };
const sources = [{ path: "x.rs", text: "return value;" }];
const row = {
  id: 0,
  path: "x.rs",
  impact: "material",
  risk: "wrong_result", exposure: "normal", confidence: "high",
  quote: "return value;",
  reason: "Checked the implementation.",
  action: "block",
};
const decide = (item, opts) =>
  adjudicate([item], [{ ...row, ...opts }], sources, new Map([["x.rs", ["return value;"]]]));
it("checks every id once and never accepts a made-up fix", () => {
  expect(() => adjudicate([{ thread }], [], sources)).toThrow();
  expect(() =>
    adjudicate([{ thread }, { thread }], [row, row], sources),
  ).toThrow();
  expect(() => decide({ thread }, { action: "fixed" })).toThrow();
  expect(
    decide({ thread, fix: { resolve: true } }, { action: "fixed" }).decisions[0]
      .resolve,
  ).toBe(true);
});
it("permits evidence-based withdrawal but leaves unsupported challenges open", () => {
  expect(decide({ thread }, { action: "reject" }).decisions[0].withdraw).toBe(
    true,
  );
  expect(
    decide({ thread }, { action: "reject", quote: "something missing" })
      .decisions[0].withdraw,
  ).toBeFalsy();
});
it("distinguishes severity and avoids rerolling minor observations", () => {
  expect(decide({ comment }, {}).comments[0].severity).toBe("important");
  expect(
    decide({ comment }, { action: "info", impact: "minor" }).comments[0]
      .severity,
  ).toBe("info");
  expect(
    decide(
      { comment, unchanged: true },
      { action: "recommend", impact: "minor" },
    ).comments,
  ).toEqual([]);
});
it("defers only explicit, authorized, minor follow-ups", () => {
  for (const reply of [
    "I'll follow up in #22",
    "we will handle this later",
    "@approvabot defer to #42",
    "tracked in #15",
  ])
    expect(followUp(reply)).toBe(true);
  for (const reply of [
    "can we defer?",
    "I won't defer",
    "we will not defer",
    "if so I'll follow up",
    "> defer",
    "defer?",
  ])
    expect(followUp(reply)).toBe(false);
  const item = { thread: { ...thread, followUp: true } };
  expect(
    decide(item, { action: "defer", impact: "minor" }).decisions[0].message,
  ).toContain("Deferred");
  expect(decide(item, { action: "defer" }).decisions[0].withdraw).toBeFalsy();
  expect(
    decide({ thread }, { action: "defer", impact: "minor" }).decisions[0]
      .withdraw,
  ).toBeFalsy();
});
it("sends findings and old threads through independent verification", async () => {
  const invoke = vi.fn(async (_, p) =>
    JSON.stringify(
      p.startsWith("You are an independent")
        ? {
            reviews: [
              { ...row, action: "reject" },
              { ...row, id: 1, action: "recommend", impact: "minor" },
            ],
          }
        : {
            complete: true,
            reviewedFiles: 1,
            summary: "ok",
            findings: [comment],
            decisions: [{ id: "t", fixed: false, reason: "keep" }],
          },
    ),
  );
  const file = {
    filename: "x.rs",
    patch: "@@ -0,0 +1 @@\n+return value;",
    additions: 1,
    deletions: 0,
  };
  const policy = {
    same: new Set(),
    hints: () => ({}),
    context: async () => [],
  };
  const { result } = await assess(
    {},
    {},
    { head: { sha: "h" }, changed_files: 1 },
    [file],
    [thread],
    "codex:api",
    invoke,
    undefined,
    undefined,
    undefined,
    null,
    policy,
  );
  expect(invoke).toHaveBeenCalledTimes(2);
  expect(result.comments[0].severity).toBe("recommendation");
  expect(result.decisions[0].withdraw).toBe(true);
});
it("selects only a configured, immutable upstream", async () => {
  const { repositoryContext } = await import("../src/context.ts");
  const upstream = { repository: "example/api", sha: "1".repeat(40) };
  const json = JSON.stringify({
    "org/repo": { upstream, docs: ["spec.md", "../foo.md"] },
  });
  expect(repositoryContext("org", "repo", json)).toEqual({
    upstream,
    docs: ["spec.md"],
  });
  expect(repositoryContext("org", "other", json).upstream).toBeUndefined();
  expect(() =>
    repositoryContext("org", "repo", json.replace(upstream.sha, "main")),
  ).toThrow();
});
it("reads documentation at base and code at exact dependency heads, and checks follow-up authority", async () => {
  const { buildContext } = await import("../src/context.ts");
  const getContent = vi.fn(async ({ ref }) => ({
    data: {
      type: "file",
      encoding: "base64",
      size: 12,
      content: Buffer.from("source at " + ref).toString("base64"),
    },
  }));
  const client = {
    rest: {
      repos: {
        getContent,
        getCollaboratorPermissionLevel: vi.fn(async ({ username }) => ({
          data: { permission: username === "writer" ? "write" : "read" },
        })),
      },
    },
  };
  const open = ["writer", "reader"].map((author) => ({
    ...thread,
    replies: [{ author, body: "I'll follow up in #1" }],
  }));
  const policy = await buildContext(
    client,
    "org",
    "repo",
    11,
    "head",
    "base",
    [],
    open,
    100,
    "intent",
    [],
    [{ pull: 10, head: "parent" }],
  );
  expect(open.map((t) => !!t.followUp)).toEqual([true, false]);
  expect(policy.project.docs[0].text).toBe("source at base");
  const context = await policy.context(
    [],
    [
      { path: "src/a.rs", layer: 10 },
      { path: "src/b.rs", layer: 9 },
      { path: "../foo.rs" },
      { path: "https://example.com/foo.rs" },
    ],
  );
  expect(context.map((row) => row.ref)).toEqual(["parent", "head"]);
});
it("recovers a missing confirmation and proves fixes across a rebase using the old blob", async () => {
  const client = {
    rest: {
      repos: {
        compareCommitsWithBasehead: async () => ({
          data: { status: "diverged", files: [] },
        }),
      },
    },
  };
  const file = {
    filename: "x.rs",
    patch: "@@ -0,0 +1,2 @@\n+return existing;\n+return corrected;",
    additions: 2,
    deletions: 0,
  };
  const policy = {
    original: async () => "return existing;",
    same: new Set(),
    hints: () => ({}),
    context: async () => [],
  };
  let calls = 0;
  const invoke = vi.fn(async (_, prompt) => {
    if (!calls++) return JSON.stringify({ summary: "ok", complete: false });
    if (prompt.startsWith("You are an independent"))
      return JSON.stringify({
        reviews: [{ ...row, action: "fixed", quote: "return corrected;" }],
      });
    expect(prompt).toContain('"evidencePairs":[[1,2]]');
    return JSON.stringify({
      complete: true,
      reviewedFiles: 1,
      summary: "ok",
      findings: [],
      decisions: [
        { id: "t", fixed: true, evidence: 1, reason: "Uses corrected value." },
      ],
    });
  });
  const { result } = await assess(
    client,
    {},
    { head: { sha: "new" }, changed_files: 1 },
    [file],
    [{ ...thread, commit: "old" }],
    "codex:api",
    invoke,
    undefined,
    undefined,
    undefined,
    null,
    policy,
  );
  expect(result.decisions[0].location).toEqual("x.rs:2");
  expect(calls).toBe(3);
});
it("requires evidence to escalate an earlier recommendation", () => {
  const item = { thread: { ...thread, important: false } };
  expect(decide(item, {}).decisions[0].promote).toBe(true);
  expect(decide(item, { quote: "absent" }).decisions[0].promote).toBe(false);
});

it("retrieves current call sites from other batches, ignoring deleted lines", async () => {
  const { relatedCode } = await import("../src/context.ts");
  const files = [
    { filename: "a.rs", patch: "+fn install(){}" },
    { filename: "old.rs", patch: "-io::install();" },
    {
      filename: "b.rs",
      patch: "-io::install();\n+let handle = io::install(session);",
    },
  ];
  const hits = relatedCode(files, "a.rs", "No caller of `io::install`.");
  expect(hits.map((h) => h.path)).toEqual(["b.rs"]);
  expect(hits[0].text).toContain("+let handle");
});

it("does not let earlier documentation mentions crowd out a call site", async () => {
  const { relatedCode } = await import("../src/context.ts");
  const files = [
    ...Array.from({ length: 5 }, (_, n) => ({
      filename: n + ".md",
      patch: "+SessionContext::stream StreamResponse transport::install()",
    })),
    { filename: "other.rs", patch: "+StreamResponse" },
    { filename: "init.rs", patch: "+let handle = transport::install(io);" },
  ];
  const hits = relatedCode(
    files,
    "stream.rs",
    "No startup call to `transport::install` for `SessionContext::stream` and `StreamResponse`.",
  );
  expect(hits[0].path).toBe("init.rs");
});

it("keeps rediscoveries advisory even when another hunk moved or changed", async () => {
  const { reviewDelta } = await import("../src/context.ts");
  const file = (line, value) => ({
    filename: "x.rs", additions: 2, deletions: 0,
    patch: `@@ -1,0 +1 @@\n+let num = ${value};\n@@ -20,0 +${line} @@\n+return value;`,
  });
  const before = reviewDelta([file(21, 1)]);
  const after = reviewDelta([file(22, 2)], before);
  expect(after.fresh.get("x.rs")).toEqual(["let num = 2;"]);
  const check = (fresh) => adjudicate([{ comment }], [row], sources, fresh);
  expect(check(before.fresh).comments[0].severity).toBe("important");
  expect(check(after.fresh).comments[0].severity).toBe("bug");
  expect(check(after.fresh).history[0].action).toBe("bug");
  expect(decide({ comment }, { quote: "invented" }).comments[0].severity).toBe("recommendation");
  expect(decide({ comment, unchanged: true }, { dependencyChanged: true }).comments[0].severity).toBe("bug");
  expect(adjudicate([{ thread }], [row], sources, after.fresh).decisions[0].withdraw).toBeFalsy();
});

it("allows a newly broken interaction only with evidence in the changed dependency", async () => {
  const { reviewDelta } = await import("../src/context.ts");
  const { fresh } = reviewDelta([{ filename: "caller.rs", additions: 0, deletions: 1,
    patch: "@@ -1 +0,0 @@\n-validate(input);" }]);
  const check = (dependencyChanged) => adjudicate(
    [{ comment, unchanged: true }],
    [{ ...row, path: "caller.rs", quote: "validate(input);", dependencyChanged }],
    [{ path: "caller.rs", text: "-validate(input);" }], fresh,
  ).comments[0].severity;
  expect(check(true)).toBe("important");
  expect(check(false)).toBe("bug");
});

it("accepts a full short changed line but not an incidental substring", () => {
  const check = quote => adjudicate([{ comment }], [{ ...row, quote }],
    [{ path: "x.rs", text: "+false" }], new Map([["x.rs", ["false"]]]),
  ).comments[0].severity;
  expect(check("false")).toBe("important");
  expect(check("fal")).toBe("recommendation");
});

it.each([
  ["wrong_result", "edge", "bug"],
  ["core_unusable", "edge", "bug"],
  ["build_failure", "edge", "bug"],
  ["limited", "normal", "bug"],
  ["wrong_result", "normal", "important"],
  ["core_unusable", "normal", "important"],
  ["build_failure", "normal", "important"],
  ["security", "edge", "important"],
  ["data_loss", "edge", "important"],
])("classifies %s in %s usage as %s", (risk, exposure, expected) => {
  const finding = decide({ comment }, { risk, exposure }).comments[0];
  expect(finding.severity).toBe(expected);
  expect(finding.body.includes("Why this blocks shipping")).toBe(expected === "important");
});

it("releases a proven but bounded old bug without claiming a fix", () => {
  const decision = decide({ thread }, { exposure: "edge" }).decisions[0];
  expect(decision).toMatchObject({ withdraw: true, resolve: false });
  expect(decision.message).toContain("after merge");
  expect(decide({ thread }, { exposure: "edge", quote: "absent" }).decisions[0].withdraw).toBeFalsy();
  expect(decide({ thread }, { risk: undefined }).decisions[0].withdraw).toBeFalsy();
  expect(decide({ comment }, { confidence: "uncertain" }).comments[0].severity).toBe("bug");
});
