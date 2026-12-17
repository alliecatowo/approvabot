"""Offline checks for anchoring, wording and the rendered examples in docs/review-examples.md."""

from dataclasses import replace
from pathlib import Path
import unittest

from test_review import load_engine

load_engine()

from claude_review_gate.diff import parse_and_verify_file_patch
from claude_review_gate.models import DiffBundle, Finding
from claude_review_gate.verdict import parse_and_validate_verdict
import json
import present

EXAMPLES = Path(__file__).resolve().parents[2] / "docs/review-examples.md"
BASE, HEAD, OLD = "b" * 40, "a" * 40, "c" * 40

CHARGE = """@@ -5,3 +5,3 @@ def charge(order, gateway):
-    if order.total_cents <= 0:
+    if order.total_cents < 0:
         raise ValueError("nothing to charge")
     return gateway.charge(order.total_cents)
@@ -20,4 +20,4 @@ def refund(order, gateway, cents):
-    if cents > order.paid_cents - order.refunded_cents:
+    if cents > order.paid_cents:
         raise ValueError("refund too large")
     gateway.refund(order.id, cents)
     order.refunded_cents += cents"""
ROUTES = """@@ -17,6 +17,5 @@ router.delete("/projects/:id", requireLogin, async (req, res) => {
   const project = await Projects.find(req.params.id);
   if (!project) return res.sendStatus(404);
-  if (project.ownerId !== req.user.id) return res.sendStatus(403);
   await Projects.remove(project.id);
   res.sendStatus(204);
 });"""
RULES = """@@ -14,3 +14,4 @@ def load_rules(text):
-    # eval() is not used here.
+    # Never switch this to eval(): rule text is user supplied.
+    # safe_load only builds plain scalars, lists and dicts.
     rules = yaml.safe_load(text)
     return rules or []"""
RETRIES = """@@ -7,3 +7,4 @@ ## Retries
 Requests are retried three times.
-Set `RETRIES=0` to disable.
+Set `RETRIES=0` to disable retries entirely.
+The delay doubles after each attempt.
 See also: timeouts."""
TWICE = """@@ -10,3 +10,4 @@ def wait_poll(sock, timeout_s):
     poller = select.poll()
     poller.register(sock, select.POLLIN)
-    return poller.poll(timeout_s)
+    wait = timeout_s * 1000
+    return poller.poll(wait)
@@ -30,3 +31,4 @@ def wait_select(sock, timeout_s):
     # select() takes seconds
-    ready, _, _ = select.select([sock], [], [], timeout_s)
+    wait = timeout_s * 1000
+    ready, _, _ = select.select([sock], [], [], wait)
     return ready"""


def bundle(patches):
    files = []
    for name, patch in patches.items():
        rows = patch.split("\n")
        adds, dels = (sum(row.startswith(sign) for row in rows) for sign in "+-")
        item, code, detail = parse_and_verify_file_patch(
            filename=name, status="modified", additions=adds, deletions=dels, changes=adds + dels, patch_raw=patch)
        assert item, (code, detail)
        files.append(item)
    return DiffBundle("owner/repo", BASE, HEAD, tuple(files), sum(len(p) for p in patches.values()),
                      sum(f.additions for f in files), sum(f.deletions for f in files))


def finding(file, line, evidence, title="Title", severity="high", side="RIGHT", category="correctness",
            description="Something breaks.", recommendation="Change it.", **extra):
    return dict(file=file, line=line, side=side, evidence=evidence, title=title, severity=severity,
                category=category, description=description, recommendation=recommendation, **extra)


def rendered(patches, findings, summary="Changes the code.", verdict="PASS", head="", spots=None,
             *, history_known=True, merge_base=BASE, paths=None, rename=None):
    diff = bundle(patches)
    if rename:
        diff = replace(diff, files=tuple(replace(item, status="renamed", previous_filename=rename[item.filename])
                                        if item.filename in rename else item for item in diff.files))
    raw = dict(schema_version="1.0", defensive_review_only=True, reviewed_head_sha=HEAD,
               reviewed_base_sha=BASE, verdict=verdict, summary=summary, findings=findings)
    result = parse_and_validate_verdict(
        json.dumps(raw), expected_head_sha=HEAD, expected_base_sha=BASE, repository="owner/repo",
        pr_number=9, provider="anthropic", model="claude-sonnet-5-5")
    offers = {(f["file"], f["line"], f["side"], f["title"]): f["suggestion"] for f in findings if "suggestion" in f}
    scope = present.Scope("owner/repo", 9, HEAD, BASE, "Offline Policy & Security Tests", "4242",
                          "claude-sonnet-5-5", 2310, 268, len(patches))
    if paths is None:
        paths = {item.filename: item.previous_filename for item in diff.files}
    return present.render(result, present.place(result.findings, diff, offers), diff,
                          present.History(head, {}, spots or {}, history_known), scope,
                          merge_base=merge_base, paths=paths)


def locate(patches, item):
    placement = present.place([Finding(**item)], bundle(patches))
    return placement.items[0].finding.line if placement.items else None


class TestPlacement(unittest.TestCase):
    def test_lines_are_exact_corrected_unanchored_or_withheld(self):
        wait = "    wait = timeout_s * 1000"
        for name, item, line in (
            ("exact", finding("net.py", 32, wait), 32),
            ("other copy is exact too", finding("net.py", 12, wait), 12),
            ("wrong number, unique quote", finding("net.py", 31, "return poller.poll(wait)"), 13),
            ("wrong number, repeated quote", finding("net.py", 31, wait), 0),
            ("context line", finding("net.py", 31, "# select() takes seconds"), 0),
            ("deleted line", finding("net.py", 12, "return poller.poll(timeout_s)", side="LEFT"), 12),
            ("deleted line cited as added", finding("net.py", 12, "return poller.poll(timeout_s)"), 0),
            ("short quote", finding("net.py", 32, "wai"), None),
            ("invented quote", finding("net.py", 32, "socket.close(sock)"), None),
            ("other file", finding("gone.py", 32, wait), None),
            ("half invented quote", finding("net.py", 13, "return poller.poll(wait)\n    os.system(x)"), None),
            ("real two-line quote", finding("net.py", 12, wait + "\n    return poller.poll(wait)"), 12),
        ):
            with self.subTest(name):
                self.assertEqual(locate({"net.py": TWICE}, item), line)
        # The same text on an unchanged line elsewhere makes a wrong number ambiguous.
        both = "@@ -4,1 +4,2 @@ def a():\n     run()\n+    return None\n@@ -40,2 +41,2 @@ def b():\n-    old()\n+    new()\n     return None"
        self.assertEqual(locate({"net.py": both}, finding("net.py", 42, "return None")), 0)

    def test_unanchored_findings_on_different_lines_are_both_kept(self):
        items = [finding("net.py", 11, "poller.register(sock, select.POLLIN)", "Missing error handling"),
                 finding("net.py", 31, "# select() takes seconds", "Missing error handling")]
        placement = present.place([Finding(**i) for i in items], bundle({"net.py": TWICE}))
        self.assertEqual([i.finding.line for i in placement.items], [0, 0])
        self.assertEqual(len({i.key for i in placement.items}), 2)

    def test_summary_is_not_repeated_when_a_finding_was_withheld(self):
        report = rendered({"b.py": CHARGE}, [finding("b.py", 5, "gone()")], summary="Adds a backdoor.")
        self.assertNotIn("backdoor", report["body"] + report["fallback"])

    def test_same_defect_is_reported_once_and_distinct_defects_are_kept(self):
        line = "    if cents > order.paid_cents:"
        items = [finding("b.py", 20, line, "Refund check ignores earlier refunds", "medium"),
                 finding("b.py", 20, "cents > order.paid_cents", "Over-refund possible"),
                 finding("b.py", 20, line, "No currency check", category="policy"),
                 finding("b.py", 5, "    if order.total_cents < 0:", "Zero charges")]
        placement = present.place([Finding(**i) for i in items], bundle({"b.py": CHARGE}))
        self.assertEqual([i.finding.title for i in placement.items],
                         ["Zero charges", "Over-refund possible", "No currency check"])
        self.assertEqual(len({i.key for i in placement.items}), 3)

    def test_key_survives_new_line_numbers_and_wording(self):
        def key(patch, line, title):
            item = finding("b.py", line, "if cents > order.paid_cents:", title)
            return present.place([Finding(**item)], bundle({"b.py": patch})).items[0].key
        moved = CHARGE.replace("-20,4 +20,4", "-40,4 +41,4")
        self.assertEqual(key(CHARGE, 20, "One"), key(moved, 41, "Two"))
        self.assertNotEqual(key(CHARGE, 20, "One"), key(CHARGE.replace("order.paid_cents:", "order.paid_cents: #"),
                                                        20, "One"))

    def test_suggestions_are_exact_single_line_and_never_touch_workflows(self):
        old = "    if cents > order.paid_cents:"
        good = "    if cents > order.paid_cents - order.refunded_cents:"
        target = Finding(**finding("b.py", 20, old))
        self.assertEqual(present.exact_replacement(dict(original=old, replacement=good), target, old), good)
        for bad in (None, good, dict(original=old), dict(original=old.strip(), replacement=good),
                    dict(original=old, replacement=old), dict(original=old, replacement="  "),
                    dict(original=old, replacement=good.strip()), dict(original=old, replacement=good + ")"),
                    dict(original=old, replacement=good + '"'), dict(original=old, replacement=good + "\n    pass"),
                    dict(original=old, replacement=good + "```"), dict(original=old, replacement=good + chr(0x202E)),
                    dict(original=old, replacement=good + "x" * 200), dict(original=old, replacement=7)):
            with self.subTest(bad=bad):
                self.assertIsNone(present.exact_replacement(bad, target, old))
        for other in (finding(".github/workflows/ci.yml", 20, old), finding("b.py", 20, old, side="LEFT")):
            self.assertIsNone(present.exact_replacement(dict(original=old, replacement=good), Finding(**other), old))


class TestWording(unittest.TestCase):
    def test_sentences_are_never_cut(self):
        first = "The check runs before `a.b. C` is set, e.g. on a cold start."
        text = first + " " + "Then it fails again and again without a stop " * 10
        self.assertEqual(present.whole_sentences(text, 100), first)
        self.assertEqual(present.whole_sentences(text, 10), first)
        self.assertEqual(present.prose("Short."), "Short.")
        tail = " Then more text follows here." * 5
        self.assertEqual(present.whole_sentences("It fails (see foo.)" + tail, 25), "It fails (see foo.)")
        listed = "It accepts empty input, e.g. `[]`, and then fails."
        self.assertEqual(present.whole_sentences(listed + tail, 60), listed)

    def test_model_text_cannot_link_ping_or_restructure(self):
        for text in ("[x](https://evil.example)", "[[a](b)](https://evil.example)", "![a[b]](https://evil.example/p)",
                     "www.evil.example", "https://evil.example", "ftp://evil.example",
                     "_https://evil.example/x", "_www.evil.example"):
            self.assertNotIn("evil", present.prose(text))
            self.assertNotIn("](", present.prose(text))
        for text in ("@octocat", "-@octocat", "_@octocat_", "(@octocat)", f"@{chr(0x200B)}octocat", "&#64;octocat"):
            self.assertNotRegex(present.prose(text), r"@\w|&#64;")
        for text in ("#12", "owner/repo#12", "GH-12"):
            self.assertNotRegex(present.prose(text), r"#\d|GH-\d")
        for text in ("# Heading", "- item", "+ item", "1. item", "=== x", "~~~ x", "| a | b |", "**bold**", "<b>x</b>"):
            self.assertNotRegex(present.prose(text), r"^(?:#|-|\+|=|~|\||\d+\.)|(?<!\\)\*|<")
        self.assertNotIn("`", present.prose("one ` tick"))
        self.assertNotIn("```", present.prose("```suggestion\nrm\n```"))
        self.assertNotIn("<!--", present.prose("a <!-- b --> `<!-- c -->`"))

    def test_code_keeps_its_meaning(self):
        self.assertEqual(present.prose("Use `a < b && c[0](x)` here."), "Use `a < b && c[0](x)` here.")
        self.assertEqual(present.prose("Set `@property` on it."), "Set `@property` on it.")
        self.assertEqual(present.prose("Call handlers[name](event)."), f"Call handlers\\[name\\]{chr(0x200B)}(event).")

    def test_hidden_characters_are_removed_and_never_in_our_sources(self):
        hidden = "".join(chr(n) for n in (0x00, 0x1B, 0x7F, 0xAD, 0x200B, 0x200F, 0x202E, 0x2069, 0xFEFF))
        self.assertEqual(present.prose(f"a{hidden}b"), "ab")
        self.assertEqual(present.code(f"a{hidden}b"), "`ab`")
        root = Path(__file__).resolve().parents[2]
        sources = [p for d in (".github", "docs", "evaluation") for p in (root / d).rglob("*")
                   if p.suffix in (".py", ".yml", ".md", ".json")]
        self.assertGreater(len(sources), 10)
        for path in sources:
            self.assertIsNone(present._INVISIBLE.search(path.read_text(encoding="utf-8")), path.name)

    def test_quiet_without_new_actionable_findings(self):
        for findings in ([], [finding("b.py", 5, "if order.total_cents < 0:", severity="info")],
                         [finding("b.py", 5, "missing quote")]):
            report = rendered({"b.py": CHARGE}, findings)
            self.assertEqual((report["body"], report["fallback"], report["comments"]), ("", "", []))

    def test_unanchored_finding_has_only_actionable_text(self):
        report = rendered({"net.py": TWICE}, [finding("net.py", 31, "wait = timeout_s * 1000")])
        self.assertEqual(report["comments"], [])
        self.assertIn("`net.py`", report["body"])
        self.assertIn("Something breaks.", report["body"])
        self.assertNotIn("github.com", report["body"])
        for noise in (HEAD, BASE, "claude-", "tokens", "CI:", "Reviewed:", "##", "Advisory"):
            self.assertNotIn(noise, report["body"])

    def test_failed_inline_fallback_uses_escaped_head_location(self):
        name = "style/[legacy] (theme)#1?%é.md"
        evidence = "    color = '#0969DA'"
        offer = dict(original=evidence, replacement="    color = '#000000'")
        report = rendered({name: "@@ -0,0 +3 @@\n+" + evidence}, [
            finding(name, 3, evidence, description="The highlight is ` #0969DA `.", suggestion=offer),
        ])
        url = f"https://github.com/owner/repo/blob/{HEAD}/style/%5Blegacy%5D%20%28theme%29%231%3F%25%C3%A9.md?plain=1#L3"
        self.assertEqual(report["body"], "")
        self.assertIn(f"[`{name}:3`]({url})", report["fallback"])
        self.assertIn("The highlight is `#0969DA`.", report["fallback"])
        inline = report["comments"][0]["body"]
        self.assertIn("The highlight is `#0969DA`.", inline)
        self.assertTrue(inline.endswith("```suggestion\n    color = '#000000'\n```"))
        self.assertNotIn("github.com", inline)
        self.assertNotIn("suggestion", report["fallback"])

    def test_top_level_left_link_uses_actual_merge_base_and_old_rename_path(self):
        name, before = "new/path.js", "old/#path.js"
        content = "if (project.ownerId !== req.user.id)"
        finding_args = [finding(name, 19, content, side="LEFT")]
        off = rendered({name: ROUTES}, finding_args, merge_base=OLD, history_known=False)
        self.assertIn(f"[`{name}:19 (removed)`](https://github.com/owner/repo/blob/{OLD}/{name}#L19)", off["body"])
        report = rendered({name: ROUTES}, finding_args, merge_base=OLD, history_known=False, rename={name: before})
        self.assertEqual(report["comments"], [])
        self.assertIn(f"[`{before}:19 (removed)`](https://github.com/owner/repo/blob/{OLD}/old/%23path.js#L19)",
                      report["body"])
        self.assertNotIn(BASE, report["body"])
        self.assertNotIn(HEAD, report["body"])

    def test_missing_or_unsafe_location_metadata_keeps_plain_text(self):
        name = "new/path.js"
        content = "if (project.ownerId !== req.user.id)"
        item = [finding(name, 19, content, side="LEFT", description="Check owner/repo#12 or @someone.",
                        recommendation="See [notes](https://evil.example).")]
        for metadata in ({"merge_base": ""}, {"merge_base": "main"}, {"paths": {}},
                         {"paths": {name + " ": None}}, {"rename": {name: ""}},
                         {"rename": {name: "../old.js"}}, {"rename": {name: "old/path.js"}, "paths": {name: "old/path.js "}}):
            with self.subTest(metadata=metadata):
                report = rendered({name: ROUTES}, item, history_known=False, **metadata)
                self.assertIn(f"`{name}:19 (removed)`", report["body"])
                self.assertNotIn("](https://", report["body"])
                self.assertNotIn("evil.example", report["body"])
                self.assertNotIn("@someone", report["body"])
                self.assertNotIn("#12", report["body"])

    def test_left_line_without_a_known_parent_file_status_has_no_link(self):
        source = bundle({"path.py": ROUTES}).files[0]
        item = Finding(**finding("path.py", 19, "if (project.ownerId !== req.user.id)", side="LEFT"))
        scope = present.Scope("owner/repo", 9, HEAD, BASE, "CI", "4242", "model", 1, 1, 0)
        location = present._location(item, replace(source, status="copied"), scope, OLD, {"path.py": None})
        self.assertEqual(location, "`path.py:19 (removed)`")

    def test_line_comment_limit_keeps_the_rest_in_the_overview(self):
        rows = "\n".join(f"+value_{n} = compute({n})" for n in range(1, 13))
        findings = [finding("x.py", n, f"value_{n} = compute({n})", f"Defect {n}", description=f"Breaks {n}.")
                    for n in range(1, 13)]
        report = rendered({"x.py": f"@@ -0,0 +1,12 @@\n{rows}"}, findings)
        self.assertEqual(len(report["comments"]), present.MAX_INLINE)
        posted = " ".join(c["body"] for c in report["comments"])
        for n in range(1, 13):
            self.assertIn(f"**Defect {n}**", report["fallback"])
            self.assertNotEqual(f"Breaks {n}." in posted, f"Breaks {n}." in report["body"])

    def test_follow_up_counts_unmatched_comments(self):
        report = rendered({"b.py": CHARGE}, [], head=OLD, spots={("b.py", "RIGHT", 5): 5})
        self.assertEqual(report["body"], "")


def example_document():
    blocking = rendered(
        {"billing/charge.py": CHARGE, "routes/projects.js": ROUTES, "docs/retries.md": RETRIES},
        [finding("billing/charge.py", 20, "    if cents > order.paid_cents:", "Refund check ignores earlier refunds",
                 description="Two partial refunds can each pass this check because `refunded_cents` is no longer "
                             "subtracted. The gateway then pays back more than the customer paid.",
                 recommendation="Compare `cents` with the amount still refundable.",
                 suggestion={"original": "    if cents > order.paid_cents:",
                             "replacement": "    if cents > order.paid_cents - order.refunded_cents:"}),
         finding("routes/projects.js", 19, "if (project.ownerId !== req.user.id)", "Any user can delete any project",
                 "critical", "LEFT", "security",
                 "Removing this check lets every logged-in user delete a project they do not own.",
                 "Restore the owner check before `Projects.remove`."),
         finding("billing/charge.py", 5, "    if order.total_cents < 0:", "Free orders now reach the gateway", "medium",
                 description="An order with `total_cents` of 0 passes the guard and is sent as a zero charge.",
                 recommendation="Keep `<=` unless the gateway accepts zero charges."),
         finding("docs/retries.md", 31, "See also: timeouts.", "Linked timeout page is unchanged", "info",
                 description="The text now describes a growing delay that the linked page may not mention.",
                 recommendation="No change needed.")],
        "Loosens the charge and refund guards and removes the project owner check. "
        "The main risk is lost money and lost projects.", "FAIL")
    notes = rendered(
        {"docs/retries.md": RETRIES},
        [finding("docs/retries.md", 9, "The delay doubles after each attempt.", "The delay has no stated upper limit",
                 "info", description="With three retries the delay stays short, so this only matters if the count grows.",
                 recommendation="No change needed.")],
        "Clarifies how to turn retries off and how the delay grows.", head=OLD,
        spots={("docs/retries.md", "RIGHT", 8): 5})
    clean = rendered({"rules/load.py": RULES}, [],
                     "Rewrites two comments about rule parsing. Runtime behavior is unchanged.")
    parts = ["# Example reviews\n\nMade by `.github/approvabot/present.py` from hand-written findings. "
             "`test_present.py` fails if this file\nand the renderer disagree.\n"]
    for title, report in (("Clean", clean), ("Informational", notes), ("Blocking", blocking)):
        parts.append(f"---\n\n# {title}\n\n" + (report["body"] or ("Inline comments only." if report["comments"] else "No public comment.")))
        for item in report["comments"]:
            where = "removed line" if item["side"] == "LEFT" else "line"
            parts.append(f"#### Line comment on `{item['path']}`, {where} {item['line']}\n\n{item['body']}\n")
    return "\n\n".join(parts)


class TestExamples(unittest.TestCase):
    maxDiff = None

    def test_document_matches_the_renderer(self):
        self.assertEqual(EXAMPLES.read_text(encoding="utf-8"), example_document())


if __name__ == "__main__":
    unittest.main()
