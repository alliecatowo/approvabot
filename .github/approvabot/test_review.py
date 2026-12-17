"""Offline adapter checks. Run from the repo root: python3 -m unittest discover -s .github/approvabot

The engine comes from the pinned checkout at engine/ when there is one, otherwise from src/.
Either way verify_engine() requires the pinned digest.
"""

from copy import deepcopy
import base64
import json
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import review

BASE = "b" * 40
HEAD = "a" * 40
REPO = {"full_name": review.REPO, "id": 123, "fork": False, "private": False}
PR = {"number": 9, "state": "open", "merged": False, "draft": False,
      "base": {"sha": BASE, "ref": "main", "repo": REPO}, "head": {"sha": HEAD, "repo": REPO},
      "user": {"login": "alliecatowo"}, "author_association": "OWNER",
      "title": "never forward this", "changed_files": 1, "additions": 1, "deletions": 1}
DIFF = {"base_commit": {"sha": BASE}, "commits": [{"sha": HEAD}], "total_commits": 1, "files": [
    {"filename": "example.py", "status": "modified", "additions": 1, "deletions": 1,
     "changes": 2, "patch": "@@ -1 +1 @@\n-value = 1\n+value = 2"}]}
FINDING = dict(file="example.py", line=1, side="RIGHT", evidence="value = 2", severity="high",
               category="correctness", title="Wrong limit", description="Every caller now waits twice as long.",
               recommendation="Restore the limit.")
ENV = dict(PR="9", BASE_SHA=BASE, HEAD_SHA=HEAD, CI_RUN_ID="4242",
           GITHUB_REPOSITORY=review.REPO, GITHUB_EVENT_NAME="workflow_run",
           GITHUB_RUN_ATTEMPT="1",
           GITHUB_REPOSITORY_ID="123", TRUSTED_ID="123", GITHUB_REF="refs/heads/main",
           GITHUB_ACTOR="alliecatowo", GITHUB_WORKFLOW_SHA=BASE, GITHUB_SHA=BASE,
           GITHUB_WORKFLOW_REF=review.REPO + "/.github/workflows/approvabot-pr.yml@refs/heads/main",
           READ_TOKEN="example-only", RULE="fdrl_test", ACCOUNT="svac_test", WORKSPACE="wrkspc_test",
           ORG="00000000-0000-0000-0000-000000000000", ACTIONS_ID_TOKEN_REQUEST_TOKEN="example",
           ACTIONS_ID_TOKEN_REQUEST_URL="https://test.actions.githubusercontent.com/oidc?id=1")


def load_engine():
    """Verify the pinned digest once, ignoring bytecode caches left by other local test runs."""
    if "claude_review_gate" in sys.modules:
        return
    source = Path("engine/src/claude_review_gate")
    if not source.is_dir():
        source = Path(__file__).resolve().parents[2] / "src/claude_review_gate"
    load_engine.directory = tempfile.TemporaryDirectory()
    root = Path(load_engine.directory.name).resolve() / "claude_review_gate"
    shutil.copytree(source, root, ignore=shutil.ignore_patterns("__pycache__"))
    review.verify_engine(root)


def start(case, *args, **kwargs):
    """unittest.TestCase.enterContext for Python versions before 3.11."""
    patcher = patch(*args, **kwargs)
    case.addCleanup(patcher.stop)
    return patcher.start()


class Harness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_engine()

    def setUp(self):
        start(self, "socket.socket", side_effect=AssertionError("No network"))
        start(self, "review.call", side_effect=self.transport)
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.diff = deepcopy(DIFF)
        self.claims = dict(event_name="workflow_run", repository=review.REPO,
                           repository_id="123", ref="refs/heads/main", workflow_ref=ENV["GITHUB_WORKFLOW_REF"],
                           workflow_sha=BASE, aud="https://api.anthropic.com", actor="alliecatowo")
        self.exchanges = 0
        self.bot_reviews = []
        self.bot_comments = []
        self.messages = 0
        self.stop_reason = "end_turn"
        self.verdict = dict(schema_version="1.0", defensive_review_only=True, reviewed_head_sha=HEAD,
                            reviewed_base_sha=BASE, verdict="PASS", summary="Raises the limit.", findings=[])

    def transport(self, host, method, path, headers, body=None, **kwargs):
        if host == "api.github.com":
            self.assertEqual(method, "GET")
            route = path[len("/repos/alliecatowo/claude-review-gate-action"):]
            metadata = {
                "": {"default_branch": "main", "id": 123},
                "/branches/main": {"commit": {"sha": BASE}},
                "/pulls/9/reviews?per_page=100": self.bot_reviews,
                "/pulls/9/comments?per_page=100&sort=created&direction=desc": self.bot_comments,
            }
            if route in metadata:
                return metadata[route]
            if path.endswith("/pulls/9"):
                return self.pr.pop(0)
            self.assertEqual(path, f"/repos/{review.REPO}/compare/{BASE}...{HEAD}")
            return self.diff
        if host == "test.actions.githubusercontent.com":
            self.assertEqual(method, "GET")
            claims = base64.urlsafe_b64encode(json.dumps(self.claims).encode()).decode().rstrip("=")
            return {"value": f"synthetic.{claims}.signature"}
        self.assertEqual((host, method), ("api.anthropic.com", "POST"))
        if path == "/v1/oauth/token":
            self.exchanges += 1
            return dict(token_type="Bearer", access_token="sk-ant-oat01-example",
                        scope="workspace:inference", expires_in=60)
        self.assertEqual(path, "/v1/messages")
        self.messages += 1
        self.assertLessEqual(len(body), 24000)
        self.assertIn(b"value = 2", body)
        self.assertNotIn(b"never forward this", body)
        self.assertNotIn("tools", json.loads(body))
        return dict(type="message", role="assistant", model=review.MODEL, stop_reason=self.stop_reason,
                    content=[dict(type="text", text=json.dumps(self.verdict))],
                    usage=dict(input_tokens=800, output_tokens=90))


class TestReview(Harness):
    def test_clean(self):
        report = review.review(ENV)
        self.assertEqual(report["body"], "")
        self.assertEqual((report["comments"], self.messages, self.pr), ([], 1, []))

    def test_left_fallback_uses_exact_compare_metadata_through_review(self):
        merge_base = "c" * 40
        self.diff["merge_base_commit"] = {"sha": merge_base}
        self.diff["files"][0].update(status="renamed", previous_filename="before example.py")
        self.verdict["findings"] = [dict(FINDING, side="LEFT", evidence="value = 1")]
        with patch("review.base_reader", return_value=lambda name: None):
            report = review.review(ENV)
        url = f"https://github.com/{review.REPO}/blob/{merge_base}/before%20example.py#L1"
        self.assertIn(f"[`before example.py:1 (removed)`]({url})", report["fallback"])
        self.assertNotIn(BASE, report["fallback"])
        self.assertEqual(report["comments"][0]["path"], "example.py")

    def test_finding_becomes_a_line_comment(self):
        self.verdict["findings"] = [FINDING]
        report = review.review(ENV)
        self.assertEqual(report["body"], "")
        [comment] = report["comments"]
        self.assertEqual((comment["path"], comment["line"], comment["side"]), ("example.py", 1, "RIGHT"))
        self.assertIn("Restore the limit.", comment["body"])
        self.assertNotIn("Restore the limit.", report["body"])
        self.assertIn("Restore the limit.", report["fallback"])

    def test_suggestion_is_exact_or_absent(self):
        offer = {"original": "value = 2", "replacement": "value = 1"}
        for suggestion, shown in ((offer, True), (dict(offer, original="value  = 2"), False)):
            self.pr = [deepcopy(PR) for _ in range(3)]
            self.verdict["findings"] = [dict(FINDING, suggestion=suggestion)]
            [comment] = review.review(ENV)["comments"]
            self.assertEqual("```suggestion\nvalue = 1\n```" in comment["body"], shown)

    def test_unverified_finding_is_withheld_not_published_or_hidden(self):
        fake = dict(FINDING, line=2, evidence="not in this diff", title="Unverified claim")
        self.verdict["findings"] = [fake]
        report = review.review(ENV)
        self.assertEqual(report["body"], "")
        self.assertNotIn("Unverified claim", report["body"] + report["fallback"])
        self.assertEqual(report["comments"], [])
        # The verified sibling survives, which the engine's all-or-nothing check would lose.
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.verdict["findings"] = [fake, FINDING]
        report = review.review(ENV)
        self.assertEqual(len(report["comments"]), 1)
        self.assertEqual(report["body"], "")

    def test_malformed_or_cut_off_output_publishes_nothing(self):
        self.verdict["findings"] = [dict(FINDING, severity="urgent")]
        self.assertRaises(ValueError, review.review, ENV)
        self.pr = [deepcopy(PR) for _ in range(3)]
        self.verdict["findings"], self.stop_reason = [], "max_tokens"
        self.assertRaises(ValueError, review.review, ENV)

    def test_two_findings_at_one_location_keep_their_own_threads(self):
        self.verdict["findings"] = [FINDING, dict(FINDING, category="security", title="Exposure")]
        comments = review.review(ENV)["comments"]
        self.assertEqual(len(comments), 2)
        self.bot_comments = [dict(user={"login": "github-actions[bot]"}, id=i, path=c["path"],
                                  side=c["side"], line=c["line"],
                                  body=f"x\n\n<!-- approvabot-finding:{c['id']} -->")
                             for i, c in enumerate(comments, 10)]
        self.pr = [deepcopy(PR) for _ in range(3)]
        report = review.review(ENV)
        self.assertEqual(report["comments"], [])
        self.assertEqual(report["body"], "")

    def test_second_head_suppresses_repeated_open_thread(self):
        self.verdict["findings"] = [FINDING]
        [comment] = review.review(ENV)["comments"]
        old = "c" * 40
        bot = {"login": "github-actions[bot]"}
        self.bot_reviews = [dict(user=bot, commit_id=old, body=f"<!-- approvabot:9:{BASE}:{old} -->\nold")]
        thread = dict(user=bot, id=77, path="example.py", side="RIGHT", line=1,
                      body=f"x\n\n<!-- approvabot-finding:{comment['id']} -->")
        for earlier, posted in (([thread], 0), ([dict(thread, line=8)], 0), ([dict(thread, line=None)], 1),
                                ([dict(thread, user={"login": "someone"})], 1), ([dict(thread, user=None)], 1)):
            with self.subTest(earlier=earlier):
                self.pr, self.bot_comments = [deepcopy(PR) for _ in range(3)], earlier
                # A reworded title on the same code is still the same finding.
                self.verdict["findings"] = [dict(FINDING, title="Limit was doubled")]
                report = review.review(ENV)
                self.assertEqual(len(report["comments"]), posted)
                self.assertEqual(report["body"], "")
        # A different category is a distinct finding, even on a previously discussed line.
        self.pr, self.bot_comments = [deepcopy(PR) for _ in range(3)], [thread]
        self.verdict["findings"] = [dict(FINDING, title="Negative allowed", category="reliability",
                                         description="A negative limit never expires.")]
        report = review.review(ENV)
        self.assertIn("A negative limit never expires.", report["comments"][0]["body"])

    def test_unreadable_comment_history_keeps_the_review_without_line_comments(self):
        self.verdict["findings"] = [FINDING]
        for broken in ({"message": "error"}, [{"user": {"login": "github-actions[bot]"}}]):
            self.pr, self.bot_comments = [deepcopy(PR) for _ in range(3)], broken
            report = review.review(ENV)
            self.assertEqual(report["comments"], [])
            self.assertIn("Restore the limit.", report["body"])
            self.assertNotIn("could not be read", report["body"])

    def test_guards_precede_network(self):
        for key in ("PR", "HEAD_SHA", "BASE_SHA", "GITHUB_EVENT_NAME", "GITHUB_WORKFLOW_REF",
                    "GITHUB_ACTOR", "GITHUB_RUN_ATTEMPT", "CI_RUN_ID",
                    "GITHUB_REPOSITORY_ID", "GITHUB_SHA"):
            with self.subTest(key=key):
                self.assertRaises(ValueError, review.review, dict(ENV, **{key: "wrong"}))
        review.call.assert_not_called()

    def test_wrong_issuer_claims_never_reach_exchange(self):
        expected = dict(self.claims)
        for key in expected:
            with self.subTest(key=key):
                self.pr = [deepcopy(PR) for _ in range(3)]
                self.claims = dict(expected, **{key: "wrong"})
                self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual((self.exchanges, self.messages), (0, 0))

    def test_non_owner_and_draft_pr_never_exchange(self):
        for override in ({"draft": True}, {"user": {"login": "someone"}}, {"author_association": "MEMBER"}):
            self.pr = [dict(deepcopy(PR), **override)]
            self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual((self.exchanges, self.messages), (0, 0))

    def test_previously_published_pair_skips_provider(self):
        self.bot_reviews.append(dict(user={"login": "github-actions[bot]"}, commit_id=HEAD,
                                     body=f"<!-- approvabot:9:{BASE}:{HEAD} -->"))
        self.assertIsNone(review.review(ENV))
        self.assertEqual(self.messages, 0)

    def test_no_forks(self):
        self.pr[0]["head"]["repo"] = dict(REPO, fork=True)
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_stale_before_call(self):
        self.pr[1]["head"]["sha"] = "c" * 40
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_stale_after_call(self):
        self.pr[2]["base"]["sha"] = "c" * 40
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 1)

    def test_wrong_verdict_base(self):
        self.verdict["reviewed_base_sha"] = "d" * 40
        self.assertRaises(ValueError, review.review, ENV)

    def test_truncated_compare(self):
        self.diff["truncated"] = True
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_missing_patch(self):
        self.diff["files"][0]["patch"] = None
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)

    def test_large_patch(self):
        self.diff["files"][0]["patch"] += "x" * review.MAX_PATCH_BYTES
        self.assertRaises(ValueError, review.review, ENV)
        self.assertEqual(self.messages, 0)


if __name__ == "__main__":
    unittest.main()
