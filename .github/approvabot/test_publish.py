"""Offline publisher checks. The inline script is tested with every GitHub call replaced."""

import base64
from copy import deepcopy
import json
from pathlib import Path
from textwrap import dedent
import unittest
from unittest.mock import patch

import review
from test_review import BASE, ENV, FINDING, HEAD, PR, Harness, start

WORKFLOW = Path(__file__).resolve().parents[1] / "workflows/approvabot-pr.yml"
SCRIPT = dedent(WORKFLOW.read_text().split("        run: |\n")[-1])


def load_script():
    script = {"__name__": "test"}
    exec(compile(SCRIPT, "<publisher>", "exec"), script)
    return script


def encode(report):
    return base64.b64encode(json.dumps(report).encode()).decode()


class TestPublisher(unittest.TestCase):
    def setUp(self):
        start(self, "socket.socket", side_effect=AssertionError("No network"))
        self.script = load_script()
        self.script["api"] = self.api
        self.reviews = []
        self.failures = []
        self.writes = 0
        self.live = dict(deepcopy(PR), mergeable=True, mergeable_state="clean")
        self.comment = dict(id="0123456789abcdef", path="example.py", line=1, side="RIGHT", body="Too high.")
        self.report = dict(v=1, pr=9, head=HEAD, base=BASE, body=f"Overview of {HEAD}",
                           fallback=f"Everything about {HEAD}", comments=[self.comment])

    def env(self, **changes):
        return dict(ENV, REPORT=encode(dict(self.report, **changes)))

    def api(self, path, data=None):
        if data is not None:
            self.writes += 1
            self.assertEqual(path, "/pulls/9/reviews")
            self.assertEqual((data["commit_id"], data["event"]), (HEAD, "COMMENT"))
            if self.failures:
                raise self.failures.pop(0)
            posted = dict(data, user={"login": "github-actions[bot]"}, state="COMMENTED")
            self.reviews.append(posted)
            return posted
        return {
            "/pulls/9/reviews?per_page=100": self.reviews,
            "/pulls/9": self.live,
            "": {"default_branch": "main", "id": 123},
            "/branches/main": {"commit": {"sha": BASE}, "protected": True, "protection": {"enabled": False}},
        }[path]

    def test_review_creation_http_200(self):
        wire = load_script()
        with patch.dict("os.environ", {"PUBLISH_TOKEN": "placeholder"}, clear=True):
            with patch("http.client.HTTPSConnection") as connect:
                response = connect.return_value.getresponse.return_value
                response.status = 200
                response.getheader.return_value = None
                response.read.return_value = b'{"state":"COMMENTED"}'
                self.assertEqual(wire["api"]("/pulls/9/reviews", {"event": "COMMENT"}),
                                 {"state": "COMMENTED"})
                self.assertEqual(connect.return_value.request.call_args.args[0], "POST")
                for status, comments, error in ((403, [1], ValueError), (422, [], ValueError),
                                                (422, [1], wire["Unattachable"])):
                    response.status = status
                    with self.assertRaises(error):
                        wire["api"]("/pulls/9/reviews", {"event": "COMMENT", "comments": comments})

    def test_owner_ci_trigger_and_privilege_split(self):
        report, publisher = WORKFLOW.read_text().split("  publish:", 1)
        for job in (report, publisher):
            self.assertIn("github.event.workflow_run.workflow_id == 458245000", job)
            self.assertIn("github.event.workflow_run.actor.login == 'alliecatowo'", job)
            self.assertIn("github.event.workflow_run.head_repository.id == github.repository_id", job)
            self.assertIn("github.event.workflow_run.conclusion == 'success'", job)
            self.assertNotIn("download-artifact", job)
            self.assertNotIn("actions/cache", job)
        self.assertIn("ref: ${{ github.workflow_sha }}", report)
        self.assertNotIn("pull-requests: write", report)
        self.assertNotIn("uses:", publisher)
        self.assertNotIn("id-token:", publisher)
        self.assertIn('"event": "COMMENT"', publisher)
        self.assertNotIn('APPROVE"', publisher)
        self.assertNotIn("REQUEST_CHANGES", publisher)
        self.assertNotIn("${{", SCRIPT)

    def test_one_review_carries_overview_and_line_comments(self):
        self.script["publish"](self.env())
        self.script["publish"](self.env())
        [posted] = self.reviews
        self.assertTrue(posted["body"].startswith(f"<!-- approvabot:9:{BASE}:{HEAD} -->\nOverview"))
        self.assertEqual(posted["comments"], [dict(
            path="example.py", line=1, side="RIGHT",
            body="Too high.\n\n<!-- approvabot-finding:0123456789abcdef -->")])
        self.assertEqual(self.writes, 1)

    def test_clean_review_sends_no_comment_list(self):
        self.script["publish"](self.env(comments=[]))
        self.assertNotIn("comments", self.reviews[0])

    def test_refused_anchor_posts_the_text_version_once(self):
        self.failures = [self.script["Unattachable"]()]
        self.script["publish"](self.env())
        self.assertIn("Everything about", self.reviews[0]["body"])
        self.assertNotIn("comments", self.reviews[0])
        self.assertEqual((len(self.reviews), self.writes), (1, 2))

    def test_stale_after_rejected_inline_cannot_post_fallback(self):
        def racing_api(path, data=None):
            if data and data.get("comments"):
                self.live["head"]["sha"] = "d" * 40
                self.failures.append(self.script["Unattachable"]())
            return self.api(path, data)

        self.script["api"] = racing_api
        self.assertRaises(ValueError, self.script["publish"], self.env())
        self.assertEqual((self.reviews, self.writes), ([], 1))

    def test_lost_response_is_checked_and_never_resent(self):
        self.failures = [TimeoutError()]
        self.assertRaises(ValueError, self.script["publish"], self.env())
        self.assertEqual((self.reviews, self.writes), ([], 1))

    def test_no_publication_when_stale(self):
        for key, value in (("GITHUB_EVENT_NAME", "other"), ("HEAD_SHA", "f" * 40),
                           ("GITHUB_RUN_ATTEMPT", "2"), ("REPORT", "")):
            self.assertRaises(ValueError, self.script["publish"], dict(self.env(), **{key: value}))
        self.live["head"]["sha"] = "d" * 40
        self.assertRaises(ValueError, self.script["publish"], self.env())
        self.assertEqual(self.writes, 0)

    def test_report_is_rechecked_before_any_write(self):
        for changes in (dict(v=2), dict(pr=8), dict(head="d" * 40), dict(base="d" * 40), dict(extra=1),
                        dict(body="no head"), dict(body=HEAD + "<!-- marker -->"), dict(fallback=HEAD + "x" * 16000),
                        dict(comments=[self.comment] * 2), dict(comments={})):
            with self.subTest(changes=str(changes)[:80]):
                self.assertRaises(ValueError, self.script["publish"], self.env(**changes))
        suggestion = "Text.\n\n```suggestion\nvalue = 1\n```"
        for changes in (dict(id="short"), dict(line=0), dict(line=True), dict(line="1"), dict(side="BOTH"),
                        dict(path="/etc/x"), dict(path="a/../b"), dict(path="a\nb"), dict(path=""),
                        dict(body=""), dict(body="x" * 8001), dict(body="<!-- approvabot-finding:0 -->"),
                        dict(event="COMMENT"), dict(body=suggestion, side="LEFT"),
                        dict(body=suggestion, path=".github/workflows/x.yml"),
                        dict(body="Text.\n\n```suggestion\na\nb\n```"), dict(body="Text.\n\n```sh\nx\n```")):
            with self.subTest(changes=str(changes)[:80]):
                report = self.env(comments=[dict(self.comment, **changes)])
                self.assertRaises(ValueError, self.script["publish"], report)
        self.assertEqual(self.writes, 0)
        self.script["publish"](self.env(comments=[dict(self.comment, body=suggestion)]))
        self.assertEqual(self.writes, 1)

    def test_draft_and_non_owner_cannot_publish(self):
        for override in ({"draft": True}, {"user": {"login": "someone"}}, {"author_association": "MEMBER"}):
            self.live = dict(deepcopy(PR), **override)
            self.assertRaises(ValueError, self.script["publish"], self.env())
        self.assertEqual(self.writes, 0)


class TestAdapterToPublisher(Harness):
    """The adapter's real output must satisfy the publisher's independent checks."""

    def test_round_trip(self):
        offer = {"original": "value = 2", "replacement": "value = 1"}
        for findings in ([], [FINDING], [dict(FINDING, suggestion=offer)],
                         [dict(FINDING, severity="info")], [dict(FINDING, title="Quote <!-- x --> ```sh `<!--`")],
                         [dict(FINDING, side="LEFT", evidence="value = 1")], [dict(FINDING, file="gone.py")]):
            with self.subTest(findings=findings):
                self.pr = [deepcopy(PR) for _ in range(3)]
                self.verdict["findings"] = findings
                report = review.review(ENV)
                self.assertEqual(load_script()["load"](encode(report), "9", HEAD, BASE), report)


if __name__ == "__main__":
    unittest.main()
