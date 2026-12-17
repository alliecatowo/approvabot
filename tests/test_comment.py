"""Offline tests for separate optional deduplicated PR summary comment publishing."""

from __future__ import annotations

import json
import unittest
import urllib.request
from pathlib import Path

from claude_review_gate.comment import (
    GitHubCommentClient,
    GitHubCommentError,
    publish_deduped_comment,
)
from claude_review_gate.models import CommentPayload, Finding, GateConfig
from claude_review_gate.sanitize import build_comment_marker, encode_comment_payload

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HEAD = "a" * 40
NEW_HEAD = "e" * 40


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


class _FakeCommentOpener:
    def __init__(self, live_pr: dict, existing_comments: list[dict] | None = None) -> None:
        self.live_pr = live_pr
        self.existing_comments = list(existing_comments or [])
        self.requests: list[tuple[str, str, dict | None]] = []
        self.next_id = 700

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        method = req.get_method()
        payload = json.loads(req.data.decode("utf-8")) if req.data else None
        self.requests.append((method, req.full_url, payload))

        if method == "GET" and "/pulls/" in req.full_url:
            return 200, json.dumps(self.live_pr).encode("utf-8")
        if method == "GET" and "/issues/" in req.full_url and "/comments" in req.full_url:
            return 200, json.dumps(self.existing_comments).encode("utf-8")
        if method == "POST" and req.full_url.endswith("/comments"):
            cid = self.next_id
            self.next_id += 1
            self.existing_comments.append(
                {"id": cid, "body": payload["body"], "user": {"login": "github-actions[bot]", "type": "Bot"}}
            )
            return 201, json.dumps({"id": cid}).encode("utf-8")
        if method == "PATCH" and "/issues/comments/" in req.full_url:
            cid = int(req.full_url.rsplit("/", 1)[-1])
            for c in self.existing_comments:
                if c["id"] == cid:
                    c["body"] = payload["body"]
            return 200, json.dumps({"id": cid}).encode("utf-8")
        raise AssertionError(f"Unexpected request: {method} {req.full_url}")


def _sample_payload_b64(*, head_sha: str = HEAD, verdict: str = "PASS", summary: str = "All clear.") -> str:
    payload = CommentPayload(
        schema_version="1.0",
        repository="acme/widget",
        pr_number=42,
        expected_head_sha=head_sha,
        reviewed_head_sha=head_sha,
        verdict=verdict,
        reason_code="APPROVED" if verdict == "PASS" else "BLOCKING_FINDINGS",
        enforcement_mode="enforce",
        gate_passed=(verdict == "PASS"),
        provider="anthropic",
        model="claude-sonnet-4-5-20250929",
        blocking_count=0 if verdict == "PASS" else 1,
        total_findings=0 if verdict == "PASS" else 1,
        deduplicated_count=0,
        summary=summary,
        findings=()
        if verdict == "PASS"
        else (
            Finding(
                severity="high",
                category="security",
                file="src/parser.py",
                line=11,
                side="RIGHT",
                title="Bound check",
                evidence="if val < 0 or val > 1000:",
                description="Desc",
                recommendation="Fix",
            ),
        ),
    )
    return encode_comment_payload(payload)


class TestCommentPublisher(unittest.TestCase):
    def setUp(self) -> None:
        self.event = _load_fixture("pr_same_repo_opted_in.json")
        self.fork_event = _load_fixture("pr_fork_untrusted.json")
        self.trust_cfg = GateConfig(opt_in_mode="label", opt_in_label="claude-review")

    def test_disabled_by_default_makes_zero_api_calls(self) -> None:
        opener = _FakeCommentOpener(self.event["pull_request"])
        client = GitHubCommentClient("ghs_dummy", opener=opener)
        res = publish_deduped_comment(
            publish_enabled=False,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res.action, "skipped")
        self.assertEqual(res.reason_code, "COMMENT_DISABLED")
        self.assertEqual(len(opener.requests), 0)

    def test_refuses_fork_pr_and_pull_request_target(self) -> None:
        opener = _FakeCommentOpener(self.fork_event["pull_request"])
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        res_fork = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.fork_event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res_fork.action, "skipped")
        self.assertEqual(res_fork.reason_code, "UNTRUSTED_FORK_PR")
        self.assertEqual(len(opener.requests), 0)

        res_prt = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request_target",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res_prt.action, "skipped")
        self.assertEqual(res_prt.reason_code, "UNTRUSTED_EVENT")
        self.assertEqual(len(opener.requests), 0)

    def test_stale_live_head_skips_write(self) -> None:
        drifted_pr = json.loads(json.dumps(self.event["pull_request"]))
        drifted_pr["head"]["sha"] = NEW_HEAD
        opener = _FakeCommentOpener(drifted_pr)
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        res = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(head_sha=HEAD),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res.action, "skipped")
        self.assertEqual(res.reason_code, "STALE_HEAD_SKIPPED")
        self.assertEqual(len(opener.requests), 1)  # Only GET /pulls/42

    def test_create_unchanged_and_update_on_head_change_deduped(self) -> None:
        opener = _FakeCommentOpener(self.event["pull_request"])
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        # 1. First run creates one comment.
        payload_v1 = _sample_payload_b64(head_sha=HEAD, verdict="FAIL", summary="Issue on first head.")
        res1 = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=payload_v1,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res1.action, "created")
        self.assertEqual(res1.comment_id, 700)
        self.assertEqual(len(opener.existing_comments), 1)
        self.assertIn(build_comment_marker("acme/widget", 42), opener.existing_comments[0]["body"])

        # 2. Identical rerun is a strict no-op (zero POST/PATCH).
        req_count_before = len(opener.requests)
        res2 = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=payload_v1,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res2.action, "unchanged")
        self.assertEqual(res2.comment_id, 700)
        new_methods = [m for m, _, _ in opener.requests[req_count_before:]]
        self.assertEqual(new_methods, ["GET", "GET"])

        # 3. Re-review on new commit updates the single existing comment in place via PATCH.
        event_v2 = json.loads(json.dumps(self.event))
        event_v2["action"] = "synchronize"
        event_v2["pull_request"]["head"]["sha"] = NEW_HEAD
        opener.live_pr = event_v2["pull_request"]
        payload_v2 = _sample_payload_b64(head_sha=NEW_HEAD, verdict="PASS", summary="Fixed on new head.")
        res3 = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=payload_v2,
            event_name="pull_request",
            repository="acme/widget",
            event_payload=event_v2,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        self.assertEqual(res3.action, "updated")
        self.assertEqual(res3.comment_id, 700)
        self.assertEqual(len(opener.existing_comments), 1)
        self.assertIn(NEW_HEAD, opener.existing_comments[0]["body"])
        self.assertIn("PASS", opener.existing_comments[0]["body"])

    def test_ignores_spoofed_marker_from_non_bot_user(self) -> None:
        marker = build_comment_marker("acme/widget", 42)
        spoofed = {
            "id": 99,
            "body": f"{marker}\nFake PASS by attacker",
            "user": {"login": "some-human", "type": "User"},
        }
        opener = _FakeCommentOpener(self.event["pull_request"], existing_comments=[spoofed])
        client = GitHubCommentClient("ghs_dummy", opener=opener)

        res = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=_sample_payload_b64(),
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            trust_config=self.trust_cfg,
            comment_client=client,
        )
        # Must create a bot-owned comment instead of attempting PATCH on a user comment.
        self.assertEqual(res.action, "created")
        self.assertEqual(res.comment_id, 700)

    def test_comment_client_physically_blocks_approve_merge_and_graphql(self) -> None:
        client = GitHubCommentClient("ghs_dummy", opener=lambda r, t: (200, b"{}"))
        forbidden_calls = [
            ("POST", "/repos/acme/widget/pulls/42/reviews"),
            ("PUT", "/repos/acme/widget/pulls/42/merge"),
            ("POST", "/graphql"),
            ("DELETE", "/repos/acme/widget/issues/comments/700"),
            ("PATCH", "/repos/acme/widget/pulls/42"),
        ]
        for method, path in forbidden_calls:
            with self.assertRaises(GitHubCommentError):
                client._request_json(method, path, payload={})

        with self.assertRaises(GitHubCommentError):
            GitHubCommentClient("ghs_dummy", api_url="http://api.github.com")


if __name__ == "__main__":
    unittest.main()
