from __future__ import annotations

import json
import unittest
from http.client import IncompleteRead
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from claude_review_gate import cli
from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import GateConfig
from claude_review_gate.provider import AnthropicProvider
from claude_review_gate.runner import run_review as real_run_review

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
VALID_MODEL = "claude-sonnet-4-5-20250929"


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _parse_outputs(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)
    return {k: v for k, v in pairs}


def _github_opener(pr: dict, compare: dict, interrupt: bool = False):
    def _opener(req, timeout):
        if interrupt:
            raise IncompleteRead(b"partial", 10)
        if "/pulls/" in req.full_url:
            return 200, json.dumps(pr).encode("utf-8")
        if "/compare/" in req.full_url:
            return 200, json.dumps(compare).encode("utf-8")
        raise AssertionError(req.full_url)

    return _opener


def _anthropic_opener(head_sha: str, interrupt: bool = False):
    def _opener(req, timeout):
        if interrupt:
            raise IncompleteRead(b"partial", 10)
        verdict = {
            "schema_version": "1.0",
            "defensive_review_only": True,
            "reviewed_head_sha": head_sha,
            "verdict": "PASS",
            "summary": "ok",
            "findings": [],
        }
        body = {
            "type": "message",
            "role": "assistant",
            "model": VALID_MODEL,
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": json.dumps(verdict)}],
        }
        return 200, json.dumps(body).encode("utf-8")

    return _opener


class TransportInterruptionTests(unittest.TestCase):
    """A real IncompleteRead from the transport must become a structured FAIL verdict."""

    def setUp(self) -> None:
        self.event = _fixture("pr_same_repo_opted_in.json")
        self.compare = _fixture("sample_compare_diff.json")
        self.pr = self.event["pull_request"]
        self.cfg = GateConfig(mode="enforce", provider="anthropic", model=VALID_MODEL)

    def _review(self, github_interrupt: bool, provider_interrupt: bool):
        client = GitHubReadOnlyClient(
            "ghp_dummy", opener=_github_opener(self.pr, self.compare, github_interrupt)
        )
        provider = AnthropicProvider(
            api_key="sk-ant-offline-test",
            opener=_anthropic_opener(self.pr["head"]["sha"], provider_interrupt),
        )
        return real_run_review(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event,
            config=self.cfg,
            github_client=client,
            provider=provider,
        )

    def test_github_interruption_is_github_api_error(self) -> None:
        verdict = self._review(github_interrupt=True, provider_interrupt=False)
        self.assertEqual(verdict.verdict, "FAIL")
        self.assertEqual(verdict.reason_code, "GITHUB_API_ERROR")
        self.assertFalse(verdict.exact_head_verified)

    def test_provider_interruption_fails_closed_without_github_label(self) -> None:
        verdict = self._review(github_interrupt=False, provider_interrupt=True)
        self.assertEqual(verdict.verdict, "FAIL")
        self.assertNotEqual(verdict.reason_code, "GITHUB_API_ERROR")
        self.assertNotEqual(verdict.reason_code, "APPROVED")
        self.assertFalse(verdict.exact_head_verified)

    def test_uninterrupted_flow_still_passes(self) -> None:
        verdict = self._review(github_interrupt=False, provider_interrupt=False)
        self.assertEqual(verdict.verdict, "PASS")
        self.assertTrue(verdict.exact_head_verified)


class CliReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.event = _fixture("pr_same_repo_opted_in.json")
        self.compare = _fixture("sample_compare_diff.json")
        self.pr = self.event["pull_request"]

    def _run(self, run_review_impl=None, *, client_interrupt: bool = False, provider_interrupt: bool = False):
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            event_path = tmp_path / "event.json"
            event_path.write_text(json.dumps(self.event), encoding="utf-8")
            out = tmp_path / "out"
            env = {
                "GITHUB_OUTPUT": str(out),
                "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_REPOSITORY": "acme/widget",
                "GITHUB_EVENT_PATH": str(event_path),
                "CLAUDE_GATE_MODE": "enforce",
                "CLAUDE_GATE_PROVIDER": "anthropic",
                "CLAUDE_GATE_MODEL": VALID_MODEL,
            }

            def _client_factory(**_kwargs):
                return GitHubReadOnlyClient(
                    "ghp_dummy", opener=_github_opener(self.pr, self.compare, client_interrupt)
                )

            def _real_with_provider(**kwargs):
                provider = AnthropicProvider(
                    api_key="sk-ant-offline-test",
                    opener=_anthropic_opener(self.pr["head"]["sha"], provider_interrupt),
                )
                return real_run_review(provider=provider, **kwargs)

            with (
                mock.patch.dict("os.environ", env, clear=True),
                mock.patch.object(cli, "GitHubReadOnlyClient", side_effect=_client_factory),
                mock.patch.object(cli, "run_review", side_effect=run_review_impl or _real_with_provider),
            ):
                code = cli.main(["review"])
            return code, _parse_outputs(out)

    def test_valid_review_passes_with_comment_payload(self) -> None:
        code, outputs = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(outputs["verdict"], "PASS")
        self.assertEqual(outputs["reason_code"], "APPROVED")
        self.assertEqual(outputs["exact_head_verified"], "true")
        self.assertTrue(outputs["comment_payload_b64"])

    def test_github_interruption_end_to_end_emits_structured_outputs(self) -> None:
        code, outputs = self._run(client_interrupt=True)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["verdict"], "FAIL")
        self.assertEqual(outputs["reason_code"], "GITHUB_API_ERROR")
        self.assertEqual(outputs["exact_head_verified"], "false")

    def test_provider_interruption_end_to_end_never_approves(self) -> None:
        code, outputs = self._run(provider_interrupt=True)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["verdict"], "FAIL")
        self.assertNotEqual(outputs["reason_code"], "GITHUB_API_ERROR")
        self.assertEqual(outputs["exact_head_verified"], "false")

    def test_escaped_http_exception_backstop(self) -> None:
        def boom(**_kwargs):
            raise IncompleteRead(b"partial", 10)

        code, outputs = self._run(boom)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["verdict"], "FAIL")
        self.assertEqual(outputs["reason_code"], "HTTP_RESPONSE_INTERRUPTED")
        self.assertEqual(outputs["exact_head_verified"], "false")
        self.assertEqual(outputs["reviewed_head_sha"], "")

    def test_unrelated_exception_still_fails_closed_with_exit_one(self) -> None:
        def boom(**_kwargs):
            raise RuntimeError("unexpected")

        code, outputs = self._run(boom)
        self.assertEqual(code, 1)
        self.assertEqual(outputs, {})


if __name__ == "__main__":
    unittest.main()
