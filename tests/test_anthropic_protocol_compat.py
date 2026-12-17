"""Pure-synthetic offline tests for Anthropic Messages protocol compatibility.

Covers sampling-parameter omission on documented Claude models, strict opaque
handling of thinking/redacted_thinking content blocks, fail-closed refusals,
and end-to-end non-persistence of thinking artifacts.
"""

from __future__ import annotations

import base64
import json
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import DISALLOWED_MODEL_ALIASES, GateConfig
from claude_review_gate.policy import is_valid_model_id, validate_config
from claude_review_gate.provider import (
    _SAMPLING_UNSUPPORTED_MODELS,
    AnthropicProvider,
    ReviewRequest,
    _model_forbids_sampling_params,
)
from claude_review_gate.runner import (
    build_review_comment_payload_b64,
    finalize_gate_comment_payload_b64,
    format_gate_summary,
    format_review_summary,
    run_gate,
    run_preflight,
    run_review,
)
from claude_review_gate.sanitize import (
    decode_comment_payload,
    render_pr_comment_markdown,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HEAD_SHA = "a" * 40
BASE_SHA = "b" * 40
SYNTHETIC_API_KEY = "sk-ant-" + ("0" * 16)
SYNTHETIC_GH_TOKEN = "ghp_" + ("A" * 20)

LEGACY_SAMPLING_MODELS: tuple[str, ...] = (
    "claude-haiku-4-5-20251001",
    "claude-sonnet-4-6",
    "claude-opus-4-6",
    "claude-sonnet-4-5-20250929",
)

SAMPLING_FORBIDDEN_MODELS: tuple[str, ...] = (
    "claude-haiku-5-5",
    "claude-sonnet-5-5",
    "claude-opus-5-5",
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-sonnet-5",
    "claude-opus-5",
    "claude-fable-5-2",
    "claude-mythos-5-2",
    "claude-mythos-preview",
)

FORBIDDEN_REQUEST_KEYS: tuple[str, ...] = (
    "tools",
    "tool_choice",
    "top_p",
    "top_k",
    "thinking",
    "output_config",
)

THINKING_SENTINEL = "PRIVATE_REASONING_SENTINEL"
SIGNATURE_SENTINEL = "PRIVATE_SIG_SENTINEL"
REDACTED_SENTINEL = "PRIVATE_REDACTED_BLOB"


def _load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _make_request(
    *,
    model: str,
    head_sha: str = HEAD_SHA,
    system_prompt: str = "system prompt",
    user_prompt: str = "user prompt",
    max_output_tokens: int = 1024,
    temperature: float = 0.0,
    timeout_seconds: float = 30.0,
) -> ReviewRequest:
    return ReviewRequest(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        expected_head_sha=head_sha,
        model=model,
        max_output_tokens=max_output_tokens,
        temperature=temperature,
        timeout_seconds=timeout_seconds,
    )


def _verdict_json(
    *,
    head_sha: str = HEAD_SHA,
    verdict: str = "PASS",
    summary: str = "Synthetic offline defensive review.",
    findings: list[dict[str, Any]] | None = None,
) -> str:
    return json.dumps(
        {
            "schema_version": "1.0",
            "defensive_review_only": True,
            "reviewed_head_sha": head_sha,
            "verdict": verdict,
            "summary": summary,
            "findings": findings or [],
        }
    )


def _envelope_bytes(
    *,
    model: str,
    content: list[Any],
    stop_reason: Any = "end_turn",
    include_stop_reason: bool = True,
    msg_type: str = "message",
    role: str = "assistant",
) -> bytes:
    body: dict[str, Any] = {
        "type": msg_type,
        "role": role,
        "model": model,
        "content": content,
    }
    if include_stop_reason:
        body["stop_reason"] = stop_reason
    return json.dumps(body).encode("utf-8")


class _FakeGitHubOpener:
    """Offline mock GitHub API opener for end-to-end review/gate tests."""

    def __init__(
        self,
        pr_before: dict[str, Any],
        compare_payload: dict[str, Any],
        pr_after: dict[str, Any] | None = None,
    ) -> None:
        self.pr_before = pr_before
        self.compare_payload = compare_payload
        self.pr_after = pr_after if pr_after is not None else pr_before
        self.pr_calls = 0
        self.requests: list[urllib.request.Request] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        self.requests.append(req)
        assert req.get_method() == "GET", f"Expected GET only, got {req.get_method()}"
        url = req.full_url
        if "/pulls/" in url:
            self.pr_calls += 1
            payload = self.pr_before if self.pr_calls == 1 else self.pr_after
            return 200, json.dumps(payload).encode("utf-8")
        if "/compare/" in url:
            return 200, json.dumps(self.compare_payload).encode("utf-8")
        raise AssertionError(f"Unexpected URL requested: {url}")


class TestAnthropicRequestCompatibilityMatrix(unittest.TestCase):
    def test_sampling_unsupported_model_set_matches_documented_models(self) -> None:
        self.assertEqual(_SAMPLING_UNSUPPORTED_MODELS, frozenset(SAMPLING_FORBIDDEN_MODELS))
        for model in SAMPLING_FORBIDDEN_MODELS:
            self.assertTrue(_model_forbids_sampling_params(model))
            self.assertTrue(_model_forbids_sampling_params(f"  {model.upper()}  "))
        for model in LEGACY_SAMPLING_MODELS:
            self.assertFalse(_model_forbids_sampling_params(model))
        self.assertFalse(_model_forbids_sampling_params(""))

    def test_legacy_models_preserve_temperature_and_version_contract(self) -> None:
        for model in LEGACY_SAMPLING_MODELS:
            with self.subTest(model=model):
                self.assertTrue(is_valid_model_id(model))
                cfg_ok, cfg_code, _ = validate_config(
                    GateConfig(mode="enforce", provider="anthropic", model=model)
                )
                self.assertTrue(cfg_ok)
                self.assertEqual(cfg_code, "VALID")

                captured_requests: list[urllib.request.Request] = []
                expected_text = _verdict_json()

                def fake_opener(
                    req: urllib.request.Request,
                    timeout: float,
                    m: str = model,
                    txt: str = expected_text,
                ) -> tuple[int, bytes]:
                    captured_requests.append(req)
                    return 200, _envelope_bytes(
                        model=m,
                        content=[{"type": "text", "text": txt}],
                    )

                provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=fake_opener)
                resp = provider.review(_make_request(model=model, temperature=0.0))

                self.assertTrue(resp.ok)
                self.assertEqual(resp.reason_code, "OK")
                self.assertEqual(resp.model, model)
                self.assertEqual(resp.stop_reason, "end_turn")
                self.assertEqual(resp.raw_text, expected_text)
                self.assertEqual(len(captured_requests), 1)

                req = captured_requests[0]
                self.assertEqual(req.get_method(), "POST")
                self.assertEqual(req.full_url, AnthropicProvider.ENDPOINT)
                headers_lower = {k.lower(): v for k, v in req.header_items()}
                self.assertEqual(headers_lower.get("anthropic-version"), "2023-06-01")
                self.assertEqual(headers_lower.get("content-type"), "application/json")

                assert req.data is not None
                payload = json.loads(req.data.decode("utf-8"))
                self.assertEqual(
                    set(payload.keys()),
                    {"model", "max_tokens", "temperature", "system", "messages"},
                )
                self.assertEqual(payload["model"], model)
                self.assertEqual(payload["temperature"], 0.0)
                for forbidden in FORBIDDEN_REQUEST_KEYS:
                    self.assertNotIn(forbidden, payload)

    def test_sampling_forbidden_models_omit_temperature_and_validate_config(self) -> None:
        for model in SAMPLING_FORBIDDEN_MODELS:
            with self.subTest(model=model):
                self.assertTrue(is_valid_model_id(model))
                cfg_ok, cfg_code, _ = validate_config(
                    GateConfig(mode="enforce", provider="anthropic", model=model)
                )
                self.assertTrue(cfg_ok)
                self.assertEqual(cfg_code, "VALID")

                captured_requests: list[urllib.request.Request] = []
                expected_text = _verdict_json()

                def fake_opener(
                    req: urllib.request.Request,
                    timeout: float,
                    m: str = model,
                    txt: str = expected_text,
                ) -> tuple[int, bytes]:
                    captured_requests.append(req)
                    return 200, _envelope_bytes(
                        model=m,
                        content=[{"type": "text", "text": txt}],
                    )

                provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=fake_opener)
                resp = provider.review(_make_request(model=model, temperature=0.0))

                self.assertTrue(resp.ok)
                self.assertEqual(resp.reason_code, "OK")
                self.assertEqual(resp.model, model)
                self.assertEqual(resp.stop_reason, "end_turn")
                self.assertEqual(resp.raw_text, expected_text)
                self.assertEqual(len(captured_requests), 1)

                req = captured_requests[0]
                self.assertEqual(req.get_method(), "POST")
                self.assertEqual(req.full_url, AnthropicProvider.ENDPOINT)
                headers_lower = {k.lower(): v for k, v in req.header_items()}
                self.assertEqual(headers_lower.get("anthropic-version"), "2023-06-01")
                self.assertEqual(headers_lower.get("content-type"), "application/json")

                assert req.data is not None
                payload = json.loads(req.data.decode("utf-8"))
                self.assertEqual(
                    set(payload.keys()),
                    {"model", "max_tokens", "system", "messages"},
                )
                self.assertEqual(payload["model"], model)
                self.assertNotIn("temperature", payload)
                for forbidden in FORBIDDEN_REQUEST_KEYS:
                    self.assertNotIn(forbidden, payload)

    def test_latest_and_disallowed_aliases_still_rejected_fail_closed(self) -> None:
        opener = mock.Mock(side_effect=AssertionError("opener must not be called"))
        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=opener)

        disallowed_models = (
            "claude-haiku-5-5-latest",
            "claude-sonnet-latest",
            "claude-opus-5-5-latest",
            "CLAUDE-HAIKU-5-5-LATEST",
            *sorted(DISALLOWED_MODEL_ALIASES),
            *(alias.upper() for alias in sorted(DISALLOWED_MODEL_ALIASES)),
        )
        for bad_model in disallowed_models:
            with self.subTest(model=bad_model):
                self.assertFalse(is_valid_model_id(bad_model))
                cfg_ok, cfg_code, _ = validate_config(
                    GateConfig(mode="enforce", provider="anthropic", model=bad_model)
                )
                self.assertFalse(cfg_ok)
                self.assertEqual(cfg_code, "INVALID_MODEL")

                resp = provider.review(_make_request(model=bad_model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.reason_code, "MODEL_REQUIRED")
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(opener.call_count, 0)


class TestThinkingEnvelopesAndNonPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self.event_payload = _load_fixture("pr_same_repo_opted_in.json")
        self.compare_payload = _load_fixture("sample_compare_diff.json")
        self.pr_obj = self.event_payload["pull_request"]

    def test_empty_display_thinking_and_citations_field_succeeds_without_leaking_signature(
        self,
    ) -> None:
        model = "claude-haiku-5-5"
        expected_json = _verdict_json()
        sig_sentinel = "opaque_sig_empty_display"
        captured_payloads: list[dict[str, Any]] = []

        def fake_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
            assert req.data is not None
            captured_payloads.append(json.loads(req.data.decode("utf-8")))
            return 200, _envelope_bytes(
                model=model,
                content=[
                    {"type": "thinking", "thinking": "", "signature": sig_sentinel},
                    {"type": "text", "text": expected_json, "citations": None},
                ],
            )

        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=fake_opener)
        resp = provider.review(_make_request(model=model))

        self.assertTrue(resp.ok)
        self.assertEqual(resp.reason_code, "OK")
        self.assertEqual(resp.raw_text, expected_json)
        self.assertEqual(resp.model, model)
        self.assertEqual(resp.stop_reason, "end_turn")
        self.assertNotIn(sig_sentinel, resp.raw_text)
        self.assertNotIn(sig_sentinel, resp.reason_detail)
        self.assertNotIn(sig_sentinel, repr(resp))
        self.assertEqual(len(captured_payloads), 1)
        self.assertNotIn("temperature", captured_payloads[0])

    def test_interleaved_thinking_redacted_and_multiple_text_blocks_concatenated_cleanly(
        self,
    ) -> None:
        model = "claude-haiku-5-5"
        expected_json = _verdict_json()
        split_at = len(expected_json) // 2
        part1 = expected_json[:split_at]
        part2 = expected_json[split_at:]

        def fake_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
            return 200, _envelope_bytes(
                model=model,
                content=[
                    {
                        "type": "thinking",
                        "thinking": THINKING_SENTINEL,
                        "signature": SIGNATURE_SENTINEL,
                    },
                    {"type": "text", "text": part1},
                    {"type": "redacted_thinking", "data": REDACTED_SENTINEL},
                    {"type": "text", "text": part2, "citations": None},
                ],
            )

        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=fake_opener)
        resp = provider.review(_make_request(model=model))

        self.assertTrue(resp.ok)
        self.assertEqual(resp.raw_text, f"{part1}\n{part2}".strip())
        for sentinel in (THINKING_SENTINEL, SIGNATURE_SENTINEL, REDACTED_SENTINEL):
            self.assertNotIn(sentinel, resp.raw_text)
            self.assertNotIn(sentinel, repr(resp))

    def test_end_to_end_pass_discards_thinking_and_redacted_blocks_with_zero_leakage(
        self,
    ) -> None:
        sentinels = (THINKING_SENTINEL, SIGNATURE_SENTINEL, REDACTED_SENTINEL)
        expected_json = _verdict_json(
            head_sha=self.pr_obj["head"]["sha"],
            verdict="PASS",
            summary="Clean defensive review with zero blocking issues.",
        )

        for model in ("claude-haiku-5-5", "claude-sonnet-5-5"):
            with self.subTest(model=model):
                captured_payloads: list[dict[str, Any]] = []

                def fake_anthropic_opener(
                    req: urllib.request.Request,
                    timeout: float,
                    m: str = model,
                ) -> tuple[int, bytes]:
                    headers_lower = {k.lower(): v for k, v in req.header_items()}
                    self.assertEqual(headers_lower.get("anthropic-version"), "2023-06-01")
                    assert req.data is not None
                    captured_payloads.append(json.loads(req.data.decode("utf-8")))
                    return 200, _envelope_bytes(
                        model=m,
                        content=[
                            {
                                "type": "thinking",
                                "thinking": THINKING_SENTINEL,
                                "signature": SIGNATURE_SENTINEL,
                            },
                            {
                                "type": "redacted_thinking",
                                "data": REDACTED_SENTINEL,
                            },
                            {
                                "type": "text",
                                "text": expected_json,
                                "citations": None,
                            },
                        ],
                    )

                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=fake_anthropic_opener,
                )
                direct_resp = provider.review(_make_request(model=model))
                self.assertTrue(direct_resp.ok)
                self.assertEqual(direct_resp.raw_text, expected_json)
                for sentinel in sentinels:
                    self.assertNotIn(sentinel, repr(direct_resp))

                captured_payloads.clear()
                cfg = GateConfig(mode="enforce", provider="anthropic", model=model)
                preflight, _ = run_preflight(
                    event_name="pull_request",
                    repository="acme/widget",
                    event_payload=self.event_payload,
                    config=cfg,
                )
                self.assertTrue(preflight.eligible)

                gh_opener = _FakeGitHubOpener(self.pr_obj, self.compare_payload)
                gh_client = GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh_opener)

                verdict = run_review(
                    event_name="pull_request",
                    repository="acme/widget",
                    event_payload=self.event_payload,
                    config=cfg,
                    github_client=gh_client,
                    provider=provider,
                )
                self.assertEqual(verdict.verdict, "PASS")
                self.assertEqual(verdict.reason_code, "APPROVED")
                self.assertTrue(verdict.exact_head_verified)
                self.assertEqual(verdict.model, model)
                self.assertEqual(verdict.blocking_count, 0)
                self.assertEqual(len(captured_payloads), 1)
                self.assertNotIn("temperature", captured_payloads[0])

                rev_b64 = build_review_comment_payload_b64(
                    verdict,
                    expected_head_sha=preflight.head_sha,
                    expected_base_sha=preflight.base_sha,
                    enforcement_mode=cfg.mode,
                )
                self.assertTrue(rev_b64)

                gate = run_gate(
                    mode=cfg.mode,
                    configured_provider=cfg.provider,
                    configured_model=cfg.model,
                    preflight_result="success",
                    preflight_eligible=preflight.eligible,
                    preflight_reason_code=preflight.reason_code,
                    expected_head_sha=preflight.head_sha,
                    expected_base_sha=preflight.base_sha,
                    review_result="success",
                    review_verdict=verdict.verdict,
                    review_reason_code=verdict.reason_code,
                    reviewed_head_sha=verdict.reviewed_head_sha,
                    reviewed_base_sha=verdict.base_sha,
                    exact_head_verified=verdict.exact_head_verified,
                    blocking_count=verdict.blocking_count,
                    review_provider=verdict.provider,
                    review_model=verdict.model,
                )
                self.assertEqual(gate.verdict, "PASS")
                self.assertEqual(gate.reason_code, "APPROVED")
                self.assertTrue(gate.gate_passed)
                self.assertEqual(gate.exit_code, 0)
                self.assertEqual(gate.model, model)

                final_b64 = finalize_gate_comment_payload_b64(
                    decision=gate,
                    preflight_eligible=preflight.eligible,
                    repository="acme/widget",
                    pr_number=42,
                    review_comment_payload_b64=rev_b64,
                )
                self.assertTrue(final_b64)
                decoded = decode_comment_payload(final_b64, require_final=True)
                self.assertEqual(decoded.verdict, "PASS")
                self.assertEqual(decoded.reason_code, "APPROVED")
                self.assertTrue(decoded.gate_passed)

                review_md = format_review_summary(verdict)
                gate_md = format_gate_summary(gate)
                comment_md = render_pr_comment_markdown(decoded)
                raw_rev_json = base64.urlsafe_b64decode(rev_b64.encode("ascii")).decode("utf-8")
                raw_final_json = base64.urlsafe_b64decode(final_b64.encode("ascii")).decode("utf-8")

                artifacts = (
                    repr(direct_resp),
                    repr(verdict),
                    repr(gate),
                    review_md,
                    gate_md,
                    repr(decoded),
                    raw_rev_json,
                    raw_final_json,
                    comment_md,
                )
                for artifact in artifacts:
                    for sentinel in sentinels:
                        self.assertNotIn(sentinel, artifact)

    def test_end_to_end_blocking_finding_fails_closed_with_thinking_and_zero_leakage(
        self,
    ) -> None:
        model = "claude-haiku-5-5"
        sentinels = (THINKING_SENTINEL, SIGNATURE_SENTINEL, REDACTED_SENTINEL)
        blocking_verdict_json = _verdict_json(
            head_sha=self.pr_obj["head"]["sha"],
            verdict="FAIL",
            summary="Blocking boundary validation issue found in src/parser.py.",
            findings=[
                {
                    "severity": "high",
                    "category": "correctness",
                    "file": "src/parser.py",
                    "line": 11,
                    "side": "RIGHT",
                    "title": "Zero accepted despite positive integer requirement",
                    "evidence": "if val < 0 or val > 1000:",
                    "description": (
                        "parse_limit accepts 0 even though its docstring states a positive integer."
                    ),
                    "recommendation": "Reject val <= 0 when only positive limits are valid.",
                }
            ],
        )

        def fake_anthropic_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
            assert req.data is not None
            payload = json.loads(req.data.decode("utf-8"))
            self.assertNotIn("temperature", payload)
            return 200, _envelope_bytes(
                model=model,
                content=[
                    {
                        "type": "thinking",
                        "thinking": THINKING_SENTINEL,
                        "signature": SIGNATURE_SENTINEL,
                    },
                    {"type": "redacted_thinking", "data": REDACTED_SENTINEL},
                    {"type": "text", "text": blocking_verdict_json},
                ],
            )

        cfg = GateConfig(mode="enforce", provider="anthropic", model=model)
        preflight, _ = run_preflight(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event_payload,
            config=cfg,
        )
        self.assertTrue(preflight.eligible)

        gh_opener = _FakeGitHubOpener(self.pr_obj, self.compare_payload)
        gh_client = GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh_opener)
        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=fake_anthropic_opener)

        verdict = run_review(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event_payload,
            config=cfg,
            github_client=gh_client,
            provider=provider,
        )
        self.assertEqual(verdict.verdict, "FAIL")
        self.assertEqual(verdict.reason_code, "BLOCKING_FINDINGS")
        self.assertEqual(verdict.blocking_count, 1)
        self.assertTrue(verdict.exact_head_verified)

        rev_b64 = build_review_comment_payload_b64(
            verdict,
            expected_head_sha=preflight.head_sha,
            expected_base_sha=preflight.base_sha,
            enforcement_mode=cfg.mode,
        )
        gate = run_gate(
            mode=cfg.mode,
            configured_provider=cfg.provider,
            configured_model=cfg.model,
            preflight_result="success",
            preflight_eligible=preflight.eligible,
            preflight_reason_code=preflight.reason_code,
            expected_head_sha=preflight.head_sha,
            expected_base_sha=preflight.base_sha,
            review_result="success",
            review_verdict=verdict.verdict,
            review_reason_code=verdict.reason_code,
            reviewed_head_sha=verdict.reviewed_head_sha,
            reviewed_base_sha=verdict.base_sha,
            exact_head_verified=verdict.exact_head_verified,
            blocking_count=verdict.blocking_count,
            review_provider=verdict.provider,
            review_model=verdict.model,
        )
        self.assertEqual(gate.verdict, "FAIL")
        self.assertEqual(gate.reason_code, "BLOCKING_FINDINGS")
        self.assertFalse(gate.gate_passed)
        self.assertEqual(gate.exit_code, 1)

        final_b64 = finalize_gate_comment_payload_b64(
            decision=gate,
            preflight_eligible=preflight.eligible,
            repository="acme/widget",
            pr_number=42,
            review_comment_payload_b64=rev_b64,
        )
        self.assertTrue(final_b64)
        decoded = decode_comment_payload(final_b64, require_final=True)
        self.assertEqual(decoded.verdict, "FAIL")
        self.assertEqual(decoded.reason_code, "BLOCKING_FINDINGS")
        self.assertFalse(decoded.gate_passed)
        self.assertEqual(decoded.blocking_count, 1)

        review_md = format_review_summary(verdict)
        gate_md = format_gate_summary(gate)
        comment_md = render_pr_comment_markdown(decoded)
        for artifact in (
            repr(verdict),
            repr(gate),
            review_md,
            gate_md,
            repr(decoded),
            comment_md,
        ):
            for sentinel in sentinels:
                self.assertNotIn(sentinel, artifact)


class TestStrictFailClosedRefusalMatrix(unittest.TestCase):
    def setUp(self) -> None:
        self.event_payload = _load_fixture("pr_same_repo_opted_in.json")
        self.compare_payload = _load_fixture("sample_compare_diff.json")
        self.pr_obj = self.event_payload["pull_request"]
        self.model = "claude-haiku-5-5"
        self.valid_text_block: dict[str, Any] = {"type": "text", "text": _verdict_json()}
        self.valid_thinking_block: dict[str, Any] = {
            "type": "thinking",
            "thinking": THINKING_SENTINEL,
            "signature": SIGNATURE_SENTINEL,
        }

    def test_malformed_thinking_blocks_fail_closed(self) -> None:
        bad_thinking_blocks: list[tuple[str, dict[str, Any]]] = [
            ("missing_thinking", {"type": "thinking", "signature": SIGNATURE_SENTINEL}),
            (
                "none_thinking",
                {"type": "thinking", "thinking": None, "signature": SIGNATURE_SENTINEL},
            ),
            (
                "int_thinking",
                {"type": "thinking", "thinking": 123, "signature": SIGNATURE_SENTINEL},
            ),
            (
                "list_thinking",
                {"type": "thinking", "thinking": ["step"], "signature": SIGNATURE_SENTINEL},
            ),
            ("missing_signature", {"type": "thinking", "thinking": THINKING_SENTINEL}),
            (
                "empty_signature",
                {"type": "thinking", "thinking": THINKING_SENTINEL, "signature": ""},
            ),
            (
                "whitespace_signature",
                {"type": "thinking", "thinking": THINKING_SENTINEL, "signature": "  \t\n "},
            ),
            (
                "none_signature",
                {"type": "thinking", "thinking": THINKING_SENTINEL, "signature": None},
            ),
            (
                "int_signature",
                {"type": "thinking", "thinking": THINKING_SENTINEL, "signature": 42},
            ),
        ]

        for label, bad_block in bad_thinking_blocks:
            with self.subTest(case=label):
                raw = _envelope_bytes(
                    model=self.model,
                    content=[bad_block, self.valid_text_block],
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Malformed Anthropic thinking content block",
                )
                self.assertNotIn(THINKING_SENTINEL, repr(resp))
                self.assertNotIn(SIGNATURE_SENTINEL, repr(resp))

    def test_malformed_redacted_thinking_blocks_fail_closed(self) -> None:
        bad_redacted_blocks: list[tuple[str, dict[str, Any]]] = [
            ("missing_data", {"type": "redacted_thinking"}),
            ("empty_data", {"type": "redacted_thinking", "data": ""}),
            ("whitespace_data", {"type": "redacted_thinking", "data": " \r\n\t "}),
            ("none_data", {"type": "redacted_thinking", "data": None}),
            ("int_data", {"type": "redacted_thinking", "data": 999}),
            ("dict_data", {"type": "redacted_thinking", "data": {"blob": "x"}}),
        ]

        for label, bad_block in bad_redacted_blocks:
            with self.subTest(case=label):
                raw = _envelope_bytes(
                    model=self.model,
                    content=[bad_block, self.valid_text_block],
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Malformed Anthropic redacted_thinking content block",
                )

    def test_thinking_or_redacted_only_without_text_fails_closed(self) -> None:
        cases: list[tuple[str, list[dict[str, Any]]]] = [
            ("thinking_only", [self.valid_thinking_block]),
            (
                "empty_display_thinking_only",
                [{"type": "thinking", "thinking": "", "signature": SIGNATURE_SENTINEL}],
            ),
            (
                "redacted_thinking_only",
                [{"type": "redacted_thinking", "data": REDACTED_SENTINEL}],
            ),
            (
                "thinking_and_redacted_only",
                [
                    self.valid_thinking_block,
                    {"type": "redacted_thinking", "data": REDACTED_SENTINEL},
                ],
            ),
        ]

        for label, content in cases:
            with self.subTest(case=label):
                raw = _envelope_bytes(
                    model=self.model,
                    content=content,
                    stop_reason="end_turn",
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Anthropic API response contained no text output",
                )
                for sentinel in (THINKING_SENTINEL, SIGNATURE_SENTINEL, REDACTED_SENTINEL):
                    self.assertNotIn(sentinel, repr(resp))

    def test_empty_or_invalid_text_block_alongside_thinking_fails_closed(self) -> None:
        bad_text_cases: list[tuple[str, list[dict[str, Any]]]] = [
            ("empty_text", [self.valid_thinking_block, {"type": "text", "text": ""}]),
            (
                "whitespace_text",
                [self.valid_thinking_block, {"type": "text", "text": "   \n\t  "}],
            ),
            ("none_text", [self.valid_thinking_block, {"type": "text", "text": None}]),
            ("missing_text", [self.valid_thinking_block, {"type": "text"}]),
            (
                "trailing_whitespace_text",
                [
                    self.valid_thinking_block,
                    self.valid_text_block,
                    {"type": "text", "text": "  \n "},
                ],
            ),
        ]

        for label, content in bad_text_cases:
            with self.subTest(case=label):
                raw = _envelope_bytes(model=self.model, content=content)
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Expected nonempty text in Anthropic text content block",
                )

    def test_unexpected_block_types_and_non_dict_entries_fail_closed(self) -> None:
        unexpected_blocks: list[tuple[str, dict[str, Any]]] = [
            (
                "tool_use",
                {"type": "tool_use", "id": "toolu_1", "name": "bash", "input": {}},
            ),
            (
                "server_tool_use",
                {"type": "server_tool_use", "id": "srv_1", "name": "web_search", "input": {}},
            ),
            (
                "web_search_tool_result",
                {"type": "web_search_tool_result", "tool_use_id": "srv_1", "content": []},
            ),
            ("compaction", {"type": "compaction", "content": "compacted summary"}),
            ("unknown_type", {"type": "future_unknown_block", "payload": "x"}),
            ("missing_type", {"text": "no type field"}),
            ("none_type", {"type": None, "text": "null type field"}),
        ]

        for label, bad_block in unexpected_blocks:
            with self.subTest(case=label):
                raw = _envelope_bytes(
                    model=self.model,
                    content=[self.valid_thinking_block, self.valid_text_block, bad_block],
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Unexpected content block type in Anthropic response",
                )

        for label, bad_entry in (
            ("str_entry", "not a dict"),
            ("int_entry", 42),
            ("none_entry", None),
            ("list_entry", ["nested"]),
        ):
            with self.subTest(non_dict=label):
                raw = _envelope_bytes(
                    model=self.model,
                    content=[self.valid_thinking_block, self.valid_text_block, bad_entry],
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Expected valid Anthropic content blocks",
                )

    def test_stop_reasons_fail_closed_with_exact_reason_codes(self) -> None:
        # max_tokens -> PROVIDER_OUTPUT_TRUNCATED (both text and thinking-only truncated responses)
        for label, content in (
            ("max_tokens_with_text", [self.valid_thinking_block, self.valid_text_block]),
            ("max_tokens_thinking_only", [self.valid_thinking_block]),
        ):
            with self.subTest(case=label):
                raw = _envelope_bytes(
                    model=self.model,
                    content=content,
                    stop_reason="max_tokens",
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_OUTPUT_TRUNCATED")
                self.assertEqual(resp.stop_reason, "max_tokens")
                self.assertNotIn(THINKING_SENTINEL, repr(resp))
                self.assertNotIn(SIGNATURE_SENTINEL, repr(resp))

        # Non-end_turn stop reasons -> PROVIDER_ERROR
        for stop_reason, include_key in (
            ("refusal", True),
            ("pause_turn", True),
            ("tool_use", True),
            ("stop_sequence", True),
            ("model_context_window_exceeded", True),
            (None, True),
            ("unknown", True),
            (None, False),
        ):
            with self.subTest(stop_reason=stop_reason, include_key=include_key):
                raw = _envelope_bytes(
                    model=self.model,
                    content=[self.valid_thinking_block, self.valid_text_block],
                    stop_reason=stop_reason,
                    include_stop_reason=include_key,
                )
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, b=raw: (200, b),
                )
                resp = provider.review(_make_request(model=self.model))
                self.assertFalse(resp.ok)
                self.assertEqual(resp.raw_text, "")
                self.assertEqual(resp.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    resp.reason_detail,
                    "Expected a completed Anthropic assistant message",
                )

    def test_model_mismatch_fails_closed_at_provider_and_gate(self) -> None:
        raw = _envelope_bytes(
            model="claude-sonnet-5-5",
            content=[self.valid_thinking_block, self.valid_text_block],
        )
        provider = AnthropicProvider(
            api_key=SYNTHETIC_API_KEY,
            opener=lambda req, timeout: (200, raw),
        )

        resp = provider.review(_make_request(model="claude-haiku-5-5"))
        self.assertFalse(resp.ok)
        self.assertEqual(resp.raw_text, "")
        self.assertEqual(resp.reason_code, "MODEL_MISMATCH")

        cfg = GateConfig(mode="enforce", provider="anthropic", model="claude-haiku-5-5")
        gh_opener = _FakeGitHubOpener(self.pr_obj, self.compare_payload)
        gh_client = GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh_opener)

        verdict = run_review(
            event_name="pull_request",
            repository="acme/widget",
            event_payload=self.event_payload,
            config=cfg,
            github_client=gh_client,
            provider=provider,
        )
        self.assertEqual(verdict.verdict, "FAIL")
        self.assertEqual(verdict.reason_code, "MODEL_MISMATCH")
        self.assertFalse(verdict.exact_head_verified)

        gate = run_gate(
            mode="enforce",
            configured_provider="anthropic",
            configured_model=cfg.model,
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=HEAD_SHA,
            expected_base_sha=BASE_SHA,
            review_result="success",
            review_verdict=verdict.verdict,
            review_reason_code=verdict.reason_code,
            reviewed_head_sha=verdict.reviewed_head_sha,
            reviewed_base_sha="",
            exact_head_verified=verdict.exact_head_verified,
            blocking_count=verdict.blocking_count,
            review_provider=verdict.provider,
            review_model=verdict.model,
        )
        self.assertEqual(gate.verdict, "FAIL")
        self.assertEqual(gate.reason_code, "MODEL_MISMATCH")
        self.assertFalse(gate.gate_passed)
        self.assertEqual(gate.exit_code, 1)

    def test_stale_live_head_and_base_pre_and_post_fail_closed_with_haiku_5_5(self) -> None:
        cfg = GateConfig(mode="enforce", provider="anthropic", model="claude-haiku-5-5")

        stale_head_pr = json.loads(json.dumps(self.pr_obj))
        stale_head_pr["head"]["sha"] = "d" * 40

        stale_base_pr = json.loads(json.dumps(self.pr_obj))
        stale_base_pr["base"]["sha"] = "9" * 40

        # Pre-review drift must fail closed before invoking AnthropicProvider.
        no_call_opener = mock.Mock(side_effect=AssertionError("Anthropic must not be called"))
        no_call_provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=no_call_opener)
        for live_pr, expected_reason in (
            (stale_head_pr, "HEAD_SHA_MISMATCH_PRE"),
            (stale_base_pr, "BASE_SHA_MISMATCH_PRE"),
        ):
            with self.subTest(reason=expected_reason):
                gh = _FakeGitHubOpener(live_pr, self.compare_payload)
                verdict = run_review(
                    event_name="pull_request",
                    repository="acme/widget",
                    event_payload=self.event_payload,
                    config=cfg,
                    github_client=GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh),
                    provider=no_call_provider,
                )
                self.assertEqual(verdict.verdict, "FAIL")
                self.assertEqual(verdict.reason_code, expected_reason)
                self.assertFalse(verdict.exact_head_verified)
                self.assertEqual(no_call_opener.call_count, 0)

                gate = run_gate(
                    mode="enforce",
                    configured_provider="anthropic",
                    configured_model=cfg.model,
                    preflight_result="success",
                    preflight_eligible=True,
                    preflight_reason_code="ELIGIBLE",
                    expected_head_sha=HEAD_SHA,
                    expected_base_sha=BASE_SHA,
                    review_result="success",
                    review_verdict=verdict.verdict,
                    review_reason_code=verdict.reason_code,
                    reviewed_head_sha=verdict.reviewed_head_sha,
                    reviewed_base_sha="",
                    exact_head_verified=verdict.exact_head_verified,
                    blocking_count=verdict.blocking_count,
                    review_provider=verdict.provider,
                    review_model=verdict.model,
                )
                self.assertEqual(gate.verdict, "FAIL")
                self.assertEqual(gate.reason_code, expected_reason)
                self.assertFalse(gate.gate_passed)
                self.assertEqual(gate.exit_code, 1)

        # Post-review TOCTOU drift must fail closed even after a valid PASS response.
        for pr_after, expected_reason in (
            (stale_head_pr, "HEAD_SHA_MISMATCH_POST"),
            (stale_base_pr, "BASE_SHA_MISMATCH_POST"),
        ):
            with self.subTest(reason=expected_reason):
                captured_payloads: list[dict[str, Any]] = []

                def fake_pass_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
                    assert req.data is not None
                    captured_payloads.append(json.loads(req.data.decode("utf-8")))
                    return 200, _envelope_bytes(
                        model="claude-haiku-5-5",
                        content=[
                            self.valid_thinking_block,
                            {"type": "redacted_thinking", "data": REDACTED_SENTINEL},
                            self.valid_text_block,
                        ],
                    )

                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=fake_pass_opener,
                )
                gh = _FakeGitHubOpener(self.pr_obj, self.compare_payload, pr_after=pr_after)
                verdict = run_review(
                    event_name="pull_request",
                    repository="acme/widget",
                    event_payload=self.event_payload,
                    config=cfg,
                    github_client=GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh),
                    provider=provider,
                )
                self.assertEqual(len(captured_payloads), 1)
                self.assertNotIn("temperature", captured_payloads[0])
                self.assertEqual(verdict.verdict, "FAIL")
                self.assertEqual(verdict.reason_code, expected_reason)
                self.assertFalse(verdict.exact_head_verified)

                gate = run_gate(
                    mode="enforce",
                    configured_provider="anthropic",
                    configured_model=cfg.model,
                    preflight_result="success",
                    preflight_eligible=True,
                    preflight_reason_code="ELIGIBLE",
                    expected_head_sha=HEAD_SHA,
                    expected_base_sha=BASE_SHA,
                    review_result="success",
                    review_verdict=verdict.verdict,
                    review_reason_code=verdict.reason_code,
                    reviewed_head_sha=verdict.reviewed_head_sha,
                    reviewed_base_sha="",
                    exact_head_verified=verdict.exact_head_verified,
                    blocking_count=verdict.blocking_count,
                    review_provider=verdict.provider,
                    review_model=verdict.model,
                )
                self.assertEqual(gate.verdict, "FAIL")
                self.assertEqual(gate.reason_code, expected_reason)
                self.assertFalse(gate.gate_passed)
                self.assertEqual(gate.exit_code, 1)
                for sentinel in (THINKING_SENTINEL, SIGNATURE_SENTINEL, REDACTED_SENTINEL):
                    self.assertNotIn(sentinel, repr(verdict))
                    self.assertNotIn(sentinel, repr(gate))


if __name__ == "__main__":
    unittest.main()
