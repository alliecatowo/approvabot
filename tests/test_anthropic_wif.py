"""Offline tests for the Anthropic WIF transport slice. Fabricated values and injected stubs only."""

from __future__ import annotations

import ast
import email.message
import io
import json
import re
import socket
import subprocess
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from claude_review_gate import anthropic_wif as wif
from claude_review_gate.anthropic_wif import (
    WifConfig,
    WifCredentialSource,
    WifTokenExchanger,
)
from claude_review_gate.provider import (
    AnthropicProvider,
    ApiKeyCredentialSource,
    CredentialResolutionError,
    ReviewRequest,
    create_provider,
    select_credential_source,
)

MODEL = "claude-sonnet-4-5-20250929"
HEAD_SHA = "a" * 40
FAKE_RULE = "rule_FAKE_0001"
FAKE_ORG = "org_FAKE_0001"
FAKE_SA = "sa_FAKE_0001"
FAKE_IDENTITY = "FAKEHDR.FAKEPAYLOAD.FAKESIG"
FAKE_BEARER = "fake-wif-bearer-0123456789"
FAKE_API_KEY = "sk-ant-" + ("0" * 16)
SRC = Path(__file__).resolve().parents[1] / "src" / "claude_review_gate"


def _config(sa: str = FAKE_SA) -> WifConfig:
    return WifConfig(federation_rule_id=FAKE_RULE, organization_id=FAKE_ORG, service_account_id=sa)


def _ok_body(**over: Any) -> bytes:
    data = {"access_token": FAKE_BEARER, "token_type": "Bearer", "expires_in": 600}
    data.update(over)
    return json.dumps({k: v for k, v in data.items() if v is not None}).encode()


class _Opener:
    """Injected exchange opener recording requests; replays a scripted result."""

    def __init__(self, result: Any = None) -> None:
        self.result = (200, _ok_body()) if result is None else result
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        self.requests.append(req)
        self.timeouts.append(timeout)
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def _exchanger(opener: Any, identity: Any = FAKE_IDENTITY, **kw: Any) -> WifTokenExchanger:
    provider = identity if callable(identity) else (lambda: identity)
    return WifTokenExchanger(_config(), provider, opener=opener, **kw)


def _review_request() -> ReviewRequest:
    return ReviewRequest(
        system_prompt="s", user_prompt="u", expected_head_sha=HEAD_SHA, model=MODEL,
        max_output_tokens=256, timeout_seconds=30.0,
    )


def _message(**over: Any) -> bytes:
    data = {
        "type": "message", "role": "assistant", "model": MODEL, "stop_reason": "end_turn",
        "content": [{"type": "text", "text": "verdict-text"}],
    }
    data.update(over)
    return json.dumps(data).encode()


class _InferenceOpener:
    def __init__(self, result: Any = None) -> None:
        self.result = (200, _message()) if result is None else result
        self.requests: list[urllib.request.Request] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        self.requests.append(req)
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def _wif_provider(exchange_opener: Any, inference_opener: Any, clock: Any = None) -> AnthropicProvider:
    source = WifCredentialSource(_exchanger(exchange_opener), **({"clock": clock} if clock else {}))
    return AnthropicProvider(api_key="", credential_source=source, opener=inference_opener)


class ConfigAndSelectionTests(unittest.TestCase):
    def test_config_validation_and_masked_repr(self) -> None:
        cfg = _config()
        self.assertNotIn(FAKE_RULE, repr(cfg))
        self.assertNotIn(FAKE_ORG, repr(cfg))
        self.assertNotIn(FAKE_SA, str(cfg))
        for bad in ("", "has space", "x" * 129, "a/b", "a\nb"):
            with self.assertRaises(ValueError):
                WifConfig(federation_rule_id=bad, organization_id=FAKE_ORG)
            with self.assertRaises(ValueError):
                WifConfig(federation_rule_id=FAKE_RULE, organization_id=bad)
        with self.assertRaises(ValueError):
            _config(sa="bad sa")

    def test_fingerprint_is_short_and_hides_ids(self) -> None:
        fp = _config().fingerprint()
        self.assertRegex(fp, r"^[0-9a-f]{12}$")
        self.assertNotEqual(fp, WifConfig(FAKE_RULE, "org_FAKE_0002", FAKE_SA).fingerprint())

    def test_selection_is_explicit_and_typed(self) -> None:
        src = WifCredentialSource(_exchanger(_Opener()))
        self.assertIs(select_credential_source("wif", wif_source=src), src)
        api = select_credential_source("api_key", api_key=f" {FAKE_API_KEY} ")
        self.assertIsInstance(api, ApiKeyCredentialSource)
        self.assertEqual(api.api_key, FAKE_API_KEY)
        self.assertNotIn(FAKE_API_KEY, repr(api))
        with self.assertRaises(ValueError):
            select_credential_source("wif", api_key=FAKE_API_KEY)  # key must NOT stand in for WIF
        with self.assertRaises(ValueError):
            select_credential_source("wif", wif_source=api)  # wrong kind
        with self.assertRaises(ValueError):
            select_credential_source("oauth")

    def test_ambiguous_credentials_rejected(self) -> None:
        src = WifCredentialSource(_exchanger(_Opener()))
        with self.assertRaises(ValueError):
            AnthropicProvider(api_key=FAKE_API_KEY, credential_source=src)
        with self.assertRaises(ValueError):
            create_provider("anthropic", api_key=FAKE_API_KEY, credential_source=src)
        with self.assertRaises(ValueError):
            create_provider("mock", credential_source=src)
        with self.assertRaises(ValueError):
            AnthropicProvider(api_key="", credential_source=object())  # type: ignore[arg-type]
        self.assertIsInstance(create_provider("anthropic", credential_source=src), AnthropicProvider)


class ApiKeyCompatibilityTests(unittest.TestCase):
    def test_api_key_mode_headers_unchanged(self) -> None:
        for build in (
            lambda op: AnthropicProvider(api_key=FAKE_API_KEY, opener=op),
            lambda op: AnthropicProvider(
                api_key="", credential_source=ApiKeyCredentialSource(FAKE_API_KEY), opener=op
            ),
            lambda op: create_provider(
                "anthropic", credential_source=ApiKeyCredentialSource(FAKE_API_KEY)
            ),
        ):
            op = _InferenceOpener()
            provider = build(op)
            if isinstance(provider, AnthropicProvider) and provider._opener is not op:
                provider._opener = op
            resp = provider.review(_review_request())
            self.assertTrue(resp.ok, resp.reason_detail)
            headers = {k.lower(): v for k, v in op.requests[0].header_items()}
            self.assertEqual(
                set(headers), {"content-type", "x-api-key", "anthropic-version", "user-agent"}
            )
            self.assertEqual(headers["x-api-key"], FAKE_API_KEY)
            self.assertEqual(headers["anthropic-version"], "2023-06-01")

    def test_api_key_missing_still_fails_closed_with_legacy_code(self) -> None:
        op = _InferenceOpener()
        resp = AnthropicProvider(api_key="", opener=op).review(_review_request())
        self.assertFalse(resp.ok)
        self.assertEqual(resp.reason_code, "PROVIDER_NOT_CONFIGURED")
        self.assertEqual(op.requests, [])


class ExchangeTests(unittest.TestCase):
    def test_exchange_request_shape_and_proof(self) -> None:
        opener = _Opener()
        result = _exchanger(opener).exchange()
        self.assertTrue(result.proof.ok)
        self.assertEqual(result.bearer, FAKE_BEARER)
        self.assertEqual(len(opener.requests), 1)
        req = opener.requests[0]
        self.assertEqual(req.full_url, "https://api.anthropic.com/v1/oauth/token")
        self.assertEqual(req.get_method(), "POST")
        body = json.loads(req.data)
        self.assertEqual(body["grant_type"], wif.WIF_GRANT_TYPE)
        self.assertEqual(body["assertion"], FAKE_IDENTITY)
        self.assertEqual(body["federation_rule_id"], FAKE_RULE)
        self.assertEqual(body["organization_id"], FAKE_ORG)
        headers = {k.lower() for k, _ in req.header_items()}
        self.assertEqual(headers, {"content-type", "anthropic-version", "user-agent"})
        proof = result.proof.as_dict()
        self.assertEqual(proof["schema"], wif.WIF_PROOF_SCHEMA)
        self.assertIs(proof["inference_performed"], False)
        self.assertIs(proof["credential_fallback_used"], False)
        self.assertIs(proof["bearer_issued"], True)
        self.assertEqual(proof["expires_in_seconds"], 600)
        blob = json.dumps(proof) + repr(result) + repr(result.proof)
        for secret in (FAKE_BEARER, FAKE_IDENTITY, FAKE_RULE, FAKE_ORG, FAKE_SA):
            self.assertNotIn(secret, blob)

    def test_exchange_is_single_attempt_no_retry_and_never_inference(self) -> None:
        opener = _Opener((500, b""))
        result = _exchanger(opener).exchange()
        self.assertFalse(result.proof.ok)
        self.assertEqual(len(opener.requests), 1)
        self.assertNotIn("/v1/messages", opener.requests[0].full_url)

    def test_timeout_is_min_of_configured_and_requested(self) -> None:
        opener = _Opener()
        _exchanger(opener, timeout_seconds=10).exchange(3)
        _exchanger(opener, timeout_seconds=10).exchange(99)
        _exchanger(opener, timeout_seconds=10).exchange()
        self.assertEqual(opener.timeouts, [3.0, 10.0, 10.0])
        for bad in (0, -1, 61, True, "5"):
            with self.assertRaises(ValueError):
                _exchanger(opener, timeout_seconds=bad)  # type: ignore[arg-type]
        self.assertFalse(_exchanger(opener).exchange(0).proof.ok)

    def test_identity_token_missing_or_invalid_never_calls_network(self) -> None:
        def boom() -> str:
            raise RuntimeError(f"cannot read {FAKE_IDENTITY}")

        for identity in (boom, "", "not-a-jwt", "a.b", "a b.c.d", "x" * 9000, None, b"a.b.c", "a.b.c\n"):
            opener = _Opener()
            result = _exchanger(opener, identity=identity).exchange()
            self.assertFalse(result.proof.ok)
            self.assertEqual(result.provider_reason_code, "PROVIDER_NOT_CONFIGURED")
            self.assertEqual(opener.requests, [])
            self.assertNotIn(FAKE_IDENTITY, result.detail + repr(result))

    def test_denied_statuses(self) -> None:
        for code in (400, 401, 403):
            for mode in ("status", "raise"):
                opener = _Opener(
                    (code, b"") if mode == "status"
                    else urllib.error.HTTPError(wif.WIF_EXCHANGE_ENDPOINT, code, "m", None, None)  # type: ignore[arg-type]
                )
                result = _exchanger(opener).exchange()
                self.assertEqual(result.proof.reason_code, "WIF_EXCHANGE_DENIED")
                self.assertEqual(result.proof.http_status, code)
                self.assertEqual(result.bearer, "")

    def test_other_statuses_fail_closed(self) -> None:
        for code in (201, 204, 404, 429, 500, 503, 100):
            result = _exchanger(_Opener((code, _ok_body()))).exchange()
            self.assertFalse(result.proof.ok, code)
            self.assertEqual(result.bearer, "")
        for bad_status in (True, "200", None, 200.0):
            self.assertFalse(_exchanger(_Opener((bad_status, _ok_body()))).exchange().proof.ok)

    def test_redirects_rejected_status_and_error(self) -> None:
        for code in (301, 302, 303, 307, 308):
            result = _exchanger(_Opener((code, _ok_body()))).exchange()
            self.assertEqual(result.proof.reason_code, "WIF_REDIRECT_REJECTED")
            self.assertEqual(result.bearer, "")
            err = urllib.error.HTTPError(wif.WIF_EXCHANGE_ENDPOINT, code, "m", None, None)  # type: ignore[arg-type]
            self.assertEqual(
                _exchanger(_Opener(err)).exchange().proof.reason_code, "WIF_REDIRECT_REJECTED"
            )

    def test_no_redirect_across_origins_default_opener(self) -> None:
        handler = wif._NoRedirectHandler()
        req = urllib.request.Request(wif.WIF_EXCHANGE_ENDPOINT, data=b"{}", method="POST")
        headers = email.message.Message()
        for code in (301, 302, 303, 307, 308):
            for target in ("https://evil.example/steal", "http://api.anthropic.com/v1/oauth/token"):
                spy = io.BytesIO(b"never-read")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    handler.redirect_request(req, spy, code, "m", headers, target)
                self.assertEqual(ctx.exception.code, code)
                self.assertTrue(spy.closed)
        # The default exchange opener installs the no-redirect handler and only talks to build_opener.
        with mock.patch.object(urllib.request, "build_opener") as build:
            build.return_value.open.side_effect = urllib.error.HTTPError(
                wif.WIF_EXCHANGE_ENDPOINT, 302, "m", headers, None  # type: ignore[arg-type]
            )
            result = _exchanger(wif._default_exchange_opener).exchange()
        build.assert_called_once_with(wif._NoRedirectHandler)
        self.assertEqual(result.proof.reason_code, "WIF_REDIRECT_REJECTED")

    def test_endpoint_is_fixed_and_not_overridable(self) -> None:
        self.assertTrue(wif.WIF_EXCHANGE_ENDPOINT.startswith("https://api.anthropic.com/"))
        with self.assertRaises(TypeError):
            WifTokenExchanger(_config(), lambda: FAKE_IDENTITY, endpoint="https://evil.example/")  # type: ignore[call-arg]

    def test_invalid_and_truncated_responses_rejected(self) -> None:
        good = json.loads(_ok_body())
        cases: list[Any] = [
            b"", b"{", _ok_body()[:-5], b"\xff\xfe", b"[]", b'"x"', b"null", b"123",
            json.dumps({**good, "access_token": None}).encode(),
            json.dumps({k: v for k, v in good.items() if k != "access_token"}).encode(),
            json.dumps({k: v for k, v in good.items() if k != "expires_in"}).encode(),
            json.dumps({k: v for k, v in good.items() if k != "token_type"}).encode(),
            _ok_body(token_type="mac"), _ok_body(token_type=1), _ok_body(token_type=""),
            _ok_body(access_token=""), _ok_body(access_token="has space"),
            _ok_body(access_token="line\nbreak"), _ok_body(access_token=123),
            _ok_body(access_token="é" * 4), _ok_body(access_token="a" * 4097),
            _ok_body(expires_in=0), _ok_body(expires_in=-5), _ok_body(expires_in=True),
            _ok_body(expires_in="600"), _ok_body(expires_in=600.5), _ok_body(expires_in=86_401),
            "not-bytes", None,
            b"[" * 10_000,
        ]
        for body in cases:
            result = _exchanger(_Opener((200, body))).exchange()
            self.assertFalse(result.proof.ok, body[:40] if isinstance(body, bytes) else body)
            self.assertEqual(result.bearer, "")
            self.assertFalse(result.proof.bearer_issued)
            self.assertNotIn(FAKE_BEARER, result.detail + repr(result))

    def test_oversize_rejected_by_cap_and_by_opener(self) -> None:
        big = _ok_body(access_token="b" * 3000) + b" " * wif.MAX_EXCHANGE_RESPONSE_BYTES
        self.assertEqual(
            _exchanger(_Opener((200, big))).exchange().proof.reason_code, "WIF_RESPONSE_TOO_LARGE"
        )
        too_large = wif._ResponseTooLargeError("x")
        self.assertEqual(
            _exchanger(_Opener(too_large)).exchange().proof.reason_code, "WIF_RESPONSE_TOO_LARGE"
        )

    def _fake_open(self, body: bytes, declared: str | None, status: int = 200) -> tuple[int, bytes]:
        headers = email.message.Message()
        if declared is not None:
            headers["Content-Length"] = declared

        class Resp(io.BytesIO):
            def __init__(self) -> None:
                super().__init__(body)
                self.status = status
                self.headers = headers
                self.read_sizes: list[int] = []

            def read(self, n: int = -1) -> bytes:  # type: ignore[override]
                self.read_sizes.append(n)
                return super().read(n)

        resp = Resp()
        with mock.patch.object(urllib.request, "build_opener") as build:
            build.return_value.open.return_value = resp
            out = wif._default_exchange_opener(
                urllib.request.Request(wif.WIF_EXCHANGE_ENDPOINT), 5.0
            )
        self.assertTrue(resp.closed)
        return out

    def test_default_opener_bounds_and_truncation(self) -> None:
        good = _ok_body()
        self.assertEqual(self._fake_open(good, str(len(good))), (200, good))
        self.assertEqual(self._fake_open(good, None), (200, good))
        # Declared length larger than delivered body => truncated => treated as empty/invalid.
        self.assertEqual(self._fake_open(good[:-3], str(len(good))), (200, b""))
        # Declared oversize is rejected before reading.
        with self.assertRaises(wif._ResponseTooLargeError):
            self._fake_open(good, str(wif.MAX_EXCHANGE_RESPONSE_BYTES + 1))
        with self.assertRaises(wif._ResponseTooLargeError):
            self._fake_open(b"x" * (wif.MAX_EXCHANGE_RESPONSE_BYTES + 1), None)
        # 3xx statuses are never read.
        self.assertEqual(self._fake_open(good, None, status=302), (302, b""))
        result = _exchanger(lambda r, t: self._fake_open(good[:-3], str(len(good)))).exchange()
        self.assertEqual(result.proof.reason_code, "WIF_EXCHANGE_INVALID_RESPONSE")

    def test_transport_errors_are_fixed_text_without_leaks(self) -> None:
        leaky = f"boom {FAKE_IDENTITY} {FAKE_BEARER} {FAKE_RULE} Bearer {FAKE_BEARER}"
        for exc in (
            OSError(leaky), urllib.error.URLError(leaky), TimeoutError(leaky),
            urllib.error.URLError(TimeoutError(leaky)), RuntimeError(leaky), ValueError(leaky),
        ):
            result = _exchanger(_Opener(exc)).exchange()
            self.assertFalse(result.proof.ok)
            blob = result.detail + repr(result) + json.dumps(result.proof.as_dict())
            for secret in (FAKE_IDENTITY, FAKE_BEARER, FAKE_RULE, "boom"):
                self.assertNotIn(secret, blob)
        self.assertEqual(
            _exchanger(_Opener(TimeoutError("t"))).exchange().proof.reason_code, "WIF_EXCHANGE_TIMEOUT"
        )
        self.assertEqual(
            _exchanger(_Opener(OSError("o"))).exchange().proof.reason_code, "WIF_EXCHANGE_TRANSPORT_ERROR"
        )


class CredentialSourceAndProviderTests(unittest.TestCase):
    def test_bearer_request_through_existing_provider_parsing(self) -> None:
        exchange, inference = _Opener(), _InferenceOpener()
        resp = _wif_provider(exchange, inference).review(_review_request())
        self.assertTrue(resp.ok, resp.reason_detail)
        self.assertEqual(resp.raw_text, "verdict-text")
        self.assertEqual(resp.model, MODEL)
        self.assertEqual(len(exchange.requests), 1)
        self.assertEqual(len(inference.requests), 1)
        req = inference.requests[0]
        self.assertEqual(req.full_url, "https://api.anthropic.com/v1/messages")
        headers = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(
            set(headers), {"content-type", "authorization", "anthropic-version", "user-agent"}
        )
        self.assertEqual(headers["authorization"], f"Bearer {FAKE_BEARER}")
        self.assertEqual(headers["anthropic-version"], "2026-10-21")
        self.assertNotIn("x-api-key", headers)
        payload = json.loads(req.data)
        self.assertNotIn("tools", payload)
        self.assertNotIn("tool_choice", payload)
        # identity token is never sent to the inference endpoint
        self.assertNotIn(FAKE_IDENTITY, json.dumps(headers) + req.data.decode())

    def test_inference_parsing_rejections_still_apply_in_wif_mode(self) -> None:
        cases = {
            "PROVIDER_OUTPUT_TRUNCATED": _message(stop_reason="max_tokens"),
            "MODEL_MISMATCH": _message(model="claude-other-model-1"),
            "PROVIDER_ERROR": b'{"type":"message"',  # truncated JSON
        }
        for code, body in cases.items():
            resp = _wif_provider(_Opener(), _InferenceOpener((200, body))).review(_review_request())
            self.assertFalse(resp.ok)
            self.assertEqual(resp.reason_code, code)

    def test_inference_transport_error_masks_bearer_and_identity_token(self) -> None:
        leaky = OSError(f"x {FAKE_BEARER} y Bearer {FAKE_BEARER} z")
        resp = _wif_provider(_Opener(), _InferenceOpener(leaky)).review(_review_request())
        self.assertFalse(resp.ok)
        self.assertNotIn(FAKE_BEARER, resp.reason_detail)
        self.assertNotIn(FAKE_IDENTITY, resp.reason_detail)

    def test_wif_failures_fail_closed_with_no_key_fallback(self) -> None:
        failures: list[Any] = [
            (401, b""), (403, b""), (302, b""), (500, b""), (200, b"{"), (200, _ok_body(expires_in=0)),
            OSError("net"), TimeoutError("t"),
        ]
        for failure in failures:
            inference = _InferenceOpener()
            source = WifCredentialSource(_exchanger(_Opener(failure)))
            # An ambient API key may exist in the process; it must be impossible to hand to the provider.
            with mock.patch.dict("os.environ", {"ANTHROPIC_API_KEY": FAKE_API_KEY}):
                provider = AnthropicProvider(api_key="", credential_source=source, opener=inference)
                resp = provider.review(_review_request())
            self.assertFalse(resp.ok)
            self.assertIn(resp.reason_code, {"PROVIDER_ERROR", "PROVIDER_NOT_CONFIGURED"})
            self.assertIn("no credential fallback", resp.reason_detail)
            self.assertEqual(inference.requests, [], "inference must not run after exchange failure")
            self.assertNotIn(FAKE_API_KEY, resp.reason_detail)

    def test_missing_identity_token_fails_closed_without_key(self) -> None:
        inference = _InferenceOpener()
        exchange = _Opener()
        source = WifCredentialSource(_exchanger(exchange, identity=""))
        resp = AnthropicProvider(api_key="", credential_source=source, opener=inference).review(
            _review_request()
        )
        self.assertEqual(resp.reason_code, "PROVIDER_NOT_CONFIGURED")
        self.assertEqual((exchange.requests, inference.requests), ([], []))

    def test_misbehaving_source_fails_closed(self) -> None:
        class Weird:
            kind = "wif"

            def __init__(self, value: Any) -> None:
                self.value = value

            def resolve_bearer(self, timeout_seconds: float) -> Any:
                if isinstance(self.value, BaseException):
                    raise self.value
                return self.value

        for value in ("", None, 5, "has space", "x" * 9000, RuntimeError(f"leak {FAKE_BEARER}")):
            inference = _InferenceOpener()
            resp = AnthropicProvider(
                api_key="", credential_source=Weird(value), opener=inference  # type: ignore[arg-type]
            ).review(_review_request())
            self.assertFalse(resp.ok)
            self.assertEqual(inference.requests, [])
            self.assertNotIn(FAKE_BEARER, resp.reason_detail)
        err = CredentialResolutionError("PROVIDER_ERROR", "fixed")
        resp = AnthropicProvider(api_key="", credential_source=Weird(err), opener=_InferenceOpener()).review(  # type: ignore[arg-type]
            _review_request()
        )
        self.assertEqual((resp.reason_code, resp.reason_detail), ("PROVIDER_ERROR", "fixed"))

    def test_explicit_model_still_required_before_any_exchange(self) -> None:
        exchange = _Opener()
        bad = ReviewRequest("s", "u", HEAD_SHA, model="claude-latest")
        resp = _wif_provider(exchange, _InferenceOpener()).review(bad)
        self.assertEqual(resp.reason_code, "MODEL_REQUIRED")
        self.assertEqual(exchange.requests, [])

    def test_bearer_cached_until_near_expiry_then_refreshed(self) -> None:
        now = [1000.0]
        exchange = _Opener()
        provider = _wif_provider(exchange, _InferenceOpener(), clock=lambda: now[0])
        provider._opener = lambda r, t: (200, _message())
        self.assertTrue(provider.review(_review_request()).ok)
        now[0] += 500  # 600s ttl - 60s skew => still cached
        self.assertTrue(provider.review(_review_request()).ok)
        self.assertEqual(len(exchange.requests), 1)
        now[0] += 100  # beyond ttl - skew
        self.assertTrue(provider.review(_review_request()).ok)
        self.assertEqual(len(exchange.requests), 2)

    def test_failed_refresh_does_not_reuse_expired_bearer(self) -> None:
        now = [0.0]
        exchange = _Opener()
        source = WifCredentialSource(_exchanger(exchange), clock=lambda: now[0])
        self.assertEqual(source.resolve_bearer(5), FAKE_BEARER)
        now[0] += 10_000
        exchange.result = (401, b"")
        with self.assertRaises(CredentialResolutionError):
            source.resolve_bearer(5)
        self.assertEqual(source.last_proof.reason_code, "WIF_EXCHANGE_DENIED")  # type: ignore[union-attr]

    def test_source_and_exchanger_repr_hide_everything(self) -> None:
        source = WifCredentialSource(_exchanger(_Opener()))
        source.resolve_bearer(5)
        blob = repr(source) + repr(source._exchanger) + str(source)
        for secret in (FAKE_BEARER, FAKE_IDENTITY, FAKE_RULE, FAKE_ORG, FAKE_SA):
            self.assertNotIn(secret, blob)
        with self.assertRaises(ValueError):
            WifCredentialSource(object())  # type: ignore[arg-type]

    def test_exchange_only_acceptance_performs_no_inference(self) -> None:
        exchange, inference = _Opener(), _InferenceOpener()
        proof = _exchanger(exchange).exchange().proof
        self.assertTrue(proof.ok)
        self.assertEqual(inference.requests, [])
        self.assertFalse(proof.inference_performed)


class NoAmbientAccessTests(unittest.TestCase):
    def test_no_network_subprocess_or_env_access_during_flow(self) -> None:
        boom = AssertionError("forbidden ambient access")
        with mock.patch.object(urllib.request, "urlopen", side_effect=boom), mock.patch.object(
            urllib.request, "build_opener", side_effect=boom
        ), mock.patch.object(socket, "socket", side_effect=boom), mock.patch.object(
            socket, "create_connection", side_effect=boom
        ), mock.patch.object(subprocess, "Popen", side_effect=boom), mock.patch.object(
            subprocess, "run", side_effect=boom
        ), mock.patch.dict("os.environ", {"ANTHROPIC_API_KEY": FAKE_API_KEY, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x"}):
            resp = _wif_provider(_Opener(), _InferenceOpener()).review(_review_request())
        self.assertTrue(resp.ok, resp.reason_detail)

    def test_module_has_no_logging_printing_env_or_debug_surface(self) -> None:
        text = (SRC / "anthropic_wif.py").read_text(encoding="utf-8")
        tree = ast.parse(text)
        imported = {
            a.name.split(".")[0]
            for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        } | {
            (n.module or "").split(".")[0]
            for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 0
        }
        self.assertTrue(imported.isdisjoint({"os", "logging", "subprocess", "socket", "http", "ssl", "sys"}), imported)
        calls = {
            n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        self.assertTrue(calls.isdisjoint({"print", "open", "eval", "exec", "input"}), calls)
        for token in ("debuglevel", "set_debuglevel", "environ", "getenv", "urlopen", "x-api-key", "ANTHROPIC_API_KEY"):
            self.assertNotIn(token, text)
        self.assertNotRegex(text, re.compile(r"\blogger\b|\blogging\b"))

    def test_provider_wif_branch_never_references_api_key_fallback(self) -> None:
        text = (SRC / "provider.py").read_text(encoding="utf-8")
        start = text.index("if self._credential_source is not None:")
        end = text.index("else:\n            if not self._api_key:", start)
        branch = text[start:end]
        self.assertNotIn("_api_key", branch)
        self.assertNotIn("x-api-key", branch)


if __name__ == "__main__":
    unittest.main()
