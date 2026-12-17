"""Pure-synthetic offline unit tests for Anthropic Messages endpoint transport guards."""

from __future__ import annotations

import contextlib
import email.message
import http.client
import io
import json
import os
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from claude_review_gate.cli import main as cli_main
from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import GateConfig
from claude_review_gate.provider import (
    AnthropicProvider,
    ReviewRequest,
    _NoRedirectHandler,
    _ResponseTooLargeError,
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
    MAX_ERROR_DETAIL_CHARS,
    decode_comment_payload,
    render_pr_comment_markdown,
    sanitize_error_detail,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
VALID_MODEL = "claude-sonnet-4-5-20250929"
HEAD_SHA = "a" * 40
BASE_SHA = "b" * 40
SYNTHETIC_API_KEY = "sk-ant-" + ("0" * 16)
SYNTHETIC_CUSTOM_KEY = "custom+key/with=special+0001"
SYNTHETIC_GH_TOKEN = "ghp_" + ("A" * 20)
SYNTHETIC_HEADER_VAL = "testval" * 2
STATIC_ENDPOINT_ERROR = (
    "Unsupported Anthropic endpoint URL; expected https://api.anthropic.com/v1/messages"
)


def _load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _make_request(
    *,
    head_sha: str = HEAD_SHA,
    model: str = VALID_MODEL,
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


def _valid_anthropic_payload_bytes(
    *,
    head_sha: str = HEAD_SHA,
    model: str = VALID_MODEL,
    summary: str = "Synthetic offline pass.",
) -> bytes:
    verdict_json = json.dumps(
        {
            "schema_version": "1.0",
            "defensive_review_only": True,
            "reviewed_head_sha": head_sha,
            "verdict": "PASS",
            "summary": summary,
            "findings": [],
        }
    )
    envelope = {
        "type": "message",
        "role": "assistant",
        "model": model,
        "stop_reason": "end_turn",
        "content": [{"type": "text", "text": verdict_json}],
    }
    return json.dumps(envelope).encode("utf-8")


class _SpyStream:
    """In-memory spy stream tracking read calls, sizes, and close state."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self.read_calls: list[int | None] = []
        self.closed = False

    def read(self, amt: int | None = None) -> bytes:
        self.read_calls.append(amt)
        if amt is None or amt < 0:
            chunk = self._data[self._pos :]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos : self._pos + amt]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class _SpyHTTPResponse:
    """Synthetic urllib-compatible HTTP response object for offline handler tests."""

    def __init__(
        self,
        *,
        url: str,
        status: int,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        msg: str = "OK",
    ) -> None:
        self.url = url
        self.status = status
        self.code = status
        self.msg = msg
        self._stream = _SpyStream(body)
        hdrs = email.message.Message()
        for key, value in (headers or {}).items():
            hdrs[key] = value
        self.headers = hdrs

    @property
    def read_calls(self) -> list[int | None]:
        return self._stream.read_calls

    @property
    def closed(self) -> bool:
        return self._stream.closed

    def info(self) -> email.message.Message:
        return self.headers

    def geturl(self) -> str:
        return self.url

    def getcode(self) -> int:
        return self.code

    def read(self, amt: int | None = None) -> bytes:
        return self._stream.read(amt)

    def close(self) -> None:
        self._stream.close()

    def __enter__(self) -> _SpyHTTPResponse:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class _FakeHTTPSHandler(urllib.request.HTTPSHandler):
    """Offline HTTPSHandler returning a preconfigured synthetic _SpyHTTPResponse."""

    def __init__(self, response: _SpyHTTPResponse) -> None:
        super().__init__()
        self._response = response
        self.requests: list[urllib.request.Request] = []

    def https_open(self, req: urllib.request.Request) -> _SpyHTTPResponse:
        self.requests.append(req)
        return self._response


class _FakeGitHubOpener:
    """Offline mock GitHub API opener for integration tests."""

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
        url = req.full_url
        if "/pulls/" in url:
            self.pr_calls += 1
            payload = self.pr_before if self.pr_calls == 1 else self.pr_after
            return 200, json.dumps(payload).encode("utf-8")
        if "/compare/" in url:
            return 200, json.dumps(self.compare_payload).encode("utf-8")
        raise AssertionError(f"Unexpected URL requested: {url}")


class TestEndpointValidationAndCanonicalSuccess(unittest.TestCase):
    def test_documented_endpoint_and_443_canonicalization_success(self) -> None:
        for raw_endpoint in (
            "https://api.anthropic.com/v1/messages",
            "https://api.anthropic.com:443/v1/messages",
            "https://API.ANTHROPIC.COM:443/v1/messages",
        ):
            with self.subTest(endpoint=raw_endpoint):
                captured_requests: list[urllib.request.Request] = []

                def fake_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
                    captured_requests.append(req)
                    return 200, _valid_anthropic_payload_bytes()

                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    endpoint=raw_endpoint,
                    opener=fake_opener,
                )
                resp = provider.review(_make_request())
                self.assertTrue(resp.ok)
                self.assertEqual(resp.reason_code, "OK")
                self.assertEqual(len(captured_requests), 1)

                req = captured_requests[0]
                self.assertEqual(req.get_method(), "POST")
                self.assertEqual(req.full_url, "https://api.anthropic.com/v1/messages")

                headers_lower = {k.lower(): v for k, v in req.header_items()}
                self.assertEqual(
                    headers_lower,
                    {
                        "content-type": "application/json",
                        "x-api-key": SYNTHETIC_API_KEY,
                        "anthropic-version": "2023-06-01",
                        "user-agent": "claude-review-gate/1.0.0",
                    },
                )

                assert req.data is not None
                payload = json.loads(req.data.decode("utf-8"))
                self.assertEqual(
                    set(payload.keys()),
                    {"model", "max_tokens", "temperature", "system", "messages"},
                )
                self.assertNotIn("tools", payload)
                self.assertNotIn("tool_choice", payload)
                self.assertEqual(payload["model"], VALID_MODEL)
                self.assertEqual(payload["temperature"], 0.0)
                self.assertEqual(payload["max_tokens"], 1024)
                self.assertEqual(payload["system"], "system prompt")
                self.assertEqual(
                    payload["messages"],
                    [{"role": "user", "content": "user prompt"}],
                )

    def test_strict_endpoint_validation_refusals_emit_static_error_and_zero_calls(self) -> None:
        secret_marker = "secret_userinfo_token_9999"
        invalid_endpoints: list[tuple[str, Any]] = [
            ("non_https_http", "http://api.anthropic.com/v1/messages"),
            ("non_https_file", "file:///v1/messages"),
            ("wrong_host", "https://example.com/v1/messages"),
            ("suffix_lookalike", "https://api.anthropic.com.evil.example/v1/messages"),
            ("prefix_lookalike", "https://not-api.anthropic.com/v1/messages"),
            ("trailing_dot_host", "https://api.anthropic.com./v1/messages"),
            ("empty_userinfo", "https://@api.anthropic.com/v1/messages"),
            ("userinfo_secret", f"https://{secret_marker}:pw@api.anthropic.com/v1/messages"),
            ("userinfo_host_swap", f"https://api.anthropic.com@{secret_marker}.example/v1/messages"),
            ("non_443_port", "https://api.anthropic.com:8443/v1/messages"),
            ("leading_zero_port", "https://api.anthropic.com:0443/v1/messages"),
            ("empty_port", "https://api.anthropic.com:/v1/messages"),
            ("non_numeric_port", f"https://api.anthropic.com:{secret_marker}/v1/messages"),
            ("out_of_range_port", "https://api.anthropic.com:65536/v1/messages"),
            ("alternate_path", "https://api.anthropic.com/v1/complete"),
            ("wrong_case_path", "https://api.anthropic.com/v1/Messages"),
            ("trailing_slash", "https://api.anthropic.com/v1/messages/"),
            ("path_traversal", "https://api.anthropic.com/v1/../v1/messages"),
            ("query_string", f"https://api.anthropic.com/v1/messages?k={secret_marker}"),
            ("bare_query", "https://api.anthropic.com/v1/messages?"),
            ("fragment", f"https://api.anthropic.com/v1/messages#{secret_marker}"),
            ("bare_fragment", "https://api.anthropic.com/v1/messages#"),
            ("leading_space", " https://api.anthropic.com/v1/messages"),
            ("trailing_space", "https://api.anthropic.com/v1/messages "),
            ("embedded_newline", "https://api.anthropic.com/v1/messages\r\nX-Test: 1"),
            ("embedded_nul", "https://api.anthropic.com/v1/messages\x00"),
            ("embedded_tab", "https://api.anthropic.com/v1/messages\t"),
            ("non_ascii_homoglyph", "https://\u0430pi.anthropic.com/v1/messages"),
            ("empty_str", ""),
            ("non_str_none", None),
            ("non_str_int", 443),
            ("non_str_bytes", b"https://api.anthropic.com/v1/messages"),
        ]
        opener = mock.Mock(side_effect=AssertionError("opener must not be called"))

        for label, bad_endpoint in invalid_endpoints:
            with self.subTest(case=label):
                with self.assertRaises(ValueError) as ctx:
                    AnthropicProvider(
                        api_key=SYNTHETIC_API_KEY,
                        endpoint=bad_endpoint,
                        opener=opener,
                    )
                err_msg = str(ctx.exception)
                self.assertEqual(err_msg, STATIC_ENDPOINT_ERROR)
                self.assertNotIn(secret_marker, err_msg)
                self.assertEqual(opener.call_count, 0)


class TestRedirectRejection(unittest.TestCase):
    def test_no_redirect_handler_direct_methods_close_fp_and_never_read(self) -> None:
        handler = _NoRedirectHandler()
        req = urllib.request.Request(AnthropicProvider.ENDPOINT, method="POST")

        # redirect_request directly
        fp_direct = _SpyStream(b"redirect body must never be read")
        hdrs_direct = {"Location": "https://redirect.example/hop?secret=loc_secret_1"}
        with self.assertRaises(urllib.error.HTTPError) as ctx_direct:
            handler.redirect_request(
                req,
                fp_direct,
                302,
                "Found",
                hdrs_direct,
                "https://redirect.example/hop",
            )
        try:
            self.assertEqual(ctx_direct.exception.code, 302)
            self.assertEqual(ctx_direct.exception.msg, "HTTP redirects are not allowed")
            self.assertIsNot(ctx_direct.exception.fp, fp_direct)
            self.assertTrue(fp_direct.closed)
            self.assertEqual(fp_direct.read_calls, [])
        finally:
            ctx_direct.exception.close()

        # All 301/302/303/307/308 handler methods across normal, non-HTTP, and missing Location.
        location_cases: list[tuple[str, dict[str, str]]] = [
            ("https_location", {"Location": "https://redirect.example/target?tok=loc_secret_2"}),
            ("file_location", {"Location": "file:///etc/hosts"}),
            ("ftp_location", {"Location": "ftp://redirect.example/file"}),
            ("missing_location", {}),
        ]
        for code, method_name in (
            (301, "http_error_301"),
            (302, "http_error_302"),
            (303, "http_error_303"),
            (307, "http_error_307"),
            (308, "http_error_308"),
        ):
            for loc_label, hdrs in location_cases:
                with self.subTest(code=code, location=loc_label):
                    fp = _SpyStream(b"untrusted redirect body")
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        getattr(handler, method_name)(req, fp, code, "Redirect", hdrs)
                    try:
                        self.assertEqual(ctx.exception.code, code)
                        self.assertEqual(ctx.exception.msg, "HTTP redirects are not allowed")
                        self.assertIsNot(ctx.exception.fp, fp)
                        self.assertTrue(fp.closed)
                        self.assertEqual(fp.read_calls, [])
                        self.assertNotIn("redirect.example", str(ctx.exception))
                        self.assertNotIn("loc_secret_2", str(ctx.exception))
                    finally:
                        ctx.exception.close()

    def test_open_bounded_with_opener_director_rejects_redirects_single_request(self) -> None:
        secret_location = "https://redirect.example/leak?token=loc_secret_3"
        for code in (301, 302, 303, 307, 308):
            with self.subTest(status=code):
                spy_resp = _SpyHTTPResponse(
                    url=AnthropicProvider.ENDPOINT,
                    status=code,
                    body=b"redirect payload with secret_body_marker",
                    headers={"Location": secret_location},
                    msg="Redirect",
                )
                fake_https = _FakeHTTPSHandler(spy_resp)
                director = urllib.request.build_opener(fake_https, _NoRedirectHandler)

                provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY)
                provider._opener = lambda req, timeout, d=director, p=provider: p._open_bounded(
                    d, req, timeout
                )

                result = provider.review(_make_request())
                self.assertFalse(result.ok)
                self.assertEqual(result.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    result.reason_detail,
                    f"Anthropic API redirect rejected (HTTP {code})",
                )
                self.assertEqual(len(fake_https.requests), 1)
                self.assertTrue(spy_resp.closed)
                self.assertEqual(spy_resp.read_calls, [])
                self.assertNotIn("redirect.example", result.reason_detail)
                self.assertNotIn("loc_secret_3", result.reason_detail)
                self.assertNotIn("secret_body_marker", result.reason_detail)

    def test_default_opener_installs_no_redirect_handler_and_delegates(self) -> None:
        spy_resp = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=302,
            body=b"never read",
            headers={"Location": "https://redirect.example/default-opener"},
            msg="Found",
        )
        fake_https = _FakeHTTPSHandler(spy_resp)
        built_args: list[tuple[Any, ...]] = []

        real_build_opener = urllib.request.build_opener

        def fake_build_opener(*handlers: Any) -> urllib.request.OpenerDirector:
            built_args.append(handlers)
            return real_build_opener(fake_https, *handlers)

        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY)
        with mock.patch("urllib.request.build_opener", side_effect=fake_build_opener):
            result = provider.review(_make_request())

        self.assertEqual(built_args, [(_NoRedirectHandler,)])
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "PROVIDER_ERROR")
        self.assertEqual(result.reason_detail, "Anthropic API redirect rejected (HTTP 302)")
        self.assertEqual(len(fake_https.requests), 1)
        self.assertTrue(spy_resp.closed)
        self.assertEqual(spy_resp.read_calls, [])

    def test_build_opener_with_no_redirect_preserves_proxy_and_https_handlers(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"HTTPS_PROXY": "http://proxy.example:8080"},
            clear=False,
        ):
            director = urllib.request.build_opener(_NoRedirectHandler)

        proxy_handlers = [
            h for h in director.handlers if isinstance(h, urllib.request.ProxyHandler)
        ]
        https_handlers = [
            h for h in director.handlers if isinstance(h, urllib.request.HTTPSHandler)
        ]
        redirect_handlers = [
            h for h in director.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxies.get("https"), "http://proxy.example:8080")
        self.assertEqual(len(https_handlers), 1)
        self.assertEqual(len(redirect_handlers), 1)
        self.assertIs(type(redirect_handlers[0]), _NoRedirectHandler)
        for code in (301, 302, 303, 307, 308):
            code_handlers = director.handle_error.get("http", {}).get(code, [])
            self.assertEqual([type(h) for h in code_handlers], [_NoRedirectHandler])

    def test_custom_opener_redirect_return_and_httperror_rejected(self) -> None:
        for code in (302, 307):
            with self.subTest(mode="return", status=code):
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, c=code: (c, b"body"),
                )
                result = provider.review(_make_request())
                self.assertFalse(result.ok)
                self.assertEqual(result.reason_code, "PROVIDER_ERROR")
                self.assertEqual(
                    result.reason_detail,
                    f"Anthropic API redirect rejected (HTTP {code})",
                )

        # Custom opener raising HTTPError(307) with open stream
        spy_fp = _SpyStream(b"redirect error body")

        def raise_redirect(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
            raise urllib.error.HTTPError(
                req.full_url,
                307,
                "Temporary Redirect",
                {"Location": "https://redirect.example/never-follow"},
                spy_fp,
            )

        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=raise_redirect)
        result = provider.review(_make_request())
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "PROVIDER_ERROR")
        self.assertEqual(result.reason_detail, "Anthropic API redirect rejected (HTTP 307)")
        self.assertTrue(spy_fp.closed)
        self.assertEqual(spy_fp.read_calls, [])
        self.assertNotIn("redirect.example", result.reason_detail)


class TestBoundedResponseHandling(unittest.TestCase):
    def test_open_bounded_content_length_exceeding_max_reads_zero_bytes(self) -> None:
        spy_resp = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=b"{" + b"a" * 500 + b"}",
            headers={"Content-Length": "502"},
        )
        fake_https = _FakeHTTPSHandler(spy_resp)
        director = urllib.request.build_opener(fake_https, _NoRedirectHandler)
        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, max_response_bytes=256)
        provider._opener = lambda req, timeout: provider._open_bounded(director, req, timeout)

        with mock.patch(
            "claude_review_gate.provider.json.loads",
            side_effect=AssertionError("json.loads must not run on oversized responses"),
        ):
            result = provider.review(_make_request())

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "PROVIDER_ERROR")
        self.assertEqual(
            result.reason_detail,
            "Anthropic API response exceeded maximum size (256 bytes)",
        )
        self.assertEqual(spy_resp.read_calls, [])
        self.assertTrue(spy_resp.closed)

        # Direct _open_bounded raises _ResponseTooLargeError before reading body.
        spy_direct = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=b"y" * 500,
            headers={"Content-Length": "500"},
        )
        director_direct = urllib.request.build_opener(
            _FakeHTTPSHandler(spy_direct), _NoRedirectHandler
        )
        req = urllib.request.Request(AnthropicProvider.ENDPOINT, method="POST")
        with self.assertRaises(_ResponseTooLargeError):
            provider._open_bounded(director_direct, req, 10.0)
        self.assertEqual(spy_direct.read_calls, [])
        self.assertTrue(spy_direct.closed)

    def test_open_bounded_huge_digit_content_length_avoids_int_conversion_valueerror(self) -> None:
        # > 4300 digits ("9" * 5000) must fail closed as oversized without ValueError from int().
        spy_huge = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=b"never read",
            headers={"Content-Length": "9" * 5000},
        )
        director_huge = urllib.request.build_opener(
            _FakeHTTPSHandler(spy_huge), _NoRedirectHandler
        )
        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, max_response_bytes=4096)
        provider._opener = lambda req, timeout: provider._open_bounded(
            director_huge, req, timeout
        )
        result_huge = provider.review(_make_request())
        self.assertFalse(result_huge.ok)
        self.assertEqual(result_huge.reason_code, "PROVIDER_ERROR")
        self.assertEqual(
            result_huge.reason_detail,
            "Anthropic API response exceeded maximum size (4096 bytes)",
        )
        self.assertEqual(spy_huge.read_calls, [])
        self.assertTrue(spy_huge.closed)

        # Direct _open_bounded raises _ResponseTooLargeError (not ValueError).
        spy_huge_direct = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=b"never read",
            headers={"Content-Length": "9" * 5000},
        )
        director_huge_direct = urllib.request.build_opener(
            _FakeHTTPSHandler(spy_huge_direct), _NoRedirectHandler
        )
        req = urllib.request.Request(AnthropicProvider.ENDPOINT, method="POST")
        with self.assertRaises(_ResponseTooLargeError):
            provider._open_bounded(director_huge_direct, req, 10.0)
        self.assertEqual(spy_huge_direct.read_calls, [])
        self.assertTrue(spy_huge_direct.closed)

        # > 4300 leading zeros ("0" * 5000) must not raise ValueError and falls through to bounded read.
        valid_body = _valid_anthropic_payload_bytes()
        spy_zeros = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=valid_body,
            headers={"Content-Length": "0" * 5000},
        )
        director_zeros = urllib.request.build_opener(
            _FakeHTTPSHandler(spy_zeros), _NoRedirectHandler
        )
        provider_zeros = AnthropicProvider(api_key=SYNTHETIC_API_KEY, max_response_bytes=4096)
        provider_zeros._opener = lambda req, timeout: provider_zeros._open_bounded(
            director_zeros, req, timeout
        )
        result_zeros = provider_zeros.review(_make_request())
        self.assertTrue(result_zeros.ok)
        self.assertEqual(spy_zeros.read_calls, [4097])
        self.assertTrue(spy_zeros.closed)

    def test_open_bounded_streaming_body_exceeding_max_caps_read_and_closes(self) -> None:
        spy_resp = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=b"x" * 2048,
            headers={},  # No Content-Length (e.g. chunked transfer)
        )
        fake_https = _FakeHTTPSHandler(spy_resp)
        director = urllib.request.build_opener(fake_https, _NoRedirectHandler)
        provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, max_response_bytes=256)
        provider._opener = lambda req, timeout: provider._open_bounded(director, req, timeout)

        with mock.patch(
            "claude_review_gate.provider.json.loads",
            side_effect=AssertionError("json.loads must not run on oversized responses"),
        ):
            result = provider.review(_make_request())

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "PROVIDER_ERROR")
        self.assertEqual(
            result.reason_detail,
            "Anthropic API response exceeded maximum size (256 bytes)",
        )
        self.assertEqual(spy_resp.read_calls, [257])
        self.assertTrue(spy_resp.closed)

    def test_exact_boundary_max_succeeds_and_max_plus_one_fails(self) -> None:
        valid_body = _valid_anthropic_payload_bytes()
        exact_len = len(valid_body)

        # Exact boundary == max via _open_bounded succeeds
        spy_ok = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=valid_body,
            headers={"Content-Length": str(exact_len)},
        )
        director_ok = urllib.request.build_opener(_FakeHTTPSHandler(spy_ok), _NoRedirectHandler)
        provider_ok = AnthropicProvider(api_key=SYNTHETIC_API_KEY, max_response_bytes=exact_len)
        provider_ok._opener = lambda req, timeout: provider_ok._open_bounded(
            director_ok, req, timeout
        )
        res_ok = provider_ok.review(_make_request())
        self.assertTrue(res_ok.ok)
        self.assertEqual(spy_ok.read_calls, [exact_len + 1])
        self.assertTrue(spy_ok.closed)

        # max + 1 via _open_bounded fails closed
        spy_over = _SpyHTTPResponse(
            url=AnthropicProvider.ENDPOINT,
            status=200,
            body=valid_body,
            headers={},
        )
        director_over = urllib.request.build_opener(
            _FakeHTTPSHandler(spy_over), _NoRedirectHandler
        )
        provider_over = AnthropicProvider(
            api_key=SYNTHETIC_API_KEY,
            max_response_bytes=exact_len - 1,
        )
        provider_over._opener = lambda req, timeout: provider_over._open_bounded(
            director_over, req, timeout
        )
        res_over = provider_over.review(_make_request())
        self.assertFalse(res_over.ok)
        self.assertEqual(res_over.reason_code, "PROVIDER_ERROR")
        self.assertEqual(
            res_over.reason_detail,
            f"Anthropic API response exceeded maximum size ({exact_len - 1} bytes)",
        )
        self.assertEqual(spy_over.read_calls, [exact_len])
        self.assertTrue(spy_over.closed)

        # Custom opener: exact == max succeeds; max + 1 fails before json.loads
        custom_ok = AnthropicProvider(
            api_key=SYNTHETIC_API_KEY,
            max_response_bytes=exact_len,
            opener=lambda req, timeout: (200, valid_body),
        ).review(_make_request())
        self.assertTrue(custom_ok.ok)

        with mock.patch(
            "claude_review_gate.provider.json.loads",
            side_effect=AssertionError("json.loads must not run on oversized custom opener body"),
        ):
            custom_over = AnthropicProvider(
                api_key=SYNTHETIC_API_KEY,
                max_response_bytes=exact_len - 1,
                opener=lambda req, timeout: (200, valid_body),
            ).review(_make_request())
        self.assertFalse(custom_over.ok)
        self.assertEqual(custom_over.reason_code, "PROVIDER_ERROR")
        self.assertEqual(
            custom_over.reason_detail,
            f"Anthropic API response exceeded maximum size ({exact_len - 1} bytes)",
        )

    def test_invalid_max_response_bytes_rejected(self) -> None:
        for bad_max in (
            0,
            -1,
            True,
            False,
            1.5,
            "1024",
            None,
            AnthropicProvider.MAX_RESPONSE_BYTES + 1,
        ):
            with self.subTest(max_response_bytes=bad_max):
                with self.assertRaises(ValueError):
                    AnthropicProvider(
                        api_key=SYNTHETIC_API_KEY,
                        max_response_bytes=bad_max,  # type: ignore[arg-type]
                    )

    def test_http_4xx_5xx_errors_close_stream_and_never_read_body(self) -> None:
        for code, msg in ((400, "Bad Request"), (401, "Unauthorized"), (429, "Too Many Requests"), (500, "Internal Server Error"), (503, "Service Unavailable")):
            with self.subTest(layer="open_bounded", status=code):
                spy_resp = _SpyHTTPResponse(
                    url=AnthropicProvider.ENDPOINT,
                    status=code,
                    body=b"sensitive_error_body_marker",
                    msg=msg,
                )
                director = urllib.request.build_opener(
                    _FakeHTTPSHandler(spy_resp), _NoRedirectHandler
                )
                provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY)
                provider._opener = lambda req, timeout, d=director, p=provider: p._open_bounded(
                    d, req, timeout
                )
                res = provider.review(_make_request())
                self.assertFalse(res.ok)
                self.assertEqual(res.reason_code, "PROVIDER_ERROR")
                self.assertEqual(res.reason_detail, f"Anthropic API returned HTTP {code}")
                self.assertTrue(spy_resp.closed)
                self.assertEqual(spy_resp.read_calls, [])
                self.assertNotIn("sensitive_error_body_marker", res.reason_detail)

            with self.subTest(layer="custom_opener", status=code):
                spy_fp = _SpyStream(b"sensitive_error_body_marker")

                def raise_http_err(
                    req: urllib.request.Request,
                    timeout: float,
                    c: int = code,
                    m: str = msg,
                    fp: _SpyStream = spy_fp,
                ) -> tuple[int, bytes]:
                    raise urllib.error.HTTPError(req.full_url, c, m, {}, fp)

                res_custom = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=raise_http_err,
                ).review(_make_request())
                self.assertFalse(res_custom.ok)
                self.assertEqual(res_custom.reason_code, "PROVIDER_ERROR")
                self.assertEqual(res_custom.reason_detail, f"Anthropic API returned HTTP {code}")
                self.assertTrue(spy_fp.closed)
                self.assertEqual(spy_fp.read_calls, [])

    def test_invalid_opener_return_types_and_deep_json_recursion_fail_closed(self) -> None:
        for label, ret in (
            ("bool_status", (True, b"{}")),
            ("str_status", ("200", b"{}")),
            ("non_bytes_body", (200, "{}")),
            ("none_body", (200, None)),
        ):
            with self.subTest(case=label):
                provider = AnthropicProvider(
                    api_key=SYNTHETIC_API_KEY,
                    opener=lambda req, timeout, r=ret: r,  # type: ignore[misc,return-value]
                )
                res = provider.review(_make_request())
                self.assertFalse(res.ok)
                self.assertEqual(res.reason_code, "PROVIDER_ERROR")

        provider_rec = AnthropicProvider(
            api_key=SYNTHETIC_API_KEY,
            opener=lambda req, timeout: (200, b"{}"),
        )
        with mock.patch(
            "claude_review_gate.provider.json.loads",
            side_effect=RecursionError("maximum recursion depth exceeded"),
        ):
            res_rec = provider_rec.review(_make_request())
        self.assertFalse(res_rec.ok)
        self.assertEqual(res_rec.reason_code, "PROVIDER_ERROR")
        self.assertEqual(res_rec.reason_detail, "Anthropic API response was not valid UTF-8 JSON")


class TestSanitizedBoundedErrorsAndCLI(unittest.TestCase):
    def test_sanitize_error_detail_redacts_secrets_controls_and_bounds_length(self) -> None:
        custom_secret = SYNTHETIC_CUSTOM_KEY
        quoted_secret = urllib.parse.quote(custom_secret, safe="")
        interleaved = "custom\x00+key/\u202ewith\x9b=special+0001"
        synth_sk = "sk-ant-api03-" + ("9" * 16)
        synth_bearer = "Bearer " + ("B" * 20)
        hdr_unquoted = SYNTHETIC_HEADER_VAL + "01"
        hdr_dquoted = SYNTHETIC_HEADER_VAL + "02"
        hdr_squoted = SYNTHETIC_HEADER_VAL + "03"
        raw = (
            f"Line1\r\nLine2\u2028Line3\x85 "
            f"{synth_sk} "
            f"{custom_secret} {quoted_secret} {interleaved} "
            f"{synth_bearer} "
            f"https://proxyuser:proxypass@proxy.example:8080/connect "
            + "x-api-key: " + hdr_unquoted + " "
            + ("verbose_payload " * 100)
        )
        cleaned = sanitize_error_detail(raw, secrets=(custom_secret,))
        self.assertLessEqual(len(cleaned), MAX_ERROR_DETAIL_CHARS)
        self.assertTrue(cleaned.endswith("..."))
        self.assertIn("[REDACTED]", cleaned)
        for forbidden in (
            "\n",
            "\r",
            "\t",
            "\x00",
            "\x85",
            "\x9b",
            "\u202e",
            "\u2028",
            "\u2029",
            synth_sk,
            custom_secret,
            quoted_secret,
            "B" * 20,
            "proxyuser",
            "proxypass",
            hdr_unquoted,
        ):
            self.assertNotIn(forbidden, cleaned)

        # Quoted x-api-key header values (double- and single-quoted) are also redacted.
        quoted_hdr_cleaned = sanitize_error_detail(
            'hdr1 x-api-key: "' + hdr_dquoted + "\" hdr2 x-api-key='" + hdr_squoted + "'"
        )
        self.assertEqual(
            quoted_hdr_cleaned,
            "hdr1 x-api-key: [REDACTED] hdr2 x-api-key: [REDACTED]",
        )
        self.assertNotIn(hdr_dquoted, quoted_hdr_cleaned)
        self.assertNotIn(hdr_squoted, quoted_hdr_cleaned)

        # Redaction occurs before truncation so boundary secrets never leak prefixes.
        boundary_raw = ("a" * 230) + " " + SYNTHETIC_API_KEY
        boundary_cleaned = sanitize_error_detail(boundary_raw, secrets=(SYNTHETIC_API_KEY,))
        self.assertLessEqual(len(boundary_cleaned), MAX_ERROR_DETAIL_CHARS)
        self.assertNotIn("sk-ant-", boundary_cleaned)
        self.assertNotIn("0" * 16, boundary_cleaned)

        # Fallback sanitized and collapsed when main text reduces to empty.
        self.assertEqual(
            sanitize_error_detail("\r\n\x00\x9b\u202e   ", fallback="Fallback\nReason"),
            "Fallback Reason",
        )
        # Small max_chars clamped safely to >= 4.
        self.assertLessEqual(len(sanitize_error_detail("abcdef", max_chars=2)), 4)

    def test_provider_transport_exceptions_sanitized_bounded_and_honestly_classified(self) -> None:
        custom_key = SYNTHETIC_CUSTOM_KEY
        quoted_key = urllib.parse.quote(custom_key, safe="")
        synth_sk = "sk-ant-api03-" + ("8" * 16)
        synth_bearer_val = "C" * 20
        hdr_val = SYNTHETIC_HEADER_VAL + "42"
        noisy_tail = " detail=" + ("Z" * 1200)
        secret_blob = (
            f"err\r\nline2\x00\x85\x9b\u202e "
            f"{synth_sk} "
            f"raw={custom_key} enc={quoted_key} "
            f"Bearer {synth_bearer_val} "
            f"https://puser:ppass@proxy.example:8080 "
            + "x-api-key: " + hdr_val
            + f"{noisy_tail}"
        )

        cases: list[tuple[str, Exception, str]] = [
            ("url_error", urllib.error.URLError(secret_blob), "Anthropic API request failed: "),
            ("timeout_error", TimeoutError(secret_blob), "Anthropic API request timed out: "),
            (
                "url_error_wrapping_timeout",
                urllib.error.URLError(TimeoutError(secret_blob)),
                "Anthropic API request timed out: ",
            ),
            ("os_error", OSError(secret_blob), "Anthropic API request failed: "),
            (
                "incomplete_read",
                http.client.IncompleteRead(b"partial", expected=100),
                "Anthropic API request failed: ",
            ),
            (
                "bad_status_line",
                http.client.BadStatusLine(secret_blob),
                "Anthropic API request failed: ",
            ),
            ("empty_timeout", TimeoutError(), "Anthropic API request timed out: "),
        ]

        for label, exc_to_raise, expected_prefix in cases:
            with self.subTest(case=label):
                def raise_exc(
                    req: urllib.request.Request,
                    timeout: float,
                    e: Exception = exc_to_raise,
                ) -> tuple[int, bytes]:
                    raise e

                provider = AnthropicProvider(api_key=custom_key, opener=raise_exc)
                res = provider.review(_make_request())
                self.assertFalse(res.ok)
                self.assertEqual(res.reason_code, "PROVIDER_ERROR")
                self.assertTrue(res.reason_detail.startswith(expected_prefix))
                self.assertLessEqual(len(res.reason_detail), MAX_ERROR_DETAIL_CHARS)
                self.assertNotIn("\n", res.reason_detail)
                self.assertNotIn("\r", res.reason_detail)
                for forbidden in (
                    "\x00",
                    "\x85",
                    "\x9b",
                    "\u202e",
                    synth_sk,
                    custom_key,
                    quoted_key,
                    synth_bearer_val,
                    "puser",
                    "ppass",
                    hdr_val,
                ):
                    self.assertNotIn(forbidden, res.reason_detail)
                if label not in ("incomplete_read", "empty_timeout"):
                    self.assertIn("[REDACTED]", res.reason_detail)
                if label == "empty_timeout":
                    self.assertEqual(
                        res.reason_detail,
                        "Anthropic API request timed out: timed out",
                    )

    def test_malformed_api_key_fails_closed_with_zero_opener_calls(self) -> None:
        opener = mock.Mock(side_effect=AssertionError("opener must not be called"))
        for label, bad_key in (
            ("crlf_injection", "dummykey\r\nX-Injected: 1"),
            ("newline", "dummykey\nsecond"),
            ("embedded_space", "dummykey part2"),
            ("embedded_nul", "dummykey\x00part2"),
            ("embedded_c1", "dummykey\x85part2"),
            ("non_ascii", "dummykey\u00e9part2"),
        ):
            with self.subTest(case=label):
                provider = AnthropicProvider(api_key=bad_key, opener=opener)
                res = provider.review(_make_request())
                self.assertFalse(res.ok)
                self.assertEqual(res.reason_code, "PROVIDER_NOT_CONFIGURED")
                self.assertEqual(
                    res.reason_detail,
                    "ANTHROPIC_API_KEY contains invalid characters; failing closed",
                )
                self.assertEqual(opener.call_count, 0)

    def test_cli_main_fatal_exception_sanitizes_secrets_newlines_and_length(self) -> None:
        cli_hdr = SYNTHETIC_HEADER_VAL + "cli"
        fatal_msg = (
            f"Unhandled crash\r\nwith {SYNTHETIC_API_KEY} and {SYNTHETIC_GH_TOKEN} "
            f"and https://cliuser:clipass@proxy.example:8080/err "
            + "and x-api-key: " + cli_hdr + " "
            + ("overflow " * 200)
        )
        stderr_buf = io.StringIO()
        env = {
            "ANTHROPIC_API_KEY": SYNTHETIC_API_KEY,
            "GITHUB_TOKEN": SYNTHETIC_GH_TOKEN,
        }
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch(
                "claude_review_gate.cli._cmd_review",
                side_effect=RuntimeError(fatal_msg),
            ),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = cli_main(["review"])

        self.assertEqual(rc, 1)
        output = stderr_buf.getvalue()
        lines = output.splitlines()
        self.assertEqual(len(lines), 1)
        prefix = "[review] fatal error (failing closed): "
        self.assertTrue(lines[0].startswith(prefix))
        detail = lines[0][len(prefix) :]
        self.assertLessEqual(len(detail), MAX_ERROR_DETAIL_CHARS)
        self.assertIn("[REDACTED]", detail)
        for forbidden in (
            SYNTHETIC_API_KEY,
            SYNTHETIC_GH_TOKEN,
            "cliuser",
            "clipass",
            cli_hdr,
            "\r",
        ):
            self.assertNotIn(forbidden, lines[0])


class TestEndToEndTransportFailClosedIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.event_payload = _load_fixture("pr_same_repo_opted_in.json")
        self.compare_payload = _load_fixture("sample_compare_diff.json")
        self.pr_obj = self.event_payload["pull_request"]

    def test_transport_failures_fail_closed_across_review_gate_summary_and_comment(self) -> None:
        secret_loc = "https://redirect.example/sensitive-hop?tok=loc_leak_99"
        secret_proxy = "https://e2euser:e2epass@proxy.example:8080"

        def _make_redirect_provider() -> AnthropicProvider:
            spy_resp = _SpyHTTPResponse(
                url=AnthropicProvider.ENDPOINT,
                status=307,
                body=b"redirect body secret",
                headers={"Location": secret_loc},
                msg="Temporary Redirect",
            )
            director = urllib.request.build_opener(
                _FakeHTTPSHandler(spy_resp), _NoRedirectHandler
            )
            provider = AnthropicProvider(api_key=SYNTHETIC_CUSTOM_KEY)
            provider._opener = lambda req, timeout: provider._open_bounded(
                director, req, timeout
            )
            return provider

        def _make_oversized_provider() -> AnthropicProvider:
            spy_resp = _SpyHTTPResponse(
                url=AnthropicProvider.ENDPOINT,
                status=200,
                body=b"{" + b"A" * 512 + b"}",
                headers={"Content-Length": "514"},
            )
            director = urllib.request.build_opener(
                _FakeHTTPSHandler(spy_resp), _NoRedirectHandler
            )
            provider = AnthropicProvider(
                api_key=SYNTHETIC_CUSTOM_KEY,
                max_response_bytes=128,
            )
            provider._opener = lambda req, timeout: provider._open_bounded(
                director, req, timeout
            )
            return provider

        e2e_hdr = SYNTHETIC_HEADER_VAL + "e2e"

        def _make_transport_error_provider() -> AnthropicProvider:
            def _raise_err(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
                raise urllib.error.URLError(
                    f"Proxy {secret_proxy} failed\n"
                    f"key={SYNTHETIC_CUSTOM_KEY} "
                    f"tok={SYNTHETIC_API_KEY} "
                    + "x-api-key: " + e2e_hdr
                )

            return AnthropicProvider(api_key=SYNTHETIC_CUSTOM_KEY, opener=_raise_err)

        scenarios = [
            ("redirect_refusal", _make_redirect_provider, "redirect rejected (HTTP 307)"),
            ("oversized_response", _make_oversized_provider, "exceeded maximum size (128 bytes)"),
            ("sanitized_transport_error", _make_transport_error_provider, "[REDACTED]"),
        ]
        forbidden_tokens = (
            SYNTHETIC_CUSTOM_KEY,
            SYNTHETIC_API_KEY,
            "e2euser",
            "e2epass",
            e2e_hdr,
            "redirect.example",
            "loc_leak_99",
        )

        for mode, expected_exit in (("enforce", 1), ("report-only", 0)):
            cfg = GateConfig(mode=mode, provider="anthropic", model=VALID_MODEL)
            preflight, _ = run_preflight(
                event_name="pull_request",
                repository="acme/widget",
                event_payload=self.event_payload,
                config=cfg,
            )
            self.assertTrue(preflight.eligible)

            for name, provider_factory, expected_marker in scenarios:
                with self.subTest(mode=mode, scenario=name):
                    gh_opener = _FakeGitHubOpener(self.pr_obj, self.compare_payload)
                    gh_client = GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh_opener)

                    verdict = run_review(
                        event_name="pull_request",
                        repository="acme/widget",
                        event_payload=self.event_payload,
                        config=cfg,
                        github_client=gh_client,
                        provider=provider_factory(),
                    )
                    self.assertEqual(verdict.verdict, "FAIL")
                    self.assertEqual(verdict.reason_code, "PROVIDER_ERROR")
                    self.assertFalse(verdict.exact_head_verified)
                    self.assertIn(expected_marker, verdict.reason_detail)
                    self.assertLessEqual(len(verdict.reason_detail), MAX_ERROR_DETAIL_CHARS)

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
                        reviewed_base_sha="",
                        exact_head_verified=verdict.exact_head_verified,
                        blocking_count=verdict.blocking_count,
                        review_provider=verdict.provider,
                        review_model=verdict.model,
                    )
                    self.assertEqual(gate.verdict, "FAIL")
                    self.assertFalse(gate.gate_passed)
                    self.assertEqual(gate.reason_code, "PROVIDER_ERROR")
                    self.assertEqual(gate.exit_code, expected_exit)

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
                    self.assertFalse(decoded.gate_passed)
                    self.assertEqual(decoded.reason_code, "PROVIDER_ERROR")

                    review_md = format_review_summary(verdict)
                    gate_md = format_gate_summary(gate)
                    comment_md = render_pr_comment_markdown(decoded)

                    for artifact in (
                        verdict.reason_detail,
                        verdict.summary,
                        gate.reason_detail,
                        decoded.summary,
                        review_md,
                        gate_md,
                        comment_md,
                    ):
                        for forbidden in forbidden_tokens:
                            self.assertNotIn(forbidden, artifact)

    def test_disabled_provider_and_stale_targets_remain_unchanged(self) -> None:
        stale_head_pr = json.loads(json.dumps(self.pr_obj))
        stale_head_pr["head"]["sha"] = "d" * 40

        stale_base_pr = json.loads(json.dumps(self.pr_obj))
        stale_base_pr["base"]["sha"] = "9" * 40

        for mode, expected_exit in (("enforce", 1), ("report-only", 0)):
            # provider='none'
            none_cfg = GateConfig(mode=mode, provider="none", model="")
            none_gh = _FakeGitHubOpener(self.pr_obj, self.compare_payload)
            none_verdict = run_review(
                event_name="pull_request",
                repository="acme/widget",
                event_payload=self.event_payload,
                config=none_cfg,
                github_client=GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=none_gh),
            )
            self.assertEqual(none_verdict.verdict, "FAIL")
            self.assertEqual(none_verdict.reason_code, "PROVIDER_DISABLED")
            self.assertFalse(none_verdict.exact_head_verified)
            self.assertEqual(len(none_gh.requests), 1)

            none_gate = run_gate(
                mode=mode,
                configured_provider="none",
                configured_model="",
                preflight_result="success",
                preflight_eligible=True,
                preflight_reason_code="ELIGIBLE",
                expected_head_sha=HEAD_SHA,
                expected_base_sha=BASE_SHA,
                review_result="success",
                review_verdict=none_verdict.verdict,
                review_reason_code=none_verdict.reason_code,
                reviewed_head_sha="",
                reviewed_base_sha="",
                exact_head_verified=False,
                blocking_count=0,
                review_provider="none",
                review_model="",
            )
            self.assertEqual(none_gate.verdict, "FAIL")
            self.assertEqual(none_gate.reason_code, "PROVIDER_DISABLED")
            self.assertFalse(none_gate.gate_passed)
            self.assertEqual(none_gate.exit_code, expected_exit)

            # Stale targets fail closed before invoking AnthropicProvider
            anth_cfg = GateConfig(mode=mode, provider="anthropic", model=VALID_MODEL)
            no_call_opener = mock.Mock(side_effect=AssertionError("Anthropic must not be called"))
            anth_provider = AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=no_call_opener)
            for live_pr, expected_reason in (
                (stale_head_pr, "HEAD_SHA_MISMATCH_PRE"),
                (stale_base_pr, "BASE_SHA_MISMATCH_PRE"),
            ):
                with self.subTest(mode=mode, reason=expected_reason):
                    gh = _FakeGitHubOpener(live_pr, self.compare_payload)
                    verdict = run_review(
                        event_name="pull_request",
                        repository="acme/widget",
                        event_payload=self.event_payload,
                        config=anth_cfg,
                        github_client=GitHubReadOnlyClient(SYNTHETIC_GH_TOKEN, opener=gh),
                        provider=anth_provider,
                    )
                    self.assertEqual(verdict.verdict, "FAIL")
                    self.assertEqual(verdict.reason_code, expected_reason)
                    self.assertFalse(verdict.exact_head_verified)
                    self.assertEqual(no_call_opener.call_count, 0)

                    gate = run_gate(
                        mode=mode,
                        configured_provider="anthropic",
                        configured_model=VALID_MODEL,
                        preflight_result="success",
                        preflight_eligible=True,
                        preflight_reason_code="ELIGIBLE",
                        expected_head_sha=HEAD_SHA,
                        expected_base_sha=BASE_SHA,
                        review_result="success",
                        review_verdict=verdict.verdict,
                        review_reason_code=verdict.reason_code,
                        reviewed_head_sha="",
                        reviewed_base_sha="",
                        exact_head_verified=False,
                        blocking_count=0,
                        review_provider=verdict.provider,
                        review_model=verdict.model,
                    )
                    self.assertEqual(gate.verdict, "FAIL")
                    self.assertEqual(gate.reason_code, expected_reason)
                    self.assertFalse(gate.gate_passed)
                    self.assertEqual(gate.exit_code, expected_exit)


if __name__ == "__main__":
    unittest.main()
