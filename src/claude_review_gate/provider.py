"""Provider-neutral read-only review interface and registry (Claude/Anthropic first)."""

from __future__ import annotations

import http.client
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from .models import (
    DISALLOWED_MODEL_ALIASES,
    MODEL_ID_RE,
    VERDICT_SCHEMA_VERSION,
)
from .sanitize import MAX_ERROR_DETAIL_CHARS, sanitize_error_detail


@dataclass(frozen=True)
class ProviderCapabilities:
    """Declared safety and enforcement capabilities of a review provider."""

    name: str
    enforcement_capable: bool
    requires_model: bool
    requires_secret: bool
    read_only_enforced: bool = True


@dataclass(frozen=True)
class ReviewRequest:
    """Provider-neutral read-only review request."""

    system_prompt: str
    user_prompt: str
    expected_head_sha: str
    model: str
    max_output_tokens: int = 4096
    temperature: float = 0.0
    timeout_seconds: float = 45.0


@dataclass(frozen=True)
class ProviderResponse:
    """Raw provider response prior to strict verdict parsing."""

    ok: bool
    raw_text: str
    reason_code: str
    reason_detail: str
    provider_name: str = ""
    model: str = ""
    stop_reason: str = ""


class ReviewProvider(Protocol):
    """Provider-neutral protocol implemented by all read-only review providers."""

    name: str
    capabilities: ProviderCapabilities

    def review(self, request: ReviewRequest) -> ProviderResponse:
        """Execute a strictly read-only review call."""


def _is_explicit_model(model: str) -> bool:
    cleaned = (model or "").strip()
    return bool(
        cleaned
        and MODEL_ID_RE.fullmatch(cleaned)
        and cleaned.lower() not in DISALLOWED_MODEL_ALIASES
        and not cleaned.lower().endswith("-latest")
    )


class DisabledProvider:
    """Default fail-closed provider that makes zero external calls and never enforces."""

    name = "none"
    capabilities = ProviderCapabilities(
        name="none",
        enforcement_capable=False,
        requires_model=False,
        requires_secret=False,
        read_only_enforced=True,
    )

    def review(self, request: ReviewRequest) -> ProviderResponse:
        return ProviderResponse(
            ok=False,
            raw_text="",
            reason_code="PROVIDER_DISABLED",
            reason_detail="Provider is 'none'; no external review provider invoked (fail closed)",
            provider_name=self.name,
            model=request.model,
        )


class MockProvider:
    """Offline deterministic provider for tests/report-only; NEVER enforcement-capable."""

    name = "mock"
    capabilities = ProviderCapabilities(
        name="mock",
        enforcement_capable=False,
        requires_model=False,
        requires_secret=False,
        read_only_enforced=True,
    )

    def __init__(self, response_text: str | None = None, response_file: str | None = None) -> None:
        self._response_text = response_text
        self._response_file = response_file or os.environ.get("CLAUDE_REVIEW_MOCK_RESPONSE_FILE", "")

    def review(self, request: ReviewRequest) -> ProviderResponse:
        if self._response_text is not None:
            raw = self._response_text.replace("{{HEAD_SHA}}", request.expected_head_sha)
            return ProviderResponse(
                ok=True,
                raw_text=raw,
                reason_code="OK",
                reason_detail="Mock inline response (non-enforcing)",
                provider_name=self.name,
                model=request.model or "mock-offline",
            )

        if self._response_file:
            path = Path(self._response_file)
            if not path.is_file():
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail=f"Mock response file not found: {self._response_file}",
                    provider_name=self.name,
                    model=request.model or "mock-offline",
                )
            raw = path.read_text(encoding="utf-8").replace("{{HEAD_SHA}}", request.expected_head_sha)
            return ProviderResponse(
                ok=True,
                raw_text=raw,
                reason_code="OK",
                reason_detail="Mock file response (non-enforcing)",
                provider_name=self.name,
                model=request.model or "mock-offline",
            )

        default_payload = {
            "schema_version": VERDICT_SCHEMA_VERSION,
            "defensive_review_only": True,
            "reviewed_head_sha": request.expected_head_sha,
            "verdict": "PASS",
            "summary": "Offline mock defensive review (non-enforcing; cannot greenlight enforcement).",
            "findings": [],
        }
        return ProviderResponse(
            ok=True,
            raw_text=json.dumps(default_payload),
            reason_code="OK",
            reason_detail="Default offline mock response (non-enforcing)",
            provider_name=self.name,
            model=request.model or "mock-offline",
        )


_ANTHROPIC_ENDPOINT_ERROR = (
    "Unsupported Anthropic endpoint URL; expected https://api.anthropic.com/v1/messages"
)

_SAMPLING_UNSUPPORTED_MODELS: frozenset[str] = frozenset(
    {
        "claude-opus-4-7",
        "claude-opus-4-8",
        "claude-sonnet-5",
        "claude-opus-5",
        "claude-fable-5-2",
        "claude-mythos-preview",
        "claude-mythos-5-2",
        "claude-haiku-5-5",
        "claude-sonnet-5-5",
        "claude-opus-5-5",
    }
)


def _model_forbids_sampling_params(model: str) -> bool:
    """Return True only for documented Claude models that reject sampling parameters."""
    return (model or "").strip().lower() in _SAMPLING_UNSUPPORTED_MODELS


class _ResponseTooLargeError(Exception):
    """Raised when an Anthropic API response exceeds the configured byte cap."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects without following or reading the response body."""

    @staticmethod
    def _close_fp(fp: Any) -> None:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        self._close_fp(fp)
        raise urllib.error.HTTPError(
            req.full_url, code, "HTTP redirects are not allowed", headers, None
        )

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        self._close_fp(fp)
        raise urllib.error.HTTPError(
            req.full_url, code, "HTTP redirects are not allowed", headers, None
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _validate_anthropic_endpoint(endpoint: str) -> str:
    """Strictly validate and canonicalize the Anthropic Messages endpoint URL."""
    if not isinstance(endpoint, str) or not endpoint:
        raise ValueError(_ANTHROPIC_ENDPOINT_ERROR)
    if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in endpoint):
        raise ValueError(_ANTHROPIC_ENDPOINT_ERROR)
    if "?" in endpoint or "#" in endpoint:
        raise ValueError(_ANTHROPIC_ENDPOINT_ERROR)

    try:
        parsed = urllib.parse.urlsplit(endpoint)
        port = parsed.port
    except ValueError:
        raise ValueError(_ANTHROPIC_ENDPOINT_ERROR) from None

    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.hostname != "api.anthropic.com"
        or port not in (None, 443)
        or parsed.netloc.lower() not in {"api.anthropic.com", "api.anthropic.com:443"}
        or parsed.path != "/v1/messages"
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValueError(_ANTHROPIC_ENDPOINT_ERROR)

    return AnthropicProvider.ENDPOINT


def _content_length_exceeds(headers: Any, max_bytes: int) -> bool:
    """Return True if any Content-Length header specifies a base-10 integer > max_bytes."""
    if headers is None:
        return False
    values: list[Any] = []
    if hasattr(headers, "get_all"):
        raw_all = headers.get_all("Content-Length")
        if raw_all:
            values.extend(raw_all)
    elif isinstance(headers, dict):
        for key, val in headers.items():
            if isinstance(key, str) and key.lower() == "content-length" and val is not None:
                values.append(val)
    elif hasattr(headers, "get"):
        val = headers.get("Content-Length")
        if val is None:
            val = headers.get("content-length")
        if val is not None:
            values.append(val)

    max_digits = len(str(max_bytes))
    for raw in values:
        if isinstance(raw, int) and not isinstance(raw, bool):
            if raw > max_bytes:
                return True
        elif isinstance(raw, str):
            cleaned = raw.strip()
            if cleaned.isascii() and cleaned.isdigit():
                stripped = cleaned.lstrip("0")
                if stripped and (
                    len(stripped) > max_digits or int(stripped, 10) > max_bytes
                ):
                    return True
    return False


CREDENTIAL_KIND_API_KEY = "api_key"
CREDENTIAL_KIND_WIF = "wif"
CREDENTIAL_KINDS: frozenset[str] = frozenset({CREDENTIAL_KIND_API_KEY, CREDENTIAL_KIND_WIF})


class CredentialResolutionError(Exception):
    """Fail-closed credential resolution failure carrying only fixed, secret-free text."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail


class CredentialSource(Protocol):
    """Explicitly selected non-API-key Anthropic credential source yielding a bearer token."""

    kind: str

    def resolve_bearer(self, timeout_seconds: float) -> str:
        """Return a bearer token or raise CredentialResolutionError (never fall back)."""


class ApiKeyCredentialSource:
    """Typed selection of the existing x-api-key mode (request behavior is unchanged)."""

    kind = CREDENTIAL_KIND_API_KEY

    def __init__(self, api_key: str) -> None:
        self.api_key = api_key.strip() if isinstance(api_key, str) else ""

    def __repr__(self) -> str:
        return "ApiKeyCredentialSource(api_key=[REDACTED])"


def select_credential_source(
    kind: str,
    *,
    api_key: str = "",
    wif_source: CredentialSource | None = None,
) -> ApiKeyCredentialSource | CredentialSource:
    """Strict explicit selection. Selecting WIF never consults or forwards ``api_key``."""
    if kind == CREDENTIAL_KIND_API_KEY:
        return ApiKeyCredentialSource(api_key)
    if kind == CREDENTIAL_KIND_WIF:
        if wif_source is None or getattr(wif_source, "kind", None) != CREDENTIAL_KIND_WIF:
            raise ValueError(
                "Credential source 'wif' selected but no WIF source is configured; "
                "no fallback to another credential"
            )
        return wif_source
    raise ValueError(f"Unsupported credential source kind {kind!r}")


class AnthropicProvider:
    """Strictly read-only Anthropic Messages API provider (Claude first, explicit model required)."""

    name = "anthropic"
    capabilities = ProviderCapabilities(
        name="anthropic",
        enforcement_capable=True,
        requires_model=True,
        requires_secret=True,
        read_only_enforced=True,
    )
    ENDPOINT = "https://api.anthropic.com/v1/messages"
    API_VERSION = "2023-06-01"
    WIF_API_VERSION = "2026-10-21"
    MAX_RESPONSE_BYTES = 1_048_576

    def __init__(
        self,
        api_key: str,
        *,
        endpoint: str = ENDPOINT,
        timeout_seconds: float = 45.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
        credential_source: ApiKeyCredentialSource | CredentialSource | None = None,
    ) -> None:
        self._endpoint = _validate_anthropic_endpoint(endpoint)
        self._credential_source: CredentialSource | None = None
        if isinstance(credential_source, ApiKeyCredentialSource):
            supplied = api_key.strip() if isinstance(api_key, str) else ""
            if supplied and supplied != credential_source.api_key:
                raise ValueError("Ambiguous credentials: api_key conflicts with credential_source")
            api_key = credential_source.api_key
        elif credential_source is not None:
            if isinstance(api_key, str) and api_key.strip():
                raise ValueError(
                    "Ambiguous credentials: api_key must be empty when a non-API-key "
                    "credential_source is selected"
                )
            if getattr(credential_source, "kind", None) not in CREDENTIAL_KINDS or not callable(
                getattr(credential_source, "resolve_bearer", None)
            ):
                raise ValueError("Unsupported credential_source")
            self._credential_source = credential_source
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes < 1
            or max_response_bytes > self.MAX_RESPONSE_BYTES
        ):
            raise ValueError(
                f"max_response_bytes must be an integer between 1 and {self.MAX_RESPONSE_BYTES}"
            )
        self._api_key = api_key.strip() if isinstance(api_key, str) else ""
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._opener = opener or self._default_opener

    def _open_bounded(
        self,
        opener: urllib.request.OpenerDirector,
        req: urllib.request.Request,
        timeout: float,
    ) -> tuple[int, bytes]:
        try:
            with opener.open(req, timeout=timeout) as resp:
                status_raw = getattr(resp, "status", None)
                status = int(status_raw if status_raw is not None else resp.getcode())
                if 300 <= status < 400:
                    return status, b""
                if _content_length_exceeds(getattr(resp, "headers", None), self._max_response_bytes):
                    raise _ResponseTooLargeError(
                        f"Anthropic API response exceeded maximum size ({self._max_response_bytes} bytes)"
                    )
                body = resp.read(self._max_response_bytes + 1)
                if len(body) > self._max_response_bytes:
                    raise _ResponseTooLargeError(
                        f"Anthropic API response exceeded maximum size ({self._max_response_bytes} bytes)"
                    )
                return status, body
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            raise

    def _default_opener(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        return self._open_bounded(opener, req, timeout)

    def review(self, request: ReviewRequest) -> ProviderResponse:
        model = request.model.strip()
        if not _is_explicit_model(model):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="MODEL_REQUIRED",
                reason_detail="An explicit pinned Claude model identifier is required for provider 'anthropic'",
                provider_name=self.name,
                model=model,
            )

        timeout = min(self._timeout_seconds, request.timeout_seconds)
        auth_header: dict[str, str]
        auth_secrets: tuple[str, ...]
        if self._credential_source is not None:
            # Explicit non-API-key selection: any failure is terminal; no other credential is used.
            try:
                bearer = self._credential_source.resolve_bearer(timeout)
            except CredentialResolutionError as exc:
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code=exc.reason_code,
                    reason_detail=exc.detail,
                    provider_name=self.name,
                    model=model,
                )
            except Exception:
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail="Anthropic credential source failed unexpectedly; failing closed",
                    provider_name=self.name,
                    model=model,
                )
            if (
                not isinstance(bearer, str)
                or not bearer
                or len(bearer) > 8192
                or any(ch.isspace() or ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in bearer)
            ):
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_NOT_CONFIGURED",
                    reason_detail="Anthropic bearer credential is missing or invalid; failing closed",
                    provider_name=self.name,
                    model=model,
                )
            auth_header = {"Authorization": f"Bearer {bearer}"}
            auth_secrets = (bearer,)
        else:
            if not self._api_key:
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_NOT_CONFIGURED",
                    reason_detail="ANTHROPIC_API_KEY is missing or empty; failing closed",
                    provider_name=self.name,
                    model=model,
                )

            if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in self._api_key):
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_NOT_CONFIGURED",
                    reason_detail="ANTHROPIC_API_KEY contains invalid characters; failing closed",
                    provider_name=self.name,
                    model=model,
                )
            auth_header = {"x-api-key": self._api_key}
            auth_secrets = (self._api_key,)

        # Strictly no tools, no tool_choice; omit temperature for models that reject sampling params.
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": request.max_output_tokens,
            "system": request.system_prompt,
            "messages": [{"role": "user", "content": request.user_prompt}],
        }
        if not _model_forbids_sampling_params(model):
            payload["temperature"] = request.temperature
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            **auth_header,
            "anthropic-version": self.WIF_API_VERSION if self._credential_source is not None else self.API_VERSION,
            "User-Agent": "claude-review-gate/1.0.0",
        }
        req = urllib.request.Request(
            self._endpoint,
            data=body_bytes,
            headers=headers,
            method="POST",
        )

        try:
            status, resp_bytes = self._opener(req, timeout)
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            if isinstance(exc.code, int) and not isinstance(exc.code, bool) and 300 <= exc.code < 400:
                detail = f"Anthropic API redirect rejected (HTTP {exc.code})"
            else:
                detail = f"Anthropic API returned HTTP {exc.code}"
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=detail,
                provider_name=self.name,
                model=model,
            )
        except _ResponseTooLargeError:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=(
                    f"Anthropic API response exceeded maximum size ({self._max_response_bytes} bytes)"
                ),
                provider_name=self.name,
                model=model,
            )
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            is_timeout = isinstance(exc, TimeoutError) or (
                isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError)
            )
            prefix = (
                "Anthropic API request timed out: "
                if is_timeout
                else "Anthropic API request failed: "
            )
            safe_err = sanitize_error_detail(
                str(exc),
                secrets=auth_secrets,
                max_chars=MAX_ERROR_DETAIL_CHARS - len(prefix),
                fallback="timed out" if is_timeout else type(exc).__name__,
            )
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"{prefix}{safe_err}",
                provider_name=self.name,
                model=model,
            )

        if isinstance(status, bool) or not isinstance(status, int):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API returned invalid HTTP status",
                provider_name=self.name,
                model=model,
            )

        if 300 <= status < 400:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API redirect rejected (HTTP {status})",
                provider_name=self.name,
                model=model,
            )

        if status < 200 or status >= 300:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API returned unexpected HTTP {status}",
                provider_name=self.name,
                model=model,
            )

        if not isinstance(resp_bytes, (bytes, bytearray)):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response body was not bytes",
                provider_name=self.name,
                model=model,
            )

        if len(resp_bytes) > self._max_response_bytes:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=(
                    f"Anthropic API response exceeded maximum size ({self._max_response_bytes} bytes)"
                ),
                provider_name=self.name,
                model=model,
            )

        try:
            resp_json = json.loads(resp_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response was not valid UTF-8 JSON",
                provider_name=self.name,
                model=model,
            )

        if not isinstance(resp_json, dict):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response must be a JSON object",
                provider_name=self.name,
                model=model,
            )

        stop_reason = resp_json.get("stop_reason")
        if stop_reason == "max_tokens":
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_OUTPUT_TRUNCATED",
                reason_detail="Anthropic API response stopped at max_tokens (truncated output); failing closed",
                provider_name=self.name,
                model=model,
                stop_reason=stop_reason,
            )

        if (
            resp_json.get("type") != "message"
            or resp_json.get("role") != "assistant"
            or stop_reason != "end_turn"
        ):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Expected a completed Anthropic assistant message",
                provider_name=self.name,
                model=model,
            )
        if resp_json.get("model") != model:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="MODEL_MISMATCH",
                reason_detail="Anthropic response did not confirm the configured model",
                provider_name=self.name,
                model=model,
                stop_reason=stop_reason,
            )

        content = resp_json.get("content")
        if not isinstance(content, list) or not content:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response missing content block list",
                provider_name=self.name,
                model=model,
                stop_reason=stop_reason,
            )

        text_parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail="Expected valid Anthropic content blocks",
                    provider_name=self.name,
                    model=model,
                    stop_reason=stop_reason,
                )
            block_type = block.get("type")
            if block_type == "text":
                text_val = block.get("text")
                if not isinstance(text_val, str) or not text_val.strip():
                    return ProviderResponse(
                        ok=False,
                        raw_text="",
                        reason_code="PROVIDER_ERROR",
                        reason_detail="Expected nonempty text in Anthropic text content block",
                        provider_name=self.name,
                        model=model,
                        stop_reason=stop_reason,
                    )
                text_parts.append(text_val)
            elif block_type == "thinking":
                thinking_val = block.get("thinking")
                signature_val = block.get("signature")
                if (
                    not isinstance(thinking_val, str)
                    or not isinstance(signature_val, str)
                    or not signature_val.strip()
                ):
                    return ProviderResponse(
                        ok=False,
                        raw_text="",
                        reason_code="PROVIDER_ERROR",
                        reason_detail="Malformed Anthropic thinking content block",
                        provider_name=self.name,
                        model=model,
                        stop_reason=stop_reason,
                    )
                # Opaque thinking block validated and discarded without storing or logging.
            elif block_type == "redacted_thinking":
                data_val = block.get("data")
                if not isinstance(data_val, str) or not data_val.strip():
                    return ProviderResponse(
                        ok=False,
                        raw_text="",
                        reason_code="PROVIDER_ERROR",
                        reason_detail="Malformed Anthropic redacted_thinking content block",
                        provider_name=self.name,
                        model=model,
                        stop_reason=stop_reason,
                    )
                # Opaque redacted_thinking block validated and discarded without storing or logging.
            else:
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail="Unexpected content block type in Anthropic response",
                    provider_name=self.name,
                    model=model,
                    stop_reason=stop_reason,
                )

        if not text_parts:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response contained no text output",
                provider_name=self.name,
                model=model,
                stop_reason=stop_reason,
            )

        combined = "\n".join(text_parts).strip()
        return ProviderResponse(
            ok=True,
            raw_text=combined,
            reason_code="OK",
            reason_detail="Anthropic review text received",
            provider_name=self.name,
            model=model,
            stop_reason=stop_reason,
        )


ProviderFactory = Callable[[str], ReviewProvider]


class ProviderRegistry:
    """Extensible provider-neutral registry mapping provider names to factories & capabilities."""

    def __init__(self) -> None:
        self._capabilities: dict[str, ProviderCapabilities] = {}
        self._factories: dict[str, ProviderFactory] = {}

    def register(self, capabilities: ProviderCapabilities, factory: ProviderFactory) -> None:
        name = capabilities.name.strip().lower()
        if not name:
            raise ValueError("Provider name must be non-empty")
        self._capabilities[name] = capabilities
        self._factories[name] = factory

    def names(self) -> frozenset[str]:
        return frozenset(self._capabilities.keys())

    def get_capabilities(self, name: str) -> ProviderCapabilities | None:
        return self._capabilities.get((name or "").strip().lower())

    def is_registered(self, name: str) -> bool:
        return self.get_capabilities(name) is not None

    def is_enforcement_capable(self, name: str) -> bool:
        caps = self.get_capabilities(name)
        return bool(caps and caps.enforcement_capable and caps.read_only_enforced)

    def requires_model(self, name: str) -> bool:
        caps = self.get_capabilities(name)
        return bool(caps and caps.requires_model)

    def create(self, name: str, *, api_key: str = "") -> ReviewProvider:
        key = (name or "").strip().lower()
        factory = self._factories.get(key)
        if factory is None:
            raise ValueError(f"Unsupported provider {name!r}")
        return factory(api_key)


def build_default_registry() -> ProviderRegistry:
    """Build the default provider registry (disabled, offline mock, Anthropic Claude)."""
    registry = ProviderRegistry()
    registry.register(DisabledProvider.capabilities, lambda _api_key: DisabledProvider())
    registry.register(MockProvider.capabilities, lambda _api_key: MockProvider())
    registry.register(
        AnthropicProvider.capabilities,
        lambda api_key: AnthropicProvider(api_key=api_key),
    )
    return registry


DEFAULT_REGISTRY = build_default_registry()


def create_provider(
    provider_name: str,
    *,
    api_key: str = "",
    registry: ProviderRegistry | None = None,
    credential_source: ApiKeyCredentialSource | CredentialSource | None = None,
) -> ReviewProvider:
    """Factory returning the configured read-only provider from the provider registry.

    ``credential_source`` is an explicit, additive selection for the default 'anthropic' provider
    only. A non-API-key source is rejected when an ``api_key`` is also supplied (no ambiguity,
    no fallback); callers must not forward an ambient key when selecting WIF.
    """
    if credential_source is not None:
        if (provider_name or "").strip().lower() != AnthropicProvider.name or registry is not None:
            raise ValueError("credential_source is only supported for the default 'anthropic' provider")
        return AnthropicProvider(api_key=api_key, credential_source=credential_source)
    active_registry = registry or DEFAULT_REGISTRY
    return active_registry.create(provider_name, api_key=api_key)
