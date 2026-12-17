"""Offline-verifiable Anthropic workload identity federation (WIF) transport slice.

Scope: typed WIF configuration, a bounded and injectable token exchange (identity token ->
short-lived bearer), a secret-free exchange proof, and a ``CredentialSource`` that the existing
``AnthropicProvider`` consumes. The exchange is separate from inference: ``exchange()`` never
performs a Messages call.

Safety properties (all enforced by tests/test_anthropic_wif.py):
* The identity token comes only from an injected callable; this module never reads process
  settings, files, subprocesses, or the GitHub OIDC endpoint.
* The exchange endpoint is a fixed constant; redirects are never followed; response size is
  bounded; non-200, malformed, truncated or out-of-range responses fail closed.
* No retries, no diagnostics output; error text is fixed and never includes token material.
* Explicit WIF selection never falls back to an API key or any other credential.

NOTE: wire field names below are isolated in ``_build_exchange_body`` and must be reconciled with
the Anthropic WIF reference (see docs/anthropic-wif-pilot.md, offline gate O4) before any live use.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from .provider import (
    CREDENTIAL_KIND_WIF,
    CredentialResolutionError,
    _content_length_exceeds,
    _NoRedirectHandler,
    _ResponseTooLargeError,
)

WIF_EXCHANGE_ENDPOINT = "https://api.anthropic.com/v1/oauth/token"
WIF_EXCHANGE_ORIGIN = "https://api.anthropic.com"
WIF_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
WIF_PROOF_SCHEMA = "approvabot.anthropic-wif-exchange-proof/v1"

MAX_EXCHANGE_RESPONSE_BYTES = 16_384
MAX_IDENTITY_TOKEN_CHARS = 8_192
MAX_BEARER_CHARS = 4_096
MIN_EXPIRES_IN_SECONDS = 1
MAX_EXPIRES_IN_SECONDS = 86_400
REFRESH_SKEW_SECONDS = 60.0
DEFAULT_EXCHANGE_TIMEOUT_SECONDS = 15.0

# Fixed, secret-free detail strings (provider reason codes stay in the existing set).
DETAIL_NOT_CONFIGURED = "Anthropic WIF is selected but not configured; no credential fallback"
DETAIL_IDENTITY_UNAVAILABLE = (
    "Anthropic WIF identity token is unavailable or invalid; no credential fallback"
)
DETAIL_DENIED = "Anthropic WIF exchange was denied; no credential fallback"
DETAIL_REDIRECT = "Anthropic WIF exchange redirect rejected; no credential fallback"
DETAIL_HTTP = "Anthropic WIF exchange failed with an unexpected HTTP status; no credential fallback"
DETAIL_TRANSPORT = "Anthropic WIF exchange transport failed; no credential fallback"
DETAIL_TIMEOUT = "Anthropic WIF exchange timed out; no credential fallback"
DETAIL_TOO_LARGE = "Anthropic WIF exchange response exceeded maximum size; no credential fallback"
DETAIL_INVALID = "Anthropic WIF exchange response was invalid or truncated; no credential fallback"

_ID_RE = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")
_JWT_RE = re.compile(r"[A-Za-z0-9_\-]{1,4096}\.[A-Za-z0-9_\-]{1,4096}\.[A-Za-z0-9_\-]{1,4096}")
_BEARER_TYPE = "bearer"


def _header_safe(value: str) -> bool:
    return bool(value) and not any(ch.isspace() or ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in value)


@dataclass(frozen=True)
class WifConfig:
    """Non-secret WIF identifiers. Values are validated, never logged, and hidden from repr."""

    federation_rule_id: str = field(repr=False)
    organization_id: str = field(repr=False)
    service_account_id: str = field(default="", repr=False)
    workspace_id: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        for name in ("federation_rule_id", "organization_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _ID_RE.fullmatch(value):
                raise ValueError(f"WifConfig.{name} must be a 1-128 char identifier")
        if self.service_account_id and (
            not isinstance(self.service_account_id, str)
            or not _ID_RE.fullmatch(self.service_account_id)
        ):
            raise ValueError("WifConfig.service_account_id must be a 1-128 char identifier")

        if self.workspace_id != "" and (
            not isinstance(self.workspace_id, str)
            or not re.fullmatch(r"wrkspc_[A-Za-z0-9]{1,121}", self.workspace_id)
        ):
            raise ValueError("WifConfig.workspace_id must be a tagged workspace identifier")

    def fingerprint(self) -> str:
        """Short one-way tag letting reviewers correlate proofs without exposing identifiers."""
        material = "\x1f".join(
            (self.federation_rule_id, self.organization_id, self.service_account_id)
        )
        if self.workspace_id:
            material += "\x1f" + self.workspace_id
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]

    def __repr__(self) -> str:
        return "WifConfig(<identifiers hidden>)"


@dataclass(frozen=True)
class WifExchangeProof:
    """Secret-free evidence of an exchange attempt (never contains tokens or identifiers)."""

    ok: bool
    reason_code: str
    http_status: int | None
    token_type: str
    expires_in_seconds: int | None
    bearer_issued: bool
    config_fingerprint: str
    endpoint_origin: str = WIF_EXCHANGE_ORIGIN
    inference_performed: bool = False
    credential_fallback_used: bool = False
    schema: str = WIF_PROOF_SCHEMA

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "ok": self.ok,
            "reason_code": self.reason_code,
            "http_status": self.http_status,
            "token_type": self.token_type,
            "expires_in_seconds": self.expires_in_seconds,
            "bearer_issued": self.bearer_issued,
            "config_fingerprint": self.config_fingerprint,
            "endpoint_origin": self.endpoint_origin,
            "inference_performed": self.inference_performed,
            "credential_fallback_used": self.credential_fallback_used,
        }


@dataclass(frozen=True)
class WifExchangeResult:
    """Exchange outcome. ``bearer`` is hidden from repr; failures carry fixed detail only."""

    proof: WifExchangeProof
    bearer: str = field(default="", repr=False)
    provider_reason_code: str = "OK"
    detail: str = ""

    def __repr__(self) -> str:
        return f"WifExchangeResult(ok={self.proof.ok}, reason_code={self.proof.reason_code!r})"


ExchangeOpener = Callable[[urllib.request.Request, float], "tuple[int, bytes]"]
IdentityTokenProvider = Callable[[], str]


def _default_exchange_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
    """Bounded HTTPS opener: no redirects, size-capped, declared length must match body length."""
    opener = urllib.request.build_opener(_NoRedirectHandler)
    cap = MAX_EXCHANGE_RESPONSE_BYTES
    try:
        with opener.open(req, timeout=timeout) as resp:
            status_raw = getattr(resp, "status", None)
            status = int(status_raw if status_raw is not None else resp.getcode())
            if 300 <= status < 400:
                return status, b""
            headers = getattr(resp, "headers", None)
            if _content_length_exceeds(headers, cap):
                raise _ResponseTooLargeError("exchange response too large")
            body = resp.read(cap + 1)
            if len(body) > cap:
                raise _ResponseTooLargeError("exchange response too large")
            declared = headers.get("Content-Length") if hasattr(headers, "get") else None
            if isinstance(declared, str) and declared.strip().isascii() and declared.strip().isdigit():
                if int(declared.strip()) != len(body):
                    return status, b""  # truncated: empty body fails JSON validation downstream
            return status, body
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        raise


def _build_exchange_body(config: WifConfig, identity_token: str) -> bytes:
    payload: dict[str, str] = {
        "grant_type": WIF_GRANT_TYPE,
        "assertion": identity_token,
        "federation_rule_id": config.federation_rule_id,
        "organization_id": config.organization_id,
    }
    if config.service_account_id:
        payload["service_account_id"] = config.service_account_id
    if config.workspace_id:
        payload["workspace_id"] = config.workspace_id
    return json.dumps(payload).encode("utf-8")


class WifTokenExchanger:
    """Bounded, injectable exchange of an identity token for a short-lived bearer token."""

    def __init__(
        self,
        config: WifConfig,
        identity_token_provider: IdentityTokenProvider,
        *,
        opener: ExchangeOpener | None = None,
        timeout_seconds: float = DEFAULT_EXCHANGE_TIMEOUT_SECONDS,
    ) -> None:
        if not isinstance(config, WifConfig):
            raise ValueError("config must be a WifConfig")
        if not callable(identity_token_provider):
            raise ValueError("identity_token_provider must be callable")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0 < timeout_seconds <= 60
        ):
            raise ValueError("timeout_seconds must be in (0, 60]")
        self._config = config
        self._identity_token_provider = identity_token_provider
        self._opener = opener or _default_exchange_opener
        self._timeout_seconds = float(timeout_seconds)

    def __repr__(self) -> str:
        return "WifTokenExchanger(<hidden>)"

    def _fail(
        self,
        provider_reason_code: str,
        proof_code: str,
        detail: str,
        *,
        status: int | None = None,
        token_type: str = "",
        expires_in: int | None = None,
    ) -> WifExchangeResult:
        proof = WifExchangeProof(
            ok=False,
            reason_code=proof_code,
            http_status=status,
            token_type=token_type,
            expires_in_seconds=expires_in,
            bearer_issued=False,
            config_fingerprint=self._config.fingerprint(),
        )
        return WifExchangeResult(
            proof=proof, bearer="", provider_reason_code=provider_reason_code, detail=detail
        )

    def exchange(self, timeout_seconds: float | None = None) -> WifExchangeResult:
        """Perform exactly one exchange (no retries, no inference). Never raises on failure."""
        try:
            identity_token = self._identity_token_provider()
        except Exception:
            return self._fail(
                "PROVIDER_NOT_CONFIGURED", "WIF_IDENTITY_TOKEN_UNAVAILABLE", DETAIL_IDENTITY_UNAVAILABLE
            )
        if (
            not isinstance(identity_token, str)
            or len(identity_token) > MAX_IDENTITY_TOKEN_CHARS
            or not _JWT_RE.fullmatch(identity_token)
        ):
            return self._fail(
                "PROVIDER_NOT_CONFIGURED", "WIF_IDENTITY_TOKEN_INVALID", DETAIL_IDENTITY_UNAVAILABLE
            )

        timeout = self._timeout_seconds
        if timeout_seconds is not None:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                return self._fail("PROVIDER_ERROR", "WIF_TIMEOUT_INVALID", DETAIL_TRANSPORT)
            if timeout_seconds <= 0:
                return self._fail("PROVIDER_ERROR", "WIF_TIMEOUT_INVALID", DETAIL_TRANSPORT)
            timeout = min(timeout, float(timeout_seconds))

        req = urllib.request.Request(
            WIF_EXCHANGE_ENDPOINT,
            data=_build_exchange_body(self._config, identity_token),
            headers={
                "Content-Type": "application/json",
                "anthropic-version": "2023-06-01",
                "User-Agent": "claude-review-gate/1.0.0",
            },
            method="POST",
        )

        try:
            status, body = self._opener(req, timeout)
        except urllib.error.HTTPError as exc:
            code = exc.code if isinstance(exc.code, int) and not isinstance(exc.code, bool) else None
            try:
                exc.close()
            except Exception:
                pass
            return self._classify_status(code)
        except _ResponseTooLargeError:
            return self._fail("PROVIDER_ERROR", "WIF_RESPONSE_TOO_LARGE", DETAIL_TOO_LARGE)
        except Exception as exc:  # fixed text only; exception text is never propagated
            timed_out = isinstance(exc, TimeoutError) or (
                isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError)
            )
            if timed_out:
                return self._fail("PROVIDER_ERROR", "WIF_EXCHANGE_TIMEOUT", DETAIL_TIMEOUT)
            return self._fail("PROVIDER_ERROR", "WIF_EXCHANGE_TRANSPORT_ERROR", DETAIL_TRANSPORT)

        if isinstance(status, bool) or not isinstance(status, int):
            return self._fail("PROVIDER_ERROR", "WIF_EXCHANGE_INVALID_STATUS", DETAIL_HTTP)
        if status != 200:
            return self._classify_status(status)
        if not isinstance(body, (bytes, bytearray)):
            return self._fail("PROVIDER_ERROR", "WIF_EXCHANGE_INVALID_RESPONSE", DETAIL_INVALID, status=status)
        if len(body) > MAX_EXCHANGE_RESPONSE_BYTES:
            return self._fail("PROVIDER_ERROR", "WIF_RESPONSE_TOO_LARGE", DETAIL_TOO_LARGE, status=status)

        return self._parse(status, bytes(body))

    def _classify_status(self, code: int | None) -> WifExchangeResult:
        if code is not None and 300 <= code < 400:
            return self._fail("PROVIDER_ERROR", "WIF_REDIRECT_REJECTED", DETAIL_REDIRECT, status=code)
        if code in (400, 401, 403):
            return self._fail("PROVIDER_ERROR", "WIF_EXCHANGE_DENIED", DETAIL_DENIED, status=code)
        return self._fail("PROVIDER_ERROR", "WIF_EXCHANGE_HTTP_ERROR", DETAIL_HTTP, status=code)

    def _parse(self, status: int, body: bytes) -> WifExchangeResult:
        def invalid(token_type: str = "", expires_in: int | None = None) -> WifExchangeResult:
            return self._fail(
                "PROVIDER_ERROR",
                "WIF_EXCHANGE_INVALID_RESPONSE",
                DETAIL_INVALID,
                status=status,
                token_type=token_type,
                expires_in=expires_in,
            )

        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return invalid()
        if not isinstance(data, dict):
            return invalid()

        token_type = data.get("token_type")
        if not isinstance(token_type, str) or token_type.strip().lower() != _BEARER_TYPE:
            return invalid()
        expires_in = data.get("expires_in")
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, int)
            or not MIN_EXPIRES_IN_SECONDS <= expires_in <= MAX_EXPIRES_IN_SECONDS
        ):
            return invalid(token_type="Bearer")
        access_token = data.get("access_token")
        if (
            not isinstance(access_token, str)
            or len(access_token) > MAX_BEARER_CHARS
            or not _header_safe(access_token)
        ):
            return invalid(token_type="Bearer", expires_in=expires_in)

        proof = WifExchangeProof(
            ok=True,
            reason_code="WIF_EXCHANGE_OK",
            http_status=status,
            token_type="Bearer",
            expires_in_seconds=expires_in,
            bearer_issued=True,
            config_fingerprint=self._config.fingerprint(),
        )
        return WifExchangeResult(proof=proof, bearer=access_token, provider_reason_code="OK")


class WifCredentialSource:
    """``CredentialSource`` for explicit WIF selection; caches one bearer until near expiry."""

    kind = CREDENTIAL_KIND_WIF

    def __init__(
        self,
        exchanger: WifTokenExchanger,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(exchanger, WifTokenExchanger):
            raise ValueError("exchanger must be a WifTokenExchanger")
        self._exchanger = exchanger
        self._clock = clock
        self._bearer = ""
        self._valid_until = 0.0
        self.last_proof: WifExchangeProof | None = None

    def __repr__(self) -> str:
        return "WifCredentialSource(<hidden>)"

    def resolve_bearer(self, timeout_seconds: float) -> str:
        now = self._clock()
        if self._bearer and now < self._valid_until:
            return self._bearer
        self._bearer = ""
        result = self._exchanger.exchange(timeout_seconds)
        self.last_proof = result.proof
        if not result.proof.ok:
            raise CredentialResolutionError(result.provider_reason_code, result.detail)
        ttl = float(result.proof.expires_in_seconds or 0)
        self._bearer = result.bearer
        self._valid_until = now + max(0.0, ttl - REFRESH_SKEW_SECONDS)
        return self._bearer
