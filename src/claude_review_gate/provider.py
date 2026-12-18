"""Provider-neutral read-only review interface and registry (Claude/Anthropic first)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from http.client import HTTPException
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from .models import (
    DISALLOWED_MODEL_ALIASES,
    MODEL_ID_RE,
    VERDICT_SCHEMA_VERSION,
)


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

    def __init__(
        self,
        api_key: str,
        *,
        endpoint: str = ENDPOINT,
        timeout_seconds: float = 45.0,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        if not endpoint.startswith("https://api.anthropic.com/"):
            raise ValueError(f"Unsupported Anthropic endpoint URL: {endpoint!r}")
        self._api_key = api_key.strip()
        self._endpoint = endpoint
        self._timeout_seconds = timeout_seconds
        self._opener = opener or self._default_opener

    @staticmethod
    def _default_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()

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

        if not self._api_key:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_NOT_CONFIGURED",
                reason_detail="ANTHROPIC_API_KEY is missing or empty; failing closed",
                provider_name=self.name,
                model=model,
            )

        # Strictly no tools, no tool_choice, deterministic temperature=0.
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": request.max_output_tokens,
            "temperature": request.temperature,
            "system": request.system_prompt,
            "messages": [{"role": "user", "content": request.user_prompt}],
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": self.API_VERSION,
            "User-Agent": "claude-review-gate/1.0.0",
        }
        req = urllib.request.Request(
            self._endpoint,
            data=body_bytes,
            headers=headers,
            method="POST",
        )

        timeout = min(self._timeout_seconds, request.timeout_seconds)
        try:
            status, resp_bytes = self._opener(req, timeout)
        except urllib.error.HTTPError as exc:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API returned HTTP {exc.code}",
                provider_name=self.name,
                model=model,
            )
        except (urllib.error.URLError, TimeoutError, OSError, HTTPException) as exc:
            # HTTPException covers interrupted bodies (e.g. IncompleteRead from resp.read()).
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API request failed: {exc}",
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

        try:
            resp_json = json.loads(resp_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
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
            if (
                not isinstance(block, dict)
                or block.get("type") != "text"
                or not isinstance(block.get("text"), str)
                or not block["text"].strip()
            ):
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail="Expected only nonempty text blocks in Anthropic response",
                    provider_name=self.name,
                    model=model,
                    stop_reason=stop_reason,
                )
            text_parts.append(block["text"])

        combined = "\n".join(text_parts).strip()
        if not combined:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response contained no text output",
                provider_name=self.name,
                model=model,
                stop_reason=stop_reason,
            )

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
) -> ReviewProvider:
    """Factory returning the configured read-only provider from the provider registry."""
    active_registry = registry or DEFAULT_REGISTRY
    return active_registry.create(provider_name, api_key=api_key)
