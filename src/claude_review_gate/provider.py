"""Read-only review providers (disabled by default, offline mock, or Anthropic API)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from .models import VERDICT_SCHEMA_VERSION


@dataclass(frozen=True)
class ProviderResponse:
    """Raw provider response prior to strict verdict parsing."""

    ok: bool
    raw_text: str
    reason_code: str
    reason_detail: str


class ReviewProvider(Protocol):
    """Protocol implemented by all review providers."""

    name: str

    def review(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expected_head_sha: str,
        model: str,
    ) -> ProviderResponse:
        """Execute a strictly read-only review call."""


class DisabledProvider:
    """Default fail-closed provider that makes zero external calls."""

    name = "none"

    def review(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expected_head_sha: str,
        model: str,
    ) -> ProviderResponse:
        return ProviderResponse(
            ok=False,
            raw_text="",
            reason_code="PROVIDER_DISABLED",
            reason_detail="Provider is 'none'; no external review provider invoked (fail closed)",
        )


class MockProvider:
    """Offline deterministic provider for local verification and tests."""

    name = "mock"

    def __init__(self, response_text: str | None = None, response_file: str | None = None) -> None:
        self._response_text = response_text
        self._response_file = response_file or os.environ.get("CLAUDE_REVIEW_MOCK_RESPONSE_FILE", "")

    def review(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expected_head_sha: str,
        model: str,
    ) -> ProviderResponse:
        if self._response_text is not None:
            raw = self._response_text.replace("{{HEAD_SHA}}", expected_head_sha)
            return ProviderResponse(ok=True, raw_text=raw, reason_code="OK", reason_detail="Mock inline response")

        if self._response_file:
            path = Path(self._response_file)
            if not path.is_file():
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail=f"Mock response file not found: {self._response_file}",
                )
            raw = path.read_text(encoding="utf-8").replace("{{HEAD_SHA}}", expected_head_sha)
            return ProviderResponse(ok=True, raw_text=raw, reason_code="OK", reason_detail="Mock file response")

        default_payload = {
            "schema_version": VERDICT_SCHEMA_VERSION,
            "defensive_review_only": True,
            "reviewed_head_sha": expected_head_sha,
            "verdict": "PASS",
            "summary": "Offline mock defensive review passed with no findings.",
            "findings": [],
        }
        return ProviderResponse(
            ok=True,
            raw_text=json.dumps(default_payload),
            reason_code="OK",
            reason_detail="Default offline mock PASS response",
        )


class AnthropicProvider:
    """Strictly read-only Anthropic Messages API provider (no tools, HTTPS only)."""

    name = "anthropic"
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

    def review(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expected_head_sha: str,
        model: str,
    ) -> ProviderResponse:
        if not self._api_key:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_NOT_CONFIGURED",
                reason_detail="ANTHROPIC_API_KEY is missing or empty; failing closed",
            )

        # Strictly no tools, no tool_choice, deterministic temperature=0.
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": 2048,
            "temperature": 0,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": self.API_VERSION,
            "User-Agent": "claude-review-gate/0.1.0",
        }
        req = urllib.request.Request(
            self._endpoint,
            data=body_bytes,
            headers=headers,
            method="POST",
        )

        try:
            status, resp_bytes = self._opener(req, self._timeout_seconds)
        except urllib.error.HTTPError as exc:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API returned HTTP {exc.code}",
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API request failed: {exc}",
            )

        if status < 200 or status >= 300:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail=f"Anthropic API returned unexpected HTTP {status}",
            )

        try:
            resp_json = json.loads(resp_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response was not valid UTF-8 JSON",
            )

        content = resp_json.get("content") if isinstance(resp_json, dict) else None
        if not isinstance(content, list):
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response missing content block list",
            )

        text_parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail="Malformed content block in Anthropic API response",
                )
            block_type = block.get("type")
            if block_type == "tool_use":
                return ProviderResponse(
                    ok=False,
                    raw_text="",
                    reason_code="PROVIDER_ERROR",
                    reason_detail="Provider attempted tool_use in read-only review; failing closed",
                )
            if block_type == "text" and isinstance(block.get("text"), str):
                text_parts.append(block["text"])

        combined = "\n".join(text_parts).strip()
        if not combined:
            return ProviderResponse(
                ok=False,
                raw_text="",
                reason_code="PROVIDER_ERROR",
                reason_detail="Anthropic API response contained no text output",
            )

        return ProviderResponse(
            ok=True,
            raw_text=combined,
            reason_code="OK",
            reason_detail="Anthropic review text received",
        )


def create_provider(provider_name: str, *, api_key: str = "") -> ReviewProvider:
    """Factory returning the configured read-only provider."""
    if provider_name == "none":
        return DisabledProvider()
    if provider_name == "mock":
        return MockProvider()
    if provider_name == "anthropic":
        return AnthropicProvider(api_key=api_key)
    raise ValueError(f"Unsupported provider {provider_name!r}")
