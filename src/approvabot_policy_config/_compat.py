"""Compatibility shims between the ApprovaBot app modules and the vendored engine.

The private repository pins ``src/claude_review_gate`` by digest in its reusable
workflows, so app modules must not require engine changes. ``sanitize_error_detail``
landed in the public engine (transport hardening); until this repository's engine
copy is retired or re-synced, fall back to an equivalent built only from the
engine's existing sanitize primitives.
"""

from __future__ import annotations

import re

from claude_review_gate import sanitize as _engine_sanitize

MAX_ERROR_DETAIL_CHARS = 240

_C1_CONTROL_CHARS_RE = re.compile(r"[\x7f-\x9f]")
_URL_USERINFO_RE = re.compile(r"(?<=://)[^/\s?#]+(?=@)")
_API_KEY_HEADER_RE = re.compile(r"(?i)\bx-api-key\s*[:=]\s*['\"]?[^\s,;\"'\r\n]+['\"]?")
_WS_RE = re.compile(r"\s+")


def _fallback_sanitize_error_detail(
    text: str,
    *,
    max_chars: int = MAX_ERROR_DETAIL_CHARS,
    fallback: str = "",
) -> str:
    """Sanitize, redact, collapse to a single line, and bound an error detail string."""

    def _clean(value: str) -> str:
        cleaned = _engine_sanitize.redact_secrets(_engine_sanitize._strip_unsafe_chars(value))
        cleaned = _C1_CONTROL_CHARS_RE.sub("", cleaned)
        cleaned = _URL_USERINFO_RE.sub("[REDACTED]", cleaned)
        cleaned = _API_KEY_HEADER_RE.sub("x-api-key: [REDACTED]", cleaned)
        return _WS_RE.sub(" ", cleaned).strip()

    cleaned = _clean(text if isinstance(text, str) else "")
    if not cleaned and fallback:
        cleaned = _clean(fallback if isinstance(fallback, str) else "")
    effective_max = max(4, max_chars)
    if len(cleaned) > effective_max:
        cleaned = cleaned[: effective_max - 3].rstrip() + "..."
    return cleaned


sanitize_error_detail = getattr(
    _engine_sanitize, "sanitize_error_detail", _fallback_sanitize_error_detail
)

__all__ = ["sanitize_error_detail"]
