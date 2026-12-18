#!/usr/bin/env python3
"""Zero-dependency, strictly loopback local preview server for ApprovaBot reports."""

from __future__ import annotations

import argparse
import hashlib
import html
import http.server
import json
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path
from typing import Any

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
PRESET_SCENARIO_FILES: dict[str, str] = {
    "normal": "report-normal.json",
    "missing-provider": "report-missing-provider.json",
    "stale-head": "report-stale-head.json",
    "fresh-recovered": "report-fresh-recovered.json",
}
SCENARIO_NAV_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("active", "Active Report", "/"),
    ("normal", "Normal", "/?scenario=normal"),
    ("missing-provider", "Missing Provider", "/?scenario=missing-provider"),
    ("stale-head", "Stale Head", "/?scenario=stale-head"),
    ("fresh-recovered", "Fresh Recovered", "/?scenario=fresh-recovered"),
)

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GITHUB_REPO_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_SIDES = frozenset({"RIGHT", "LEFT"})
UNREVIEWED_REASON_CODES = frozenset({"PROVIDER_DISABLED", "MISSING_API_KEY"})

CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", CSP_HEADER),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)

DEFAULT_NON_APPROVAL_NOTICE = (
    "Report-only preview. Does not approve or merge pull requests; "
    "required human reviews and branch protections remain enforced."
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _default_reports_dir() -> Path:
    return _repo_root() / "examples" / "approvabot-preview"


def _default_report_path() -> Path:
    return _default_reports_dir() / "report-normal.json"


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _is_valid_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


def compute_report_sha256(report: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over the report body (excluding report_sha256)."""
    body = {k: v for k, v in report.items() if k != "report_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


def write_file_atomic(path: Path, content: str) -> None:
    """Atomically write a UTF-8 file in place using temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def validate_loopback_host(host: str) -> str:
    """Enforce strictly loopback bind hosts only."""
    cleaned = (host or "").strip()
    if cleaned not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback host {host!r}; allowed hosts are "
            f"{sorted(ALLOWED_LOOPBACK_HOSTS)}"
        )
    return cleaned


_LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})


def _hostname_of(authority: str) -> str:
    """Return the lowercase hostname from a Host/Origin authority, without port or brackets."""
    value = (authority or "").strip().lower()
    if "://" in value:
        value = urllib.parse.urlsplit(value).netloc
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end != -1 else ""
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def is_loopback_request(host_header: str | None, origin_header: str | None) -> bool:
    """Reject DNS-rebinding and cross-site requests: Host (and Origin, if sent) must be loopback."""
    if not host_header or _hostname_of(host_header) not in _LOOPBACK_HOSTNAMES:
        return False
    if origin_header is not None and _hostname_of(origin_header) not in _LOOPBACK_HOSTNAMES:
        return False
    return True


def resolve_report_path(
    *,
    scenario: str | None,
    active_report_path: Path,
    reports_dir: Path,
) -> tuple[Path, str]:
    """Resolve active report or strictly allowlisted preset scenario file."""
    cleaned = (scenario or "").strip()
    if not cleaned or cleaned == "active":
        return active_report_path, "active"

    filename = PRESET_SCENARIO_FILES.get(cleaned)
    if filename is None:
        raise ValueError(f"Unknown scenario {cleaned!r}")

    base_dir = reports_dir.resolve()
    candidate = (base_dir / filename).resolve()
    if not candidate.is_relative_to(base_dir):
        raise ValueError("Preset path escaped reports directory")
    return candidate, cleaned


def evaluate_report_state(report: dict[str, Any]) -> dict[str, Any]:
    """Derive unreviewed, stale, and banner_state metadata from a normalized report."""
    provider = str(report.get("provider", "") or "").strip().lower()
    reason_code = str(report.get("reason_code", "") or "").strip().upper()
    verdict = str(report.get("verdict", "FAIL") or "FAIL").strip().upper()
    exact_head_verified = bool(report.get("exact_head_verified", False))
    gate_passed = bool(report.get("gate_passed", False))

    expected_head = str(report.get("expected_head_sha", "") or "").strip()
    reviewed_head = str(report.get("reviewed_head_sha", "") or "").strip()
    live_head = str(report.get("live_head_sha", "") or "").strip()
    expected_base = str(report.get("expected_base_sha", "") or "").strip()
    live_base = str(report.get("live_base_sha", "") or "").strip()

    is_unreviewed = provider == "none" or reason_code in UNREVIEWED_REASON_CODES

    head_mismatch = (
        reason_code.startswith("HEAD_SHA_MISMATCH")
        or reason_code.startswith("BASE_SHA_MISMATCH")
        or (bool(live_head) and bool(expected_head) and live_head != expected_head)
        or (bool(live_base) and bool(expected_base) and live_base != expected_base)
        or (bool(reviewed_head) and bool(expected_head) and reviewed_head != expected_head)
    )
    is_stale = (not is_unreviewed) and head_mismatch

    if is_unreviewed:
        banner_state = "unreviewed"
    elif is_stale:
        banner_state = "stale"
    elif verdict == "PASS" and exact_head_verified and gate_passed:
        banner_state = "verified-pass"
    else:
        banner_state = "blocking-findings"

    return {
        "is_unreviewed": is_unreviewed,
        "is_stale": is_stale,
        "banner_state": banner_state,
    }


def load_report_from_disk(report_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read report JSON directly from disk (no caching) and compute integrity/state fields."""
    raw = report_path.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Report JSON root must be an object")

    report = dict(parsed)
    digest = compute_report_sha256(report)
    report["report_sha256"] = digest
    state = evaluate_report_state(report)
    return report, state


def build_exact_source_href(report: dict[str, Any], finding: dict[str, Any]) -> tuple[str, bool]:
    """Build a strictly validated https://github.com/ blob URL bound to exact reviewed_head_sha.

    Returns (href, is_external_github_url). Falls back to '#source-ref' if any
    component is missing or fails strict validation.
    """
    reviewed_head = report.get("reviewed_head_sha", "")
    if not _is_valid_sha(reviewed_head):
        return "#source-ref", False

    raw_base = report.get("source_links_base")
    if isinstance(raw_base, str) and raw_base.strip():
        candidate_base = raw_base.strip().rstrip("/")
    else:
        repo = str(report.get("repository", "") or "").strip()
        candidate_base = f"https://github.com/{repo}" if REPO_RE.fullmatch(repo) else ""

    if not GITHUB_REPO_URL_RE.fullmatch(candidate_base):
        return "#source-ref", False

    file_path = finding.get("file")
    if not isinstance(file_path, str):
        return "#source-ref", False
    cleaned_file = file_path.strip()
    if (
        not cleaned_file
        or cleaned_file.startswith("/")
        or "\\" in cleaned_file
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned_file)
    ):
        return "#source-ref", False

    segments = cleaned_file.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return "#source-ref", False

    raw_line = finding.get("line")
    if not isinstance(raw_line, int) or isinstance(raw_line, bool) or raw_line < 1:
        return "#source-ref", False

    encoded_path = "/".join(urllib.parse.quote(seg, safe="") for seg in segments)
    return f"{candidate_base}/blob/{reviewed_head}/{encoded_path}#L{raw_line}", True


def _short_sha(value: Any) -> str:
    text = str(value or "").strip()
    return text[:12] if text else "none"


def _render_css() -> str:
    return """
:root {
  --bg: #f6f8fa;
  --surface: #ffffff;
  --surface-subtle: #f1f5f9;
  --border: #cbd5e1;
  --text: #111827;
  --text-secondary: #374151;
  --text-muted: #4b5563;
  --focus: #1d4ed8;
  --code-bg: #0f172a;
  --code-fg: #f8fafc;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}

*, *::before, *::after {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  max-width: 100%;
  overflow-x: clip;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 16px;
  line-height: 1.55;
  -webkit-text-size-adjust: 100%;
}

a {
  color: #1d4ed8;
  text-underline-offset: 2px;
}

a:focus-visible,
button:focus-visible,
[tabindex]:focus-visible {
  outline: 3px solid var(--focus);
  outline-offset: 2px;
}

.skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  z-index: 1000;
  background: #111827;
  color: #ffffff;
  padding: 0.75rem 1rem;
  font-weight: 600;
  text-decoration: none;
  border-radius: 0 0 8px 0;
}

.skip-link:focus {
  left: 0;
  outline: 3px solid var(--focus);
  outline-offset: 2px;
}

.page-shell {
  width: 100%;
  max-width: 1120px;
  margin: 0 auto;
  padding: 1rem;
}

.site-header {
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}

.header-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin-bottom: 0.85rem;
}

.brand-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  min-width: 0;
}

.brand-name {
  font-size: 1.15rem;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--text);
}

.pill {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.01em;
  line-height: 1.3;
  max-width: 100%;
  overflow-wrap: anywhere;
}

.pill-mode {
  background: #e0f2fe;
  color: #0c4a6e;
  border: 1px solid #7dd3fc;
}

.pill-loopback {
  background: #f1f5f9;
  color: #1e293b;
  border: 1px solid #cbd5e1;
}

.repo-meta {
  font-family: var(--mono);
  font-size: 0.88rem;
  color: var(--text-secondary);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.controls-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  min-width: 0;
}

.scenario-links {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
  min-width: 0;
}

.nav-link {
  display: inline-flex;
  align-items: center;
  min-height: 38px;
  padding: 0.38rem 0.72rem;
  border-radius: 8px;
  border: 1px solid #94a3b8;
  background: #ffffff;
  color: #111827;
  text-decoration: none;
  font-size: 0.88rem;
  font-weight: 600;
}

.nav-link:hover {
  background: #f1f5f9;
}

.nav-link[aria-current="page"] {
  background: #1e3a8a;
  border-color: #1e3a8a;
  color: #ffffff;
}

.btn-reload {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 38px;
  padding: 0.4rem 0.85rem;
  border-radius: 8px;
  border: 1px solid #0f172a;
  background: #0f172a;
  color: #ffffff;
  font-family: var(--sans);
  font-size: 0.88rem;
  font-weight: 600;
  cursor: pointer;
}

.btn-reload:hover {
  background: #1e293b;
}

.btn-reload:disabled {
  opacity: 0.65;
  cursor: wait;
}

.live-status {
  margin: 0.55rem 0 0;
  min-height: 1.25rem;
  font-size: 0.85rem;
  color: var(--text-secondary);
  overflow-wrap: anywhere;
}

main {
  display: flex;
  flex-direction: column;
  gap: 1.15rem;
  min-width: 0;
}

main > * {
  min-width: 0;
}

main:focus:not(:focus-visible) {
  outline: none;
}

.page-title {
  margin: 0.25rem 0 0;
  font-size: 1.5rem;
  line-height: 1.25;
  letter-spacing: -0.02em;
  overflow-wrap: anywhere;
}

.banner {
  border-radius: 10px;
  padding: 1rem 1.1rem;
  border: 1px solid var(--border);
  border-left-width: 6px;
  min-width: 0;
  max-width: 100%;
}

.banner[data-state="blocking-findings"] {
  background: #fef2f2;
  border-color: #dc2626;
  border-left-color: #b91c1c;
  color: #7f1d1d;
}

.banner[data-state="unreviewed"] {
  background: #fffbeb;
  border-color: #b45309;
  border-left-color: #92400e;
  color: #78350f;
}

.banner[data-state="stale"] {
  background: #fff7ed;
  border-color: #c2410c;
  border-left-color: #c2410c;
  color: #7c2d12;
}

.banner[data-state="verified-pass"] {
  background: #ecfdf5;
  border-color: #047857;
  border-left-color: #047857;
  color: #064e3b;
}

.banner-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 0.75rem;
  margin-bottom: 0.45rem;
}

.banner-badge {
  display: inline-block;
  padding: 0.2rem 0.55rem;
  border-radius: 6px;
  font-size: 0.76rem;
  font-weight: 800;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: #ffffff;
}

.banner[data-state="blocking-findings"] .banner-badge { background: #b91c1c; }
.banner[data-state="unreviewed"] .banner-badge { background: #92400e; }
.banner[data-state="stale"] .banner-badge { background: #9a3412; }
.banner[data-state="verified-pass"] .banner-badge { background: #065f46; }

.banner h2 {
  margin: 0;
  font-size: 1.15rem;
  line-height: 1.3;
  overflow-wrap: anywhere;
}

.banner p {
  margin: 0.45rem 0 0;
  overflow-wrap: anywhere;
}

.banner-callout {
  margin-top: 0.75rem;
  padding: 0.7rem 0.85rem;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.82);
  border: 1px solid currentColor;
  min-width: 0;
  max-width: 100%;
}

.banner-callout strong {
  display: block;
  margin-bottom: 0.25rem;
}

.sha-compare {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 0.5rem;
  margin-top: 0.5rem;
}

.sha-chip {
  padding: 0.5rem 0.65rem;
  border-radius: 6px;
  background: #ffffff;
  border: 1px solid #fdba74;
  min-width: 0;
}

.sha-chip-label {
  display: block;
  font-size: 0.78rem;
  font-weight: 700;
  color: #7c2d12;
  margin-bottom: 0.2rem;
}

.summary-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 1rem;
  min-width: 0;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.1rem;
  min-width: 0;
  max-width: 100%;
}

.card h2 {
  margin: 0 0 0.75rem;
  font-size: 1.08rem;
  line-height: 1.3;
  color: var(--text);
}

.meta-list {
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 0.55rem;
}

.meta-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 0.15rem;
  padding-bottom: 0.45rem;
  border-bottom: 1px solid #e2e8f0;
  min-width: 0;
}

.meta-row:last-child {
  border-bottom: none;
  padding-bottom: 0;
}

.meta-row dt {
  font-size: 0.82rem;
  font-weight: 700;
  color: var(--text-muted);
}

.meta-row dd {
  margin: 0;
  font-size: 0.92rem;
  color: var(--text);
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.non-approval-box {
  margin-top: 0.85rem;
  padding: 0.75rem 0.85rem;
  border-radius: 8px;
  background: #f8fafc;
  border: 1px solid #64748b;
  border-left: 4px solid #1e3a8a;
  color: #111827;
  font-size: 0.9rem;
}

.non-approval-box strong {
  display: block;
  margin-bottom: 0.2rem;
  color: #1e3a8a;
}

code {
  font-family: var(--mono);
  font-size: 0.86em;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.inline-code {
  background: #f1f5f9;
  color: #0f172a;
  padding: 0.12rem 0.35rem;
  border-radius: 4px;
  border: 1px solid #cbd5e1;
}

.findings-section {
  display: flex;
  flex-direction: column;
  gap: 0.9rem;
  min-width: 0;
  max-width: 100%;
}

.findings-section > h2 {
  margin: 0;
  font-size: 1.18rem;
}

.finding-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.1rem;
  min-width: 0;
  max-width: 100%;
}

.finding-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
  margin-bottom: 0.55rem;
}

.sev-pill {
  display: inline-block;
  padding: 0.18rem 0.55rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 800;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  color: #ffffff;
}

.sev-critical { background: #7f1d1d; }
.sev-high { background: #b91c1c; }
.sev-medium { background: #92400e; }
.sev-low { background: #1e40af; }
.sev-info { background: #374151; }

.cat-pill {
  display: inline-block;
  padding: 0.18rem 0.55rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  background: #f1f5f9;
  color: #1e293b;
  border: 1px solid #cbd5e1;
}

.finding-title {
  margin: 0 0 0.55rem;
  font-size: 1.05rem;
  line-height: 1.35;
  overflow-wrap: anywhere;
}

.finding-location {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem 0.75rem;
  padding: 0.55rem 0.7rem;
  border-radius: 8px;
  background: #f8fafc;
  border: 1px solid #cbd5e1;
  margin-bottom: 0.75rem;
  min-width: 0;
  max-width: 100%;
}

.finding-location > * {
  min-width: 0;
  max-width: 100%;
}

.source-link {
  display: inline-flex;
  align-items: center;
  font-size: 0.86rem;
  font-weight: 700;
  color: #1e40af;
  overflow-wrap: anywhere;
}

.evidence-block {
  margin: 0.65rem 0;
  border-radius: 8px;
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 0.75rem 0.9rem;
  width: 100%;
  max-width: 100%;
  min-width: 0;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}

.evidence-block pre {
  margin: 0;
  font-family: var(--mono);
  font-size: 0.84rem;
  line-height: 1.5;
  white-space: pre;
  width: max-content;
  min-width: 100%;
}

.evidence-block code {
  overflow-wrap: normal;
  word-break: normal;
}

.cmd-block {
  margin: 0.45rem 0 0;
  border-radius: 6px;
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 0.6rem 0.75rem;
  width: 100%;
  max-width: 100%;
  min-width: 0;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}

.cmd-block pre {
  margin: 0;
  font-family: var(--mono);
  font-size: 0.82rem;
  line-height: 1.45;
  white-space: pre;
  width: max-content;
  min-width: 100%;
}

.cmd-block code {
  overflow-wrap: normal;
  word-break: normal;
}

.finding-copy {
  margin: 0.55rem 0 0;
  color: var(--text-secondary);
  font-size: 0.94rem;
  overflow-wrap: anywhere;
}

.finding-copy strong {
  color: var(--text);
}

.empty-state {
  background: var(--surface);
  border: 1px dashed #94a3b8;
  border-radius: 10px;
  padding: 1rem 1.1rem;
  color: var(--text-secondary);
}

.site-footer {
  margin-top: 1.5rem;
  padding: 1rem 0 1.5rem;
  border-top: 1px solid var(--border);
  font-size: 0.84rem;
  color: var(--text-muted);
}

.footer-inner {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 0.5rem 1rem;
}

@media (min-width: 720px) {
  .page-shell {
    padding: 1.35rem 1.75rem;
  }

  .page-title {
    font-size: 1.7rem;
  }

  .summary-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .meta-row {
    grid-template-columns: 10.5rem minmax(0, 1fr);
    gap: 0.65rem;
    align-items: baseline;
  }

  .sha-compare {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
""".strip()


def _render_js() -> str:
    return """
(function () {
  var btn = document.getElementById("reload-report-btn");
  var statusEl = document.getElementById("reload-status");
  if (!btn || !statusEl) {
    return;
  }
  btn.addEventListener("click", async function () {
    btn.disabled = true;
    statusEl.textContent = "Reloading active report from disk...";
    try {
      var apiResp = await fetch("/api/report", { cache: "no-store" });
      if (!apiResp.ok) {
        throw new Error("Report API returned HTTP " + apiResp.status);
      }
      var data = await apiResp.json();
      var pageResp = await fetch("/", { cache: "no-store" });
      if (!pageResp.ok) {
        throw new Error("Preview page returned HTTP " + pageResp.status);
      }
      var htmlText = await pageResp.text();
      var doc = new DOMParser().parseFromString(htmlText, "text/html");
      var nextMain = doc.getElementById("main-content");
      var currentMain = document.getElementById("main-content");
      if (nextMain && currentMain) {
        currentMain.replaceWith(document.importNode(nextMain, true));
      }
      var nextFooter = doc.querySelector("footer.site-footer");
      var currentFooter = document.querySelector("footer.site-footer");
      if (nextFooter && currentFooter) {
        currentFooter.replaceWith(document.importNode(nextFooter, true));
      }
      var nextRepo = doc.querySelector("[data-testid='header-repo']");
      var currentRepo = document.querySelector("[data-testid='header-repo']");
      if (nextRepo && currentRepo) {
        currentRepo.textContent = nextRepo.textContent;
      }
      var nextMode = doc.querySelector("[data-testid='header-mode']");
      var currentMode = document.querySelector("[data-testid='header-mode']");
      if (nextMode && currentMode) {
        currentMode.textContent = nextMode.textContent;
      }
      if (doc.title) {
        document.title = doc.title;
      }
      var links = document.querySelectorAll("[data-testid='scenario-nav'] a");
      links.forEach(function (link) {
        if (link.getAttribute("href") === "/") {
          link.setAttribute("aria-current", "page");
        } else {
          link.removeAttribute("aria-current");
        }
      });
      if (window.location.search) {
        window.history.replaceState({}, "", "/");
      }
      var digest = typeof data.report_sha256 === "string" ? data.report_sha256.slice(0, 12) : "";
      var state = typeof data.banner_state === "string" ? data.banner_state : "updated";
      statusEl.textContent = "Reloaded active report (" + state + ", sha256 " + digest + ").";
    } catch (err) {
      var msg = err && err.message ? err.message : "Unable to reload report";
      statusEl.textContent = "Reload failed: " + msg;
    } finally {
      btn.disabled = false;
    }
  });
})();
""".strip()


def _render_status_banner(report: dict[str, Any], state: dict[str, Any]) -> str:
    banner_state = state["banner_state"]
    reason_code = str(report.get("reason_code", "") or "UNKNOWN")
    reason_detail = str(report.get("reason_detail", "") or "")
    summary = str(report.get("summary", "") or "")
    expected_head = str(report.get("expected_head_sha", "") or "")
    reviewed_head = str(report.get("reviewed_head_sha", "") or "")
    live_head = str(report.get("live_head_sha", "") or "")
    recovery_hint = str(
        report.get("recovery_hint")
        or (
            "python3 scripts/approvabot-preview-generate.py "
            "--scenario fresh-recovered --output ACTIVE_REPORT_PATH"
        )
    )

    if banner_state == "unreviewed":
        badge = "Unreviewed"
        heading = "UNREVIEWED — Provider Unavailable"
        extra = (
            '<div class="banner-callout">'
            "<strong>No model inference occurred (provider=none)</strong>"
            "This pull request has not been reviewed by ApprovaBot. "
            "In report-only mode, a zero exit status is strictly informational and "
            "is NOT an approval."
            "</div>"
        )
    elif banner_state == "stale":
        badge = "Stale Report"
        heading = "STALE REPORT — Live Head Commit Diverged"
        extra = (
            '<div class="banner-callout">'
            "<strong>Recovery required: generate a fresh report for the live head</strong>"
            "This report is bound to an older commit and must not be treated as current. "
            "Run the fresh report generator against the active report path, then click "
            "<em>Reload active report</em>."
            '<div class="sha-compare">'
            '<div class="sha-chip">'
            '<span class="sha-chip-label">Report Expected / Reviewed Head SHA</span>'
            f"<code>{_esc(expected_head or reviewed_head or 'none')}</code>"
            "</div>"
            '<div class="sha-chip">'
            '<span class="sha-chip-label">Live Pull Request Head SHA</span>'
            f"<code>{_esc(live_head or 'none')}</code>"
            "</div>"
            "</div>"
            '<div class="cmd-block" tabindex="0" role="region" '
            'aria-label="Recovery command">'
            f"<pre><code>{_esc(recovery_hint)}</code></pre>"
            "</div>"
            "</div>"
        )
    elif banner_state == "verified-pass":
        badge = "Verified Pass"
        heading = "PASS — Exact Head Verified · Report-Only (Not a GitHub Approval)"
        extra = (
            '<div class="banner-callout">'
            "<strong>Report-Only (Not a GitHub Approval)</strong>"
            "All defensive checks passed on exact verified head "
            f'<code class="inline-code">{_esc(_short_sha(reviewed_head))}</code>. '
            "ApprovaBot runs read-only and never submits a GitHub pull request approval "
            "or bypasses branch protection."
            "</div>"
        )
    else:
        badge = "Blocking Findings"
        heading = "FAIL — Blocking Findings Detected (Report-Only)"
        extra = (
            '<div class="banner-callout">'
            "<strong>Action recommended before merge</strong>"
            "High or critical defensive findings were verified against exact head "
            f'<code class="inline-code">{_esc(_short_sha(reviewed_head or expected_head))}</code>. '
            "Review evidence cards below; report-only preview does not modify PR approval state."
            "</div>"
        )

    detail_html = f"<p>{_esc(reason_detail)}</p>" if reason_detail else ""
    summary_html = (
        f"<p>{_esc(summary)}</p>" if summary and summary != reason_detail else ""
    )

    return (
        f'<section class="banner" data-testid="status-banner" '
        f'data-state="{_esc(banner_state)}" aria-labelledby="status-heading">'
        '<div class="banner-head">'
        f'<span class="banner-badge">{_esc(badge)}</span>'
        f'<code class="inline-code">{_esc(reason_code)}</code>'
        "</div>"
        f'<h2 id="status-heading">{_esc(heading)}</h2>'
        f"{detail_html}"
        f"{summary_html}"
        f"{extra}"
        "</section>"
    )


def _render_findings_section(report: dict[str, Any], state: dict[str, Any]) -> str:
    raw_findings = report.get("findings")
    findings: list[dict[str, Any]] = (
        [item for item in raw_findings if isinstance(item, dict)]
        if isinstance(raw_findings, list)
        else []
    )
    reviewed_head = str(report.get("reviewed_head_sha", "") or "")
    cards: list[str] = []

    for index, finding in enumerate(findings, start=1):
        raw_sev = str(finding.get("severity", "info") or "info").strip().lower()
        sev = raw_sev if raw_sev in VALID_SEVERITIES else "info"
        category = str(finding.get("category", "policy") or "policy").strip().lower()
        file_path = str(finding.get("file", "unknown") or "unknown").strip()
        raw_line = finding.get("line")
        line_str = (
            str(raw_line)
            if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line >= 1
            else "?"
        )
        raw_side = str(finding.get("side", "RIGHT") or "RIGHT").strip().upper()
        side = raw_side if raw_side in VALID_SIDES else "RIGHT"
        title = str(finding.get("title", "Untitled finding") or "Untitled finding")
        evidence = str(finding.get("evidence", "") or "")
        description = str(finding.get("description", "") or "")
        recommendation = str(finding.get("recommendation", "") or "")

        href, is_github = build_exact_source_href(report, finding)
        link_label = (
            f"Exact source at {_short_sha(reviewed_head)}"
            if is_github
            else "In-page source reference (head unverified)"
        )

        evidence_html = ""
        if evidence:
            evidence_html = (
                f'<div class="evidence-block" tabindex="0" role="region" '
                f'aria-label="Evidence snippet for finding {index}">'
                f"<pre><code>{_esc(evidence)}</code></pre>"
                "</div>"
            )
        else:
            evidence_html = (
                f'<div class="evidence-block" tabindex="0" role="region" '
                f'aria-label="Evidence summary for finding {index}">'
                "<pre><code>(no line snippet recorded)</code></pre>"
                "</div>"
            )

        stale_note = (
            '<p class="finding-copy"><strong>Superseded status:</strong> '
            "This finding belongs to a stale commit; regenerate a fresh report for the live head.</p>"
            if state["is_stale"]
            else ""
        )

        cards.append(
            f'<article class="finding-card" data-testid="finding-card" '
            f'data-severity="{_esc(sev)}">'
            '<div class="finding-header">'
            f'<span class="sev-pill sev-{_esc(sev)}">{_esc(sev)}</span>'
            f'<span class="cat-pill">{_esc(category)}</span>'
            "</div>"
            f'<h3 class="finding-title">{_esc(title)}</h3>'
            '<div class="finding-location">'
            f'<code class="inline-code">{_esc(file_path)}:{_esc(line_str)} ({_esc(side)})</code>'
            f'<a class="source-link" data-testid="exact-source-link" '
            f'href="{_esc(href)}" rel="noopener noreferrer">{_esc(link_label)}</a>'
            "</div>"
            f"{evidence_html}"
            f'<p class="finding-copy"><strong>Why it matters:</strong> {_esc(description)}</p>'
            f'<p class="finding-copy"><strong>Recommendation:</strong> {_esc(recommendation)}</p>'
            f"{stale_note}"
            "</article>"
        )

    if not cards:
        if state["is_unreviewed"]:
            empty_msg = (
                "No findings are displayed because no model inference ran (provider=none). "
                "This unreviewed state is NOT an approval and does not indicate zero defects."
            )
        elif state["banner_state"] == "verified-pass":
            empty_msg = (
                "Zero findings reported on verified head "
                f"{_short_sha(reviewed_head)}. Report-only preview only: human review "
                "and repository merge protections remain required."
            )
        else:
            empty_msg = "No evidence-backed findings are attached to this report."
        body_html = f'<div class="empty-state">{_esc(empty_msg)}</div>'
    else:
        body_html = "\n".join(cards)

    return (
        '<section id="source-ref" class="findings-section" '
        'data-testid="findings-list" aria-labelledby="findings-heading">'
        f'<h2 id="findings-heading">Evidence &amp; Exact-Source Findings '
        f'(<span data-testid="findings-count">{len(findings)}</span>)</h2>'
        f"{body_html}"
        "</section>"
    )


def render_report_html(
    report: dict[str, Any],
    state: dict[str, Any],
    *,
    active_scenario: str,
) -> str:
    """Render a complete, self-contained, WCAG-friendly HTML5 preview page."""
    repository = str(report.get("repository", "unknown/repository") or "unknown/repository")
    pr_number = report.get("pr_number", 0)
    enforcement_mode = str(report.get("enforcement_mode", "report-only") or "report-only")
    provider = str(report.get("provider", "none") or "none")
    model = str(report.get("model", "") or "")
    verdict = str(report.get("verdict", "FAIL") or "FAIL")
    reason_code = str(report.get("reason_code", "") or "UNKNOWN")
    exact_head_verified = bool(report.get("exact_head_verified", False))
    gate_passed = bool(report.get("gate_passed", False))
    report_sha256 = str(report.get("report_sha256", "") or "")

    expected_base = str(report.get("expected_base_sha", "") or "")
    reviewed_base = str(report.get("reviewed_base_sha", "") or "")
    expected_head = str(report.get("expected_head_sha", "") or "")
    reviewed_head = str(report.get("reviewed_head_sha", "") or "")
    live_head = str(report.get("live_head_sha", "") or "")

    raw_identity = report.get("reviewer_identity")
    identity = raw_identity if isinstance(raw_identity, dict) else {}
    app_slug = str(identity.get("app_slug", "approvabot-sandbox") or "approvabot-sandbox")
    bot_login = str(
        identity.get("bot_login", "approvabot-sandbox[bot]") or "approvabot-sandbox[bot]"
    )
    trust_zone = str(identity.get("trust_zone", "read-only-preview") or "read-only-preview")
    non_approval_notice = str(
        identity.get("non_approval_notice", DEFAULT_NON_APPROVAL_NOTICE)
        or DEFAULT_NON_APPROVAL_NOTICE
    )

    nav_links: list[str] = []
    for key, label, href in SCENARIO_NAV_ITEMS:
        current_attr = ' aria-current="page"' if active_scenario == key else ""
        nav_links.append(
            f'<a class="nav-link" href="{_esc(href)}"{current_attr}>{_esc(label)}</a>'
        )

    banner_html = _render_status_banner(report, state)
    findings_html = _render_findings_section(report, state)

    model_display = model if model else "none (no inference)"
    live_head_row = ""
    if live_head:
        live_head_row = (
            '<div class="meta-row">'
            "<dt>Live Head SHA</dt>"
            f'<dd><code data-testid="live-head-sha">{_esc(live_head)}</code></dd>'
            "</div>"
        )

    page_title = f"ApprovaBot Preview · {repository} #{pr_number} ({state['banner_state']})"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(page_title)}</title>
  <style>
{_render_css()}
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to review report</a>

  <header class="site-header">
    <div class="page-shell">
      <div class="header-top">
        <div class="brand-group">
          <span class="brand-name">ApprovaBot</span>
          <span class="pill pill-mode" data-testid="header-mode">{_esc(enforcement_mode)}</span>
          <span class="pill pill-loopback">loopback preview</span>
        </div>
        <div class="repo-meta" data-testid="header-repo">{_esc(repository)} #{_esc(pr_number)}</div>
      </div>

      <nav class="controls-bar" aria-label="Report scenarios" data-testid="scenario-nav">
        <div class="scenario-links">
          {"".join(nav_links)}
        </div>
        <button id="reload-report-btn" type="button" class="btn-reload">Reload active report</button>
      </nav>
      <p id="reload-status" class="live-status" role="status" aria-live="polite"></p>
    </div>
  </header>

  <main id="main-content" class="page-shell" tabindex="-1">
    <h1 class="page-title">Pull Request #{_esc(pr_number)} Defensive Review Report</h1>

    {banner_html}

    <div class="summary-grid">
      <section class="card" data-testid="reviewer-identity" aria-labelledby="identity-heading">
        <h2 id="identity-heading">Reviewer Identity &amp; Trust Boundary</h2>
        <dl class="meta-list">
          <div class="meta-row">
            <dt>Bot Login</dt>
            <dd><code class="inline-code">{_esc(bot_login)}</code></dd>
          </div>
          <div class="meta-row">
            <dt>App Slug</dt>
            <dd><code>{_esc(app_slug)}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Trust Zone</dt>
            <dd><code>{_esc(trust_zone)}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Enforcement Mode</dt>
            <dd><span class="pill pill-mode">{_esc(enforcement_mode)}</span></dd>
          </div>
          <div class="meta-row">
            <dt>Provider</dt>
            <dd><code>{_esc(provider)}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Model</dt>
            <dd><code>{_esc(model_display)}</code></dd>
          </div>
        </dl>
        <div class="non-approval-box">
          <strong>Non-Approval Notice</strong>
          {_esc(non_approval_notice)}
        </div>
      </section>

      <section class="card" data-testid="commit-verification" aria-labelledby="commit-heading">
        <h2 id="commit-heading">Commit Binding &amp; Report Integrity</h2>
        <dl class="meta-list">
          <div class="meta-row">
            <dt>Verdict / Reason</dt>
            <dd><code class="inline-code">{_esc(verdict)}</code> · <code>{_esc(reason_code)}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Exact Head Verified</dt>
            <dd>{"Yes" if exact_head_verified else "No"}</dd>
          </div>
          <div class="meta-row">
            <dt>Gate Passed</dt>
            <dd>{"Yes" if gate_passed else "No"}</dd>
          </div>
          <div class="meta-row">
            <dt>Expected Head SHA</dt>
            <dd><code data-testid="expected-head-sha">{_esc(expected_head or "none")}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Reviewed Head SHA</dt>
            <dd><code data-testid="reviewed-head-sha">{_esc(reviewed_head or "none")}</code></dd>
          </div>
          {live_head_row}
          <div class="meta-row">
            <dt>Expected Base SHA</dt>
            <dd><code>{_esc(expected_base or "none")}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Reviewed Base SHA</dt>
            <dd><code>{_esc(reviewed_base or "none")}</code></dd>
          </div>
          <div class="meta-row">
            <dt>Report SHA-256</dt>
            <dd><code data-testid="report-sha256">{_esc(report_sha256)}</code></dd>
          </div>
        </dl>
      </section>
    </div>

    {findings_html}
  </main>

  <footer class="site-footer">
    <div class="page-shell footer-inner">
      <span>ApprovaBot local read-only preview · loopback only · zero external network calls</span>
      <span>Report digest: <code>{_esc(report_sha256[:16])}</code></span>
    </div>
  </footer>

  <script>
{_render_js()}
  </script>
</body>
</html>
"""


def render_error_html(status_code: int, message: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ApprovaBot Preview · Error {status_code}</title>
  <style>
{_render_css()}
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to error details</a>
  <main id="main-content" class="page-shell" tabindex="-1">
    <section class="banner" data-testid="status-banner" data-state="blocking-findings">
      <h1>Error {status_code}</h1>
      <p>{_esc(message)}</p>
      <p><a href="/">Return to active report</a></p>
    </section>
  </main>
</body>
</html>
"""


class PreviewHTTPServer(http.server.ThreadingHTTPServer):
    """Loopback-only threaded HTTP server with explicit graceful shutdown."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[http.server.BaseHTTPRequestHandler],
        *,
        active_report_path: Path,
        reports_dir: Path,
        stop_event: threading.Event,
        verbose: bool = False,
    ) -> None:
        self.active_report_path = active_report_path
        self.reports_dir = reports_dir
        self.stop_event = stop_event
        self.verbose = verbose
        super().__init__(server_address, handler_class)

    def request_shutdown(self) -> None:
        self.stop_event.set()


class PreviewHTTPServerV6(PreviewHTTPServer):
    address_family = socket.AF_INET6


class PreviewRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving live-reloaded HTML/JSON preview endpoints."""

    server: PreviewHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if getattr(self.server, "verbose", False):
            super().log_message(format, *args)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str | None = None,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.send_response(status)
        for header, value in SECURITY_HEADERS:
            self.send_header(header, value)
        for header, value in extra_headers:
            self.send_header(header, value)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        encoded = (json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8")
        self._send_bytes(
            status,
            encoded,
            content_type="application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _send_html(self, status: int, markup: str) -> None:
        encoded = markup.encode("utf-8")
        self._send_bytes(status, encoded, content_type="text/html; charset=utf-8")

    def _parse_scenario_param(self, query: str) -> str | None:
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        values = params.get("scenario")
        if not values:
            return None
        return values[0]

    def _reject_non_loopback(self) -> bool:
        if is_loopback_request(self.headers.get("Host"), self.headers.get("Origin")):
            return False
        self._send_json(403, {"ok": False, "error": "Forbidden: non-loopback Host or Origin"})
        return True

    def do_GET(self) -> None:  # noqa: N802
        if self._reject_non_loopback():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/favicon.ico":
            self._send_bytes(204, b"")
            return

        if path == "/__control/shutdown":
            self._send_json(
                405,
                {"ok": False, "error": "Method not allowed; use POST /__control/shutdown"},
                extra_headers=(("Allow", "POST"),),
            )
            return

        if path == "/healthz":
            try:
                report, _ = load_report_from_disk(self.server.active_report_path)
                digest = report["report_sha256"]
            except (OSError, ValueError, json.JSONDecodeError):
                digest = ""
            self._send_json(
                200,
                {
                    "ok": True,
                    "mode": "report-only-preview",
                    "pid": os.getpid(),
                    "report_sha256": digest,
                },
            )
            return

        if path in ("/", "/api/report"):
            scenario = self._parse_scenario_param(parsed.query)
            try:
                target_path, active_scenario = resolve_report_path(
                    scenario=scenario,
                    active_report_path=self.server.active_report_path,
                    reports_dir=self.server.reports_dir,
                )
            except ValueError as exc:
                if path == "/api/report":
                    self._send_json(400, {"ok": False, "error": str(exc)})
                else:
                    self._send_html(400, render_error_html(400, str(exc)))
                return

            try:
                report, state = load_report_from_disk(target_path)
            except FileNotFoundError:
                msg = "Requested report fixture file was not found."
                if path == "/api/report":
                    self._send_json(404, {"ok": False, "error": msg})
                else:
                    self._send_html(404, render_error_html(404, msg))
                return
            except (OSError, ValueError, json.JSONDecodeError):
                msg = "Report file could not be parsed as a valid JSON object."
                if path == "/api/report":
                    self._send_json(500, {"ok": False, "error": msg})
                else:
                    self._send_html(500, render_error_html(500, msg))
                return

            if path == "/api/report":
                payload = dict(report)
                payload["is_stale"] = state["is_stale"]
                payload["is_unreviewed"] = state["is_unreviewed"]
                payload["banner_state"] = state["banner_state"]
                payload["active_scenario"] = active_scenario
                self._send_json(200, payload)
                return

            markup = render_report_html(report, state, active_scenario=active_scenario)
            self._send_html(200, markup)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self._reject_non_loopback():
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/__control/shutdown":
            self._send_json(404, {"ok": False, "error": "Not found"})
            return

        raw_len = self.headers.get("Content-Length", "0")
        try:
            content_len = max(0, min(4096, int(raw_len)))
        except ValueError:
            content_len = 0
        if content_len:
            self.rfile.read(content_len)

        self._send_json(200, {"ok": True, "shutting_down": True})
        timer = threading.Timer(0.04, self.server.request_shutdown)
        timer.daemon = True
        timer.start()


def _format_url(host: str, port: int) -> str:
    if ":" in host:
        return f"http://[{host}]:{port}/"
    return f"http://{host}:{port}/"


def _remove_file_quietly(path: Path | None) -> None:
    if path is None:
        return
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the strictly loopback ApprovaBot local preview server."
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind address only (127.0.0.1, localhost, or ::1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Port to bind (default: 0 for ephemeral OS port).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=_default_report_path(),
        help="Path to the active normalized report JSON file.",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=_default_reports_dir(),
        help="Directory containing allowlisted preset fixture JSON files.",
    )
    parser.add_argument(
        "--pid-file",
        type=Path,
        default=None,
        help="Optional PID file path written on startup and removed on teardown.",
    )
    parser.add_argument(
        "--ready-file",
        type=Path,
        default=None,
        help="Optional JSON readiness file written atomically once bound and removed on teardown.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Emit per-request HTTP access logs to stderr.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        host = validate_loopback_host(args.host)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.port < 0 or args.port > 65535:
        print(f"error: --port must be between 0 and 65535, got {args.port}", file=sys.stderr)
        return 2

    report_path = args.report.resolve()
    reports_dir = args.reports_dir.resolve()
    try:
        initial_report, _ = load_report_from_disk(report_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: failed to load --report {report_path}: {exc}", file=sys.stderr)
        return 2

    stop_event = threading.Event()
    server_cls = PreviewHTTPServerV6 if host == "::1" else PreviewHTTPServer
    try:
        httpd = server_cls(
            (host, args.port),
            PreviewRequestHandler,
            active_report_path=report_path,
            reports_dir=reports_dir,
            stop_event=stop_event,
            verbose=args.verbose,
        )
    except OSError as exc:
        print(f"error: unable to bind {host}:{args.port}: {exc}", file=sys.stderr)
        return 2

    bound_port = int(httpd.server_address[1])
    url = _format_url(host, bound_port)
    pid = os.getpid()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)

    serve_thread = threading.Thread(
        target=httpd.serve_forever,
        kwargs={"poll_interval": 0.05},
        name="approvabot-preview-httpd",
        daemon=True,
    )

    try:
        serve_thread.start()

        if args.pid_file is not None:
            write_file_atomic(args.pid_file, f"{pid}\n")

        if args.ready_file is not None:
            ready_payload = {
                "url": url,
                "host": host,
                "port": bound_port,
                "pid": pid,
                "report_path": str(report_path),
                "report_sha256": initial_report["report_sha256"],
            }
            write_file_atomic(
                args.ready_file,
                json.dumps(ready_payload, indent=2, ensure_ascii=True) + "\n",
            )

        print(
            json.dumps(
                {
                    "ok": True,
                    "url": url,
                    "host": host,
                    "port": bound_port,
                    "pid": pid,
                    "report_sha256": initial_report["report_sha256"],
                },
                ensure_ascii=True,
            ),
            flush=True,
        )

        while not stop_event.is_set():
            stop_event.wait(timeout=0.1)
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        httpd.shutdown()
        serve_thread.join(timeout=5.0)
        httpd.server_close()
        _remove_file_quietly(args.ready_file)
        _remove_file_quietly(args.pid_file)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
