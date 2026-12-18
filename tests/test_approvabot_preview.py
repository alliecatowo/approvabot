"""Offline regression tests for the ApprovaBot loopback preview generator and server."""

from __future__ import annotations

import json
import os
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
GENERATE_SCRIPT = SCRIPTS_DIR / "approvabot-preview-generate.py"
SERVER_SCRIPT = SCRIPTS_DIR / "approvabot-preview-server.py"
FIXTURES_DIR = REPO_ROOT / "examples" / "approvabot-preview"

EXPECTED_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
EXTERNAL_ASSET_PATTERNS = (
    re.compile(r"<link\b[^>]*\bhref\s*=\s*[\"']https?://", re.IGNORECASE),
    re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']https?://", re.IGNORECASE),
    re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']https?://", re.IGNORECASE),
    re.compile(r"url\(\s*[\"']?https?://", re.IGNORECASE),
    re.compile(r"@import\s+[\"']?https?://", re.IGNORECASE),
)


def _python_env(*, with_src: bool = True) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if with_src:
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
    else:
        env.pop("PYTHONPATH", None)
    return env


def _http_request(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    timeout: float = 5.0,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read()
            return status, headers, body
    except urllib.error.HTTPError as exc:
        try:
            status = int(exc.code)
            headers = {k.lower(): v for k, v in exc.headers.items()}
            body = exc.read()
            return status, headers, body
        finally:
            exc.close()


def _wait_for_ready_file(
    ready_file: Path, proc: subprocess.Popen[str], timeout: float = 10.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stdout, stderr = proc.communicate(timeout=2)
            raise AssertionError(
                f"Preview server exited early with code {proc.returncode}.\n"
                f"stdout: {stdout}\nstderr: {stderr}"
            )
        if ready_file.exists():
            raw = ready_file.read_text(encoding="utf-8")
            if raw.strip():
                return json.loads(raw)
        time.sleep(0.03)
    raise AssertionError(f"Timed out waiting for readiness file {ready_file}")


class _ManagedPreviewServer:
    """Context manager ensuring every preview server process is reaped cleanly."""

    def __init__(
        self,
        *,
        report_path: Path,
        ready_file: Path,
        pid_file: Path,
        host: str = "127.0.0.1",
        port: int = 0,
        reports_dir: Path = FIXTURES_DIR,
    ) -> None:
        self.report_path = report_path
        self.ready_file = ready_file
        self.pid_file = pid_file
        self.host = host
        self.port = port
        self.reports_dir = reports_dir
        self.proc: subprocess.Popen[str] | None = None
        self.ready_info: dict[str, Any] = {}

    def start(self) -> dict[str, Any]:
        cmd = [
            sys.executable,
            "-B",
            "-W",
            "error",
            str(SERVER_SCRIPT),
            "--host",
            self.host,
            "--port",
            str(self.port),
            "--report",
            str(self.report_path),
            "--reports-dir",
            str(self.reports_dir),
            "--pid-file",
            str(self.pid_file),
            "--ready-file",
            str(self.ready_file),
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_python_env(with_src=True),
        )
        self.ready_info = _wait_for_ready_file(self.ready_file, self.proc)
        return self.ready_info

    def stop_via_http(self) -> tuple[int, dict[str, Any], int]:
        assert self.proc is not None
        url = self.ready_info["url"].rstrip("/") + "/__control/shutdown"
        status, _, body = _http_request(url, method="POST", data=b"")
        payload = json.loads(body.decode("utf-8"))
        rc = self.wait_and_close()
        return status, payload, rc

    def stop_via_sigterm(self) -> int:
        assert self.proc is not None
        self.proc.send_signal(signal.SIGTERM)
        return self.wait_and_close()

    def wait_and_close(self, timeout: float = 10.0) -> int:
        assert self.proc is not None
        try:
            self.proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.communicate(timeout=5)
            raise
        return int(self.proc.returncode)

    def cleanup(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.communicate(timeout=5)
        else:
            if self.proc.stdout is not None:
                self.proc.stdout.close()
            if self.proc.stderr is not None:
                self.proc.stderr.close()
        self.proc = None

    def __enter__(self) -> _ManagedPreviewServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()


class TestPreviewFixturesAndGenerator(unittest.TestCase):
    """Verify normalized fixtures and deterministic atomic generator behavior."""

    def test_tracked_fixtures_match_generator_deterministically(self) -> None:
        scenarios = ("normal", "missing-provider", "stale-head", "fresh-recovered")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for scenario in scenarios:
                tracked_path = FIXTURES_DIR / f"report-{scenario}.json"
                self.assertTrue(tracked_path.is_file(), f"Missing fixture {tracked_path}")
                tracked_bytes = tracked_path.read_text(encoding="utf-8")

                out_with_src = tmp / f"src-{scenario}.json"
                res_src = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-W",
                        "error",
                        str(GENERATE_SCRIPT),
                        "--scenario",
                        scenario,
                        "--output",
                        str(out_with_src),
                    ],
                    capture_output=True,
                    text=True,
                    env=_python_env(with_src=True),
                    check=False,
                )
                self.assertEqual(res_src.returncode, 0, res_src.stderr)
                self.assertEqual(out_with_src.read_text(encoding="utf-8"), tracked_bytes)

                out_stdlib = tmp / f"stdlib-{scenario}.json"
                res_stdlib = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-W",
                        "error",
                        str(GENERATE_SCRIPT),
                        "--scenario",
                        scenario,
                        "--output",
                        str(out_stdlib),
                    ],
                    capture_output=True,
                    text=True,
                    env=_python_env(with_src=False),
                    check=False,
                )
                self.assertEqual(res_stdlib.returncode, 0, res_stdlib.stderr)
                self.assertEqual(out_stdlib.read_text(encoding="utf-8"), tracked_bytes)

            leftover_tmp = [p for p in tmp.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover_tmp, [])

    def test_fixture_contract_fields_and_stale_to_fresh_sha_alignment(self) -> None:
        normal = json.loads((FIXTURES_DIR / "report-normal.json").read_text(encoding="utf-8"))
        missing = json.loads(
            (FIXTURES_DIR / "report-missing-provider.json").read_text(encoding="utf-8")
        )
        stale = json.loads((FIXTURES_DIR / "report-stale-head.json").read_text(encoding="utf-8"))
        fresh = json.loads(
            (FIXTURES_DIR / "report-fresh-recovered.json").read_text(encoding="utf-8")
        )

        # Normal report contract
        self.assertEqual(normal["repository"], "example-org/sample-service")
        self.assertEqual(normal["pr_number"], 42)
        for field in (
            "expected_base_sha",
            "reviewed_base_sha",
            "expected_head_sha",
            "reviewed_head_sha",
        ):
            self.assertRegex(normal[field], SHA40_RE)
        self.assertEqual(normal["expected_head_sha"], normal["reviewed_head_sha"])
        self.assertEqual(normal["expected_base_sha"], normal["reviewed_base_sha"])
        self.assertEqual(normal["verdict"], "FAIL")
        self.assertEqual(normal["reason_code"], "BLOCKING_FINDINGS")
        self.assertEqual(normal["enforcement_mode"], "report-only")
        self.assertFalse(normal["gate_passed"])
        self.assertTrue(normal["exact_head_verified"])
        self.assertEqual(normal["provider"], "anthropic")
        self.assertEqual(normal["model"], "claude-sonnet-4-5-20250929")
        self.assertEqual(normal["source_links_base"], "https://github.com/example-org/sample-service")
        self.assertEqual(normal["reviewer_identity"]["app_slug"], "approvabot-sandbox")
        self.assertEqual(normal["reviewer_identity"]["bot_login"], "approvabot-sandbox[bot]")
        self.assertEqual(normal["reviewer_identity"]["trust_zone"], "read-only-preview")
        self.assertIn("Does not approve or merge", normal["reviewer_identity"]["non_approval_notice"])
        self.assertEqual(len(normal["findings"]), 2)
        for finding in normal["findings"]:
            for key in (
                "severity",
                "category",
                "file",
                "line",
                "side",
                "title",
                "evidence",
                "description",
                "recommendation",
            ):
                self.assertIn(key, finding)
        self.assertRegex(normal["report_sha256"], SHA64_RE)

        # Missing provider contract
        self.assertEqual(missing["provider"], "none")
        self.assertEqual(missing["model"], "")
        self.assertEqual(missing["verdict"], "FAIL")
        self.assertEqual(missing["reason_code"], "PROVIDER_DISABLED")
        self.assertFalse(missing["exact_head_verified"])
        self.assertFalse(missing["gate_passed"])
        self.assertEqual(missing["enforcement_mode"], "report-only")
        self.assertIn("No model inference", missing["summary"])
        self.assertIn("NOT an approval", missing["summary"])

        # Stale-head and fresh-recovered alignment
        self.assertEqual(stale["verdict"], "FAIL")
        self.assertEqual(stale["reason_code"], "HEAD_SHA_MISMATCH_PRE")
        self.assertFalse(stale["exact_head_verified"])
        self.assertFalse(stale["gate_passed"])
        self.assertRegex(stale["live_head_sha"], SHA40_RE)
        self.assertRegex(stale["live_base_sha"], SHA40_RE)
        self.assertNotEqual(stale["expected_head_sha"], stale["live_head_sha"])

        self.assertEqual(fresh["verdict"], "PASS")
        self.assertEqual(fresh["reason_code"], "APPROVED")
        self.assertTrue(fresh["exact_head_verified"])
        self.assertTrue(fresh["gate_passed"])
        self.assertEqual(fresh["enforcement_mode"], "report-only")
        self.assertEqual(fresh["findings"], [])
        self.assertEqual(fresh["expected_head_sha"], fresh["reviewed_head_sha"])
        self.assertEqual(fresh["expected_head_sha"], fresh["live_head_sha"])
        self.assertEqual(fresh["live_head_sha"], stale["live_head_sha"])

    def test_generator_sha_overrides_and_validation(self) -> None:
        custom_head = "9999000099990000999900009999000099990000"
        custom_base = "8888000088880000888800008888000088880000"
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "custom.json"
            ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-W",
                    "error",
                    str(GENERATE_SCRIPT),
                    "--scenario",
                    "fresh-recovered",
                    "--head-sha",
                    custom_head,
                    "--base-sha",
                    custom_base,
                    "--output",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                env=_python_env(with_src=True),
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["expected_head_sha"], custom_head)
            self.assertEqual(loaded["reviewed_head_sha"], custom_head)
            self.assertEqual(loaded["live_head_sha"], custom_head)
            self.assertEqual(loaded["expected_base_sha"], custom_base)

            bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-W",
                    "error",
                    str(GENERATE_SCRIPT),
                    "--scenario",
                    "normal",
                    "--head-sha",
                    "not-a-sha",
                    "--output",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                env=_python_env(with_src=True),
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("40-character", bad.stderr)


class TestPreviewServerSecurityAndRendering(unittest.TestCase):
    """Verify loopback enforcement, security headers, zero external assets, and XSS escaping."""

    def _assert_security_headers(self, headers: dict[str, str]) -> None:
        self.assertEqual(headers.get("content-security-policy"), EXPECTED_CSP)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(headers.get("cache-control"), "no-store")

    def test_loopback_host_enforcement_rejects_non_loopback_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for bad_host in ("0.0.0.0", "192.0.2.10", "example.com", "::"):
                ready_file = tmp / f"ready-{bad_host.replace(':', '_')}.json"
                pid_file = tmp / f"pid-{bad_host.replace(':', '_')}.pid"
                res = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-W",
                        "error",
                        str(SERVER_SCRIPT),
                        "--host",
                        bad_host,
                        "--port",
                        "0",
                        "--report",
                        str(FIXTURES_DIR / "report-normal.json"),
                        "--ready-file",
                        str(ready_file),
                        "--pid-file",
                        str(pid_file),
                    ],
                    capture_output=True,
                    text=True,
                    env=_python_env(with_src=True),
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"Host {bad_host!r} should be rejected")
                self.assertIn("non-loopback", res.stderr.lower())
                self.assertFalse(ready_file.exists())
                self.assertFalse(pid_file.exists())

    def test_rejects_dns_rebinding_host_and_cross_origin_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            with _ManagedPreviewServer(
                report_path=FIXTURES_DIR / "report-normal.json",
                ready_file=tmp / "ready.json",
                pid_file=tmp / "server.pid",
            ) as srv:
                base_url = srv.ready_info["url"].rstrip("/")
                port = srv.ready_info["port"]

                for host in (f"attacker.example:{port}", "attacker.example", f"127.0.0.1.nip.io:{port}"):
                    status, _, _ = _http_request(f"{base_url}/api/report", headers={"Host": host})
                    self.assertEqual(status, 403, f"Host {host!r} must be rejected")

                status, _, _ = _http_request(
                    f"{base_url}/api/report", headers={"Origin": "https://attacker.example"}
                )
                self.assertEqual(status, 403)

                status, _, _ = _http_request(
                    f"{base_url}/__control/shutdown",
                    method="POST",
                    data=b"",
                    headers={"Origin": "https://attacker.example"},
                )
                self.assertEqual(status, 403)
                self.assertIsNone(srv.proc.poll(), "cross-origin shutdown must not stop the server")

                status, _, _ = _http_request(
                    f"{base_url}/api/report", headers={"Origin": f"http://localhost:{port}"}
                )
                self.assertEqual(status, 200)

                status, payload, rc = srv.stop_via_http()
                self.assertEqual(status, 200)
                self.assertTrue(payload["shutting_down"])
                self.assertEqual(rc, 0)

    def test_all_presets_endpoints_headers_and_zero_external_assets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            ready_file = tmp / "ready.json"
            pid_file = tmp / "server.pid"

            with _ManagedPreviewServer(
                report_path=FIXTURES_DIR / "report-normal.json",
                ready_file=ready_file,
                pid_file=pid_file,
            ) as srv:
                ready = srv.ready_info
                base_url = ready["url"].rstrip("/")
                self.assertEqual(ready["host"], "127.0.0.1")
                self.assertGreater(ready["port"], 0)
                self.assertEqual(ready["pid"], int(pid_file.read_text(encoding="utf-8").strip()))
                self.assertRegex(ready["report_sha256"], SHA64_RE)

                # /healthz
                status, headers, body = _http_request(f"{base_url}/healthz")
                self.assertEqual(status, 200)
                self._assert_security_headers(headers)
                health = json.loads(body.decode("utf-8"))
                self.assertTrue(health["ok"])
                self.assertEqual(health["mode"], "report-only-preview")
                self.assertEqual(health["pid"], ready["pid"])
                self.assertEqual(health["report_sha256"], ready["report_sha256"])

                # /favicon.ico returns clean 204 (no console 404 in Chromium/WebKit)
                fav_status, fav_headers, _ = _http_request(f"{base_url}/favicon.ico")
                self.assertEqual(fav_status, 204)
                self._assert_security_headers(fav_headers)

                # GET /__control/shutdown rejected with 405
                bad_method_status, bad_method_headers, _ = _http_request(
                    f"{base_url}/__control/shutdown", method="GET"
                )
                self.assertEqual(bad_method_status, 405)
                self._assert_security_headers(bad_method_headers)
                self.assertEqual(bad_method_headers.get("allow"), "POST")

                # Path traversal & invalid scenarios rejected with 400
                for bad_scenario in ("../report-normal.json", "../../etc/passwd", "unknown"):
                    s_html, h_html, _ = _http_request(
                        f"{base_url}/?scenario={bad_scenario}"
                    )
                    self.assertEqual(s_html, 400)
                    self._assert_security_headers(h_html)
                    s_api, h_api, _ = _http_request(
                        f"{base_url}/api/report?scenario={bad_scenario}"
                    )
                    self.assertEqual(s_api, 400)
                    self._assert_security_headers(h_api)

                expected_states = (
                    ("normal", "blocking-findings", False, False),
                    ("missing-provider", "unreviewed", False, True),
                    ("stale-head", "stale", True, False),
                    ("fresh-recovered", "verified-pass", False, False),
                )

                for scenario, banner_state, is_stale, is_unreviewed in expected_states:
                    api_status, api_headers, api_body = _http_request(
                        f"{base_url}/api/report?scenario={scenario}"
                    )
                    self.assertEqual(api_status, 200)
                    self._assert_security_headers(api_headers)
                    api_data = json.loads(api_body.decode("utf-8"))
                    self.assertEqual(api_data["is_stale"], is_stale)
                    self.assertEqual(api_data["is_unreviewed"], is_unreviewed)
                    self.assertEqual(api_data["banner_state"], banner_state)
                    self.assertRegex(api_data["report_sha256"], SHA64_RE)

                    page_status, page_headers, page_body = _http_request(
                        f"{base_url}/?scenario={scenario}"
                    )
                    self.assertEqual(page_status, 200)
                    self._assert_security_headers(page_headers)
                    markup = page_body.decode("utf-8")

                    for pattern in EXTERNAL_ASSET_PATTERNS:
                        self.assertIsNone(
                            pattern.search(markup),
                            f"External resource reference found in {scenario}: {pattern.pattern}",
                        )

                    self.assertIn('class="skip-link" href="#main-content"', markup)
                    self.assertIn('data-testid="reviewer-identity"', markup)
                    self.assertIn("approvabot-sandbox[bot]", markup)
                    self.assertIn("Non-Approval Notice", markup)
                    self.assertIn('data-testid="scenario-nav"', markup)
                    self.assertIn('id="reload-report-btn"', markup)
                    self.assertIn('aria-live="polite"', markup)
                    self.assertIn('data-testid="findings-list"', markup)
                    self.assertIn(f'data-state="{banner_state}"', markup)

                    if scenario == "normal":
                        expected_blob = (
                            "https://github.com/example-org/sample-service/blob/"
                            f"{api_data['reviewed_head_sha']}/src/service/account_lookup.py#L64"
                        )
                        self.assertIn('data-testid="exact-source-link"', markup)
                        self.assertIn(f'href="{expected_blob}"', markup)
                        self.assertIn('rel="noopener noreferrer"', markup)
                    elif scenario == "missing-provider":
                        self.assertIn("UNREVIEWED — Provider Unavailable", markup)
                        self.assertIn("No model inference", markup)
                    elif scenario == "stale-head":
                        self.assertIn("STALE REPORT", markup)
                        self.assertIn(api_data["live_head_sha"], markup)
                        self.assertIn("approvabot-preview-generate.py", markup)
                    elif scenario == "fresh-recovered":
                        self.assertIn("Report-Only (Not a GitHub Approval)", markup)

                shutdown_status, shutdown_body, rc = srv.stop_via_http()
                self.assertEqual(shutdown_status, 200)
                self.assertEqual(shutdown_body, {"ok": True, "shutting_down": True})
                self.assertEqual(rc, 0)

            self.assertFalse(ready_file.exists())
            self.assertFalse(pid_file.exists())

    def test_xss_escaping_and_exact_source_fallback(self) -> None:
        xss_payload = '<script>alert("xss")</script>'
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            synthetic_path = tmp / "xss-report.json"
            synthetic_report = {
                "schema_version": "1.0",
                "repository": f'example-org/{xss_payload}',
                "pr_number": 99,
                "expected_base_sha": "1111000011110000111100001111000011110000",
                "reviewed_base_sha": "",
                "expected_head_sha": "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222",
                "reviewed_head_sha": "not-a-valid-sha",
                "verdict": "FAIL",
                "reason_code": "BLOCKING_FINDINGS",
                "reason_detail": f"Detail {xss_payload}",
                "enforcement_mode": "report-only",
                "gate_passed": False,
                "exact_head_verified": False,
                "provider": "anthropic",
                "model": f"model-{xss_payload}",
                "reviewer_identity": {
                    "app_slug": "approvabot-sandbox",
                    "bot_login": f"bot-{xss_payload}",
                    "trust_zone": "read-only-preview",
                    "non_approval_notice": f"Notice {xss_payload}",
                },
                "source_links_base": "javascript:alert(1)",
                "summary": f"Summary {xss_payload}",
                "findings": [
                    {
                        "severity": "high",
                        "category": "security",
                        "file": f"src/{xss_payload}.py",
                        "line": 12,
                        "side": "RIGHT",
                        "title": f"Title {xss_payload}",
                        "evidence": f"code = '{xss_payload}'",
                        "description": f"Desc {xss_payload}",
                        "recommendation": f"Rec {xss_payload}",
                    }
                ],
            }
            synthetic_path.write_text(json.dumps(synthetic_report), encoding="utf-8")

            with _ManagedPreviewServer(
                report_path=synthetic_path,
                ready_file=tmp / "ready.json",
                pid_file=tmp / "server.pid",
            ) as srv:
                base_url = srv.ready_info["url"].rstrip("/")
                status, headers, body = _http_request(f"{base_url}/")
                self.assertEqual(status, 200)
                self._assert_security_headers(headers)
                markup = body.decode("utf-8")

                self.assertNotIn(xss_payload, markup)
                self.assertNotIn("javascript:alert(1)", markup)
                self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", markup)
                self.assertIn('data-testid="exact-source-link" href="#source-ref"', markup)

                shutdown_status, _, rc = srv.stop_via_http()
                self.assertEqual(shutdown_status, 200)
                self.assertEqual(rc, 0)

    def test_exact_source_url_encoding_and_host_allowlist_rules(self) -> None:
        valid_sha = "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            report_path = tmp / "source-links.json"
            report_data = {
                "schema_version": "1.0",
                "repository": "example-org/sample-service",
                "pr_number": 7,
                "expected_base_sha": "1111000011110000111100001111000011110000",
                "reviewed_base_sha": "1111000011110000111100001111000011110000",
                "expected_head_sha": valid_sha,
                "reviewed_head_sha": valid_sha,
                "verdict": "FAIL",
                "reason_code": "BLOCKING_FINDINGS",
                "enforcement_mode": "report-only",
                "gate_passed": False,
                "exact_head_verified": True,
                "provider": "anthropic",
                "model": "claude-sonnet-4-5-20250929",
                "source_links_base": "https://github.com/example-org/sample-service",
                "findings": [
                    {
                        "severity": "high",
                        "category": "security",
                        "file": "src/my module/account check.py",
                        "line": 10,
                        "side": "RIGHT",
                        "title": "URL encoded file path",
                        "evidence": "run()",
                        "description": "Spaces must be percent-encoded.",
                        "recommendation": "Check exact link.",
                    },
                    {
                        "severity": "medium",
                        "category": "policy",
                        "file": "../outside.py",
                        "line": 5,
                        "side": "RIGHT",
                        "title": "Traversal path must fall back",
                        "evidence": "bad()",
                        "description": "Must never link outside repository.",
                        "recommendation": "Reject traversal.",
                    },
                ],
            }
            report_path.write_text(json.dumps(report_data), encoding="utf-8")

            with _ManagedPreviewServer(
                report_path=report_path,
                ready_file=tmp / "ready.json",
                pid_file=tmp / "server.pid",
                host="localhost",
            ) as srv:
                self.assertEqual(srv.ready_info["host"], "localhost")
                base_url = srv.ready_info["url"].rstrip("/")
                status, headers, body = _http_request(f"{base_url}/")
                self.assertEqual(status, 200)
                self._assert_security_headers(headers)
                markup = body.decode("utf-8")

                expected_encoded = (
                    f"https://github.com/example-org/sample-service/blob/{valid_sha}/"
                    "src/my%20module/account%20check.py#L10"
                )
                self.assertIn(f'href="{expected_encoded}"', markup)
                self.assertIn('data-testid="exact-source-link" href="#source-ref"', markup)

                shutdown_status, _, rc = srv.stop_via_http()
                self.assertEqual(shutdown_status, 200)
                self.assertEqual(rc, 0)


class TestPreviewLiveRecoveryTeardownAndRerun(unittest.TestCase):
    """Prove stale->fresh live recovery, clean HTTP shutdown teardown, and clean rerun."""

    def test_stale_to_fresh_live_recovery_teardown_and_clean_rerun(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            active_report = tmp / "active-report.json"
            ready_file = tmp / "preview.ready.json"
            pid_file = tmp / "preview.pid"

            shutil.copyfile(FIXTURES_DIR / "report-stale-head.json", active_report)

            # First run: start on stale report, recover live on disk, tear down cleanly via HTTP
            with _ManagedPreviewServer(
                report_path=active_report,
                ready_file=ready_file,
                pid_file=pid_file,
            ) as srv1:
                base_url_1 = srv1.ready_info["url"].rstrip("/")
                first_pid = srv1.ready_info["pid"]

                # Confirm stale state before recovery
                api_status, _, api_body = _http_request(f"{base_url_1}/api/report")
                self.assertEqual(api_status, 200)
                stale_api = json.loads(api_body.decode("utf-8"))
                self.assertTrue(stale_api["is_stale"])
                self.assertEqual(stale_api["banner_state"], "stale")
                stale_sha256 = stale_api["report_sha256"]
                target_live_head = stale_api["live_head_sha"]

                page_status, _, page_body = _http_request(f"{base_url_1}/")
                self.assertEqual(page_status, 200)
                stale_html = page_body.decode("utf-8")
                self.assertIn('data-state="stale"', stale_html)
                self.assertIn(stale_sha256, stale_html)

                # Overwrite active report atomically using generator CLI while server stays up
                gen = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-W",
                        "error",
                        str(GENERATE_SCRIPT),
                        "--scenario",
                        "fresh-recovered",
                        "--output",
                        str(active_report),
                    ],
                    capture_output=True,
                    text=True,
                    env=_python_env(with_src=True),
                    check=False,
                )
                self.assertEqual(gen.returncode, 0, gen.stderr)

                # Confirm live disk reload immediately reflects fresh-recovered state
                api_status2, _, api_body2 = _http_request(f"{base_url_1}/api/report")
                self.assertEqual(api_status2, 200)
                fresh_api = json.loads(api_body2.decode("utf-8"))
                self.assertFalse(fresh_api["is_stale"])
                self.assertFalse(fresh_api["is_unreviewed"])
                self.assertEqual(fresh_api["banner_state"], "verified-pass")
                self.assertEqual(fresh_api["verdict"], "PASS")
                self.assertTrue(fresh_api["exact_head_verified"])
                self.assertEqual(fresh_api["reviewed_head_sha"], target_live_head)
                self.assertNotEqual(fresh_api["report_sha256"], stale_sha256)

                page_status2, _, page_body2 = _http_request(f"{base_url_1}/")
                self.assertEqual(page_status2, 200)
                fresh_html = page_body2.decode("utf-8")
                self.assertIn('data-state="verified-pass"', fresh_html)
                self.assertIn(target_live_head, fresh_html)
                self.assertIn(fresh_api["report_sha256"], fresh_html)
                self.assertIn("Report-Only (Not a GitHub Approval)", fresh_html)

                health_status, _, health_body = _http_request(f"{base_url_1}/healthz")
                self.assertEqual(health_status, 200)
                self.assertEqual(
                    json.loads(health_body.decode("utf-8"))["report_sha256"],
                    fresh_api["report_sha256"],
                )

                # Explicit clean teardown via POST /__control/shutdown
                shutdown_status, shutdown_payload, rc1 = srv1.stop_via_http()
                self.assertEqual(shutdown_status, 200)
                self.assertEqual(shutdown_payload, {"ok": True, "shutting_down": True})
                self.assertEqual(rc1, 0)

            self.assertFalse(ready_file.exists())
            self.assertFalse(pid_file.exists())

            # Clean second start (rerun) on a fresh ephemeral port reusing same pid/ready paths
            with _ManagedPreviewServer(
                report_path=active_report,
                ready_file=ready_file,
                pid_file=pid_file,
            ) as srv2:
                self.assertNotEqual(srv2.ready_info["pid"], first_pid)
                base_url_2 = srv2.ready_info["url"].rstrip("/")
                status2, _, body2 = _http_request(f"{base_url_2}/healthz")
                self.assertEqual(status2, 200)
                health2 = json.loads(body2.decode("utf-8"))
                self.assertTrue(health2["ok"])
                self.assertEqual(health2["report_sha256"], fresh_api["report_sha256"])

                # Also verify clean SIGTERM teardown removes pid & ready files and exits 0
                rc2 = srv2.stop_via_sigterm()
                self.assertEqual(rc2, 0)

            self.assertFalse(ready_file.exists())
            self.assertFalse(pid_file.exists())


if __name__ == "__main__":
    unittest.main()
