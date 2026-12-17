"""Fail-closed, read-only Claude Code OAuth CLI advisory pilot provider (stdlib only)."""

from __future__ import annotations

import json
import math
import os
import re
import selectors
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from claude_review_gate.models import (
    VALID_CATEGORIES,
    VALID_SEVERITIES,
    VALID_SIDES,
    VALID_VERDICTS,
    VERDICT_SCHEMA_VERSION,
)
from claude_review_gate.policy import is_valid_model_id
from claude_review_gate.provider import (
    ProviderCapabilities,
    ProviderRegistry,
    ProviderResponse,
    ReviewProvider,
    ReviewRequest,
    build_default_registry,
)
from claude_review_gate.sanitize import (
    MAX_ERROR_DETAIL_CHARS,
    _reject_duplicate_json_keys,
    sanitize_error_detail,
)

OAUTH_CLI_PROVIDER_NAME = "claude-oauth-cli"

_SUBTYPE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_SAFE_SYSTEM_PATH_DIRS: tuple[str, ...] = (
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
)
_EMPTY_MCP_CONFIG_JSON = '{"mcpServers":{}}'
_LOCKED_SETTINGS_JSON = '{"disableAllHooks":true,"enableAllProjectMcpServers":false}'

DEFAULT_VERDICT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "defensive_review_only",
        "reviewed_head_sha",
        "reviewed_base_sha",
        "verdict",
        "summary",
        "findings",
    ],
    "properties": {
        "schema_version": {
            "type": "string",
            "const": VERDICT_SCHEMA_VERSION,
        },
        "defensive_review_only": {
            "type": "boolean",
            "const": True,
        },
        "reviewed_head_sha": {
            "type": "string",
            "pattern": "^[0-9a-f]{40}$",
        },
        "reviewed_base_sha": {
            "type": "string",
            "pattern": "^[0-9a-f]{40}$",
        },
        "verdict": {
            "type": "string",
            "enum": sorted(VALID_VERDICTS),
        },
        "summary": {
            "type": "string",
            "minLength": 1,
            "maxLength": 4000,
        },
        "findings": {
            "type": "array",
            "maxItems": 100,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "severity",
                    "category",
                    "file",
                    "line",
                    "side",
                    "title",
                    "evidence",
                    "description",
                    "recommendation",
                ],
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": sorted(VALID_SEVERITIES),
                    },
                    "category": {
                        "type": "string",
                        "enum": sorted(VALID_CATEGORIES),
                    },
                    "file": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "line": {
                        "type": "integer",
                        "minimum": 1,
                    },
                    "side": {
                        "type": "string",
                        "enum": sorted(VALID_SIDES),
                    },
                    "title": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 300,
                    },
                    "evidence": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 500,
                    },
                    "description": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 2000,
                    },
                    "recommendation": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 2000,
                    },
                },
            },
        },
    },
}


@dataclass(frozen=True)
class SubprocessResult:
    """Bounded subprocess execution result."""

    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    stdout_overflow: bool = False
    stderr_overflow: bool = False


SubprocessRunner = Callable[
    [list[str], bytes, str, dict[str, str], float, int, int],
    SubprocessResult,
]


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_valid_oauth_token(token: Any) -> bool:
    """Accept only non-empty printable ASCII without whitespace or control characters."""
    if not isinstance(token, str) or not token:
        return False
    return not any(ch.isspace() or ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in token)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Unsupported JSON constant rejected: {token!r}")


def _is_within_directory(candidate: Path, root: Path) -> bool:
    return candidate == root or root in candidate.parents


def _is_path_in_workspace(candidate: Path, workspace_root: Path | None) -> bool:
    """Return True if candidate or its resolved target resides within workspace_root."""
    if workspace_root is None:
        return False
    try:
        parent_resolved = candidate.parent.resolve()
        lexical_in_real_parent = parent_resolved / candidate.name
        if _is_within_directory(lexical_in_real_parent, workspace_root):
            return True
        resolved = candidate.resolve()
        if _is_within_directory(resolved, workspace_root):
            return True
    except (OSError, ValueError):
        # Fail closed if path resolution fails.
        return True
    return False


def _resolve_workspace_root(workspace_dir: str) -> tuple[bool, Path | None]:
    """Resolve optional workspace directory path; return (ok, resolved_path)."""
    if not isinstance(workspace_dir, str):
        return False, None
    cleaned = workspace_dir.strip()
    if not cleaned:
        return True, None
    if _has_control_chars(cleaned):
        return False, None
    try:
        return True, Path(cleaned).resolve()
    except (OSError, ValueError):
        return False, None


def _write_private_file(path: Path, content: str) -> None:
    """Atomically create a 0o600 UTF-8 file."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(path), flags, 0o600)
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(content)
    os.chmod(path, 0o600)


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Force-kill the entire child process group and reap the child process."""
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass


def _close_selector_stream(sel: selectors.BaseSelector, stream: Any) -> None:
    if stream is None:
        return
    try:
        sel.unregister(stream)
    except (KeyError, ValueError):
        pass
    try:
        stream.close()
    except OSError:
        pass


def _run_bounded_subprocess(
    argv: list[str],
    stdin_bytes: bytes,
    cwd: str,
    env: dict[str, str],
    timeout_seconds: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
) -> SubprocessResult:
    """Run a subprocess with shell=False, bounded I/O, monotonic deadline, and SIGKILL pgid cleanup."""
    sel = selectors.DefaultSelector()
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            shell=False,
            start_new_session=True,
            bufsize=0,
        )
    except Exception:
        sel.close()
        raise

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    timed_out = False
    stdout_overflow = False
    stderr_overflow = False
    returncode = -signal.SIGKILL

    try:
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)

        sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        stdin_offset = 0
        if stdin_bytes:
            os.set_blocking(proc.stdin.fileno(), False)
            sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
        else:
            proc.stdin.close()

        deadline = time.monotonic() + timeout_seconds

        with memoryview(stdin_bytes) as stdin_view:
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break

                events = sel.select(timeout=min(remaining, 0.05))
                if not events:
                    continue

                for key, _mask in events:
                    tag = key.data
                    if tag == "stdin":
                        try:
                            written = os.write(
                                key.fd,
                                stdin_view[stdin_offset : stdin_offset + 65536],
                            )
                        except BlockingIOError:
                            continue
                        except (BrokenPipeError, OSError):
                            _close_selector_stream(sel, proc.stdin)
                            continue
                        if written <= 0:
                            _close_selector_stream(sel, proc.stdin)
                        else:
                            stdin_offset += written
                            if stdin_offset >= len(stdin_bytes):
                                _close_selector_stream(sel, proc.stdin)
                    elif tag == "stdout":
                        to_read = min(65536, (max_stdout_bytes - len(stdout_buf)) + 1)
                        try:
                            chunk = os.read(key.fd, to_read)
                        except BlockingIOError:
                            continue
                        except OSError:
                            _close_selector_stream(sel, proc.stdout)
                            continue
                        if not chunk:
                            _close_selector_stream(sel, proc.stdout)
                        else:
                            stdout_buf.extend(chunk)
                            if len(stdout_buf) > max_stdout_bytes:
                                stdout_overflow = True
                                break
                    elif tag == "stderr":
                        to_read = min(65536, (max_stderr_bytes - len(stderr_buf)) + 1)
                        try:
                            chunk = os.read(key.fd, to_read)
                        except BlockingIOError:
                            continue
                        except OSError:
                            _close_selector_stream(sel, proc.stderr)
                            continue
                        if not chunk:
                            _close_selector_stream(sel, proc.stderr)
                        else:
                            stderr_buf.extend(chunk)
                            if len(stderr_buf) > max_stderr_bytes:
                                stderr_overflow = True
                                break

                if stdout_overflow or stderr_overflow:
                    break

        if timed_out or stdout_overflow or stderr_overflow:
            _kill_process_group(proc)
            returncode = proc.returncode if proc.returncode is not None else -signal.SIGKILL
        else:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                returncode = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(proc)
                returncode = proc.returncode if proc.returncode is not None else -signal.SIGKILL
    finally:
        _close_selector_stream(sel, proc.stdin)
        _close_selector_stream(sel, proc.stdout)
        _close_selector_stream(sel, proc.stderr)
        sel.close()
        if proc.returncode is None:
            _kill_process_group(proc)

    return SubprocessResult(
        returncode=returncode,
        stdout=bytes(stdout_buf[:max_stdout_bytes]) if stdout_overflow else bytes(stdout_buf),
        stderr=bytes(stderr_buf[:max_stderr_bytes]) if stderr_overflow else bytes(stderr_buf),
        timed_out=timed_out,
        stdout_overflow=stdout_overflow,
        stderr_overflow=stderr_overflow,
    )


class ClaudeCodeOAuthCLIProvider(ReviewProvider):
    """Advisory-only, fail-closed Claude Code OAuth CLI review provider."""

    name = OAUTH_CLI_PROVIDER_NAME
    capabilities = ProviderCapabilities(
        name=OAUTH_CLI_PROVIDER_NAME,
        enforcement_capable=False,
        requires_model=True,
        requires_secret=True,
        read_only_enforced=True,
    )

    def __init__(
        self,
        oauth_token: str = "",
        pilot_enabled: bool = False,
        executable_path: str | None = None,
        timeout_seconds: float = 120.0,
        max_prompt_bytes: int = 1_048_576,
        max_stdout_bytes: int = 1_048_576,
        max_stderr_bytes: int = 65_536,
        workspace_dir: str | None = None,
        subprocess_runner: SubprocessRunner | None = None,
    ) -> None:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a positive finite number")
        for field_name, limit in (
            ("max_prompt_bytes", max_prompt_bytes),
            ("max_stdout_bytes", max_stdout_bytes),
            ("max_stderr_bytes", max_stderr_bytes),
        ):
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError(f"{field_name} must be a positive integer")

        self._oauth_token = oauth_token if isinstance(oauth_token, str) else ""
        self._pilot_enabled = pilot_enabled is True
        self._executable_path = executable_path
        self._timeout_seconds = float(timeout_seconds)
        self._max_prompt_bytes = max_prompt_bytes
        self._max_stdout_bytes = max_stdout_bytes
        self._max_stderr_bytes = max_stderr_bytes
        self._workspace_dir = workspace_dir
        self._subprocess_runner = subprocess_runner or _run_bounded_subprocess

    def _error_response(
        self,
        *,
        reason_code: str,
        detail: str,
        model: str,
        stop_reason: str = "",
    ) -> ProviderResponse:
        safe_detail = sanitize_error_detail(
            detail,
            secrets=(self._oauth_token,),
            max_chars=MAX_ERROR_DETAIL_CHARS,
            fallback=reason_code,
        )
        return ProviderResponse(
            ok=False,
            raw_text="",
            reason_code=reason_code,
            reason_detail=safe_detail,
            provider_name=self.name,
            model=model,
            stop_reason=stop_reason,
        )

    def _effective_workspace_dir(self) -> str:
        if self._workspace_dir is not None:
            return self._workspace_dir
        return os.environ.get("GITHUB_WORKSPACE", "")

    def _resolve_executable(
        self, workspace_root: Path | None
    ) -> tuple[str | None, str]:
        """Resolve and validate the Claude CLI binary path outside caller workspace."""
        if self._executable_path is not None:
            raw_exe = self._executable_path
            if (
                not isinstance(raw_exe, str)
                or not raw_exe
                or raw_exe.strip() != raw_exe
                or _has_control_chars(raw_exe)
            ):
                return None, "Configured Claude CLI executable path is empty or invalid"
            candidate = Path(raw_exe)
            if _is_path_in_workspace(candidate, workspace_root):
                return None, "Refusing to execute Claude CLI binary inside caller workspace"
            try:
                resolved = candidate.resolve()
            except (OSError, ValueError):
                return None, "Failed to resolve configured Claude CLI executable path"
            if _is_path_in_workspace(resolved, workspace_root):
                return None, "Refusing to execute Claude CLI binary inside caller workspace"
            if not resolved.is_file() or not os.access(resolved, os.X_OK):
                return None, "Configured Claude CLI path is not an existing executable file"
            return str(resolved), ""

        raw_path = os.environ.get("PATH", "")
        safe_dirs: list[str] = []
        seen: set[str] = set()
        for entry in raw_path.split(os.pathsep):
            if not entry or entry.strip() != entry or entry in {".", "./"}:
                continue
            if _has_control_chars(entry) or not os.path.isabs(entry):
                continue
            entry_path = Path(entry)
            if _is_path_in_workspace(entry_path, workspace_root):
                continue
            try:
                resolved_dir = entry_path.resolve()
            except (OSError, ValueError):
                continue
            if _is_path_in_workspace(resolved_dir, workspace_root):
                continue
            if not resolved_dir.is_dir():
                continue
            dir_str = str(resolved_dir)
            if dir_str not in seen:
                seen.add(dir_str)
                safe_dirs.append(dir_str)

        if not safe_dirs:
            return None, "Claude CLI executable not found in sanitized PATH"

        found = shutil.which("claude", path=os.pathsep.join(safe_dirs))
        if not found:
            return None, "Claude CLI executable not found in sanitized PATH"

        candidate = Path(found)
        if _is_path_in_workspace(candidate, workspace_root):
            return None, "Refusing to execute Claude CLI binary inside caller workspace"
        try:
            resolved = candidate.resolve()
        except (OSError, ValueError):
            return None, "Failed to resolve discovered Claude CLI executable path"
        if _is_path_in_workspace(resolved, workspace_root):
            return None, "Refusing to execute Claude CLI binary inside caller workspace"
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            return None, "Discovered Claude CLI path is not an existing executable file"
        return str(resolved), ""

    def _build_isolated_env(
        self,
        *,
        resolved_exe: str,
        home_dir: Path,
        xdg_config: Path,
        xdg_cache: Path,
        xdg_data: Path,
        claude_config: Path,
        tmp_dir: Path,
        workspace_root: Path | None,
    ) -> dict[str, str]:
        """Construct a minimal allowlist-only environment for the Claude CLI child."""
        path_entries: list[str] = []
        seen_paths: set[str] = set()

        def _add_path_dir(dir_path: Path) -> None:
            if _is_path_in_workspace(dir_path, workspace_root):
                return
            try:
                resolved = dir_path.resolve()
            except (OSError, ValueError):
                return
            if _is_path_in_workspace(resolved, workspace_root):
                return
            if not resolved.is_dir():
                return
            dir_str = str(resolved)
            if dir_str not in seen_paths:
                seen_paths.add(dir_str)
                path_entries.append(dir_str)

        for sys_dir in _SAFE_SYSTEM_PATH_DIRS:
            _add_path_dir(Path(sys_dir))
        _add_path_dir(Path(resolved_exe).parent)

        env: dict[str, str] = {
            "PATH": os.pathsep.join(path_entries),
            "HOME": str(home_dir),
            "XDG_CONFIG_HOME": str(xdg_config),
            "XDG_CACHE_HOME": str(xdg_cache),
            "XDG_DATA_HOME": str(xdg_data),
            "CLAUDE_CONFIG_DIR": str(claude_config),
            "TMPDIR": str(tmp_dir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "NO_COLOR": "1",
            "CLAUDE_CODE_OAUTH_TOKEN": self._oauth_token,
            "CLAUDE_CODE_SAFE_MODE": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_AUTOUPDATER": "1",
            "DISABLE_TELEMETRY": "1",
            "DISABLE_ERROR_REPORTING": "1",
        }

        for cert_key, expect_file in (("SSL_CERT_FILE", True), ("SSL_CERT_DIR", False)):
            raw_val = os.environ.get(cert_key)
            if (
                not isinstance(raw_val, str)
                or not raw_val
                or raw_val.strip() != raw_val
                or _has_control_chars(raw_val)
                or not os.path.isabs(raw_val)
            ):
                continue
            cert_path = Path(raw_val)
            if _is_path_in_workspace(cert_path, workspace_root):
                continue
            try:
                resolved_cert = cert_path.resolve()
            except (OSError, ValueError):
                continue
            if _is_path_in_workspace(resolved_cert, workspace_root):
                continue
            if expect_file and resolved_cert.is_file():
                env[cert_key] = str(resolved_cert)
            elif not expect_file and resolved_cert.is_dir():
                env[cert_key] = str(resolved_cert)

        return env

    def _parse_cli_envelope(self, res: SubprocessResult, *, model: str) -> ProviderResponse:
        """Strictly validate Claude CLI JSON result envelope and extract structured_output."""
        if res.timed_out:
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI timed out",
                model=model,
            )

        if (
            res.stdout_overflow
            or res.stderr_overflow
            or not isinstance(res.stdout, (bytes, bytearray))
            or not isinstance(res.stderr, (bytes, bytearray))
            or len(res.stdout) > self._max_stdout_bytes
            or len(res.stderr) > self._max_stderr_bytes
        ):
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI output exceeded maximum byte limit",
                model=model,
            )

        if isinstance(res.returncode, bool) or not isinstance(res.returncode, int):
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI exited with invalid status",
                model=model,
            )

        if res.returncode != 0:
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail=f"Claude CLI exited with non-zero status ({res.returncode})",
                model=model,
            )

        try:
            decoded = bytes(res.stdout).decode("utf-8")
            envelope = json.loads(
                decoded,
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI stdout was not valid strict UTF-8 JSON",
                model=model,
            )

        if not isinstance(envelope, dict):
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI stdout must be a JSON object",
                model=model,
            )

        if envelope.get("type") != "result":
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI envelope did not report type='result'",
                model=model,
            )

        if envelope.get("is_error") is not False:
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI envelope reported an error state",
                model=model,
            )

        subtype = envelope.get("subtype")
        if subtype != "success":
            if isinstance(subtype, str) and _SUBTYPE_TOKEN_RE.fullmatch(subtype):
                detail = f"Claude CLI did not complete successfully (subtype={subtype})"
            else:
                detail = "Claude CLI did not complete successfully"
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail=detail,
                model=model,
            )

        num_turns = envelope.get("num_turns")
        if type(num_turns) is not int or num_turns != 1:
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI envelope must confirm exactly num_turns=1",
                model=model,
            )

        if "permission_denials" in envelope:
            denials = envelope["permission_denials"]
            if not isinstance(denials, list) or len(denials) != 0:
                return self._error_response(
                    reason_code="PROVIDER_ERROR",
                    detail="Claude CLI reported denied tool/permission request",
                    model=model,
                )

        normalized_stop_reason = ""
        if "stop_reason" in envelope and envelope["stop_reason"] is not None:
            stop_reason = envelope["stop_reason"]
            if stop_reason == "max_tokens":
                return self._error_response(
                    reason_code="PROVIDER_OUTPUT_TRUNCATED",
                    detail="Claude CLI response stopped at max_tokens (truncated output); failing closed",
                    model=model,
                    stop_reason="max_tokens",
                )
            if stop_reason == "tool_use":
                return self._error_response(
                    reason_code="PROVIDER_ERROR",
                    detail="Claude CLI response stopped for tool_use; tools are forbidden",
                    model=model,
                    stop_reason="tool_use",
                )
            if stop_reason != "end_turn":
                return self._error_response(
                    reason_code="PROVIDER_ERROR",
                    detail="Claude CLI response reported unexpected stop_reason",
                    model=model,
                )
            normalized_stop_reason = "end_turn"

        if envelope.get("tool_use") or envelope.get("tool_calls"):
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Claude CLI envelope contained forbidden tool request fields",
                model=model,
            )

        model_usage = envelope.get("modelUsage")
        if not isinstance(model_usage, dict) or len(model_usage) != 1:
            return self._error_response(
                reason_code="MODEL_MISMATCH",
                detail="Claude CLI modelUsage did not confirm a single model",
                model=model,
                stop_reason=normalized_stop_reason,
            )

        observed_raw = next(iter(model_usage.keys()))
        if not isinstance(observed_raw, str):
            return self._error_response(
                reason_code="MODEL_MISMATCH",
                detail="Claude CLI modelUsage key was not a valid model string",
                model=model,
                stop_reason=normalized_stop_reason,
            )
        observed_model = observed_raw.strip()
        if observed_model != model:
            return self._error_response(
                reason_code="MODEL_MISMATCH",
                detail="Claude CLI modelUsage did not match the configured model",
                model=model,
                stop_reason=normalized_stop_reason,
            )

        if "structured_output" not in envelope or not isinstance(
            envelope["structured_output"], dict
        ):
            return self._error_response(
                reason_code="MALFORMED_VERDICT",
                detail="Claude CLI response missing structured_output JSON object",
                model=observed_model,
                stop_reason=normalized_stop_reason,
            )

        try:
            serialized = json.dumps(envelope["structured_output"], allow_nan=False)
        except (TypeError, ValueError):
            return self._error_response(
                reason_code="MALFORMED_VERDICT",
                detail="Claude CLI structured_output could not be serialized as strict JSON",
                model=observed_model,
                stop_reason=normalized_stop_reason,
            )

        return ProviderResponse(
            ok=True,
            raw_text=serialized,
            reason_code="OK",
            reason_detail="Claude Code OAuth CLI structured output received",
            provider_name=self.name,
            model=observed_model,
            stop_reason=normalized_stop_reason,
        )

    def review(self, request: ReviewRequest) -> ProviderResponse:
        """Execute a strictly read-only, isolated Claude Code OAuth CLI review."""
        model = request.model.strip() if isinstance(request.model, str) else ""

        if not self._pilot_enabled:
            return self._error_response(
                reason_code="PROVIDER_DISABLED",
                detail="Claude Code OAuth CLI pilot is disabled (set CLAUDE_OAUTH_PILOT_ENABLED=true to opt in)",
                model=model,
            )

        if not _is_valid_oauth_token(self._oauth_token):
            return self._error_response(
                reason_code="PROVIDER_NOT_CONFIGURED",
                detail="CLAUDE_CODE_OAUTH_TOKEN is missing, empty, or contains invalid characters; failing closed",
                model=model,
            )

        if not is_valid_model_id(model):
            return self._error_response(
                reason_code="MODEL_REQUIRED",
                detail=f"An explicit pinned Claude model identifier is required for provider {self.name!r}",
                model=model,
            )

        if not isinstance(request.user_prompt, str) or not isinstance(request.system_prompt, str):
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="Review prompt and system prompt must be strings",
                model=model,
            )

        if "\x00" in request.system_prompt:
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail="System prompt contains forbidden NUL byte",
                model=model,
            )

        prompt_bytes = request.user_prompt.encode("utf-8")
        if len(prompt_bytes) > self._max_prompt_bytes:
            return self._error_response(
                reason_code="PROVIDER_ERROR",
                detail=f"Review prompt exceeded maximum size ({self._max_prompt_bytes} bytes)",
                model=model,
            )

        ws_ok, workspace_root = _resolve_workspace_root(self._effective_workspace_dir())
        if not ws_ok:
            return self._error_response(
                reason_code="PROVIDER_NOT_CONFIGURED",
                detail="Invalid GITHUB_WORKSPACE path configuration; failing closed",
                model=model,
            )

        resolved_exe, exe_err = self._resolve_executable(workspace_root)
        if resolved_exe is None:
            return self._error_response(
                reason_code="PROVIDER_NOT_CONFIGURED",
                detail=exe_err,
                model=model,
            )

        compact_schema_json = json.dumps(
            DEFAULT_VERDICT_JSON_SCHEMA,
            separators=(",", ":"),
            sort_keys=True,
        )

        with tempfile.TemporaryDirectory(prefix="crg-oauth-") as tmp_root_str:
            os.chmod(tmp_root_str, 0o700)
            tmp_root = Path(tmp_root_str)

            empty_cwd = tmp_root / "empty_cwd"
            home_dir = tmp_root / "home"
            xdg_config = tmp_root / "xdg_config"
            xdg_cache = tmp_root / "xdg_cache"
            xdg_data = tmp_root / "xdg_data"
            claude_config = tmp_root / "claude_config"
            tmp_dir = tmp_root / "tmp"

            for sub in (
                empty_cwd,
                home_dir,
                xdg_config,
                xdg_cache,
                xdg_data,
                claude_config,
                tmp_dir,
            ):
                sub.mkdir(mode=0o700)
                os.chmod(sub, 0o700)

            empty_mcp_path = tmp_root / "empty_mcp.json"
            locked_settings_path = tmp_root / "locked_settings.json"
            _write_private_file(empty_mcp_path, _EMPTY_MCP_CONFIG_JSON)
            _write_private_file(locked_settings_path, _LOCKED_SETTINGS_JSON)

            argv = [
                resolved_exe,
                "-p",
                "--safe-mode",
                "--restricted",
                "--tools",
                "",
                "--strict-mcp-config",
                "--mcp-config",
                str(empty_mcp_path),
                "--setting-sources",
                "",
                "--settings",
                str(locked_settings_path),
                "--disable-slash-commands",
                "--no-session-persistence",
                "--no-chrome",
                "--prompt-suggestions",
                "false",
                "--permission-mode",
                "dontAsk",
                "--permission-prompts",
                "none",
                "--input-format",
                "text",
                "--output-format",
                "json",
                "--json-schema",
                compact_schema_json,
                "--model",
                model,
                "--system-prompt",
                request.system_prompt,
            ]

            isolated_env = self._build_isolated_env(
                resolved_exe=resolved_exe,
                home_dir=home_dir,
                xdg_config=xdg_config,
                xdg_cache=xdg_cache,
                xdg_data=xdg_data,
                claude_config=claude_config,
                tmp_dir=tmp_dir,
                workspace_root=workspace_root,
            )

            try:
                res = self._subprocess_runner(
                    argv,
                    prompt_bytes,
                    str(empty_cwd),
                    isolated_env,
                    self._timeout_seconds,
                    self._max_stdout_bytes,
                    self._max_stderr_bytes,
                )
            except (OSError, ValueError) as exc:
                return self._error_response(
                    reason_code="PROVIDER_ERROR",
                    detail=f"Claude CLI invocation failed: {type(exc).__name__}",
                    model=model,
                )

        return self._parse_cli_envelope(res, model=model)


def build_oauth_pilot_registry(
    oauth_provider_factory: Callable[[str], ReviewProvider] | None = None,
    *,
    oauth_token: str = "",
    pilot_enabled: bool = False,
    executable_path: str | None = None,
    timeout_seconds: float = 120.0,
    max_prompt_bytes: int = 1_048_576,
    max_stdout_bytes: int = 1_048_576,
    max_stderr_bytes: int = 65_536,
    workspace_dir: str | None = None,
    subprocess_runner: SubprocessRunner | None = None,
) -> ProviderRegistry:
    """Build an isolated ProviderRegistry with claude-oauth-cli without mutating DEFAULT_REGISTRY."""
    registry = build_default_registry()
    factory = oauth_provider_factory or (
        lambda _api_key: ClaudeCodeOAuthCLIProvider(
            oauth_token=oauth_token,
            pilot_enabled=pilot_enabled,
            executable_path=executable_path,
            timeout_seconds=timeout_seconds,
            max_prompt_bytes=max_prompt_bytes,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            workspace_dir=workspace_dir,
            subprocess_runner=subprocess_runner,
        )
    )
    registry.register(ClaudeCodeOAuthCLIProvider.capabilities, factory)
    return registry
