"""Read-only GitHub REST API client using Python stdlib (GET only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable

from .models import REPO_RE, DiffBundle, DiffFile
from .policy import is_valid_sha


class GitHubAPIError(RuntimeError):
    """Raised when a read-only GitHub API request fails or returns invalid data."""


class GitHubReadOnlyClient:
    """Strictly read-only GitHub REST API v3 client (HTTP GET only)."""

    def __init__(
        self,
        token: str,
        *,
        api_url: str = "https://api.github.com",
        timeout_seconds: float = 15.0,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        cleaned_url = api_url.rstrip("/")
        if not cleaned_url.startswith("https://"):
            raise GitHubAPIError(f"Refusing non-HTTPS GitHub API URL: {api_url!r}")
        self._token = token.strip()
        self._api_url = cleaned_url
        self._timeout_seconds = timeout_seconds
        self._opener = opener or self._default_opener

    @staticmethod
    def _default_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()

    def _get_json(self, path: str) -> dict[str, Any]:
        if not path.startswith("/"):
            raise GitHubAPIError(f"Invalid API path: {path!r}")
        url = f"{self._api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "claude-review-gate/0.1.0",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            status, body = self._opener(req, self._timeout_seconds)
        except urllib.error.HTTPError as exc:
            raise GitHubAPIError(f"GitHub GET {path} failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubAPIError(f"GitHub GET {path} failed: {exc}") from exc

        if status < 200 or status >= 300:
            raise GitHubAPIError(f"GitHub GET {path} returned unexpected HTTP {status}")

        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubAPIError(f"GitHub GET {path} returned invalid JSON") from exc

        if not isinstance(parsed, dict):
            raise GitHubAPIError(f"GitHub GET {path} did not return a JSON object")
        return parsed

    @staticmethod
    def _validate_repo(repository: str) -> str:
        repo = repository.strip()
        if not REPO_RE.fullmatch(repo):
            raise GitHubAPIError(f"Invalid repository identifier: {repository!r}")
        return repo

    def get_pull_request(self, repository: str, pr_number: int) -> dict[str, Any]:
        """Fetch live pull request metadata via read-only GET."""
        repo = self._validate_repo(repository)
        if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
            raise GitHubAPIError(f"Invalid pull request number: {pr_number!r}")
        return self._get_json(f"/repos/{repo}/pulls/{pr_number}")

    def get_compare_diff(
        self,
        repository: str,
        base_sha: str,
        head_sha: str,
        *,
        max_files: int,
        max_diff_bytes: int,
    ) -> tuple[DiffBundle | None, str, str]:
        """Fetch immutable SHA-to-SHA compare diff, failing closed on oversized/truncated diffs."""
        repo = self._validate_repo(repository)
        if not is_valid_sha(base_sha) or not is_valid_sha(head_sha):
            return None, "INVALID_HEAD_SHA", "Base and head must be valid 40-char lowercase hex SHAs"

        payload = self._get_json(f"/repos/{repo}/compare/{base_sha}...{head_sha}")
        raw_files = payload.get("files")
        if not isinstance(raw_files, list):
            return None, "DIFF_UNAVAILABLE", "GitHub compare response missing 'files' list"

        if len(raw_files) == 0:
            return None, "EMPTY_DIFF", "Compare diff contains zero changed files"

        if len(raw_files) > max_files:
            return (
                None,
                "TOO_MANY_FILES",
                f"Changed file count ({len(raw_files)}) exceeds max_files ({max_files})",
            )

        total_bytes = 0
        parsed_files: list[DiffFile] = []
        for item in raw_files:
            if not isinstance(item, dict):
                return None, "DIFF_UNAVAILABLE", "Malformed file entry in compare response"
            filename = str(item.get("filename") or "").strip()
            status = str(item.get("status") or "").strip()
            additions = int(item.get("additions") or 0)
            deletions = int(item.get("deletions") or 0)
            changes = int(item.get("changes") or 0)
            patch_raw = item.get("patch")

            if not filename:
                return None, "DIFF_UNAVAILABLE", "File entry missing filename"

            if patch_raw is None:
                if changes > 0 or status in {"added", "modified", "removed"}:
                    return (
                        None,
                        "DIFF_TOO_LARGE",
                        f"Patch omitted/truncated by GitHub for {filename!r}; failing closed",
                    )
                patch = ""
            elif not isinstance(patch_raw, str):
                return None, "DIFF_UNAVAILABLE", f"Invalid patch type for {filename!r}"
            else:
                patch = patch_raw

            total_bytes += len(patch.encode("utf-8"))
            if total_bytes > max_diff_bytes:
                return (
                    None,
                    "DIFF_TOO_LARGE",
                    f"Cumulative diff bytes ({total_bytes}) exceeds max_diff_bytes ({max_diff_bytes})",
                )

            parsed_files.append(
                DiffFile(
                    filename=filename,
                    status=status,
                    additions=additions,
                    deletions=deletions,
                    changes=changes,
                    patch=patch,
                )
            )

        return (
            DiffBundle(
                repository=repo,
                base_sha=base_sha,
                head_sha=head_sha,
                files=tuple(parsed_files),
                total_bytes=total_bytes,
            ),
            "OK",
            f"Fetched {len(parsed_files)} file(s), {total_bytes} byte(s)",
        )
