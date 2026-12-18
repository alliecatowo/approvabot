"""Deterministic integrity hashing and trust-root checks for the pinned engine."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .models import DIGEST_RE, SHA_RE, TRUSTED_ENGINE_REPOSITORY

_IGNORED_DIRS = frozenset({"__pycache__"})
_IGNORED_SUFFIXES = (".pyc", ".pyo")
_IGNORED_NAMES = frozenset({".DS_Store"})


def compute_engine_digest(package_dir: Path) -> str:
    """Compute a deterministic SHA-256 manifest digest of all files in package_dir.

    Refuses symlinks and empty packages to enforce fail-closed trust-root integrity.
    """
    root = package_dir.resolve()
    if not root.is_dir():
        raise ValueError(f"Engine package directory does not exist: {package_dir}")

    entries: list[tuple[str, Path]] = []

    def _walk(current: Path) -> None:
        for child in sorted(current.iterdir(), key=lambda p: p.name):
            if child.name in _IGNORED_NAMES:
                continue
            if child.is_symlink():
                raise ValueError(f"Symlink rejected inside trusted engine package: {child}")
            if child.is_dir():
                if child.name in _IGNORED_DIRS:
                    continue
                _walk(child)
            elif child.is_file():
                if child.name.endswith(_IGNORED_SUFFIXES):
                    continue
                rel = child.relative_to(root).as_posix()
                entries.append((rel, child))
            else:
                raise ValueError(f"Unsupported non-regular file in engine package: {child}")

    _walk(root)
    entries.sort(key=lambda pair: pair[0])

    if not any(rel == "__init__.py" for rel, _ in entries):
        raise ValueError(f"Engine package missing __init__.py: {package_dir}")

    hasher = hashlib.sha256()
    for rel, path in entries:
        data = path.read_bytes()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(str(len(data)).encode("ascii"))
        hasher.update(b"\x00")
        hasher.update(data)
    return hasher.hexdigest()


def verify_engine_trust_root(
    *,
    action_path: str,
    expected_sha: str,
    expected_digest: str,
    action_repository: str = "",
    action_ref: str = "",
    github_workspace: str = "",
) -> Path:
    """Verify action repository/SHA/workspace isolation and package SHA-256 digest.

    Returns the verified engine `src` directory path.
    """
    if not SHA_RE.fullmatch(expected_sha.strip()):
        raise ValueError(f"expected_engine_sha must be a 40-char lowercase hex SHA: {expected_sha!r}")
    if not DIGEST_RE.fullmatch(expected_digest.strip()):
        raise ValueError(
            f"expected_engine_digest must be a 64-char lowercase hex SHA-256: {expected_digest!r}"
        )

    cleaned_repo = action_repository.strip()
    if cleaned_repo and cleaned_repo != TRUSTED_ENGINE_REPOSITORY:
        raise ValueError(
            f"Untrusted action repository {cleaned_repo!r}; expected {TRUSTED_ENGINE_REPOSITORY!r}"
        )

    cleaned_ref = action_ref.strip()
    if cleaned_ref and cleaned_ref != expected_sha.strip():
        raise ValueError(
            f"Untrusted action ref {cleaned_ref!r}; expected pinned SHA {expected_sha.strip()!r}"
        )

    if not action_path.strip():
        raise ValueError("ENGINE_ACTION_PATH is missing")
    resolved_action = Path(action_path).resolve()
    if len(resolved_action.parents) < 3:
        raise ValueError(f"Invalid action path layout: {resolved_action}")
    engine_root = resolved_action.parents[2]

    if github_workspace.strip():
        workspace = Path(github_workspace).resolve()
        if engine_root == workspace or workspace in engine_root.parents:
            raise ValueError(
                "Refusing to execute engine from caller GITHUB_WORKSPACE directory"
            )

    src_dir = engine_root / "src"
    pkg_dir = src_dir / "claude_review_gate"
    actual_digest = compute_engine_digest(pkg_dir)
    if actual_digest != expected_digest.strip():
        raise ValueError(
            f"Engine integrity digest mismatch: expected {expected_digest.strip()}, "
            f"got {actual_digest}"
        )
    return src_dir
