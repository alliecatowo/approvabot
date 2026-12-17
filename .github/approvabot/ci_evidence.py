"""Optional failure evidence for after-CI reviews. No logs, model calls or decisions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from claude_review_gate.models import PullRequestContext, REPO_RE, SHA_RE


@dataclass(frozen=True)
class CITrigger:
    """Trusted current base and workflow identity, plus the triggering run and attempt."""

    repository_id: int
    workflow_id: int
    path: str
    run_id: int
    attempt: int
    base_sha: str
    base_ref: str = "main"


@dataclass(frozen=True)
class FailedJob:
    job_id: int
    job_url: str
    step_number: int | None


def _id(value: Any) -> bool:
    return type(value) is int and 0 < value < 2**63


def _same_id(expected: int, *values: int) -> bool:
    return _id(expected) and all(_id(value) and value == expected for value in values)


def _matches(pr: PullRequestContext, ci: CITrigger, run: dict) -> bool:
    repo = pr.repository
    if (pr.event_name != "workflow_run" or pr.state != "open" or pr.is_cross_repository is not False
            or pr.head_repo_fork is not False or not REPO_RE.fullmatch(repo)
            or any(part in {".", ".."} for part in repo.split("/"))
            or not repo == pr.head_repo_full_name == pr.base_repo_full_name
            or not SHA_RE.fullmatch(pr.head_sha) or not SHA_RE.fullmatch(pr.base_sha)
            or pr.head_sha == pr.base_sha or ci.base_sha != pr.base_sha
            or not re.fullmatch(r"\.github/workflows/[\w.-]+\.ya?ml", ci.path)):
        return False
    if (run["event"] != "pull_request" or run["status"] != "completed"
            or run["conclusion"] != "failure" or run["path"] != ci.path
            or run["head_sha"] != pr.head_sha or len(run["pull_requests"]) != 1):
        return False
    pair = run["pull_requests"][0]
    return (_same_id(pr.pr_number, pair["number"])
            and _same_id(ci.workflow_id, run["workflow_id"])
            and _same_id(ci.run_id, run["id"])
            and _same_id(ci.attempt, run["run_attempt"])
            and _same_id(ci.repository_id, pr.head_repo_id, pr.base_repo_id,
                         run["repository"]["id"], run["head_repository"]["id"],
                         pair["head"]["repo"]["id"], pair["base"]["repo"]["id"])
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == repo
            and pair["base"]["ref"] == ci.base_ref and pair["base"]["sha"] == pr.base_sha
            and pair["head"]["sha"] == pr.head_sha)


def select_failed_jobs(
    pr: PullRequestContext,
    ci: CITrigger,
    run: dict,
    jobs: dict,
    *,
    timing: str,
    investigate: bool = False,
) -> tuple[FailedJob, ...]:
    """Match a fresh PR and latest run/jobs response from GitHub against a trusted trigger.

    Return at most three failed jobs. Never infer an exit code from annotations.
    An empty tuple means no publishable evidence, never a successful check.
    Display only trusted workflow labels alongside these IDs. Revalidate before publishing.
    """
    if investigate is not True or timing != "after_ci":
        return ()
    try:
        if not _matches(pr, ci, run):
            return ()
        rows = jobs["jobs"]
        if not _id(jobs["total_count"]) or jobs["total_count"] != len(rows) or len(rows) > 100:
            return ()
        seen = set()
        failures = []
        for job in rows:
            ident = job["id"]
            if (not _id(ident) or ident in seen or job["status"] != "completed"
                    or job["head_sha"] != pr.head_sha
                    or not _same_id(ci.run_id, job["run_id"])
                    or not _same_id(ci.attempt, job["run_attempt"])):
                return ()
            seen.add(ident)
            if job["conclusion"] != "failure":
                continue
            steps = [s["number"] for s in job["steps"]
                     if s["status"] == "completed" and s["conclusion"] == "failure"]
            if not all(map(_id, steps)):
                return ()
            url = f"https://github.com/{pr.repository}/actions/runs/{ci.run_id}/job/{ident}"
            if job["html_url"] != url:
                return ()
            failures.append(FailedJob(ident, url, min(steps, default=None)))
        return tuple(failures[:3])
    except (KeyError, TypeError, IndexError, AttributeError):
        return ()
