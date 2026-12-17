"""Optional failure-only issue comment from the base workflow. No model or review API."""

import http.client
import json
import os
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.append(str(Path(__file__).resolve().parent))

from review import REPO, call, github, ours, require, snapshot, verify_engine

REPOSITORY_ID = 1500995642
WORKFLOW = REPO + "/.github/workflows/approvabot-ci-failure.yml@refs/heads/main"


def note(e):
    if e.get("FAILURE_NOTES") != "after_ci":
        return
    from ci_evidence import CITrigger, select_failed_jobs

    require(e["GITHUB_EVENT_NAME"] == "workflow_run" and e["GITHUB_RUN_ATTEMPT"] == "1")
    require(e["GITHUB_REF"] == "refs/heads/main" and e["GITHUB_WORKFLOW_REF"] == WORKFLOW)
    require(e["GITHUB_REPOSITORY"] == REPO and e["GITHUB_REPOSITORY_ID"] == str(REPOSITORY_ID))
    require(e["GITHUB_ACTOR"] == e["GITHUB_TRIGGERING_ACTOR"] == "alliecatowo")
    base, head = e["GITHUB_SHA"], e["HEAD_SHA"]
    require(e["GITHUB_WORKFLOW_SHA"] == base and head != base)
    require(all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (head, base)))
    require(all(re.fullmatch(r"[1-9][0-9]{0,18}", e[k]) for k in ("PR", "CI_RUN_ID")))
    number, run_id = int(e["PR"]), int(e["CI_RUN_ID"])
    ci = CITrigger(REPOSITORY_ID, 458245000, ".github/workflows/policy-tests.yml", run_id, 1, base)
    auth = {"READ_TOKEN": e["NOTE_TOKEN"], "TRUSTED_ID": str(REPOSITORY_ID)}
    client = github(auth, number, head, base)
    headers = {"User-Agent": "ApprovaBot", "Authorization": "Bearer " + e["NOTE_TOKEN"]}

    def get(path):
        return call("api.github.com", "GET", "/repos/" + REPO + path, headers, limit=2097152)

    def current():
        require(get("")["default_branch"] == "main" and get("/branches/main")["commit"]["sha"] == base)
        return snapshot(client, auth, number, head, base)

    def failed():
        path = f"/actions/runs/{run_id}"
        run = get(path)
        require(run["actor"]["login"] == "alliecatowo")
        jobs = get(path + "/attempts/1/jobs?per_page=100")
        return select_failed_jobs(current(), ci, run, jobs, timing=e["FAILURE_NOTES"], investigate=True)

    # A PR cannot certify a replacement CI workflow through its own failed run.
    def workflow_blob(sha):
        item = get(f"/contents/{ci.path}?ref={sha}")
        require(item["type"] == "file" and re.fullmatch(r"[0-9a-f]{40}", item["sha"]))
        return item["sha"]

    require(workflow_blob(head) == workflow_blob(base))
    failures = failed()
    if not failures:
        return
    comments = f"/issues/{number}/comments"
    marker = f"<!-- approvabot-ci:{base}:{head} -->"
    history = get(comments + "?per_page=100")
    require(isinstance(history, list) and len(history) < 100)
    if any(ours(item) and item["body"].startswith(marker) for item in history):
        return
    job = failures[0]
    step = f" at step {job.step_number}" if job.step_number else ""
    body = f"{marker}\n[CI job {job.job_id}]({job.job_url}) failed{step}."
    if failed() != failures:
        return
    conn = http.client.HTTPSConnection("api.github.com", timeout=20)
    try:
        conn.request("POST", "/repos/" + REPO + comments, body=json.dumps({"body": body}),
                     headers={**headers, "Content-Type": "application/json"})
        require(conn.getresponse().status == 201)
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        verify_engine(Path("engine/src/claude_review_gate"))
        note(os.environ)
    except Exception:
        sys.exit("Failure note could not be verified or posted. No automatic retry.")
