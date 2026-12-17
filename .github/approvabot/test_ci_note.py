"""Exercise the issue-comment-only failure path without network access."""

from copy import deepcopy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from test_review import BASE, HEAD, PR, load_engine

load_engine()

import ci_note
from ci_note import REPO, REPOSITORY_ID

ADAPTER = Path(__file__).resolve().parent
RUN = 49909188617
JOB = 153817373515
PREFIX = f"/repos/{REPO}"
JOBS = f"/actions/runs/{RUN}"
COMMENTS = "/issues/9/comments"
URL = f"https://github.com/{REPO}/actions/runs/{RUN}/job/{JOB}"


class FailureNoteTest(unittest.TestCase):
    def setUp(self):
        self.env = dict(FAILURE_NOTES="after_ci", PR="9", HEAD_SHA=HEAD, CI_RUN_ID=str(RUN),
                        GITHUB_REPOSITORY=REPO, GITHUB_REPOSITORY_ID=str(REPOSITORY_ID),
                        GITHUB_ACTOR="alliecatowo", GITHUB_TRIGGERING_ACTOR="alliecatowo",
                        GITHUB_WORKFLOW_REF=ci_note.WORKFLOW, GITHUB_REF="refs/heads/main",
                        GITHUB_EVENT_NAME="workflow_run", GITHUB_RUN_ATTEMPT="1",
                        GITHUB_WORKFLOW_SHA=BASE, GITHUB_SHA=BASE, NOTE_TOKEN="fixture")
        pr = deepcopy(PR)
        repo = pr["head"]["repo"]
        repo["id"] = REPOSITORY_ID
        self.path = "/contents/.github/workflows/policy-tests.yml?ref="
        self.meta = {"": dict(default_branch="main"), "/branches/main": dict(commit=dict(sha=BASE)),
                     "/pulls/9": pr, COMMENTS + "?per_page=100": [],
                     self.path + BASE: dict(type="file", sha="f"*40),
                     self.path + HEAD: dict(type="file", sha="f"*40)}
        self.run = self.meta[JOBS] = dict(
            actor=pr["user"], id=RUN, workflow_id=458245000, path=".github/workflows/policy-tests.yml",
            run_attempt=1, status="completed", conclusion="failure", event="pull_request",
            repository=repo, head_repository=repo, head_sha=HEAD, pull_requests=[deepcopy(pr)])
        self.job = dict(id=JOB, run_id=RUN, run_attempt=1, head_sha=HEAD, html_url=URL,
                        status="completed", conclusion="failure", name="private input",
                        steps=[dict(status="completed", number=7, conclusion="failure", name="secret")])
        self.meta[JOBS + "/attempts/1/jobs?per_page=100"] = dict(total_count=1, jobs=[self.job])
        self.reads = []

        def get(host, method, path, headers, limit):
            self.assertEqual((host, method), ("api.github.com", "GET"))
            self.assertTrue(path.startswith(PREFIX))
            path = path[len(PREFIX):]
            self.reads.append(path)
            return deepcopy(self.meta[path])

        for name in ("review.call", "ci_note.call"):
            mock = patch(name, side_effect=get)
            mock.start()
            self.addCleanup(mock.stop)
        transport = patch("http.client.HTTPSConnection")
        self.transport = transport.start()
        self.addCleanup(transport.stop)
        self.http = self.transport.return_value
        self.http.getresponse.return_value.status = 201

    def test_exact_issue_comment_and_deduplication(self):
        ci_note.note(self.env)
        self.assertEqual(self.reads.count("/pulls/9"), 2)
        self.assertEqual(self.reads.count(JOBS), 2)
        self.transport.assert_called_once_with("api.github.com", timeout=20)
        self.http.request.assert_called_once()
        post = self.http.request.call_args
        self.assertEqual(post.args, ("POST", PREFIX + COMMENTS))
        body = f"<!-- approvabot-ci:{BASE}:{HEAD} -->\n[CI job {JOB}]({URL}) failed at step 7."
        self.assertEqual(json.loads(post.kwargs["body"]), {"body": body})
        self.meta[COMMENTS + "?per_page=100"].append(dict(body=body, user=dict(login="github-actions[bot]")))
        ci_note.note(self.env)
        self.http.request.assert_called_once()

    def test_quiet_by_default_or_parallel(self):
        for mode in (None, "off", "parallel", "true", "AFTER_CI"):
            ci_note.note(dict(self.env, FAILURE_NOTES=mode))
        ci_note.note({})
        self.assertFalse(self.reads)
        self.transport.assert_not_called()

    def test_wrong_owner_stale_pair_draft_changed_workflow_or_wrong_run(self):
        for key, value in dict(GITHUB_ACTOR="other", GITHUB_TRIGGERING_ACTOR="other",
                               GITHUB_WORKFLOW_SHA=HEAD, PR="9/../", CI_RUN_ID="123?",
                               GITHUB_RUN_ATTEMPT="2").items():
            with self.assertRaises(ValueError):
                ci_note.note(dict(self.env, **{key: value}))
        for mapping, updates in [(self.meta["/pulls/9"], dict(draft=True)),
                                 (self.meta[self.path+HEAD], dict(sha="0"*40)),
                                 (self.run, dict(actor=dict(login="other")))]:
            with patch.dict(mapping, updates), self.assertRaises(ValueError):
                ci_note.note(self.env)
        for state in ("success", "cancelled", "skipped", "timed_out"):
            with patch.dict(self.run, conclusion=state):
                ci_note.note(self.env)
        self.transport.assert_not_called()

    def test_refuse_a_race_after_reading_history(self):
        original = ci_note.call

        def race(*args, **kwargs):
            result = original(*args, **kwargs)
            if args[2].endswith(COMMENTS + "?per_page=100"):
                self.meta["/pulls/9"]["head"]["sha"] = "c"*40
            return result

        with patch("ci_note.call", side_effect=race), self.assertRaises(ValueError):
            ci_note.note(self.env)
        self.transport.assert_not_called()

    def test_no_retry_or_redirect_on_ambiguous_post(self):
        self.http.getresponse.return_value.status = 307
        with self.assertRaises(ValueError):
            ci_note.note(self.env)
        self.http.request.assert_called_once()

    def test_disabled_base_and_no_review_or_merge_permissions(self):
        source = (ADAPTER.parent / "workflows/approvabot-ci-failure.yml").read_text()
        self.assertIn("FAILURE_NOTES: 'off'", source)
        gate, note = source.split("\n  note:\n")
        self.assertIn("    permissions: {}", gate)
        self.assertNotIn(": write", gate)
        self.assertIn("    needs: policy", note)
        self.assertIn("if: needs.policy.result == 'success' && needs.policy.outputs.mode == 'after_ci'", note)
        self.assertEqual(source.count("if: env.FAILURE_NOTES == 'after_ci'"), 3)
        self.assertIn("github.event.workflow_run.conclusion == 'failure'", source)
        self.assertIn("ref: ${{ github.workflow_sha }}", source)
        self.assertEqual([l.strip() for l in source.splitlines() if ": write" in l], ["issues: write"])
        for text in ("id-token", "secrets.", "download-artifact", "pull_request_target", "head.ref"):
            self.assertNotIn(text, source)
