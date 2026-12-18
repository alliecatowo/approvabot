# Provider-disabled cross-repository pilot

Run this after [public distribution](public-distribution.md) and access to one disposable public consumer are approved. Confirm that consumer Actions policy permits the [example caller's pinned workflow](../examples/caller-disabled-pilot.yml) and the engine pinned inside it. Record both SHAs and verify they are reachable from the published ref. If the host changes, use its independently verified pins and recheck the output contract.

1. Install the example in the disposable consumer's base branch at `.github/workflows/disabled-review-pilot.yml`. Use a trusted author and a same-repository branch with one harmless text change. Keep the base fixed for all three runs. Create the `claude-review` label before opening the PR. Leave the example in report-only mode and keep the comment publisher, provider credentials, required checks, and auto-merge out of this pilot.
2. Open a non-draft PR without the label. Wait for the `opened` run, with skipped review, a successful verifier, and `FAIL / OPT_IN_MISSING / gate_passed=false`. Record the native head H1 and base B from the verifier summary and the run link.
3. Apply `claude-review` after the first run settles. In the `labeled` run require review success, verifier success, `FAIL / PROVIDER_DISABLED / gate_passed=false`, and H1/B unchanged. Record the run link and both SHAs. Read the nested review job's own verdict in the Actions summary or log and require `FAIL / PROVIDER_DISABLED` from that step. The final report can return `PROVIDER_DISABLED` even if the metadata read failed, and the review job can exit successfully with a `GITHUB_API_ERROR` verdict.
4. Push one more harmless text change after the labeled run settles. In the `synchronize` run require the same nested review verdict and successful verifier at a distinct H2, with B unchanged. Record the run link and both SHAs. In all three runs confirm the job list contains preflight, review, report, and verify only, with the review job skipped only for the unlabeled run.

| Event | Actual run URL | Native head SHA | Native base SHA | Review conclusion |
| --- | --- | --- | --- | --- |
| opened | | H1 | B | Expected skipped |
| labeled | | H1 | B | Expected success |
| synchronize | | H2 | B | Expected success |

The verifier checks both expected SHAs against the event and requires empty reviewed SHAs, a `FAIL` verdict, and a false gate even when the workflow succeeds. It runs with zero token permissions and executes only the inline verification script. GitHub Actions resolves the pinned dependencies and the labeled review reads live PR metadata.
