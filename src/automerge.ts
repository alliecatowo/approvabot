/**
 * When ApprovaBot approves, it turns on GitHub's auto-merge (squash) for the pull request, so the
 * pull request merges once the branch's own rules are met. ApprovaBot never merges directly and
 * never bypasses a rule: GitHub decides when, and red CI keeps it open.
 *
 * Auto-merge is only turned on where the base branch requires status checks, because without
 * them the approval alone would merge the pull request even while CI is failing.
 *
 * GitHub only lets auto-merge be turned on while a pull request can't merge yet, so it is turned
 * on just before the approval is submitted, while the required review is still missing.
 */

type Octokit = import("octokit").Octokit;
type Log = (msg: string, extra?: Record<string, unknown>) => void;

export interface BranchRule {
  type: string;
  parameters?: { required_status_checks?: unknown[]; required_approving_review_count?: number; dismiss_stale_reviews_on_push?: boolean } | null;
}
export interface ClassicProtection {
  required_status_checks?: { contexts?: unknown[] | null; checks?: unknown[] | null } | null;
}

/** Whether the branch requires at least one status check, from a ruleset or classic protection. */
export function requiresChecks(rules: BranchRule[], classic?: ClassicProtection | null): boolean {
  const fromRules = rules.some((r) => r.type === "required_status_checks" && (r.parameters?.required_status_checks?.length ?? 0) > 0);
  const c = classic?.required_status_checks;
  const fromClassic = (c?.contexts?.length ?? 0) > 0 || (c?.checks?.length ?? 0) > 0;
  return fromRules || fromClassic;
}

export interface MergeTarget {
  owner: string;
  repo: string;
  /** The pull request's GraphQL node id. */
  nodeId: string;
  baseRef: string;
  headSha: string;
}

/**
 * Turn on auto-merge for the commit about to be approved. Returns whether this call turned it on.
 * Never throws: a failure here only means the pull request is left for a person to merge.
 */
export async function enableAutoMerge(octokit: Octokit, t: MergeTarget, log: Log): Promise<boolean> {
  try {
    const { data: repo } = await octokit.rest.repos.get({ owner: t.owner, repo: t.repo });
    if (!repo.allow_auto_merge || !repo.allow_squash_merge) {
      log("auto-merge skipped", { reason: !repo.allow_auto_merge ? "auto-merge is off for this repository" : "squash merging is off" });
      return false;
    }
    const [rules, branch] = await Promise.all([
      octokit.paginate(octokit.rest.repos.getBranchRules, { owner: t.owner, repo: t.repo, branch: t.baseRef, per_page: 100 }),
      octokit.rest.repos.getBranch({ owner: t.owner, repo: t.repo, branch: t.baseRef }).then((r) => r.data),
    ]);
    if (!requiresChecks(rules as BranchRule[], branch.protection as ClassicProtection | undefined)) {
      log("auto-merge skipped", { reason: `${t.baseRef} requires no status checks` });
      return false;
    }
    // A replacement human approval cannot substitute for this App's check.
    const required = rules.some(rule => rule.type === "required_status_checks" &&
      rule.parameters?.required_status_checks?.some((check: {context?:string;integration_id?:number}) =>
        check.context === "ApprovaBot" && check.integration_id === Number(process.env.GITHUB_APP_ID)));
    if (!required) {
      log("auto-merge skipped", {reason:"Branch does not require this App's ApprovaBot check"});
      return false;
    }
    // expectedHeadOid guards only the enable operation. GitHub must invalidate
    // approval on every subsequent code push while the merge remains queued.
    const freshApproval = (rules as BranchRule[]).some(rule =>
      rule.type === "pull_request" && rule.parameters?.dismiss_stale_reviews_on_push === true &&
      (rule.parameters.required_approving_review_count ?? 0) > 0);
    if (!freshApproval) {
      log("auto-merge skipped", {reason:"No ruleset requiring fresh approvals after pushes"});
      return false;
    }
    await octokit.graphql(
      `mutation($id:ID!,$sha:GitObjectID!){enablePullRequestAutoMerge(input:{pullRequestId:$id,mergeMethod:SQUASH,expectedHeadOid:$sha}){clientMutationId}}`,
      { id: t.nodeId, sha: t.headSha },
    );
    return true;
  } catch (err) {
    log("auto-merge not enabled", { error: String((err as Error)?.message ?? err).slice(0, 300) });
    return false;
  }
}

/** Turn auto-merge off again, for a pull request ApprovaBot turned it on for. Never throws. */
export async function disableAutoMerge(octokit: Octokit, nodeId: string, log: Log): Promise<void> {
  await octokit
    .graphql(`mutation($id:ID!){disablePullRequestAutoMerge(input:{pullRequestId:$id}){clientMutationId}}`, { id: nodeId })
    .catch((err: unknown) => log("could not disable auto-merge", { error: String((err as Error)?.message ?? err).slice(0, 300) }));
}
