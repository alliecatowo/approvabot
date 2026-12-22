/** Decide whether a webhook delivery should start a review. Pure, so it is easy to test. */
export interface ReviewJob {
  installationId: number;
  owner: string;
  repo: string;
  pull: number;
  trigger: string;
  /** Comment to acknowledge with a 👀 reaction. */
  commentId?: number;
  replyTo?: number;
  summaries?: "pull" | "stack";
}

const TRUSTED = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const PR_ACTIONS = new Set(["opened", "synchronize", "reopened", "ready_for_review"]);

// biome-ignore lint: webhook payloads are loosely typed on purpose
type Payload = any;

export function mentionPattern(slug: string): RegExp {
  const names = [...new Set(["approvabot", slug.toLowerCase()])].map((n) => n.replace(/[-]/g, "\\-"));
  return new RegExp(`(^|\\s)@(${names.join("|")})\\s+(re-?)?review\\b`, "i");
}

export function routeEvent(event: string, payload: Payload, opts: { appId: number; slug: string }): ReviewJob | null {
  const installationId: number | undefined = payload?.installation?.id;
  const owner: string | undefined = payload?.repository?.owner?.login;
  const repo: string | undefined = payload?.repository?.name;
  if (!installationId || !owner || !repo) return null;
  const base = { installationId, owner, repo };

  switch (event) {
    case "pull_request": {
      if (payload.action === "auto_merge_enabled") {
        const actor = payload.pull_request?.auto_merge?.enabled_by?.login ?? payload.sender?.login;
        if (!actor || actor !== owner || actor !== process.env.APPROVABOT_APP_ONLY_OWNER) return null;
        return {...base, pull:payload.pull_request.number, trigger:"personal auto-merge"};
      }
      if (!PR_ACTIONS.has(payload.action) && !(payload.action === "edited" && payload.changes?.base)) return null;
      const pr = payload.pull_request;
      if (pr.head?.repo?.full_name !== pr.base?.repo?.full_name) return null; // forks: not yet
      if (pr.draft) return null;
      return { ...base, pull: pr.number, trigger: `pull_request.${payload.action}` };
    }
    case "pull_request_review_comment": {
      const c = payload.comment;
      if (payload.action !== "created" || !c?.in_reply_to_id || c.user?.type === "Bot" || !TRUSTED.has(c.author_association)) return null;
      return { ...base, pull: payload.pull_request.number, trigger: "review reply", replyTo: c.in_reply_to_id };
    }
    case "issue_comment": {
      if (payload.action !== "created" || !payload.issue?.pull_request) return null;
      const c = payload.comment;
      if (c.user?.type === "Bot" || !TRUSTED.has(c.author_association)) return null;
      const maintenance = /^@([a-z0-9-]+)\s+refresh summaries( stack)?$/i.exec(c.body?.trim() ?? "");
      if (maintenance && ["approvabot", opts.slug.toLowerCase()].includes(maintenance[1].toLowerCase())) {
        return { ...base, pull: payload.issue.number, trigger:"refresh summaries", commentId:c.id, summaries:maintenance[2] ? "stack" : "pull" };
      }
      if (!mentionPattern(opts.slug).test(c.body ?? "")) return null;
      return { ...base, pull: payload.issue.number, trigger: `@${opts.slug} review by ${c.user.login}`, commentId: c.id };
    }
    case "check_run": {
      if (payload.action !== "rerequested" || payload.check_run?.app?.id !== opts.appId) return null;
      const pull = payload.check_run.pull_requests?.[0]?.number;
      return pull ? { ...base, pull, trigger: "check run re-run" } : null;
    }
    case "check_suite": {
      if (payload.action !== "rerequested" || payload.check_suite?.app?.id !== opts.appId) return null;
      const pull = payload.check_suite.pull_requests?.[0]?.number;
      return pull ? { ...base, pull, trigger: "check suite re-run" } : null;
    }
    default:
      return null;
  }
}
