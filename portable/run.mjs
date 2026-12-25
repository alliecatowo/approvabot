import { readFile } from "node:fs/promises";
import { Octokit } from "octokit";
import { review } from "./review.mjs";

const env = process.env;
async function run() {
  const [owner, repo] = (env.GITHUB_REPOSITORY || "").split("/");
  const event = env.GITHUB_EVENT_PATH
    ? JSON.parse(await readFile(env.GITHUB_EVENT_PATH, "utf8"))
    : {};
  const comment = event.comment;
  const replyTo = comment?.in_reply_to_id;
  if (
    comment &&
    (comment.user.type === "Bot" ||
      !["OWNER", "MEMBER", "COLLABORATOR"].includes(
        comment.author_association,
      ) ||
      (!replyTo &&
        (!event.issue?.pull_request ||
          !/^@approvabot review\s*$/i.test(comment.body))))
  )
    return { status: "ignored" };
  const pull_number = Number(
    env.PR_NUMBER ||
      event.pull_request?.number ||
      event.issue?.number ||
      event.inputs?.pr,
  );
  if (
    !owner ||
    !repo ||
    !Number.isSafeInteger(pull_number) ||
    pull_number < 1 ||
    !env.GITHUB_TOKEN
  )
    throw new Error("Invalid review target or missing token");
  const source = event.workflow_run;
  const checked = source?.pull_requests?.[0];
  if (
    source &&
    (source.conclusion !== "success" ||
      source.pull_requests?.length !== 1 ||
      checked.number !== pull_number ||
      !checked.head?.sha ||
      checked.head.sha !== source.head_sha ||
      !checked.base?.sha)
  )
    throw new Error("Missing or mismatched source revision");
  if (
    source &&
    ((env.EXPECTED_HEAD && env.EXPECTED_HEAD !== checked.head.sha) ||
      (env.EXPECTED_BASE && env.EXPECTED_BASE !== checked.base.sha))
  )
    throw new Error("Checked revisions disagree");
  return review(
    new Octokit({ auth: env.GITHUB_TOKEN }),
    { owner, repo, pull_number },
    {
      order: env.PROVIDERS || "claude",
      login: env.BOT_LOGIN || "github-actions",
      dry: env.DRY_RUN === "true",
      replyTo,
      expectedHead: checked?.head?.sha || env.EXPECTED_HEAD,
      expectedBase: checked?.base?.sha || env.EXPECTED_BASE,
    },
  );
}
try {
  console.log(JSON.stringify(await run()));
} catch (e) {
  console.error(
    e.request ? "GitHub request failed (" + e.status + ")" : e.message,
  );
  process.exitCode = 1;
}
