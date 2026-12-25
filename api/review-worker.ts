import { handleCallback } from "@vercel/queue";
import { getApp } from "../src/github.js";
import { load, remove, topic } from "../src/jobs.js";
import { runReview } from "../src/review.js";
import { selected } from "../src/policy.js";

export const POST = handleCallback<{ id: string }>(
  async ({ id }, meta) => {
    if (meta.topicName !== topic) throw new Error("Unexpected topic");
    const state = await load(id);
    if (!state) return;
    const { app, slug } = await getApp();
    const { owner, repo, pull, installationId, order, replyTo } = state;
    const client = await app.getInstallationOctokit(installationId);
    const { data: check } = await client.rest.checks.get({
      owner,
      repo,
      check_run_id: state.checkId,
    });
    if (
      check.app?.slug !== slug ||
      check.external_id !== state.scope ||
      check.status === "completed"
    ) {
      await remove(id);
      return;
    }
    if (
      process.env.PROVIDERS ||
      !selected(process.env.APPROVABOT_REVIEW_REPOS, owner, repo) ||
      order !== process.env.APPROVABOT_REVIEW_ORDER ||
      meta.deliveryCount > 3
    ) {
      await client.rest.checks.update({
        owner,
        repo,
        check_run_id: state.checkId,
        status: "completed",
        conclusion: "failure",
        output: {
          title: "Review stopped",
          summary:
            "The configuration changed or the worker could not finish. Request a fresh review.",
        },
      });
    } else {
      const result = await runReview({
        app,
        slug,
        owner,
        repo,
        pull,
        installationId,
        replyTo,
        order,
        resume: state,
        trigger: state.trigger,
        deadlineMs: Date.now() + 760000,
        autoMerge: selected(
          process.env.APPROVABOT_AUTO_MERGE_REPOS,
          owner,
          repo,
        ),
      });
      console.log("review continuation", state.checkId, result.status);
    }
    await remove(id);
  },
  { visibilityTimeoutSeconds: 800 },
);
