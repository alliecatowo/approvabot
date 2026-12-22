import { Sandbox } from "@vercel/sandbox";
import type { Octokit } from "octokit";
import { collectScript, parseNative, revisions } from "../portable/native.mjs";
import type { ReviewRequest } from "./review.js";

export async function nativeComparison(
  client: Octokit,
  req: ReviewRequest,
  base: string,
  head: string,
) {
  const { owner, repo } = req;
  const { data } = await client.rest.repos.compareCommitsWithBasehead({
    owner,
    repo,
    basehead: base + "..." + head,
    per_page: 1,
  });
  const args = revisions(owner, repo, data.merge_base_commit.sha, head);
  const {
    data: { token },
  } = await req.app.octokit.rest.apps.createInstallationAccessToken({
    installation_id: req.installationId,
    repositories: [repo],
    permissions: { contents: "read" },
  });
  const authorization =
    "Basic " + Buffer.from("x-access-token:" + token).toString("base64");
  const sandbox = await Sandbox.create({
    image: "vercel/sandbox/node:24",
    timeout: Math.max(1000, req.deadlineMs - Date.now() - 30000),
    networkPolicy: {
      allow: {
        "github.com": [{ transform: [{ headers: { authorization } }] }],
      },
    },
  });
  try {
    const command = await sandbox.runCommand("sh", [
      "-c",
      collectScript,
      "review",
      ...args,
    ]);
    if (command.exitCode !== 0)
      throw new Error("Could not fetch the exact Git comparison");
    const read = async (path: string) => {
      const data = await sandbox.readFileToBuffer({ path });
      if (!data) throw new Error("Git comparison missing");
      return data;
    };
    return parseNative(
      await read("changes"),
      await read("counts"),
      await read("sizes"),
    );
  } finally {
    await sandbox.stop().catch(() => {});
  }
}
