// Personal CLI credentials stay on this host. No publish path.
import { execFileSync } from "node:child_process";
import { Octokit } from "octokit";
import { review } from "../portable/review.mjs";

const url =
  /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+)\/pull\/(\d+)\/?$/.exec(
    process.argv[2] || "",
  );
if (!url) throw new Error("Pass a GitHub PR URL");
const [, owner, repo, n] = url;
const auth = execFileSync("gh", ["auth", "token", "--hostname", "github.com"], {
  encoding: "utf8",
}).trim();
const order =
  process.env.PROVIDERS ||
  "claude:oauth,codex:oauth" +
    (process.env.VERCEL_OIDC_TOKEN ? ",gemini:gateway" : "");
process.env.APPROVABOT_LOCAL_CLI = "1";
try {
  const result = await review(
    new Octokit({ auth }),
    { owner, repo, pull_number: Number(n) },
    { dry: true, order, login: "approvabot" },
  );
  console.log(JSON.stringify(result, null, 2));
} catch (e) {
  console.error(e.request ? "GitHub read failed" : e.message);
  process.exitCode = 1;
}
