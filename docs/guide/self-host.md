# Self-host

ApprovaBot runs on Vercel Functions and Vercel Sandbox.

- The GitHub App's private key and webhook secret live only in Vercel environment variables.
- Claude access uses [Workload Identity Federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation) with Vercel's OIDC token, so no Anthropic secret is stored anywhere.

You need:

- a Vercel account with Vercel Sandbox (the reference deployment runs on a Pro team);
- a GitHub account or organization to own the App;
- a Claude Console organization with a service account.

## 1. Deploy

```bash
git clone https://github.com/alliecatowo/approvabot
cd approvabot
npm install
vercel link
vercel deploy --prod
```

## 2. Create the GitHub App

```bash
node scripts/setup.mjs --url https://<your-deployment>
```

1. The script opens a local page that creates the App from a manifest, with the right permissions and webhook events already set.
2. GitHub hands the App's credentials back to the script.
3. The script stores them straight into Vercel and redeploys. You never copy a key by hand.

## 3. Let Vercel call Claude

In the Claude Console, under **Workload identity**:

1. Add a Custom OIDC issuer: `https://oidc.vercel.com/<team-slug>`.
2. Add a rule:
   - subject: `owner:<team-slug>:project:<project>:environment:production`
   - audience: `https://vercel.com/<team-slug>`

Then set these in Vercel:

- `ANTHROPIC_FEDERATION_RULE_ID`
- `ANTHROPIC_ORGANIZATION_ID`
- `ANTHROPIC_SERVICE_ACCOUNT_ID`
- `ANTHROPIC_WORKSPACE_ID`

Details and troubleshooting are in [Vercel to Claude identity federation](../vercel-wif).

::: tip Moving the project to another Vercel team
The issuer and subject both contain the team slug. After a move, update the issuer, audience and subject in the Console, or every review fails with a 401 from the token exchange.
:::

## 4. Install the App

Install the App on the repositories you want reviewed. Then make its approval count: see [Making its approval required](./required-approval).

## Check the deployment

`GET /api/github` reports which credentials are configured, never their values:

```json
{ "endpoint": "ApprovaBot webhook; GitHub sends POSTs here", "github_app": true, "anthropic": "federation" }
```

## Cost

Each review is one Claude Code session on Sonnet plus a short Sandbox run. Observed costs:

- typical pull requests: about $0.15–0.50 in model usage;
- a 100-file pull request: about $0.15.

Reviews usually finish in 20 seconds to a minute.
