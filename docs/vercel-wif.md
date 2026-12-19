# Calling Claude from Vercel with Workload Identity Federation

ApprovaBot runs on Vercel Functions and calls the Claude API without an Anthropic API key. Each function invocation already has a short-lived OIDC token from Vercel; Anthropic's [Workload Identity Federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation) (WIF) exchanges it for an Anthropic access token that lasts minutes. Nothing long-lived is stored, so there is no key to leak or rotate.

## How it fits together

```
Vercel function ── getVercelOidcToken() ──▶ JWT signed by oidc.vercel.com/<team>
       │
       └── POST api.anthropic.com/v1/oauth/token (jwt-bearer grant, rule + org + service account IDs)
                    │  Anthropic checks the JWT against your issuer's JWKS and the rule's matchers
                    ▼
             short-lived Anthropic token ──▶ /v1/messages
```

The SDK does the exchange and caches the token; the code is a few lines (`src/anthropic.ts`):

```ts
import Anthropic from "@anthropic-ai/sdk";
import { oidcFederationProvider } from "@anthropic-ai/sdk/lib/credentials/oidc-federation";
import { getVercelOidcToken } from "@vercel/functions/oidc";

const client = new Anthropic({
  credentials: oidcFederationProvider({
    identityTokenProvider: () => getVercelOidcToken(),
    federationRuleId: process.env.ANTHROPIC_FEDERATION_RULE_ID!,
    organizationId: process.env.ANTHROPIC_ORGANIZATION_ID!,
    serviceAccountId: process.env.ANTHROPIC_SERVICE_ACCOUNT_ID,
    workspaceId: process.env.ANTHROPIC_WORKSPACE_ID,
    baseURL: "https://api.anthropic.com",
    fetch,
  }),
});
```

## What Vercel's token looks like

With the team issuer mode (the default for new projects), a production function receives a JWT with these claims:

| Claim | Value |
| --- | --- |
| `iss` | `https://oidc.vercel.com/<team-slug>` |
| `sub` | `owner:<team-slug>:project:<project>:environment:production` |
| `aud` | `https://vercel.com/<team-slug>` |
| `project_id`, `owner_id`, `environment` | the project, team and environment |
| lifetime | 12 hours |
| `jti` | not present |

The issuer serves `/.well-known/openid-configuration`, so Anthropic can use discovery to find its keys. Because there is no `jti`, reusing the same token for several exchanges is fine.

## Console setup

In the Claude Console under **Workload identity**:

1. **Issuer:** Custom OIDC, issuer URL `https://oidc.vercel.com/<team-slug>` exactly (no trailing slash), JWKS source *discovery*. Set the issuer's maximum accepted token lifetime to at least 12 hours (43,200 s); Vercel's tokens last that long, and a shorter cap rejects every exchange with `jwt_lifetime_too_long`.
2. **Rule:** target your service account, and match:
   - subject `owner:<team-slug>:project:<project>:environment:production` (exact, no `*`)
   - audience `https://vercel.com/<team-slug>`: the Vercel team URL, not your deployment URL
   - optionally the claim `project_id = prj_…`
   - scope `workspace:developer`
3. Put the rule, organization, service account and workspace IDs into the project's Vercel environment variables (`ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID`, `ANTHROPIC_WORKSPACE_ID`). They are identifiers, not secrets.

Scoping the subject to `environment:production` means preview deployments, which run code from any branch, cannot get Claude credentials.

## Troubleshooting

A failed exchange returns only `401 Authentication failed` with a request ID. The reason is on the Console's **Workload identity → history** tab under that request ID. The ones we hit while setting up ApprovaBot:

| Reason | Cause | Fix |
| --- | --- | --- |
| `jwt_audience_mismatch` | Rule audience was not the token's `aud` | Use `https://vercel.com/<team-slug>` |
| `jwt_lifetime_too_long` | Issuer's maximum token lifetime was below Vercel's 12 h | Raise it to at least 43,200 s |

ApprovaBot logs the token's `iss`, `sub` and `aud` (never the token) once per function instance, so you can compare them with the rule from the Vercel runtime logs. `GET /api/github` reports whether the deployment is using federation or an API key.
