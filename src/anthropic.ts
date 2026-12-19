import { oidcFederationProvider } from "@anthropic-ai/sdk/lib/credentials/oidc-federation";
import { getVercelOidcToken } from "@vercel/functions/oidc";

/**
 * A short-lived Claude API access token from Workload Identity Federation: this
 * deployment's Vercel OIDC token is exchanged with Anthropic. No Anthropic secret is
 * stored anywhere, and the token is only ever handed to the sandbox's network proxy.
 */
export async function claudeAccessToken(env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const federation = federationConfig(env);
  if (!federation) throw new Error("Workload Identity Federation is not configured (ANTHROPIC_FEDERATION_RULE_ID, ANTHROPIC_ORGANIZATION_ID).");
  const provider = oidcFederationProvider({
    identityTokenProvider: () => getVercelOidcToken(),
    ...federation,
    baseURL: "https://api.anthropic.com",
    fetch,
  });
  return (await provider()).token;
}

export function federationConfig(env: NodeJS.ProcessEnv) {
  const federationRuleId = env.ANTHROPIC_FEDERATION_RULE_ID;
  const organizationId = env.ANTHROPIC_ORGANIZATION_ID;
  if (!federationRuleId || !organizationId) return null;
  return {
    federationRuleId,
    organizationId,
    serviceAccountId: env.ANTHROPIC_SERVICE_ACCOUNT_ID || undefined,
    workspaceId: env.ANTHROPIC_WORKSPACE_ID || undefined,
  };
}
