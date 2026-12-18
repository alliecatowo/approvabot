import { describe, expect, it } from "vitest";
import { parseConfig, resolveModel, resolveOrchestrator } from "../src/config.js";

describe("config", () => {
  it("defaults when absent", () => {
    const { config, warning } = parseConfig(null);
    expect(config).toMatchObject({ enabled: true, effort: "high", max_findings: 8, max_reviewers: 4 });
    expect(warning).toBeUndefined();
    expect(resolveModel(config, {})).toBe("claude-sonnet-5-5");
    expect(resolveOrchestrator(config, {})).toBe("claude-opus-5-5");
    expect(resolveOrchestrator(config, { APPROVABOT_ORCHESTRATOR_MODEL: "none" })).toBeNull();
  });
  it("reads overrides", () => {
    const { config } = parseConfig("model: claude-opus-5-5\nignore: ['docs/**']\ninstructions: Focus on SQL.\n");
    expect(resolveModel(config, {})).toBe("claude-opus-5-5");
    expect(config.ignore).toEqual(["docs/**"]);
  });
  it("falls back to defaults with a warning on bad config instead of failing", () => {
    const { config, warning } = parseConfig("max_findings: 900");
    expect(config.max_findings).toBe(8);
    expect(warning).toMatch(/max_findings/);
    expect(parseConfig(": : :").warning).toMatch(/Ignored/);
  });
});

import { credentialMode, federationConfig } from "../src/claude.js";
describe("Anthropic credentials", () => {
  it("prefers Workload Identity Federation and keeps the API key as fallback", () => {
    const wif = { ANTHROPIC_FEDERATION_RULE_ID: "fdrl_1", ANTHROPIC_ORGANIZATION_ID: "org", ANTHROPIC_SERVICE_ACCOUNT_ID: "svac_1" };
    expect(credentialMode({ ...wif, ANTHROPIC_API_KEY: "k" })).toBe("federation");
    expect(federationConfig(wif)).toEqual({ federationRuleId: "fdrl_1", organizationId: "org", serviceAccountId: "svac_1", workspaceId: undefined });
    expect(credentialMode({ ANTHROPIC_API_KEY: "k" })).toBe("api_key");
    expect(credentialMode({})).toBe("none");
  });
});
