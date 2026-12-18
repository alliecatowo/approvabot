import { describe, expect, it } from "vitest";
import { parseConfig, resolveModel } from "../src/config.js";

describe("config", () => {
  it("defaults when absent", () => {
    const { config, warning } = parseConfig(null);
    expect(config).toMatchObject({ enabled: true, effort: "high", max_findings: 10 });
    expect(warning).toBeUndefined();
    expect(resolveModel(config, {})).toBe("claude-opus-5-5");
  });
  it("reads overrides", () => {
    const { config } = parseConfig("model: claude-sonnet-5-5\nignore: ['docs/**']\ninstructions: Focus on SQL.\n");
    expect(resolveModel(config, {})).toBe("claude-sonnet-5-5");
    expect(config.ignore).toEqual(["docs/**"]);
  });
  it("falls back to defaults with a warning on bad config instead of failing", () => {
    const { config, warning } = parseConfig("max_findings: 900");
    expect(config.max_findings).toBe(10);
    expect(warning).toMatch(/max_findings/);
    expect(parseConfig(": : :").warning).toMatch(/Ignored/);
  });
});
