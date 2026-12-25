import { describe, expect, it } from "vitest";
import { MODULES } from "./modules";
import { parseEnabledModules, serializeEnabledModules } from "./modulePreferences";

describe("module preferences", () => {
  it("has unique module IDs within the request schema limit", () => {
    expect(new Set(MODULES.map(module => module.id)).size).toBe(MODULES.length);
    expect(MODULES.length).toBeLessThanOrEqual(64);
  });
  it("turns on new modules for settings saved before they existed, keeping earlier opt-outs", () => {
    const enabled = parseEnabledModules(JSON.stringify(["dns-posture"]));
    expect(enabled).toEqual(expect.arrayContaining(["dns-posture", "exposed-services", "mail-spoofing"]));
    expect(enabled).not.toContain("wayback");
  });
  it("round-trips an explicit choice and tolerates corrupt data", () => {
    expect(parseEnabledModules(serializeEnabledModules(["dns-posture"]))).toEqual(["dns-posture"]);
    expect(parseEnabledModules("{broken")).toHaveLength(MODULES.length);
    expect(parseEnabledModules(null)).toHaveLength(MODULES.length);
  });
});
