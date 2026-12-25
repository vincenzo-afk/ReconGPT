import { PRESETS } from "@shared/recon/presets";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MODULES } from "../modules";
import { resetResolverForTests } from "../dns";
import { parseTarget } from "../target";
import { permuteNames } from "./infrastructure";
import { faviconHash, murmur3, passiveDnsHistory } from "./pivots";

const bytes = (value: string) => new TextEncoder().encode(value);
afterEach(() => { vi.unstubAllGlobals(); resetResolverForTests(); });

describe("favicon fingerprint", () => {
  it("matches published MurmurHash3 vectors", () => {
    expect(murmur3(bytes(""))).toBe(0);
    expect(murmur3(bytes("hello")) >>> 0).toBe(0x248bfa47);
    expect(murmur3(bytes("hello, world")) >>> 0).toBe(0x149bbb7f);
    expect(murmur3(bytes("The quick brown fox jumps over the lazy dog")) >>> 0).toBe(0x2e4ff723);
  });
  it("hashes the icon as base64 wrapped at 76 characters", () => {
    const icon = new Uint8Array(100).fill(7);
    const text = Buffer.from(icon).toString("base64");
    expect(faviconHash(icon)).toBe(murmur3(bytes(`${text.slice(0, 76)}\n${text.slice(76)}\n`)));
  });
});

describe("name permutation", () => {
  it("continues numbered names, keeps padding, and skips known names", () => {
    const names = permuteNames(["web01.example.com", "api.example.com"], "example.com", new Set(["web02.example.com"]));
    expect(names).toEqual(expect.arrayContaining(["web00.example.com", "web03.example.com", "api-dev.example.com"]));
    expect(names).not.toContain("web02.example.com");
    expect(names.length).toBeLessThanOrEqual(150);
  });
});

describe("passive DNS history", () => {
  it("reports an outage as a failure, not as an empty history", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 404 })));
    await expect(passiveDnsHistory(parseTarget("example.com"), { dorkIntensity: "focused" })).rejects.toThrow("did not answer");
  });
});

it("every preset module exists", () => {
  const known = new Set(MODULES.map(module => module.id));
  expect(PRESETS.flatMap(preset => preset.modules || []).filter(id => !known.has(id))).toEqual([]);
});
