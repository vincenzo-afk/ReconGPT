import { describe, expect, it } from "vitest";
import { modulesFor } from "./modules";
import { parseTarget, reconRequestSchema } from "./target";

describe("ReconGPT target parsing", () => {
  it("normalizes domains and URLs while preserving reconnaissance type", () => {
    expect(parseTarget("HTTPS://WWW.Example.COM/login")).toMatchObject({ type: "url", hostname: "www.example.com", domain: "example.com" });
    expect(parseTarget("Example.COM")).toMatchObject({ type: "domain", normalized: "example.com" });
  });

  it("classifies deep subdomains, ports, and IPv6 correctly", () => {
    for (const name of ["a.b.example.com", "cdn1.example2.com", "x.s3.amazonaws.com", "acme.co.uk", "example.xn--p1ai"]) expect(parseTarget(name)).toMatchObject({ type: "domain", normalized: name });
    expect(parseTarget("example.com:8080")).toMatchObject({ type: "domain", normalized: "example.com" });
    expect(parseTarget("1.1.1.1:80")).toMatchObject({ type: "ip", normalized: "1.1.1.1" });
    expect(parseTarget("[2606:4700::1111]:443")).toMatchObject({ type: "ip", normalized: "2606:4700::1111" });
    expect(parseTarget("2606:4700::1111")).toMatchObject({ type: "ip" });
    expect(parseTarget("john.smith")).toMatchObject({ type: "username" });
  });

  it("identifies identity and network targets", () => {
    expect(parseTarget("Analyst@Example.com")).toMatchObject({ type: "email", normalized: "analyst@example.com", domain: "example.com" });
    expect(parseTarget("1.1.1.1")).toMatchObject({ type: "ip" });
    expect(parseTarget("AS13335")).toMatchObject({ type: "asn", normalized: "AS13335" });
    expect(parseTarget("openai")).toMatchObject({ type: "username", normalized: "openai" });
  });

  it("limits deep-mode module execution to applicable, enabled passive modules", () => {
    const target = parseTarget("example.com");
    const modules = modulesFor(target, { dorkIntensity: "deep", enabledModules: ["dns-posture", "wayback"] });
    expect(modules.map(module => module.id)).toEqual(["dns-posture", "wayback"]);
    expect(modules.every(module => module.appliesTo.includes("domain"))).toBe(true);
  });

  it("rejects unsafe oversized command inputs", () => {
    const result = reconRequestSchema.safeParse({ target: "x".repeat(513) });
    expect(result.success).toBe(false);
  });
});
