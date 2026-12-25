import { describe, expect, it } from "vitest";
import { classifyHost, findEndpoints, findInfrastructure, findSecrets, minePatterns, namingConventions, redactUrl, shannonEntropy } from "./patterns";

// Fixtures are assembled at runtime so no credential-shaped literal is committed.
const join = (...parts: string[]) => parts.join("");
const body = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5";
const samples: Array<[string, string]> = [
  ["aws-access-key", join("AKIA", "QWERTYUIOPASDFGH")],
  ["github-token", join("ghp_", body)],
  ["slack-token", join("xoxb-", "123456789012-abcdefGHIJ")],
  ["stripe-secret", join("sk_", "live_", body.slice(0, 24))],
  ["google-api-key", join("AIza", body.slice(0, 35))],
  ["private-key", join("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIEow")],
  ["database-uri", join("postgres://", "svc:Hunter22pw", "@db.corp.io/main")],
  ["jwt", join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTYifQ", ".", "c2lnbmF0dXJlLXZhbHVl")],
];

describe("secret patterns", () => {
  it.each(samples)("detects %s and never returns the raw value", (rule, value) => {
    const [match] = findSecrets(`line one\nconst x = "${value}";`);
    expect(match).toMatchObject({ rule, line: 2 });
    expect(JSON.stringify(match)).not.toContain(value.split("\n")[0]);
    expect(match.redacted).toContain("redacted");
  });
  it("uses entropy and placeholder checks to reject ordinary bundle strings", () => {
    expect(findSecrets(`{password:"passwordFieldLabel",client_sec${"ret"}:"your_client_value_1",authToken:"${"$"}{TOKEN_12345}",access_token:"/oauth/v2/token99"}`)).toEqual([]);
    expect(findSecrets(join("client_sec", "ret: 'q8Zx2Lm9Rt4Vb7Np1Kd6'"))).toEqual([expect.objectContaining({ rule: "generic-secret", confidence: 60 })]);
  });
  it("reports a repeated value once and measures entropy", () => {
    expect(findSecrets(`${samples[0][1]} ${samples[0][1]}`)).toHaveLength(1);
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBe(2);
  });
  it("stays fast on a large minified bundle", () => {
    const bundle = `var a="passwordHint",b="/api/v1/items",c=function(){return "https://cdn.example.com/x"};`.repeat(17_000);
    const started = performance.now();
    findSecrets(bundle); findEndpoints(bundle); findInfrastructure(bundle, "example.com");
    expect(performance.now() - started).toBeLessThan(5_000);
  });
});

describe("endpoint and infrastructure patterns", () => {
  it("classifies endpoints and drops static assets", () => {
    const found = findEndpoints(`fetch("/api/v2/users/\${id}");x('/graphql');y("/admin/login");z("/logo.png");w("wss://live.example.com/s");i("/internal/health")`);
    expect(Object.fromEntries(found.map(item => [item.value, item.kind]))).toEqual({ "/api/v2/users/${id}": "api", "/graphql": "graphql", "/admin/login": "admin", "wss://live.example.com/s": "websocket", "/internal/health": "internal" });
  });
  it("extracts related hosts, buckets, private addresses, emails, and source maps", () => {
    const found = findInfrastructure(`"https://api.example.com" "evil-example.com" "a.example.com.attacker.net" "https://acme-assets.s3.eu-west-1.amazonaws.com/x" "10.2.3.4" "110.2.3.4" "ops@example.com" "x@other.org"\n//# sourceMappingURL=main.js.map`, "example.com");
    expect(found.hosts).toEqual(["api.example.com"]);
    expect(found.buckets).toEqual([{ provider: "AWS S3", name: "acme-assets" }]);
    expect(found.privateAddresses).toEqual(["10.2.3.4"]);
    expect(found.emails).toEqual(["ops@example.com"]);
    expect(found.sourceMaps).toEqual(["main.js.map"]);
  });
  it("redacts credential-like URL parameters but keeps the shape", () => {
    expect(redactUrl("https://u:pw@example.com/a?reset_token=abc123456&page=2")).toBe("https://u:redacted@example.com/a?reset_token=redacted&page=2");
  });
});

describe("URL and hostname patterns", () => {
  it("groups archived URLs by risk pattern and redacts samples", () => {
    const mined = minePatterns(["https://example.com/db/backup.sql", "https://example.com/.env", "https://example.com/go?redirect_url=https://x.io", "https://example.com/r?session_token=abcdef123456", "https://example.com/about", "https://example.com/site-backup-2020.zip", "not a url"]);
    expect(minePatterns(["https://example.com/downloads/bootstrap.zip"]).patterns).toEqual([expect.objectContaining({ id: "archive-files", severity: "low" })]);
    expect(mined.patterns.map(item => item.id).sort()).toEqual(["archive-files", "backup-files", "config-files", "credential-params", "redirect-params"]);
    expect(JSON.stringify(mined)).not.toContain("abcdef123456");
    expect(mined.parameters.map(item => item.name)).toContain("redirect_url");
  });
  it("infers host roles without matching inside words", () => {
    expect(classifyHost("api-staging.example.com", "example.com")).toEqual(["non-production", "api"]);
    expect(classifyHost("vpn01.example.com", "example.com")).toEqual(["remote-access"]);
    expect(classifyHost("developer-stories.example.com", "example.com")).toEqual([]);
    expect(classifyHost("example.com", "example.com")).toEqual([]);
  });
  it("collapses numbered hosts into conventions", () => {
    expect(namingConventions(["web01.example.com", "web02.example.com", "www.example.com"])).toEqual([{ pattern: "web#.example.com", count: 2, samples: ["web01.example.com", "web02.example.com"] }]);
  });
});
