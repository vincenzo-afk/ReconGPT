import { afterEach, describe, expect, it, vi } from "vitest";

const env = vi.hoisted(() => ({ activeChecksEnabled: false }));
const dns = vi.hoisted(() => ({ resolve4: vi.fn(async () => ["93.184.216.34"]), resolve6: vi.fn(async () => []) }));
vi.mock("../../_core/env", () => ({ ENV: env }));
vi.mock("node:dns/promises", async original => ({ ...(await original<object>()), ...dns }));
import { authorizedExposure } from "./authorized";
import { makeFinding } from "./common";
import { correlate } from "./correlation";
import { assessSpoofing, lookalikeDomains, matchTakeoverService, parseDmarc, walkSpf } from "./infrastructure";
import { auditHeaders, detectTechnologies } from "./technology";
import { parseTarget } from "../target";

afterEach(() => { vi.unstubAllGlobals(); env.activeChecksEnabled = false; });
const finding = (moduleId: string, data: Record<string, unknown>, extra = {}) => makeFinding({ moduleId, category: "Test", title: moduleId, summary: "", data, ...extra });

describe("technology detection", () => {
  it("prefers a versioned match and reads scripts, headers, and cookies", () => {
    const found = detectTechnologies({ html: `<script src="/_next/static/a.js"></script><meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/x.css">`, headers: { server: "nginx/1.18.0", "x-powered-by": "PHP/7.4.3" }, cookies: ["PHPSESSID"], scripts: ["https://code.jquery.com/jquery-1.12.4.min.js", "https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js"] });
    expect(Object.fromEntries(found.map(item => [item.name, item.version]))).toEqual({ nginx: "1.18.0", PHP: "7.4.3", WordPress: "6.4.2", "Next.js": undefined, jQuery: "1.12.4", Bootstrap: "4.3.1" });
  });
});

describe("browser policy audit", () => {
  it("grades a strict policy A and treats nonces as overriding unsafe-inline", () => {
    const audit = auditHeaders({ "strict-transport-security": "max-age=63072000", "content-security-policy": "default-src 'self'; script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:; base-uri 'none'; frame-ancestors 'self'", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" }, ["sid=1; Secure; HttpOnly; SameSite=Lax"], true);
    expect(audit).toMatchObject({ grade: "A", issues: [] });
  });
  it("flags weak policies and unprotected session cookies, but not CSRF cookies", () => {
    const ids = auditHeaders({ "content-security-policy": "script-src * 'unsafe-inline'" }, ["session_id=1", "csrf_token=2"], true).issues.map(issue => issue.id);
    expect(ids).toEqual(expect.arrayContaining(["hsts-missing", "csp-unsafe-inline", "csp-wildcard", "cookie-flags"]));
    expect(auditHeaders({}, ["csrf_token=2"], true).issues.map(issue => issue.id)).not.toContain("cookie-flags");
  });
});

describe("mail spoofing analysis", () => {
  const zone: Record<string, string[]> = { "a.com": ["v=spf1 include:b.com mx ~all"], "b.com": ["v=spf1 include:c.com ip4:1.2.3.4 -all"], "c.com": ["v=spf1 a exists:%{i}.x.com -all"], "r.com": ["v=spf1 redirect=b.com"], "loop.com": ["v=spf1 include:loop.com -all"] };
  const lookup = async (name: string) => zone[name] || [];
  it("counts nested SPF lookups, follows redirects, and survives loops", async () => {
    expect(await walkSpf("a.com", lookup)).toMatchObject({ present: true, policy: "~", lookups: 5, includes: ["b.com", "c.com"] });
    expect(await walkSpf("r.com", lookup)).toMatchObject({ policy: "-", lookups: 4 });
    expect(await walkSpf("loop.com", lookup)).toMatchObject({ policy: "-" });
    expect(await walkSpf("none.com", lookup)).toMatchObject({ present: false });
  });
  it("derives a verdict from DMARC enforcement", async () => {
    const spf = await walkSpf("b.com", lookup);
    expect(assessSpoofing(spf, null).spoofable).toBe("likely");
    expect(assessSpoofing(spf, parseDmarc(["v=DMARC1; p=none"])).spoofable).toBe("possible");
    expect(assessSpoofing(spf, parseDmarc(["v=DMARC1; p=reject; rua=mailto:x@b.com"]))).toEqual({ spoofable: "unlikely", issues: [] });
  });
});

describe("domain patterns", () => {
  it("generates unique, valid lookalikes across techniques within budget", () => {
    const output = lookalikeDomains("example.co.uk", 40);
    expect(output).toHaveLength(40);
    expect(new Set(output.map(item => item.domain)).size).toBe(40);
    expect(new Set(output.map(item => item.technique)).size).toBeGreaterThanOrEqual(6);
    expect(output.every(item => item.domain !== "example.co.uk")).toBe(true);
  });
  it("matches claimable services by CNAME suffix only", () => {
    expect(matchTakeoverService("acme.github.io.")?.service).toBe("GitHub Pages");
    expect(matchTakeoverService("bucket.s3-website-us-east-1.amazonaws.com")?.service).toBe("AWS S3");
    expect(matchTakeoverService("github.io.attacker.com")).toBeUndefined();
  });
});

describe("authorized exposure verification", () => {
  const target = parseTarget("example.com");
  const serve = (routes: Record<string, string>) => { const fetcher = vi.fn(async (url: URL) => routes[url.pathname] === undefined ? new Response("nope", { status: 404 }) : new Response(routes[url.pathname])); vi.stubGlobal("fetch", fetcher); return fetcher; };
  it("sends nothing without both the operator opt-in and analyst authorization", async () => {
    const fetcher = serve({ "/.git/HEAD": "ref: refs/heads/main" });
    const run = (consent: boolean) => authorizedExposure(target, { dorkIntensity: "deep", consent: { targetAuthorization: consent } });
    expect((await run(true)).findings).toEqual([]);
    env.activeChecksEnabled = true;
    expect((await run(false)).findings).toEqual([]);
    expect(fetcher).not.toHaveBeenCalled();
  });
  it("stops after one request when the host does not answer", async () => {
    env.activeChecksEnabled = true;
    const fetcher = vi.fn(async () => { throw new TypeError("fetch failed"); }); vi.stubGlobal("fetch", fetcher);
    await expect(authorizedExposure(target, { dorkIntensity: "deep", consent: { targetAuthorization: true } })).rejects.toThrow("did not answer");
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it("confirms by content signature, ignores catch-all pages, and stores no file content", async () => {
    env.activeChecksEnabled = true;
    serve({ "/.git/HEAD": "ref: refs/heads/main\n", "/.env": "DB_HOST=db.corp.io\nDB_NAME=hunter-value", "/swagger.json": "<html>Welcome</html>" });
    const { findings } = await authorizedExposure(target, { dorkIntensity: "deep", consent: { targetAuthorization: true } });
    expect(findings).toHaveLength(1);
    expect((findings[0].data.confirmed as Array<{ label: string }>).map(item => item.label)).toEqual(["Git repository metadata", "Environment file"]);
    expect(findings[0].severity).toBe("critical");
    expect(JSON.stringify(findings)).not.toContain("hunter-value");
  });
});

describe("correlation engine", () => {
  it("returns nothing for empty or malformed evidence", () => {
    expect(correlate([]).patterns).toEqual([]);
    expect(correlate([finding("exposed-services", { vulnerabilities: "bad" }), finding("subdomain-intelligence", { hosts: null })]).patterns).toEqual([]);
  });
  it("joins sources, ranks by severity, and cites the supporting findings", () => {
    const services = finding("exposed-services", { vulnerabilities: [{ cve: "CVE-2021-44228", knownExploited: { ransomware: true }, addresses: ["1.1.1.1"] }], riskyServices: [{ address: "1.1.1.1", port: 6379, service: "Redis" }] });
    const hosts = finding("subdomain-intelligence", { hosts: [{ host: "staging.example.com", addresses: ["1.1.1.1"] }], roles: { "non-production": ["staging.example.com"] }, internalAddressLeaks: [], totalNames: 9, resolved: 1 });
    const mail = finding("mail-spoofing", { domain: "example.com", spoofable: "likely" });
    const lookalike = finding("lookalike-domains", { active: [{ domain: "examp1e.com", acceptsMail: true, sharesTargetAddress: false }] });
    const { patterns, surface } = correlate([mail, hosts, lookalike, services]);
    expect(patterns[0]).toMatchObject({ id: "known-exploited", severity: "critical", evidence: [services.id] });
    expect(patterns[0].rationale).toContain("ransomware");
    expect(patterns.find(item => item.id === "mail-impersonation")).toMatchObject({ severity: "high", evidence: [mail.id, lookalike.id] });
    expect(patterns.find(item => item.id === "shadow-infrastructure")).toMatchObject({ severity: "high", assets: ["staging.example.com"], evidence: [hosts.id, services.id] });
    expect(surface).toMatchObject({ names: 9, liveHosts: 1, addresses: 1, cves: 1, knownExploited: 1 });
  });
});
