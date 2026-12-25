import { describe, expect, it } from "vitest";
import { assetInventory } from "./assets";
import { diffRuns, findingKey } from "./diff";
import { assetsCsv, findingsCsv, graphGexf, hostList, stixBundle } from "./exports";
import { modulesForPreset, PRESETS } from "./presets";
import type { SharedResult } from "./types";

const finding = (moduleId: string, title: string, data = {}, severity = "low") => ({ id: `${moduleId}-${title}`, moduleId, category: "Test", title, summary: "", severity, confidence: 90, data });
type Options = { hosts?: string[]; ports?: number[]; failed?: string[]; extra?: unknown[]; score?: number };
const run = ({ hosts = ["www.example.com"], ports = [443], failed = [], extra = [], score = 10 }: Options = {}) => ({
  target: { normalized: "example.com" }, risk: { score, level: "low" }, intelligence: { patterns: [] },
  coverage: ["subdomain-intelligence", "exposed-services", "tls-audit"].map(moduleId => ({ moduleId, status: failed.includes(moduleId) ? "failed" : "completed" })),
  findings: [
    ...(failed.includes("subdomain-intelligence") ? [] : [finding("subdomain-intelligence", "Subdomain attack surface", { hosts: hosts.map(host => ({ host, addresses: ["203.0.113.7"], sources: ["crt.sh"], roles: [], cname: null })) })]),
    ...(failed.includes("exposed-services") ? [] : [finding("exposed-services", "Services", { hosts: [{ ip: "203.0.113.7", ports }, { ip: "203.0.113.9", ports: [22] }], vulnerabilities: [{ cve: "CVE-2024-0001", addresses: ["203.0.113.7"], knownExploited: { name: "x" } }, "[3 additional item(s) omitted]"] })]),
    ...extra,
  ],
}) as unknown as SharedResult;

describe("asset inventory", () => {
  it("joins hosts to ports and CVEs, and keeps addresses no hostname maps to", () => {
    const rows = assetInventory(run());
    expect(rows[0]).toMatchObject({ host: "www.example.com", ports: [443], cves: ["CVE-2024-0001"], exploited: 1 });
    expect(rows[1]).toMatchObject({ host: "203.0.113.9", ports: [22], cves: [] });
    expect(assetInventory(null)).toEqual([]);
  });
});

describe("run comparison", () => {
  it("reports new and missing hosts and services", () => {
    const diff = diffRuns(run({ hosts: ["old.example.com"], ports: [80] }), run({ hosts: ["new.example.com"], ports: [80, 6379], score: 40 }));
    expect(diff.hosts).toEqual({ added: ["new.example.com"], removed: ["old.example.com"] });
    expect(diff.services.added).toEqual(["203.0.113.7:6379"]);
    expect(diff.scoreChange).toBe(30);
  });
  it("does not call hosts removed when the source failed", () => {
    const diff = diffRuns(run(), run({ failed: ["subdomain-intelligence"] }));
    expect(diff.hosts).toEqual({ added: [], removed: [] });
    expect(diff.findings.removed).toEqual([]);
    expect(diff.unverifiable).toEqual(["subdomain-intelligence"]);
  });
  it("does not call a CVE fixed when its address was not looked up again", () => {
    const [before, after] = [run(), run()];
    Object.assign(before.findings![1].data, { checkedAddresses: ["203.0.113.7", "203.0.113.9"] });
    Object.assign(after.findings![1].data, { checkedAddresses: ["203.0.113.9"], vulnerabilities: [], hosts: [{ ip: "203.0.113.9", ports: [22] }] });
    const diff = diffRuns(before, after);
    expect(diff.vulnerabilities.removed).toEqual([]);
    expect(diff.services.removed).toEqual([]);
    expect(diff.unverifiable).toEqual(["exposed-services"]);
  });
  it("needs a failed lookup to call a host gone while a discovery source is down", () => {
    const after = run({ hosts: ["new.example.com"] });
    Object.assign(after.findings![0].data, { sourceFailures: ["crt.sh: 502"], unresolved: ["dead.example.com"] });
    expect(diffRuns(run({ hosts: ["hidden.example.com", "dead.example.com"] }), after).hosts).toEqual({ added: ["new.example.com"], removed: ["dead.example.com"] });
  });
  it("finds nothing between identical runs and ignores counts in titles", () => {
    expect(diffRuns(run(), run()).total).toBe(0);
    expect(findingKey({ moduleId: "a", title: "3 issues" })).toBe(findingKey({ moduleId: "a", title: "12 issues" }));
  });
  it("reports a severity change instead of a new finding", () => {
    const diff = diffRuns(run({ extra: [finding("tls-audit", "TLS", {}, "low")] }), run({ extra: [finding("tls-audit", "TLS", {}, "high")] }));
    expect(diff.findings).toEqual({ added: [], removed: [], changed: [{ title: "TLS", from: "low", to: "high" }] });
  });
});

describe("exports", () => {
  it("neutralizes spreadsheet formulas and quotes separators", () => {
    const csv = findingsCsv(run({ extra: [finding("tls-audit", '=HYPERLINK("x"),y')] }));
    expect(csv).toContain(`"'=HYPERLINK(""x""),y"`);
    expect(csv).not.toMatch(/(^|,)=/m);
  });
  it("lists hosts and assets", () => {
    expect(hostList(run())).toBe("www.example.com\n203.0.113.9\n");
    expect(assetsCsv(run()).split("\r\n")[1]).toContain("www.example.com,203.0.113.7,443,CVE-2024-0001,1");
  });
  it("escapes graph labels and drops dangling edges", () => {
    const gexf = graphGexf({ entities: [{ id: "a", entityType: "url", value: "x", label: `<&"`, confidence: 9 }], relationships: [{ id: "e", sourceEntityId: "a", targetEntityId: "gone", relationType: "r" }] });
    expect(gexf).toContain('label="&lt;&amp;&quot;"');
    expect(gexf).toContain("<edges></edges>");
  });
  it("builds a STIX bundle whose references all resolve", () => {
    const { objects } = JSON.parse(stixBundle(run())) as { objects: Array<Record<string, string>> };
    const ids = new Set(objects.map(item => item.id));
    const links = objects.filter(item => item.type === "relationship");
    expect(links).toHaveLength(1);
    expect(links.every(item => ids.has(item.source_ref) && ids.has(item.target_ref))).toBe(true);
  });
});

it("presets only narrow what the analyst enabled", () => {
  expect(modulesForPreset("mail", ["mail-spoofing", "wayback"])).toEqual(["mail-spoofing"]);
  expect(modulesForPreset("full", ["wayback"])).toEqual(["wayback"]);
  expect(new Set(PRESETS.map(item => item.id)).size).toBe(PRESETS.length);
});
