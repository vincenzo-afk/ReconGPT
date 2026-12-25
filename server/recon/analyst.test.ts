import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { SharedResult } from "@shared/recon/types";

type Request = { messages: Array<{ role: string; content: string | null; tool_calls?: unknown[]; tool_call_id?: string }>; tools?: unknown[] };
const requests: Request[] = [];
let respond: (request: Request, count: number) => { status?: number; message?: object };
let server: Server;
let analyst: typeof import("./analyst");
let model: typeof import("./model");

const finding = (moduleId: string, title: string, severity: string, data = {}, extra = {}) => ({ id: `id-${moduleId}`, moduleId, category: "Test", title, summary: `${title} summary`, severity, confidence: 90, data, ...extra });
const run = {
  target: { normalized: "example.com" }, risk: { score: 70, level: "high" },
  intelligence: { patterns: [{ id: "p", title: "Exploited service on a login host", severity: "critical", status: "needs-validation", confidence: 80, rationale: "r", nextStep: "Patch the login host.", evidence: ["id-exposed-services"], assets: ["login.example.com"] }] },
  coverage: [{ moduleId: "exposed-services", label: "Exposed Services", status: "completed" }, { moduleId: "subdomain-intelligence", label: "Subdomain Surface", status: "completed" }, { moduleId: "tls-audit", label: "TLS Audit", status: "failed" }],
  findings: [
    finding("mail-posture", "DMARC is not enforced", "medium", { policy: "none" }),
    finding("exposed-services", "Exposed services", "high", { hosts: [{ ip: "203.0.113.7", ports: [443, 8443] }], vulnerabilities: [{ cve: "CVE-2024-0001", addresses: ["203.0.113.7"], knownExploited: { name: "x" } }] }, { leadStatus: "review" }),
    finding("subdomain-intelligence", "Subdomain surface", "low", { hosts: [{ host: "login.example.com", addresses: ["203.0.113.7"], sources: ["crt.sh"], roles: ["authentication"], cname: null }] }),
  ],
} as unknown as SharedResult;
const ask = (content: string, options: { run?: SharedResult | null; previous?: SharedResult | null } = {}) => analyst.answerQuestion({ messages: [{ role: "user", content }], run: options.run === undefined ? run : options.run, previous: options.previous ?? null });
const toolCall = (name: string, args: object) => ({ content: null, tool_calls: [{ id: "call-1", type: "function", function: { name, arguments: JSON.stringify(args) } }] });

beforeAll(async () => {
  server = createServer((request, response) => {
    let body = ""; request.on("data", chunk => { body += chunk; }); request.on("end", () => {
      const parsed = JSON.parse(body) as Request; requests.push(parsed);
      const { status = 200, message } = respond(parsed, requests.length);
      response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify({ choices: [{ message }] }));
    });
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  vi.stubEnv("EXTERNAL_LLM_BASE_URL", `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/`);
  vi.stubEnv("EXTERNAL_LLM_MODEL", "local-model"); vi.stubEnv("EXTERNAL_LLM_API_KEY", ""); vi.stubEnv("BUILT_IN_FORGE_API_KEY", "");
  vi.resetModules(); model = await import("./model"); analyst = await import("./analyst");
});
afterAll(async () => { vi.unstubAllEnvs(); await new Promise(resolve => server.close(resolve)); });
beforeEach(() => { requests.length = 0; vi.spyOn(console, "error").mockImplementation(() => {}); });

describe("analyst with a model", () => {
  it("looks up evidence with a tool before it answers", async () => {
    respond = (_, number) => ({ message: number === 1 ? toolCall("read_finding", { ref: "F2" }) : { content: "Patch it, CVE-2024-0001 is exploited [F2]." } });
    const answer = await ask("what about 8443?");
    expect(answer).toMatchObject({ content: "Patch it, CVE-2024-0001 is exploited [F2].", source: "local-model", grounded: true, unsupported: [], steps: ["Read F2"] });
    expect(requests[1].messages.slice(-2)).toMatchObject([{ role: "assistant", tool_calls: [{ id: "call-1" }] }, { role: "tool", tool_call_id: "call-1", content: expect.stringContaining("CVE-2024-0001") }]);
  });
  it("flags claims the run does not contain and drops invented citations", async () => {
    respond = () => ({ message: { content: "CVE-2099-99999 affects vpn.example.com at 198.51.100.9 [F2, F40]." } });
    const answer = await ask("anything else?");
    expect(answer.content).toBe("CVE-2099-99999 affects vpn.example.com at 198.51.100.9 [F2].");
    expect(answer.unsupported.sort()).toEqual(["198.51.100.9", "CVE-2099-99999", "F40", "vpn.example.com"]);
  });
  it("stops a model that keeps calling tools", async () => {
    respond = request => ({ message: request.tools ? toolCall("list_assets", {}) : { content: "Done [F1]." } });
    expect((await ask("loop")).content).toBe("Done [F1].");
    expect(requests).toHaveLength(5);
  });
  it("retries without tools when the model rejects them", async () => {
    respond = request => request.tools ? { status: 400 } : { message: { content: "Plain answer [F1]." } };
    expect((await ask("hello")).content).toBe("Plain answer [F1].");
  });
  it("answers from evidence when the provider is down", async () => {
    respond = () => ({ status: 503 });
    const answer = await ask("What should I fix first?");
    expect(answer.source).toContain("did not answer");
    expect(answer.content).toContain("Patch the login host.");
  });
  it("gives the model no evidence and no tools when no run is open", async () => {
    respond = () => ({ message: { content: "Start with certificates." } });
    expect(await ask("How do I start?", { run: null })).toMatchObject({ grounded: false, unsupported: [] });
    expect(requests[0].tools).toBeUndefined();
  });
  it("never uses another service while an own endpoint is set", () => {
    expect(model.resolveProvider("external:openai:gpt-4o-mini")?.label).toBe("local-model");
  });
});

describe("evidence lookups", () => {
  it("ranks by topic, and by severity when nothing matches", () => {
    expect(analyst.rankFindings(run.findings!, "can someone spoof our email?")[0].index).toBe(0);
    expect(analyst.rankFindings(run.findings!, "zzz")[0].index).toBe(1);
    expect(analyst.rankFindings(run.findings!, "explain F3")[0].index).toBe(2);
  });
  it("answers without a model, citing evidence", () => {
    expect(analyst.evidenceAnswer(run, "Can someone spoof our email?")).toContain("**DMARC is not enforced** (medium) [F1]");
    expect(analyst.evidenceAnswer(run, "What should I fix first?")).toContain("[F2]");
    expect(analyst.evidenceAnswer(run, "Which hosts carry the most risk?")).toContain("`login.example.com`: 1 known exploited; 1 CVEs; ports 443, 8443; authentication");
    expect(analyst.evidenceAnswer(run, "What did this run fail to check?")).toContain("TLS Audit");
  });
  it("reports changes against the previous run", () => {
    const before = structuredClone(run); (before.findings![2].data as { hosts: unknown[] }).hosts = [];
    expect(analyst.evidenceAnswer(run, "What changed since the previous run?", before)).toContain("New host: `login.example.com`");
    const partial = structuredClone(before); partial.coverage![1].status = "failed";
    expect(analyst.evidenceAnswer(run, "What changed?", partial)).toContain("Not comparable between the two runs");
    expect(analyst.evidenceAnswer(run, "What changed?")).toContain("no earlier completed run");
  });
  it("survives malformed tool arguments", () => {
    expect(analyst.runTool("read_finding", "{", run, null).output).toContain("not valid JSON");
    expect(analyst.runTool("read_finding", "{\"ref\":\"F99\"}", run, null).output).toContain("no finding");
    expect(analyst.runTool("delete_run", "{}", run, null).output).toBe("Unknown tool.");
  });
  it("does not accept an address that is only part of a longer one", () => {
    expect(analyst.verifyAnswer("See 203.0.113.70 and 3.0.113.7", run).unsupported).toEqual(["203.0.113.70", "3.0.113.7"]);
  });
});
