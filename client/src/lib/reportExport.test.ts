import { describe, expect, it } from "vitest";
import { markdownReport, printableHtmlReport } from "./reportExport";

const result = {
  intelligence: { patterns: [{ title: "Dangling <b>DNS</b>", severity: "high", confidence: 80, status: "needs-validation", rationale: "Two sources agree.", nextStep: "Remove the record.", assets: ["old`.example.com"] }] },
  target: { normalized: "example.com", type: "domain" },
  completedAt: "2026-08-14T12:00:00.000Z",
  risk: { score: 24, level: "medium" },
  summary: "Evidence-based summary.",
  findings: [{ category: "Domain", title: "DNS posture", severity: "medium", summary: "A verified finding.", sourceUrl: "https://example.com/?a=<unsafe>", evidenceQuality: "lead" as const, leadStatus: "review" as const, sourceCount: 1, collectedAt: "2026-08-14T12:00:00.000Z", limitations: ["No verified exposure."] }],
  coverage: [{ moduleId: "archive", label: "Wayback History", category: "Historical", status: "no-findings" as const, findingCount: 0, notices: ["No archived URL was returned."] }, { moduleId: "reputation", label: "Provider Reputation", category: "Threat Intelligence", status: "failed" as const, findingCount: 0, notices: [], error: "Provider timeout" }],
  persistence: { status: "degraded" as const, warning: "History write deferred." },
};

describe("ReconGPT report export", () => {
  it("serializes target, risk, findings, coverage gaps, and limitations as Markdown", () => {
    const markdown = markdownReport(result);
    expect(markdown).toContain("# ReconGPT Intelligence Report");
    expect(markdown).toContain("example.com");
    expect(markdown).toContain("24/100");
    expect(markdown).toContain("## Priority patterns");
    expect(markdown).toContain("needs validation, 80% confidence");
    expect(markdown).toContain("`old.example.com`");
    expect(markdown).toContain("Source coverage and limitations");
    expect(markdown).toContain("Provider timeout");
    expect(markdown).toContain("Persistence warning");
    expect(markdown).toContain("**Evidence quality:** lead");
    expect(markdown).toContain("**Review status:** review");
    expect(markdown).toContain("Evidence quality ledger");
    expect(markdown).toContain("Methodology and limitations");
  });

  it("escapes untrusted report content in printable HTML", () => {
    const html = printableHtmlReport(result);
    expect(html).toContain("ReconGPT Intelligence Report");
    expect(html).toContain("Source coverage and limitations");
    expect(html).toContain("History write deferred.");
    expect(html).toContain("lead · review");
    expect(html).toContain("&lt;unsafe&gt;");
    expect(html).not.toContain("<unsafe>");
    expect(html).toContain("Dangling &lt;b&gt;DNS&lt;/b&gt;");
  });
});
