import { useEffect, useMemo, useState } from "react";
import { rankOf, SEVERITY_ORDER, type Severity } from "@shared/recon/types";
import { MarkdownContent } from "@/components/MarkdownContent";
import { PriorityPatterns } from "@/components/PriorityPatterns";
import { trpc } from "@/lib/trpc";
import { releaseSignalList } from "@/lib/reportExport";
import { ChangesPanel } from "./ChangesPanel";
import { EvidenceData } from "./EvidenceData";
import { count, findingRef, type Finding, type ReconResult } from "./model";
import { useTriage } from "./useTriage";

const REVIEW = { verified: "Verified", review: "Needs review", unverified: "Unverified" } as const;

function FindingCard({ finding, reference, open, verdict, onToggle, onVerdict, onAsk }: { finding: Finding; reference: string; onAsk?: (question: string) => void; open: boolean; verdict?: string; onToggle: () => void; onVerdict: (verdict: "reviewed" | "dismissed" | null) => void }) {
  return <li id={`finding-${finding.id}`} className={`finding ${open ? "finding-open" : ""} ${verdict ? `finding-${verdict}` : ""}`}>
    <span className={`tag tag-${finding.severity}`}>{finding.severity}</span>
    <div className="finding-body">
      <button type="button" className="finding-toggle" aria-expanded={open} onClick={onToggle}><h3>{finding.title}</h3></button>
      <p>{finding.summary}</p>
      <p className="finding-meta">{reference}, {finding.category}, {finding.confidence}% confidence, {REVIEW[finding.leadStatus || "verified"].toLowerCase()}{verdict ? `, ${verdict} by you` : ""}</p>
      {open ? <div className="finding-detail">
        <EvidenceData data={finding.data} />
        {finding.limitations?.length ? <p className="finding-limits"><strong>Limits:</strong> {finding.limitations.join(" ")}</p> : null}
        <p className="muted">{finding.evidenceQuality || "context"} evidence, {finding.dataSensitivity || "public"} data{finding.consentBasis ? `, basis: ${finding.consentBasis.replaceAll("-", " ")}` : ""}{finding.retentionClass ? `, ${finding.retentionClass} retention` : ""}{finding.collectedAt ? `, collected ${new Date(finding.collectedAt).toLocaleString()}` : ""}</p>
        <div className="finding-actions">
          {finding.sourceUrl ? <a className="button" href={finding.sourceUrl} target="_blank" rel="noreferrer">Open source</a> : null}
          {onAsk ? <button type="button" className="button" onClick={() => onAsk(`Explain ${reference} (${finding.title}). What does it mean, how do I validate it, and how do I fix it?`)}>Ask the analyst</button> : null}
          <button type="button" className="button" aria-pressed={verdict === "reviewed"} onClick={() => onVerdict(verdict === "reviewed" ? null : "reviewed")}>{verdict === "reviewed" ? "Undo reviewed" : "Mark reviewed"}</button>
          <button type="button" className="button" aria-pressed={verdict === "dismissed"} onClick={() => onVerdict(verdict === "dismissed" ? null : "dismissed")}>{verdict === "dismissed" ? "Restore" : "Dismiss"}</button>
        </div>
      </div> : null}
    </div>
  </li>;
}

function SourceReport({ result }: { result: ReconResult }) {
  const coverage = result.coverage || [], findings = result.findings || [];
  const failed = coverage.filter(item => item.status === "failed"), empty = coverage.filter(item => item.status === "no-findings"), noted = coverage.filter(item => item.status === "completed" && item.notices.length);
  const releases = releaseSignalList(findings.find(item => item.moduleId === "structured-web-provenance")?.data?.releaseSignals);
  const row = (item: (typeof coverage)[number], text: string) => <li key={item.moduleId}><strong>{item.label}</strong><span>{text}</span></li>;
  return <details className="panel sources">
    <summary><h2>Source coverage</h2><span className="muted">{coverage.length - failed.length - empty.length} returned evidence, {empty.length} returned nothing, {failed.length} unavailable</span></summary>
    <p className="muted">An empty or unavailable source is not proof that nothing exists.</p>
    {failed.length ? <><h3>Unavailable</h3><ul className="source-list">{failed.map(item => row(item, item.error || "No reason given"))}</ul></> : null}
    {empty.length ? <><h3>Nothing returned</h3><ul className="source-list">{empty.map(item => row(item, item.notices.join(" ") || "No evidence returned"))}</ul></> : null}
    {noted.length ? <><h3>Partial</h3><ul className="source-list">{noted.map(item => row(item, item.notices.join(" ")))}</ul></> : null}
    {releases.length ? <><h3>Published release signals</h3><ul className="source-list">{releases.map(item => <li key={item.label}><strong>{item.label}</strong><span>{item.value}</span></li>)}</ul></> : null}
  </details>;
}

export function FindingsView({ result, runId, running, focusId, onFocused, onAsk }: { result: ReconResult | null; runId: string | null; running: boolean; focusId?: string | null; onFocused?: () => void; onAsk?: (question: string) => void }) {
  const findings = useMemo(() => [...(result?.findings || [])].sort((a, b) => rankOf(b.severity) - rankOf(a.severity) || b.confidence - a.confidence), [result?.findings]);
  const titles = useMemo(() => new Map(findings.map(item => [item.id, item.title])), [findings]);
  // A zero only means something if the module that counts it ran.
  const unchecked = useMemo(() => { const ran = new Set((result?.coverage || []).filter(item => item.status !== "failed").map(item => item.moduleId)); return new Set(result?.coverage ? ["subdomain-intelligence", "web-asset-analysis", "technology-vulnerabilities", "exposed-services"].filter(id => !ran.has(id)) : []); }, [result?.coverage]);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [category, setCategory] = useState("all");
  const [showDismissed, setShowDismissed] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const [jumpTo, setJumpTo] = useState<string | null>(null);
  const { verdictOf, setVerdict } = useTriage(result?.target?.normalized);
  const changes = trpc.recon.changes.useQuery({ runId: runId || "invalid" }, { enabled: Boolean(runId && result?.completedAt && !running) });
  const openEvidence = (id: string) => { setSeverity("all"); setCategory("all"); setQuery(""); setShowDismissed(true); setOpenId(id); setJumpTo(id); };
  useEffect(() => { if (focusId) { openEvidence(focusId); onFocused?.(); } }, [focusId]);
  useEffect(() => { if (!jumpTo) return; document.getElementById(`finding-${jumpTo}`)?.scrollIntoView({ block: "start" }); setJumpTo(null); }, [jumpTo]);
  const searchable = useMemo(() => new Map(findings.map(item => [item.id, `${item.title} ${item.summary} ${item.moduleId} ${JSON.stringify(item.data)}`.toLowerCase()])), [findings]);

  if (!result || (!findings.length && running)) return <section className="panel empty"><h2>{running ? "Waiting for the first finding" : "No run open"}</h2><p>{running ? "Findings appear here as each source answers." : "Start an investigation or open a run from History."}</p></section>;
  const needle = query.trim().toLowerCase();
  const dismissed = findings.filter(item => verdictOf(item) === "dismissed").length;
  const visible = findings.filter(item => (severity === "all" || item.severity === severity) && (category === "all" || item.category === category) && (showDismissed || verdictOf(item) !== "dismissed") && (!needle || searchable.get(item.id)!.includes(needle)));
  return <>
    {result.persistence?.status === "degraded" ? <p className="notice notice-error">This run is shown live but was not saved in full. {result.persistence.warning}</p> : null}
    <PriorityPatterns intelligence={result.intelligence} titles={titles} unchecked={unchecked} onOpenEvidence={openEvidence} />
    {changes.data ? <ChangesPanel diff={changes.data} title={`Since the run on ${new Date(changes.data.older.startedAt).toLocaleString()}`} /> : null}
    <section className="panel">
      <header className="panel-head"><div><h2>Findings</h2><p className="muted">{visible.length} of {findings.length} shown, most severe first. {findings.filter(item => item.leadStatus === "review").length} need review.</p></div></header>
      <div className="toolbar">
        <input type="search" aria-label="Search findings and evidence" placeholder="Search findings and evidence" value={query} onChange={event => setQuery(event.target.value)} />
        <div className="segmented" role="group" aria-label="Filter by severity"><button type="button" aria-pressed={severity === "all"} onClick={() => setSeverity("all")}>All</button>{[...SEVERITY_ORDER].reverse().map(level => { const total = findings.filter(item => item.severity === level).length; return <button type="button" key={level} aria-pressed={severity === level} disabled={!total} onClick={() => setSeverity(level)}>{level} <span>{total}</span></button>; })}</div>
        <select aria-label="Filter by category" value={category} onChange={event => setCategory(event.target.value)}><option value="all">All categories</option>{Array.from(new Set(findings.map(item => item.category))).sort().map(item => <option key={item}>{item}</option>)}</select>
        {dismissed ? <label className="check"><input type="checkbox" checked={showDismissed} onChange={event => setShowDismissed(event.target.checked)} /> Show {count(dismissed, "dismissed finding")}</label> : null}
      </div>
      {visible.length ? <ul className="findings">{visible.map(item => <FindingCard key={item.id} finding={item} reference={findingRef(result, item.id)} onAsk={onAsk} open={openId === item.id} verdict={verdictOf(item)} onToggle={() => setOpenId(openId === item.id ? null : item.id)} onVerdict={verdict => setVerdict(item, verdict)} />)}</ul> : <p className="empty-line">{findings.length ? "No finding matches these filters." : "This run returned no findings. Check source coverage below before treating that as a clean result."}</p>}
    </section>
    {result.summary ? <details className="panel"><summary><h2>Written assessment</h2><span className="muted">Narrative summary with evidence limits</span></summary><MarkdownContent content={result.summary} /></details> : null}
    <SourceReport result={result} />
  </>;
}
