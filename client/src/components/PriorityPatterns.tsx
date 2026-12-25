

export type CorrelatedPattern = { id: string; title: string; severity: "low" | "medium" | "high" | "critical"; confidence: number; status: "confirmed" | "needs-validation"; rationale: string; nextStep: string; evidence: string[]; assets: string[] };
export type Intelligence = { patterns: CorrelatedPattern[]; surface: { names: number; liveHosts: number; addresses: number; endpoints: number; technologies: number; cves: number; knownExploited: number } };

const surfaceLabels: Array<[keyof Intelligence["surface"], string, string]> = [["names", "Names", "subdomain-intelligence"], ["liveHosts", "Live hosts", "subdomain-intelligence"], ["addresses", "Addresses", "subdomain-intelligence"], ["endpoints", "Endpoints", "web-asset-analysis"], ["technologies", "Technologies", "technology-vulnerabilities"], ["cves", "CVEs", "exposed-services"], ["knownExploited", "Known exploited", "exposed-services"]];

export function PriorityPatterns({ intelligence, titles, unchecked, onOpenEvidence }: { unchecked?: Set<string>; intelligence?: Intelligence; titles: Map<string, string>; onOpenEvidence: (findingId: string) => void }) {
  if (!intelligence) return null;
  const { patterns, surface } = intelligence;
  return <section className="panel priority-panel" aria-label="Priority patterns">
    <header className="panel-head"><div><h2>Priority patterns</h2><p className="muted">Combinations of findings that matter more together. {patterns.length} matched.</p></div></header>
    <dl className="surface-strip">{surfaceLabels.map(([key, label, moduleId]) => <div key={key} className={key === "knownExploited" && surface[key] > 0 ? "surface-alert" : ""}><dt>{label}</dt>{unchecked?.has(moduleId) ? <dd className="unchecked">not checked</dd> : <dd>{surface[key].toLocaleString()}</dd>}</div>)}</dl>
    {patterns.length === 0 ? <p className="priority-empty">No combination of findings matched a risk pattern. Check source coverage before treating this as a clean result.</p> : <ol className="priority-list">{patterns.map(pattern => <li key={pattern.id}>
      <span className={`tag tag-${pattern.severity}`}>{pattern.severity}</span>
      <div>
        <h3>{pattern.title}</h3>
        <p className="priority-status">{pattern.status === "confirmed" ? "Confirmed by evidence" : "Needs validation"}, {pattern.confidence}% confidence</p>
        <p>{pattern.rationale}</p>
        <p className="priority-next"><strong>Next step:</strong> {pattern.nextStep}</p>
        {pattern.assets.length ? <ul className="priority-assets">{pattern.assets.map(asset => <li key={asset}><code>{asset}</code></li>)}</ul> : null}
        <div className="priority-evidence">{pattern.evidence.map(id => <button key={id} onClick={() => onOpenEvidence(id)}>{titles.get(id) || "Open evidence"}</button>)}</div>
      </div>
    </li>)}</ol>}
  </section>;
}
