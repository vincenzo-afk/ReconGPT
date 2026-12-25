import Crosshair from "lucide-react/dist/esm/icons/crosshair";

export type CorrelatedPattern = { id: string; title: string; severity: "low" | "medium" | "high" | "critical"; confidence: number; status: "confirmed" | "needs-validation"; rationale: string; nextStep: string; evidence: string[]; assets: string[] };
export type Intelligence = { patterns: CorrelatedPattern[]; surface: { names: number; liveHosts: number; addresses: number; endpoints: number; technologies: number; cves: number; knownExploited: number } };

const surfaceLabels: Array<[keyof Intelligence["surface"], string]> = [["names", "Names"], ["liveHosts", "Live hosts"], ["addresses", "Addresses"], ["endpoints", "Endpoints"], ["technologies", "Technologies"], ["cves", "CVEs"], ["knownExploited", "Known exploited"]];

export function PriorityPatterns({ intelligence, titles, onOpenEvidence }: { intelligence?: Intelligence; titles: Map<string, string>; onOpenEvidence: (findingId: string) => void }) {
  if (!intelligence) return null;
  const { patterns, surface } = intelligence;
  return <section className="panel priority-panel" aria-label="Priority patterns">
    <div className="panel-heading"><div><p className="eyebrow"><Crosshair size={13} /> CROSS-SOURCE ANALYSIS</p><h2>Priority patterns</h2></div><span>{patterns.length} {patterns.length === 1 ? "pattern" : "patterns"}</span></div>
    <dl className="surface-strip">{surfaceLabels.map(([key, label]) => <div key={key} className={key === "knownExploited" && surface[key] > 0 ? "surface-alert" : ""}><dt>{label}</dt><dd>{surface[key].toLocaleString()}</dd></div>)}</dl>
    {patterns.length === 0 ? <p className="priority-empty">No combination of findings matched a risk pattern. Check source coverage before treating this as a clean result.</p> : <ol className="priority-list">{patterns.map(pattern => <li key={pattern.id}>
      <span className={`severity severity-${pattern.severity}`}>{pattern.severity}</span>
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
