import type { RunDiff } from "@shared/recon/diff";
import { count } from "./model";

function Group({ label, added, removed }: { label: string; added: string[]; removed: string[] }) {
  if (!added.length && !removed.length) return null;
  const items = [...added.map(value => ({ value, sign: "+" })), ...removed.map(value => ({ value, sign: "−" }))];
  return <div className="change-group"><h3>{label}</h3><ul>{items.slice(0, 40).map(({ value, sign }) => <li key={sign + value} className={sign === "+" ? "change-added" : "change-removed"}><span aria-label={sign === "+" ? "New" : "Gone"}>{sign}</span>{value}</li>)}</ul>{items.length > 40 ? <p className="muted">and {items.length - 40} more</p> : null}</div>;
}

export function ChangesPanel({ diff, title }: { diff: RunDiff; title: string }) {
  const score = diff.scoreChange === 0 ? "score unchanged" : `score ${diff.scoreChange > 0 ? "up" : "down"} ${Math.abs(diff.scoreChange)}`;
  return <section className="panel changes">
    <header className="panel-head"><div><h2>{title}</h2><p className="muted">{diff.total ? count(diff.total, "difference") : "No differences"}, {score}.</p></div></header>
    {!diff.sameTarget ? <p className="notice">These runs have different targets, so most differences reflect that.</p> : null}
    {diff.total ? <div className="change-groups">
      <Group label="Patterns" added={diff.patterns.added.map(item => `${item.title} (${item.severity})`)} removed={diff.patterns.resolved.map(item => item.title)} />
      <Group label="Hosts" {...diff.hosts} />
      <Group label="Services" {...diff.services} />
      <Group label="Vulnerabilities" {...diff.vulnerabilities} />
      <Group label="Findings" added={diff.findings.added.map(item => `${item.title} (${item.severity})`)} removed={diff.findings.removed.map(item => item.title)} />
      {diff.findings.changed.length ? <div className="change-group"><h3>Severity</h3><ul>{diff.findings.changed.map(item => <li key={item.title}>{item.title}: {item.from} to {item.to}</li>)}</ul></div> : null}
    </div> : null}
    {diff.unverifiable.length ? <p className="muted">Not compared, because the source failed, ran in only one of the runs, or covered different addresses: {diff.unverifiable.join(", ")}.</p> : null}
  </section>;
}
