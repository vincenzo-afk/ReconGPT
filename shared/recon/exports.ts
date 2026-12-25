import { assetInventory } from "./assets";
import { rankOf, type SharedResult } from "./types";

/** Evidence text is untrusted. A leading =, +, - or @ would run as a formula in a spreadsheet. */
const cell = (value: unknown) => {
  const text = String(value ?? "").replace(/\r?\n/g, " ");
  const safe = /^[=+\-@\t]/.test(text) ? `'${text}` : text;
  return /[",]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
};
const table = (header: string[], rows: unknown[][]) => [header, ...rows].map(row => row.map(cell).join(",")).join("\r\n") + "\r\n";
const xml = (value: string) => value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[char]!));

export function findingsCsv(result: SharedResult) {
  const rows = [...(result.findings || [])].sort((a, b) => rankOf(b.severity) - rankOf(a.severity));
  return table(["severity", "confidence", "category", "module", "title", "summary", "evidence_quality", "review_status", "source_url", "collected_at"], rows.map(item => [item.severity, item.confidence, item.category, item.moduleId, item.title, item.summary, item.evidenceQuality, item.leadStatus, item.sourceUrl, item.collectedAt]));
}

export function assetsCsv(result: SharedResult) {
  return table(["host", "addresses", "ports", "cves", "known_exploited", "roles", "cname", "possible_takeover", "sources"], assetInventory(result).map(row => [row.host, row.addresses.join(" "), row.ports.join(" "), row.cves.join(" "), row.exploited, row.roles.join(" "), row.cname, row.takeover ? "yes" : "no", row.sources.join("; ")]));
}

/** One host per line, ready for another tool. */
export const hostList = (result: SharedResult) => assetInventory(result).map(row => row.host).join("\n") + "\n";

/** GEXF 1.3, readable by Gephi. */
export function graphGexf(result: SharedResult) {
  const ids = new Set((result.entities || []).map(item => item.id));
  const nodes = (result.entities || []).map(item => `<node id="${xml(item.id)}" label="${xml(item.label)}"><attvalues><attvalue for="type" value="${xml(item.entityType)}"/><attvalue for="confidence" value="${item.confidence}"/></attvalues></node>`);
  const edges = (result.relationships || []).filter(item => ids.has(item.sourceEntityId) && ids.has(item.targetEntityId)).map(item => `<edge id="${xml(item.id)}" source="${xml(item.sourceEntityId)}" target="${xml(item.targetEntityId)}" label="${xml(item.relationType)}"/>`);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<gexf xmlns="http://gexf.net/1.3" version="1.3"><meta><creator>ReconGPT</creator></meta><graph defaultedgetype="directed"><attributes class="node"><attribute id="type" title="type" type="string"/><attribute id="confidence" title="confidence" type="integer"/></attributes><nodes>${nodes.join("")}</nodes><edges>${edges.join("")}</edges></graph></gexf>\n`;
}

const uuid = () => globalThis.crypto.randomUUID();
/** STIX 2.1 bundle of observables and vulnerabilities for a threat-intelligence platform. */
export function stixBundle(result: SharedResult) {
  const now = new Date(result.completedAt || Date.now()).toISOString();
  const common = { spec_version: "2.1", created: now, modified: now };
  const rows = assetInventory(result);
  const infrastructure = rows.map(row => ({ type: "infrastructure", id: `infrastructure--${uuid()}`, ...common, name: row.host, description: [row.addresses.length ? `Addresses: ${row.addresses.join(", ")}` : "", row.ports.length ? `Ports in third-party scan data: ${row.ports.join(", ")}` : ""].filter(Boolean).join(". ") || undefined }));
  const vulnerabilities = Array.from(new Set(rows.flatMap(row => row.cves))).map(cve => ({ type: "vulnerability", id: `vulnerability--${uuid()}`, ...common, name: cve, external_references: [{ source_name: "cve", external_id: cve }] }));
  const byCve = new Map(vulnerabilities.map(item => [item.name, item.id]));
  const relationships = rows.flatMap((row, index) => row.cves.map(cve => ({ type: "relationship", id: `relationship--${uuid()}`, ...common, relationship_type: "has", source_ref: infrastructure[index].id, target_ref: byCve.get(cve)!, description: "Inferred from a service banner; not verified." })));
  const refs = infrastructure.map(item => item.id);
  const notes = refs.length ? (result.intelligence?.patterns || []).map(pattern => ({ type: "note", id: `note--${uuid()}`, ...common, abstract: pattern.title, content: `${pattern.rationale} Next step: ${pattern.nextStep}`, object_refs: refs.slice(0, 1) })) : [];
  return JSON.stringify({ type: "bundle", id: `bundle--${uuid()}`, objects: [...infrastructure, ...vulnerabilities, ...relationships, ...notes] }, null, 2);
}
