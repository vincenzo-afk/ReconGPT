import { assetInventory } from "./assets";
import { asList, rankOf, type Severity, type SharedFinding, type SharedResult } from "./types";

/** Stable across runs: counts inside a title change, the module and wording do not. */
export const findingKey = (finding: Pick<SharedFinding, "moduleId" | "title">) => `${finding.moduleId}|${finding.title.toLowerCase().replace(/\d+/g, "#")}`;

type Item = { title: string; severity: Severity };
export type RunDiff = { sameTarget: boolean; scoreChange: number; hosts: { added: string[]; removed: string[] }; services: { added: string[]; removed: string[] }; vulnerabilities: { added: string[]; removed: string[] }; findings: { added: Item[]; removed: Item[]; changed: Array<{ title: string; from: Severity; to: Severity }> }; patterns: { added: Item[]; resolved: Item[] }; unverifiable: string[]; total: number };

const delta = (before: Iterable<string>, after: Iterable<string>) => {
  const old = new Set(before), now = new Set(after);
  return { added: Array.from(now).filter(item => !old.has(item)).sort(), removed: Array.from(old).filter(item => !now.has(item)).sort() };
};

type Data = Record<string, unknown>;
const dataOf = (result: SharedResult, moduleId: string): Data => result.findings?.find(entry => entry.moduleId === moduleId && Array.isArray(entry.data?.hosts))?.data || {};

/** A source that failed in either run says nothing, so its records are never reported as removed or new. */
export function diffRuns(older: SharedResult, newer: SharedResult): RunDiff {
  const ran = (result: SharedResult, moduleId: string) => !result.coverage || result.coverage.some(item => item.moduleId === moduleId && item.status !== "failed");
  const bothRan = (moduleId: string) => ran(older, moduleId) && ran(newer, moduleId);
  const oldExposure = dataOf(older, "exposed-services"), newExposure = dataOf(newer, "exposed-services");
  const checked = (data: Data) => new Set<string>(asList(data.checkedAddresses));
  const oldChecked = checked(oldExposure), newChecked = checked(newExposure);
  const sameScope = oldChecked.size === newChecked.size && Array.from(oldChecked).every(address => newChecked.has(address));
  const comparable = (moduleId: string) => bothRan(moduleId) && (moduleId !== "exposed-services" || sameScope);
  const modules = Array.from(new Set([...(older.coverage || []), ...(newer.coverage || [])].map(item => item.moduleId)));
  const unverifiable = modules.filter(id => !comparable(id)).sort();

  const index = (result: SharedResult) => new Map((result.findings || []).filter(item => comparable(item.moduleId)).map(item => [findingKey(item), item]));
  const before = index(older), after = index(newer);
  const item = ({ title, severity }: Item): Item => ({ title, severity });
  const worstFirst = (a: Item, b: Item) => rankOf(b.severity) - rankOf(a.severity);
  const added = Array.from(after).filter(([key]) => !before.has(key)).map(([, value]) => item(value)).sort(worstFirst);
  const removed = Array.from(before).filter(([key]) => !after.has(key)).map(([, value]) => item(value)).sort(worstFirst);
  const changed = Array.from(after).flatMap(([key, value]) => { const previous = before.get(key); return previous && previous.severity !== value.severity ? [{ title: value.title, from: previous.severity, to: value.severity }] : []; });

  const none = { added: [], removed: [] };
  const names = (result: SharedResult) => assetInventory(result).filter(row => row.sources[0] !== "InternetDB").map(row => row.host);
  const hosts = bothRan("subdomain-intelligence") ? delta(names(older), names(newer)) : none;
  // A discovery source that was down can hide a host. Only a failed lookup shows that it is gone.
  const discovery = dataOf(newer, "subdomain-intelligence");
  if (asList(discovery.sourceFailures).length) { const gone = new Set(asList(discovery.unresolved)); hosts.removed = hosts.removed.filter(host => gone.has(host)); }

  // Services and CVEs compare only on addresses that were looked up both times.
  const common = (address: string) => !oldChecked.size || !newChecked.size || (oldChecked.has(address) && newChecked.has(address));
  const ports = (data: Data) => asList(data.hosts).filter(record => common(record.ip)).flatMap(record => asList(record.ports).map(port => `${record.ip}:${port}`));
  const cves = (data: Data) => asList(data.vulnerabilities).filter(entry => asList(entry.addresses).some(common)).map(entry => entry.cve as string);
  const exposure = bothRan("exposed-services");
  const services = exposure ? delta(ports(oldExposure), ports(newExposure)) : none;
  const vulnerabilities = exposure ? delta(cves(oldExposure), cves(newExposure)) : none;

  // Patterns join several modules, so they only compare when every source did.
  const patternsOf = (result: SharedResult) => new Map((result.intelligence?.patterns || []).map(pattern => [pattern.id, pattern]));
  const oldPatterns = patternsOf(older), newPatterns = patternsOf(newer);
  const patterns = unverifiable.length ? { added: [], resolved: [] } : { added: Array.from(newPatterns.values()).filter(value => !oldPatterns.has(value.id)).map(item), resolved: Array.from(oldPatterns.values()).filter(value => !newPatterns.has(value.id)).map(item) };
  const total = added.length + removed.length + changed.length + [hosts, services, vulnerabilities].reduce((sum, value) => sum + value.added.length + value.removed.length, 0) + patterns.added.length + patterns.resolved.length;
  return { sameTarget: older.target?.normalized === newer.target?.normalized, scoreChange: (newer.risk?.score || 0) - (older.risk?.score || 0), hosts, services, vulnerabilities, findings: { added, removed, changed }, patterns, unverifiable, total };
}
