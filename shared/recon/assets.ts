import { asList, type SharedResult } from "./types";

export type AssetRow = { host: string; addresses: string[]; sources: string[]; roles: string[]; ports: number[]; cves: string[]; exploited: number; cname: string | null; takeover: boolean };

const dataOf = (result: SharedResult, moduleId: string, key: string) => result.findings?.find(item => item.moduleId === moduleId && item.data?.[key] !== undefined)?.data || {};

/** One row per live host, or per address when no hostname maps to it. */
export function assetInventory(result: SharedResult | null | undefined): AssetRow[] {
  if (!result) return [];
  const services = dataOf(result, "exposed-services", "vulnerabilities");
  const byAddress = new Map<string, { ports: number[]; cves: string[]; exploited: string[] }>();
  for (const record of asList(services.hosts)) byAddress.set(record.ip, { ports: asList(record.ports), cves: [], exploited: [] });
  for (const item of asList(services.vulnerabilities)) for (const address of asList(item.addresses)) {
    const entry = byAddress.get(address);
    if (!entry) continue;
    entry.cves.push(item.cve);
    if (item.knownExploited) entry.exploited.push(item.cve);
  }
  const takeovers = new Set(asList(dataOf(result, "subdomain-intelligence", "candidates").candidates).map(item => item.host));
  const row = (host: string, addresses: string[], extra: Partial<AssetRow>): AssetRow => {
    const records = addresses.map(address => byAddress.get(address)).filter(item => item !== undefined);
    return { host, addresses, sources: [], roles: [], cname: null, takeover: takeovers.has(host), ...extra, ports: Array.from(new Set(records.flatMap(item => item.ports))).sort((a, b) => a - b), cves: Array.from(new Set(records.flatMap(item => item.cves))), exploited: new Set(records.flatMap(item => item.exploited)).size };
  };
  const rows = asList(dataOf(result, "subdomain-intelligence", "hosts").hosts).filter(item => typeof item?.host === "string").map(item => row(item.host, asList(item.addresses), { sources: asList(item.sources), roles: asList(item.roles), cname: item.cname || null }));
  for (const host of Array.from(takeovers)) if (!rows.some(item => item.host === host)) rows.push(row(host, [], {}));
  const mapped = new Set(rows.flatMap(item => item.addresses));
  for (const address of Array.from(byAddress.keys())) if (!mapped.has(address)) rows.push(row(address, [address], { sources: ["InternetDB"] }));
  const weight = (item: AssetRow) => item.exploited * 1000 + Number(item.takeover) * 800 + item.cves.length * 10 + item.roles.length * 5 + item.ports.length;
  return rows.sort((a, b) => weight(b) - weight(a) || a.host.localeCompare(b.host));
}
