import { load } from "cheerio";
import { apiJson, isPrivateAddress, mapLimit, PUBLIC_AGENT, readBytes, resolveAddresses, rootDomainOf, safeFetch } from "../net";
import type { ModuleResult, ReconOptions, ReconTarget } from "../types";
import { budget, hostOf, makeFinding, plural } from "./common";
import { discoverHosts } from "./infrastructure";
import { collectPage } from "./web";

type PassiveRow = { query: string; answer: string; rrtype: string; firstSeenTimestamp: number; lastSeenTimestamp: number };
type Indexed = { ports: number[]; hostnames: string[]; tags: string[] };

const indexed = async (address: string): Promise<Indexed | null> => {
  const response = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(address)}`, { headers: { "User-Agent": PUBLIC_AGENT }, signal: AbortSignal.timeout(10_000) });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`InternetDB returned ${response.status}`);
  return response.json() as Promise<Indexed>;
};

/** Former addresses can still serve a site whose DNS now points at a CDN. */
export async function passiveDnsHistory(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const host = hostOf(target);
  const domain = rootDomainOf(host);
  const related = await discoverHosts(target, options).then(found => found.hosts.filter(item => item.addresses.length).map(item => item.host), () => []);
  const names = Array.from(new Set([host, domain, `www.${domain}`, ...related])).slice(0, budget(options, 3, 8, 20));
  let failed = 0, truncated = 0;
  const rows = (await mapLimit(names, 3, async name => {
    try {
      const page = await apiJson<{ responseCode: number; count: number; data: PassiveRow[] }>(`https://api.mnemonic.no/pdns/v3/${encodeURIComponent(name)}?limit=200&rrType=a`);
      if (page.responseCode !== 200) throw new Error("quota");
      if (page.count > page.data.length) truncated += 1;
      return page.data.filter(row => /^aaaa?$|^a$/i.test(row.rrtype));
    } catch { failed += 1; return []; }
  })).flat();
  if (failed === names.length) throw new Error("the passive DNS service did not answer");
  const notices = [...(failed ? [`Passive DNS did not answer for ${plural(failed, "hostname")}.`] : []), ...(truncated ? [`History was longer than one page for ${plural(truncated, "hostname")}; older records may be missing.`] : [])];
  if (!rows.length) return { findings: [], notices: [...notices, "No passive DNS history was returned. This is not proof that none exists."] };

  const current = new Set((await mapLimit(names, 8, name => resolveAddresses(name))).flat());
  const former = new Map<string, { address: string; names: string[]; firstSeen: number; lastSeen: number }>();
  for (const row of rows) {
    if (current.has(row.answer) || isPrivateAddress(row.answer)) continue;
    const entry = former.get(row.answer) || { address: row.answer, names: [], firstSeen: row.firstSeenTimestamp, lastSeen: row.lastSeenTimestamp };
    if (!entry.names.includes(row.query)) entry.names.push(row.query);
    entry.firstSeen = Math.min(entry.firstSeen, row.firstSeenTimestamp); entry.lastSeen = Math.max(entry.lastSeen, row.lastSeenTimestamp);
    former.set(row.answer, entry);
  }
  const recent = Array.from(former.values()).sort((a, b) => b.lastSeen - a.lastSeen);
  let lookupFailures = 0;
  const lookup = (address: string) => indexed(address).catch(() => { lookupFailures += 1; return null; });
  const frontedBy = (await mapLimit(Array.from(current).filter(address => !isPrivateAddress(address)).slice(0, 4), 2, lookup)).some(item => item?.tags.includes("cdn"));
  // Only an address that scan data still ties to this domain is worth a lead.
  const origins = frontedBy ? (await mapLimit(recent.slice(0, budget(options, 8, 20, 40)), 3, async item => {
    const record = await lookup(item.address);
    return record && !record.tags.includes("cdn") && record.hostnames.some(name => name === domain || name.endsWith(`.${domain}`)) ? { ...item, ports: record.ports, hostnames: record.hostnames.filter(name => name.endsWith(domain)).slice(0, 6) } : null;
  })).filter(item => item !== null) : [];
  if (lookupFailures) notices.push(`InternetDB did not answer for ${plural(lookupFailures, "address", "addresses")}.`);
  const dated = (item: (typeof recent)[number]) => ({ ...item, firstSeen: new Date(item.firstSeen).toISOString().slice(0, 10), lastSeen: new Date(item.lastSeen).toISOString().slice(0, 10) });
  const source = `https://api.mnemonic.no/pdns/v3/${domain}`;
  const findings = [makeFinding({
    moduleId: "passive-dns-history", category: "Historical", title: "Passive DNS address history",
    summary: `${plural(names.length - failed, "hostname")} checked. ${plural(recent.length, "former address", "former addresses")} on record${recent.length ? `, most recently ${recent[0].address} (last seen ${dated(recent[0]).lastSeen})` : ""}; ${current.size} in use now.`,
    confidence: 88, sourceUrl: source, limitations: ["Former addresses may belong to someone else today.", "Passive DNS only covers lookups its sensors saw."],
    data: { names, currentAddresses: Array.from(current), behindCdn: frontedBy, formerAddresses: recent.slice(0, 120).map(dated) },
  })];
  if (origins.length) findings.push(makeFinding({
    moduleId: "passive-dns-history", category: "Infrastructure", title: "Possible origin servers outside the CDN",
    summary: `The site is served through a CDN, but scan data still ties ${plural(origins.length, "former address", "former addresses")} to ${domain}: ${origins.slice(0, 4).map(item => item.address).join(", ")}. Traffic sent there would skip the CDN's filtering. ReconGPT did not contact them.`,
    severity: "medium", confidence: 65, evidenceQuality: "lead", leadStatus: "review", sourceUrl: source, sourceCount: 2, limitations: ["Hostnames in scan data can be stale or belong to shared hosting."],
    data: { origins: origins.map(dated), remediation: "Accept traffic at the origin only from the CDN's published ranges or through an authenticated tunnel, then change the origin address." },
    entities: origins.map(item => ({ type: "ip" as const, value: item.address, confidence: 65 })),
    relationships: origins.flatMap(item => item.names.map(name => ({ sourceValue: name, targetValue: item.address, relationType: "formerly-resolved-to" }))),
  }));
  return { findings, notices: notices.length ? notices : undefined };
}

/** MurmurHash3 x86 32-bit, signed, as scan engines store it. */
export function murmur3(input: Uint8Array): number {
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const mix = (k: number) => { k = Math.imul(k, 0xcc9e2d51); k = (k << 15) | (k >>> 17); return Math.imul(k, 0x1b873593); };
  const blocks = input.length - (input.length % 4);
  let h = 0;
  for (let i = 0; i < blocks; i += 4) { h ^= mix(view.getInt32(i, true)); h = (h << 13) | (h >>> 19); h = (Math.imul(h, 5) + 0xe6546b64) | 0; }
  let tail = 0;
  for (let i = input.length - 1; i >= blocks; i -= 1) tail = (tail << 8) | input[i];
  if (input.length > blocks) h ^= mix(tail);
  h ^= input.length;
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return h | 0;
}

/** Scan engines hash the icon after MIME-style base64: 76-character lines, each ending in a newline. */
export const faviconHash = (icon: Uint8Array) => murmur3(Buffer.from((Buffer.from(icon).toString("base64").match(/.{1,76}/g) || []).map(line => `${line}\n`).join("")));

export async function faviconPivot(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const page = await collectPage(target, options);
  const $ = load(page.html);
  const declared = $("link[rel~='icon'][href]").map((_, node) => $(node).attr("href") || "").get().filter(href => !href.startsWith("data:"));
  for (const href of Array.from(new Set([...declared.slice(0, 2), "/favicon.ico"]))) {
    let icon: Uint8Array, url: string;
    try {
      const fetched = await safeFetch(new URL(href, page.url), { timeoutMs: 8_000 });
      if (!fetched.response.ok || /text\/html/i.test(fetched.response.headers.get("content-type") || "")) continue;
      icon = await readBytes(fetched.response, 1_000_001); url = fetched.url.toString();
    } catch { continue; }
    // A truncated icon would hash to a value that matches nothing.
    if (!icon.length || icon.length > 1_000_000) continue;
    const hash = faviconHash(icon);
    return { findings: [makeFinding({
      moduleId: "favicon-pivot", category: "Web Intelligence", title: "Favicon fingerprint",
      summary: `The site icon hashes to ${hash}. Searching a scan engine for that value finds other servers with the same icon: forgotten hosts, origin servers, or phishing copies.`,
      confidence: 96, sourceUrl: url, limitations: ["Default framework icons match many unrelated sites."],
      data: { iconUrl: url, bytes: icon.length, hash, searches: { shodan: `https://www.shodan.io/search?query=${encodeURIComponent(`http.favicon.hash:${hash}`)}`, fofa: `https://en.fofa.info/result?qbase64=${encodeURIComponent(Buffer.from(`icon_hash="${hash}"`).toString("base64"))}` } },
    })] };
  }
  return { findings: [], notices: ["No usable favicon was served."] };
}
