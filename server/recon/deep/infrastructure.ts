import { isDefinitiveAbsence, resolve4, resolveCname, resolveMx, resolveTxt } from "../dns";
import tls from "node:tls";
import { apiJson, isPrivateAddress, isPublicHost, mapLimit, PUBLIC_AGENT, readBounded, resolveAddresses, rootDomainOf, safeFetch } from "../net";
import type { ModuleResult, ReconEntityInput, ReconOptions, ReconTarget, RiskLevel } from "../types";
import { budget, hostOf, makeFinding, maxSeverity, perRun, plural } from "./common";
import { classifyHost, minePatterns, namingConventions } from "./patterns";

const domainOf = (target: ReconTarget) => rootDomainOf(target.type === "email" ? target.normalized.split("@")[1] : hostOf(target));
const message = (error: unknown) => error instanceof Error ? error.message : "unavailable";

/* ---------- Subdomain discovery ---------- */

export type HostRecord = { host: string; sources: string[]; addresses: string[]; cname: string | null; roles: string[]; answered: boolean };

const ENVIRONMENTS = ["dev", "staging", "test", "uat", "qa", "admin", "api", "internal", "old", "beta"];
/** Candidate names built from the target's own naming habits. */
export function permuteNames(hosts: string[], domain: string, known: Set<string>, limit = 150) {
  const guesses = new Set<string>();
  const add = (label: string) => { const name = `${label}.${domain}`; if (!known.has(name)) guesses.add(name); };
  const labels = hosts.filter(host => host.endsWith(`.${domain}`)).map(host => host.slice(0, -domain.length - 1)).filter(label => label !== "www" && label.length <= 40);
  for (const label of labels) {
    const number = label.match(/^(.*?)(\d{1,3})(\D*)$/);
    if (number) for (const step of [-1, 1, 2]) { const next = Number(number[2]) + step; if (next >= 0) add(`${number[1]}${String(next).padStart(number[2].length, "0")}${number[3]}`); }
  }
  ENVIRONMENTS.forEach(add);
  for (const word of ENVIRONMENTS) for (const label of labels.filter(item => !item.includes(".")).slice(0, 20)) { add(`${label}-${word}`); add(`${word}-${label}`); }
  return Array.from(guesses).slice(0, limit);
}

export const discoverHosts = perRun(async (target: ReconTarget, options: ReconOptions) => {
  const domain = domainOf(target);
  const names = new Map<string, Set<string>>();
  const failures: string[] = [];
  const add = (source: string, values: string[]) => values.forEach(raw => {
    const name = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
    if ((name === domain || name.endsWith(`.${domain}`)) && /^[a-z0-9_.-]+$/.test(name)) names.set(name, (names.get(name) || new Set()).add(source));
  });
  const sources: Array<[string, () => Promise<string[]>]> = [
    ["crt.sh", async () => (await apiJson<Array<{ name_value?: string }>>(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, { timeoutMs: 25_000 })).flatMap(row => (row.name_value || "").split("\n"))],
    ["Cert Spotter", async () => (await apiJson<Array<{ dns_names?: string[] }>>(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`)).flatMap(row => row.dns_names || [])],
    ["HackerTarget", async () => {
      const response = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, { headers: { "User-Agent": PUBLIC_AGENT }, signal: AbortSignal.timeout(15_000) });
      const text = await response.text();
      if (!response.ok || /^(?:error|API count)/i.test(text)) throw new Error("query quota reached or unavailable");
      return text.split("\n").map(line => line.split(",")[0]);
    }],
    ["Subdomain Center", () => apiJson<string[]>(`https://api.subdomain.center/?domain=${encodeURIComponent(domain)}`)],
    ["AnubisDB", () => apiJson<string[]>(`https://anubisdb.com/anubis/subdomains/${encodeURIComponent(domain)}`)],
    ["urlscan.io", async () => (await apiJson<{ results: Array<{ page?: { domain?: string }; task?: { domain?: string } }> }>(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}&size=100`)).results.flatMap(row => [row.page?.domain || "", row.task?.domain || ""])],
    ["Wayback Machine", async () => (await archivedUrls(target, options)).urls.flatMap(url => { try { return [new URL(url).hostname]; } catch { return []; } })],
  ];
  await Promise.all(sources.map(async ([label, load]) => { try { add(label, await load()); } catch (error) { failures.push(`${label}: ${message(error)}`); } }));
  const sourceFailures = failures.length;
  names.set(domain, names.get(domain) || new Set(["target"]));

  const wildcard = (await resolve4(`rgpt-${crypto.randomUUID().slice(0, 12)}.${domain}`).catch(() => [] as string[]));
  // Hosts whose names suggest a sensitive role are resolved before the budget runs out.
  const ranked = Array.from(names.keys()).sort((a, b) => classifyHost(b, domain).length - classifyHost(a, domain).length || a.length - b.length);
  const selected = ranked.slice(0, budget(options, 40, 150, 400));
  const resolved: HostRecord[] = await mapLimit(selected, 16, async host => {
    let answered = true;
    const [addresses, cname] = await Promise.all([resolveAddresses(host).catch(() => { answered = false; return [] as string[]; }), resolveCname(host).then(values => values[0] || null, () => null)]);
    return { host, sources: Array.from(names.get(host) || []), addresses, cname, roles: classifyHost(host, domain), answered };
  });
  // Deep runs also try names derived from the ones already found, unless a wildcard would answer for all of them.
  const guesses = options.dorkIntensity === "deep" && !wildcard.length ? permuteNames(resolved.filter(host => host.addresses.length).map(host => host.host), domain, new Set(names.keys())) : [];
  const derived = (await mapLimit(guesses, 16, async (host): Promise<HostRecord | null> => {
    const addresses = await resolveAddresses(host).catch(() => [] as string[]);
    return addresses.length ? { host, sources: ["DNS permutation"], addresses, cname: await resolveCname(host).then(values => values[0] || null, () => null), roles: classifyHost(host, domain), answered: true } : null;
  })).filter(item => item !== null);
  const hosts = [...resolved, ...derived];
  const unanswered = hosts.filter(host => !host.answered).length;
  if (unanswered > hosts.length / 2) throw new Error(`DNS did not answer for ${unanswered} of ${hosts.length} hostnames, so the live surface is unknown`);
  if (unanswered) failures.push(`DNS: no answer for ${plural(unanswered, "hostname")}`);
  return { domain, total: names.size + derived.length, checked: resolved.length, derived: derived.length, allNames: ranked, hosts, wildcard, failures, sourceCount: sources.length - sourceFailures };
});

/** Services where a deprovisioned tenant name can be claimed by someone else. */
const TAKEOVER: Array<{ service: string; cname: RegExp; body?: RegExp }> = [
  { service: "GitHub Pages", cname: /\.github\.io$/, body: /There isn't a GitHub Pages site here/i },
  { service: "AWS S3", cname: /\.s3[.-][a-z0-9.-]*amazonaws\.com$/, body: /NoSuchBucket/ },
  { service: "AWS Elastic Beanstalk", cname: /\.elasticbeanstalk\.com$/ },
  { service: "Azure", cname: /\.(?:azurewebsites\.net|cloudapp\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net)$/ },
  { service: "Heroku", cname: /\.(?:herokuapp|herokudns)\.com$/, body: /No such app/i },
  { service: "Netlify", cname: /\.netlify\.(?:app|com)$/, body: /Not Found - Request ID/i },
  { service: "Shopify", cname: /\.myshopify\.com$/, body: /Sorry, this shop is currently unavailable/i },
  { service: "Fastly", cname: /\.fastly\.net$/, body: /Fastly error: unknown domain/i },
  { service: "Pantheon", cname: /\.pantheonsite\.io$/, body: /The gods are wise/i },
  { service: "Ghost", cname: /\.ghost\.io$/, body: /Site unavailable|Failed to resolve DNS path/i },
  { service: "Surge", cname: /\.surge\.sh$/, body: /project not found/i },
  { service: "ReadTheDocs", cname: /\.readthedocs\.io$/, body: /unknown to Read the Docs/i },
  { service: "Zendesk", cname: /\.zendesk\.com$/, body: /Help Center Closed/i },
];
export const matchTakeoverService = (cname: string) => TAKEOVER.find(item => item.cname.test(cname.toLowerCase().replace(/\.$/, "")));

async function assessTakeover(record: HostRecord) {
  if (!record.cname) return null;
  const service = matchTakeoverService(record.cname);
  if (!record.answered) return null;
  if (record.addresses.length === 0) {
    // Only an authoritative NXDOMAIN counts. Timeouts and SERVFAIL say nothing.
    const missing = await resolve4(record.cname).then(() => false, error => (error as NodeJS.ErrnoException).code === "ENOTFOUND");
    return missing ? { host: record.host, cname: record.cname, service: service?.service || null, signal: "CNAME target does not exist (NXDOMAIN)", severity: (service ? "high" : "medium") as RiskLevel } : null;
  }
  if (!service?.body) return null;
  for (const scheme of ["https", "http"]) {
    try {
      const { response } = await safeFetch(`${scheme}://${record.host}/`, { timeoutMs: 6_000, maxRedirects: 1 });
      const body = await readBounded(response, 20_000);
      return service.body.test(body) ? { host: record.host, cname: record.cname, service: service.service, signal: "Provider returned its unclaimed-resource page", severity: "high" as RiskLevel } : null;
    } catch { /* An unclaimed name often has no valid certificate, so try HTTP. */ }
  }
  return null;
}

export async function subdomainIntelligence(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const found = await discoverHosts(target, options);
  const isWildcard = (host: HostRecord) => found.wildcard.length > 0 && host.addresses.length > 0 && host.addresses.every(address => found.wildcard.includes(address));
  const live = found.hosts.filter(host => host.addresses.length > 0);
  const roles: Record<string, string[]> = {};
  for (const host of live) for (const role of host.roles) (roles[role] ||= []).push(host.host);
  const internal = live.filter(host => host.addresses.some(isPrivateAddress)).map(host => ({ host: host.host, addresses: host.addresses }));
  const clusters = new Map<string, string[]>();
  for (const host of live) for (const address of host.addresses) clusters.set(address, [...(clusters.get(address) || []), host.host]);
  const sensitive = ["non-production", "administration", "remote-access", "ci-cd", "data-store", "observability"].filter(role => roles[role]?.length);
  const entities: ReconEntityInput[] = live.slice(0, 120).map(host => ({ type: host.host === found.domain ? "domain" as const : "subdomain" as const, value: host.host, confidence: host.sources.length > 1 ? 96 : 88, metadata: { roles: host.roles, sources: host.sources } }));
  const addresses = Array.from(clusters.keys()).filter(address => !isPrivateAddress(address)).slice(0, 60);
  entities.push(...addresses.map(value => ({ type: "ip" as const, value, confidence: 95 })));
  const findings = [makeFinding({
    moduleId: "subdomain-intelligence", category: "Domain", title: "Subdomain attack surface",
    summary: `Merged ${plural(found.total, "name")} from ${plural(found.sourceCount, "independent source")}; ${live.length - found.derived} of ${found.checked} checked resolve now${found.derived ? `, plus ${found.derived} found by trying similar names` : ""}, across ${plural(clusters.size, "address", "addresses")}.${sensitive.length ? ` Notable roles by name: ${sensitive.map(role => `${role} (${roles[role].length})`).join(", ")}.` : ""}${internal.length ? ` ${plural(internal.length, "name")} resolve to private addresses.` : ""}`,
    severity: internal.length || sensitive.length >= 2 ? "medium" : "low", confidence: found.sourceCount > 1 ? 94 : 82, evidenceQuality: found.sourceCount > 1 ? "corroborated" : "direct", sourceCount: found.sourceCount, sourceUrl: `https://crt.sh/?q=%25.${found.domain}`,
    limitations: ["Roles are inferred from hostnames only.", ...(found.wildcard.length ? ["Wildcard DNS is active, so some names resolve without a dedicated service behind them."] : []), ...(found.total > found.hosts.length ? [`${found.total - found.hosts.length} further names were not resolved at this depth.`] : [])],
    data: { domain: found.domain, totalNames: found.total, sourceFailures: found.failures, resolved: live.length, wildcardAddresses: found.wildcard, roles, internalAddressLeaks: internal, namingConventions: namingConventions(found.allNames), sharedHosting: Array.from(clusters).filter(([, hosts]) => hosts.length > 1).sort((a, b) => b[1].length - a[1].length).slice(0, 20).map(([address, hosts]) => ({ address, count: hosts.length, hosts: hosts.slice(0, 12) })), hosts: live.slice(0, 500).map(host => ({ ...host, wildcard: isWildcard(host) })), unresolved: found.hosts.filter(host => host.answered && !host.addresses.length).map(host => host.host).slice(0, 80) },
    entities, relationships: live.slice(0, 120).flatMap(host => host.addresses.filter(address => !isPrivateAddress(address)).slice(0, 4).map(address => ({ sourceValue: host.host, targetValue: address, relationType: "resolves-to" }))),
  })];
  const takeovers = (await mapLimit(found.hosts.filter(host => host.cname), 6, assessTakeover)).filter(item => item !== null);
  if (takeovers.length) findings.push(makeFinding({
    moduleId: "subdomain-intelligence", category: "Domain", title: "Dangling DNS and possible subdomain takeover",
    summary: `${plural(takeovers.length, "hostname")} point at a resource that no longer exists: ${takeovers.slice(0, 5).map(item => `${item.host} → ${item.service || item.cname}`).join("; ")}. Nothing was claimed or registered.`,
    severity: maxSeverity(takeovers.map(item => item.severity)), confidence: 80, leadStatus: "review", sourceUrl: `https://dns.google/query?name=${takeovers[0].host}&type=CNAME`,
    limitations: ["Some providers reserve deleted names or require ownership proof, so a dangling record is not always claimable."],
    data: { candidates: takeovers, remediation: "Delete the DNS record, or restore the resource it points to." }, entities: takeovers.map(item => ({ type: "subdomain" as const, value: item.host, confidence: 90 })),
  }));
  return { findings, notices: found.failures.length ? [`Incomplete discovery: ${found.failures.join("; ")}.`] : undefined };
}

/* ---------- Exposed services and vulnerability priority ---------- */

type InternetDb = { ip: string; ports: number[]; cpes: string[]; hostnames: string[]; tags: string[]; vulns: string[] };
type Kev = Map<string, { name: string; dateAdded: string; ransomware: boolean }>;
let kevCache: { at: number; value: Promise<Kev> } | null = null;
function knownExploited(): Promise<Kev> {
  if (kevCache && Date.now() - kevCache.at < 6 * 3_600_000) return kevCache.value;
  const value = apiJson<{ vulnerabilities: Array<{ cveID: string; vulnerabilityName: string; dateAdded: string; knownRansomwareCampaignUse?: string }> }>("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { timeoutMs: 25_000 })
    .then(feed => new Map(feed.vulnerabilities.map(item => [item.cveID, { name: item.vulnerabilityName, dateAdded: item.dateAdded, ransomware: item.knownRansomwareCampaignUse === "Known" }])));
  value.catch(() => { kevCache = null; });
  kevCache = { at: Date.now(), value };
  return value;
}

export const RISKY_PORTS: Record<number, string> = { 21: "FTP", 23: "Telnet", 135: "MS RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 1521: "Oracle", 2049: "NFS", 2375: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 6443: "Kubernetes API", 9200: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 27017: "MongoDB" };

export async function exposedServices(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const hostsByAddress = new Map<string, string[]>();
  if (target.type === "ip") hostsByAddress.set(target.normalized, []);
  else {
    for (const address of await resolveAddresses(hostOf(target))) hostsByAddress.set(address, [hostOf(target)]);
    // Without the wider host list, the target's own addresses are still worth checking.
    const related = await discoverHosts(target, options).then(found => found.hosts, () => []);
    for (const host of related) for (const address of host.addresses) hostsByAddress.set(address, Array.from(new Set([...(hostsByAddress.get(address) || []), host.host])));
  }
  // DNS answers rotate, so a fixed order keeps repeated runs comparable. InternetDB indexes IPv4 only.
  const own = new Set(target.type === "ip" ? [target.normalized] : Array.from(hostsByAddress).filter(([, hosts]) => hosts.includes(hostOf(target))).map(([address]) => address));
  const lookupable = Array.from(hostsByAddress.keys()).filter(address => !isPrivateAddress(address) && !address.includes(":")).sort((a, b) => Number(own.has(b)) - Number(own.has(a)) || a.localeCompare(b));
  const addresses = lookupable.slice(0, budget(options, 8, 25, 60));
  if (!addresses.length) return { findings: [], notices: ["No public IPv4 address was available for exposure lookup."] };
  const unanswered = new Set<string>();
  const records = (await mapLimit(addresses, 4, async address => {
    const response = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(address)}`, { headers: { "User-Agent": PUBLIC_AGENT }, signal: AbortSignal.timeout(10_000) }).catch(() => null);
    if (response?.status === 404) return null;
    if (!response?.ok) { unanswered.add(address); return null; }
    return await response.json() as InternetDb;
  })).filter(item => item !== null);
  const notices = unanswered.size ? [`InternetDB did not answer for ${plural(unanswered.size, "address", "addresses")}.`] : [];
  if (!records.length) return { findings: [], notices: [...notices, "InternetDB holds no indexed services for these addresses. This is not proof that none are exposed."] };

  const cves = Array.from(new Set(records.flatMap(record => record.vulns)));
  const [kev, epss] = await Promise.all([
    cves.length ? knownExploited().catch(() => { notices.push("The CISA KEV catalogue was unavailable, so exploitation status is unknown."); return new Map() as Kev; }) : new Map() as Kev,
    (async () => {
      const scores = new Map<string, number>();
      const batches = Array.from({ length: Math.ceil(cves.length / 80) }, (_, index) => cves.slice(index * 80, index * 80 + 80)).slice(0, 6);
      await Promise.all(batches.map(async batch => { try { for (const row of (await apiJson<{ data: Array<{ cve: string; epss: string }> }>(`https://api.first.org/data/v1/epss?cve=${batch.join(",")}`)).data) scores.set(row.cve, Number(row.epss)); } catch { if (!notices.some(note => note.startsWith("EPSS"))) notices.push("EPSS scores were partly unavailable."); } }));
      return scores;
    })(),
  ]);
  const vulnerabilities = cves.map(cve => ({ cve, knownExploited: kev.get(cve) || null, epss: epss.get(cve) ?? null, addresses: records.filter(record => record.vulns.includes(cve)).map(record => record.ip), url: `https://nvd.nist.gov/vuln/detail/${cve}` }))
    .sort((a, b) => Number(Boolean(b.knownExploited)) - Number(Boolean(a.knownExploited)) || (b.epss || 0) - (a.epss || 0));
  const riskyServices = records.flatMap(record => record.ports.filter(port => RISKY_PORTS[port]).map(port => ({ address: record.ip, port, service: RISKY_PORTS[port], hosts: hostsByAddress.get(record.ip) || [] })));
  const exploited = vulnerabilities.filter(item => item.knownExploited);
  const likely = vulnerabilities.filter(item => (item.epss || 0) >= 0.1);
  const severity: RiskLevel = exploited.length ? "critical" : likely.length ? "high" : vulnerabilities.length || riskyServices.length ? "medium" : "low";
  return { notices: notices.length ? notices : undefined, findings: [makeFinding({
    moduleId: "exposed-services", category: "Threat Intelligence", title: "Internet-exposed services and vulnerability priority",
    summary: `Third-party scan data covers ${records.length} of ${plural(addresses.length, "address", "addresses")}, with ${plural(new Set(records.flatMap(record => record.ports)).size, "distinct open port")} and ${plural(cves.length, "associated CVE")}.${exploited.length ? ` ${exploited.length} appear in the CISA known-exploited catalogue.` : ""}${riskyServices.length ? ` Sensitive services: ${Array.from(new Set(riskyServices.map(item => `${item.service} (${item.port})`))).slice(0, 6).join(", ")}.` : ""}`,
    severity, confidence: cves.length ? 75 : 85, sourceUrl: `https://internetdb.shodan.io/${records[0].ip}`, evidenceQuality: cves.length ? "corroborated" : "direct", leadStatus: vulnerabilities.length ? "review" : "verified", sourceCount: 1 + Number(kev.size > 0) + Number(epss.size > 0),
    limitations: ["ReconGPT sent no packets to these ports; data comes from Shodan InternetDB and can be weeks old.", "CVEs are inferred from version banners and ignore vendor backports.", "Shared or CDN addresses may describe another tenant.", ...(lookupable.length > addresses.length ? [`${lookupable.length - addresses.length} further addresses were not looked up at this depth.`] : [])],
    data: { addressesChecked: addresses.length, checkedAddresses: addresses.filter(address => !unanswered.has(address)), vulnerabilityCount: vulnerabilities.length, vulnerabilities: vulnerabilities.slice(0, 400), riskyServices: riskyServices.slice(0, 60), hosts: records.map(record => ({ ...record, vulns: record.vulns.length, targetHosts: (hostsByAddress.get(record.ip) || []).slice(0, 10) })) },
    entities: records.map(record => ({ type: "ip" as const, value: record.ip, confidence: 95, metadata: { ports: record.ports } })),
  })] };
}

/* ---------- Mail spoofing ---------- */

const SPF_LOOKUP = /^[+?~-]?(?:include:|a(?:[:/]|$)|mx(?:[:/]|$)|ptr(?::|$)|exists:)/i;
const txt = (name: string) => resolveTxt(name).then(rows => rows.map(row => row.join("")), error => { if (isDefinitiveAbsence(error)) return [] as string[]; throw error; });

export async function walkSpf(domain: string, lookup: (name: string) => Promise<string[]> = txt) {
  const includes: string[] = []; const visited = new Set<string>(); let lookups = 0; let duplicates = false;
  const visit = async (name: string): Promise<string | null> => {
    if (visited.has(name) || visited.size > 20) return null;
    visited.add(name);
    const records = (await lookup(name)).filter(value => /^v=spf1(?:\s|$)/i.test(value));
    if (name === domain && records.length > 1) duplicates = true;
    if (!records.length) return null;
    const terms = records[0].split(/\s+/).slice(1);
    for (const term of terms) {
      if (SPF_LOOKUP.test(term)) lookups += 1;
      const include = term.match(/^[+?~-]?include:(.+)$/i)?.[1];
      if (include && !include.includes("%")) { includes.push(include.toLowerCase()); await visit(include.toLowerCase()); }
    }
    const all = terms.find(term => /^[+?~-]?all$/i.test(term));
    const redirect = terms.find(term => /^redirect=/i.test(term))?.slice(9);
    if (!all && redirect) { lookups += 1; return visit(redirect.toLowerCase()); }
    return all ? (/^[+?~-]/.test(all) ? all[0] : "+") : "?";
  };
  const policy = await visit(domain);
  return { present: policy !== null, policy, lookups, includes, duplicates };
}

export function parseDmarc(records: string[]) {
  const record = records.find(value => /^v=dmarc1/i.test(value.trim()));
  if (!record) return null;
  const tags = Object.fromEntries(record.split(";").map(part => part.trim().split("=")).filter(part => part.length >= 2).map(([name, ...value]) => [name.trim().toLowerCase(), value.join("=").trim()]));
  return { record, policy: (tags.p || "none").toLowerCase(), subdomainPolicy: (tags.sp || tags.p || "none").toLowerCase(), percent: Number(tags.pct ?? 100), reporting: Boolean(tags.rua) };
}

export function assessSpoofing(spf: Awaited<ReturnType<typeof walkSpf>>, dmarc: ReturnType<typeof parseDmarc>) {
  const issues: Array<{ label: string; severity: RiskLevel; fix: string }> = [];
  if (!dmarc) issues.push({ label: "No DMARC record, so receivers have no instruction to reject forged mail", severity: "high", fix: "Publish v=DMARC1; p=none with rua reporting, then move to quarantine and reject." });
  else {
    if (dmarc.policy === "none") issues.push({ label: "DMARC is monitor-only (p=none)", severity: "medium", fix: "Move to p=quarantine, then p=reject once reports are clean." });
    if (dmarc.policy !== "none" && dmarc.subdomainPolicy === "none") issues.push({ label: "Subdomains are exempt from DMARC enforcement (sp=none)", severity: "medium", fix: "Remove sp=none or set sp=reject." });
    if (dmarc.policy !== "none" && dmarc.percent < 100) issues.push({ label: `DMARC applies to only ${dmarc.percent}% of mail`, severity: "low", fix: "Set pct=100." });
    if (!dmarc.reporting) issues.push({ label: "DMARC has no aggregate reporting address", severity: "low", fix: "Add rua=mailto:…" });
  }
  if (!spf.present) issues.push({ label: "No SPF record", severity: "medium", fix: "Publish an SPF record that ends in -all or ~all." });
  if (spf.policy === "+") issues.push({ label: "SPF authorises every sender (+all)", severity: "high", fix: "Replace +all with -all." });
  if (spf.policy === "?") issues.push({ label: "SPF is neutral about unknown senders", severity: "medium", fix: "End the record with -all or ~all." });
  if (spf.lookups > 10) issues.push({ label: `SPF needs ${spf.lookups} DNS lookups; receivers stop at 10`, severity: "medium", fix: "Flatten or remove include mechanisms." });
  if (spf.duplicates) issues.push({ label: "More than one SPF record is published, which invalidates all of them", severity: "medium", fix: "Merge into a single record." });
  const enforced = dmarc !== null && dmarc.policy !== "none";
  return { issues, spoofable: enforced ? "unlikely" as const : dmarc ? "possible" as const : "likely" as const };
}

const TXT_SERVICES: Array<[string, RegExp]> = [["Google Workspace / Search Console", /^google-site-verification=/i], ["Microsoft 365", /^MS=/], ["Atlassian", /^atlassian-domain-verification=/i], ["Adobe", /^adobe-idp-site-verification=/i], ["Apple", /^apple-domain-verification=/i], ["DocuSign", /^docusign=/i], ["Facebook", /^facebook-domain-verification=/i], ["Stripe", /^stripe-verification=/i], ["Zoom", /^ZOOM_verify_/i], ["Slack", /^slack-domain-verification=/i], ["OpenAI", /^openai-domain-verification=/i], ["Anthropic", /^anthropic-domain-verification/i], ["Notion", /^notion-domain-verification=/i], ["HubSpot", /^hubspot-/i], ["Cisco", /^cisco-ci-domain-verification=/i], ["1Password", /^1password-site-verification=/i], ["Dropbox", /^dropbox-domain-verification=/i], ["GlobalSign", /^globalsign-domain-verification=/i], ["Mongo Atlas", /^mongodb-site-verification=/i], ["Have I Been Pwned", /^have-i-been-pwned-verification=/i]];
const SPF_SERVICES: Array<[string, RegExp]> = [["Google Workspace", /_spf\.google\.com/], ["Microsoft 365", /protection\.outlook\.com/], ["SendGrid", /sendgrid\.net/], ["Mailchimp", /mcsv\.net|mandrillapp/], ["Amazon SES", /amazonses\.com/], ["Mailgun", /mailgun\.org/], ["Zendesk", /zendesk\.com/], ["Salesforce", /salesforce\.com/], ["Proofpoint", /pphosted\.com/], ["Mimecast", /mimecast/], ["HubSpot", /hubspotemail/], ["Postmark", /mtasv\.net/]];

export async function mailSpoofing(target: ReconTarget): Promise<ModuleResult> {
  const domain = domainOf(target);
  const [spf, dmarcRecords, mx, records] = await Promise.all([walkSpf(domain), txt(`_dmarc.${domain}`), resolveMx(domain).catch(error => { if (isDefinitiveAbsence(error)) return []; throw error; }), txt(domain)]);
  const dmarc = parseDmarc(dmarcRecords);
  const { issues, spoofable } = assessSpoofing(spf, dmarc);
  const services = Array.from(new Set([...TXT_SERVICES.filter(([, pattern]) => records.some(value => pattern.test(value))).map(([name]) => name), ...SPF_SERVICES.filter(([, pattern]) => spf.includes.some(value => pattern.test(value))).map(([name]) => name)])).sort();
  return { findings: [makeFinding({
    moduleId: "mail-spoofing", category: "Domain", title: "Mail impersonation resistance",
    summary: `Forged mail from ${domain} is ${spoofable === "unlikely" ? "unlikely to pass" : spoofable === "possible" ? "not blocked by policy" : "likely to be accepted by many receivers"}. ${issues.length ? issues.slice(0, 3).map(issue => issue.label).join("; ") + "." : "SPF and DMARC are enforced."}${services.length ? ` DNS shows ${plural(services.length, "connected service")}.` : ""}`,
    severity: issues.length ? maxSeverity(issues.map(issue => issue.severity)) : "low", confidence: 94, sourceUrl: `https://dns.google/query?name=_dmarc.${domain}&type=TXT`, sourceCount: 2,
    limitations: ["Verdict is based on published policy. No mail was sent, and receivers apply their own filtering."],
    data: { domain, spoofable, issues, spf, dmarc, mailServers: mx.sort((a, b) => a.priority - b.priority), connectedServices: services },
    entities: [{ type: "domain", value: domain, confidence: 97 }],
  })] };
}

/* ---------- TLS ---------- */

type Handshake = { ok: true; protocol: string | null; cipher: string; cert: tls.PeerCertificate; authorized: boolean; error: string | null } | { ok: false; error: string };
function handshake(address: string, servername: string, version?: tls.SecureVersion): Promise<Handshake> {
  return new Promise(resolve => {
    // Old protocol versions need OpenSSL security level 0 to be offered at all.
    const pinned = version ? { minVersion: version, maxVersion: version, ...(version === "TLSv1.3" ? {} : { ciphers: "DEFAULT:@SECLEVEL=0" }) } : {};
    const socket = tls.connect({ host: address, port: 443, servername, rejectUnauthorized: false, timeout: 7_000, ...pinned }, () => {
      const result: Handshake = { ok: true, protocol: socket.getProtocol(), cipher: socket.getCipher().name, cert: socket.getPeerCertificate(), authorized: socket.authorized, error: socket.authorizationError ? String(socket.authorizationError) : null };
      socket.destroy(); resolve(result);
    });
    socket.on("timeout", () => { socket.destroy(); resolve({ ok: false, error: "timed out" }); });
    socket.on("error", error => resolve({ ok: false, error: error.message }));
  });
}

export async function tlsAudit(target: ReconTarget): Promise<ModuleResult> {
  const host = hostOf(target);
  if (!(await isPublicHost(host))) return { findings: [], notices: ["TLS audit skipped because the host does not resolve to a public address."] };
  const address = (await resolveAddresses(host))[0];
  const base = await handshake(address, host);
  if (!base.ok) return { findings: [], notices: [`No TLS service answered on port 443 (${base.error}).`] };
  const versions = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] as const;
  const supported = (await Promise.all(versions.map(version => handshake(address, host, version)))).map((result, index) => result.ok ? versions[index] : null).filter(item => item !== null);
  const days = Math.floor((Date.parse(base.cert.valid_to) - Date.now()) / 86_400_000);
  const mismatch = tls.checkServerIdentity(host, base.cert);
  const issues: Array<{ label: string; severity: RiskLevel; fix: string }> = [];
  const legacy = supported.filter(version => version === "TLSv1" || version === "TLSv1.1");
  if (days < 0) issues.push({ label: "Certificate has expired", severity: "high", fix: "Renew the certificate." });
  else if (days < 14) issues.push({ label: `Certificate expires in ${days} days`, severity: "medium", fix: "Confirm that automatic renewal works." });
  if (mismatch) issues.push({ label: "Certificate does not cover this hostname", severity: "high", fix: "Issue a certificate that includes the hostname." });
  if (!base.authorized && days >= 0 && !mismatch) issues.push({ label: `Chain is not trusted (${base.error})`, severity: "medium", fix: "Serve the full chain from a public CA." });
  if (legacy.length) issues.push({ label: `Obsolete protocols accepted: ${legacy.join(", ")}`, severity: "medium", fix: "Require TLS 1.2 or later." });
  if (!supported.includes("TLSv1.3")) issues.push({ label: "TLS 1.3 is not offered", severity: "low", fix: "Enable TLS 1.3." });
  if (base.cert.bits && base.cert.modulus && base.cert.bits < 2048) issues.push({ label: `Weak ${base.cert.bits}-bit RSA key`, severity: "high", fix: "Use RSA 2048 or ECDSA P-256." });
  return { findings: [makeFinding({
    moduleId: "tls-audit", category: "Infrastructure", title: "TLS configuration audit",
    summary: `${host} accepts ${supported.join(", ") || base.protocol}; the certificate ${days < 0 ? `expired ${-days} days ago` : `has ${days} days left`}. ${issues.length ? issues.map(issue => issue.label).join("; ") + "." : "No configuration weakness was observed."}`,
    severity: issues.length ? maxSeverity(issues.map(issue => issue.severity)) : "low", confidence: 93, sourceUrl: `https://${host}`,
    limitations: ["One address was tested with standard handshakes. Other edge nodes may differ."],
    data: { host, address, supportedProtocols: supported, negotiated: { protocol: base.protocol, cipher: base.cipher }, daysRemaining: days, trusted: base.authorized, issuer: base.cert.issuer, issues },
  })] };
}

/* ---------- Archived URL patterns ---------- */

export const archivedUrls = perRun(async (target: ReconTarget, options: ReconOptions) => {
  const domain = domainOf(target);
  const limit = budget(options, 1_000, 4_000, 12_000);
  const response = await fetch(`https://web.archive.org/cdx/search/cdx?url=*.${encodeURIComponent(domain)}/*&output=text&fl=original&collapse=urlkey&limit=${limit}`, { headers: { "User-Agent": PUBLIC_AGENT }, signal: AbortSignal.timeout(40_000) });
  if (!response.ok) throw new Error(`Wayback Machine returned ${response.status}`);
  return { domain, limit, urls: (await response.text()).split("\n").map(line => line.trim()).filter(Boolean) };
});

export async function urlPatternMining(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const { domain, urls, limit } = await archivedUrls(target, options);
  if (!urls.length) return { findings: [], notices: ["The Wayback Machine returned no archived URLs; this is not proof that none existed."] };
  const mined = minePatterns(urls);
  const notable = mined.patterns.filter(pattern => pattern.severity !== "low");
  return { findings: [makeFinding({
    moduleId: "url-pattern-mining", category: "Historical", title: "Archived URL patterns",
    summary: `Mined ${urls.length.toLocaleString("en")} archived URLs into ${plural(mined.patterns.length, "risk pattern")} and ${plural(mined.parameters.length, "distinct parameter")}.${mined.patterns.length ? ` Top patterns: ${mined.patterns.slice(0, 4).map(pattern => `${pattern.label.toLowerCase()} (${pattern.count})`).join(", ")}.` : ""}`,
    severity: notable.length ? "medium" : "low", confidence: 78, sourceUrl: `https://web.archive.org/web/*/${domain}/*`, leadStatus: notable.length ? "review" : "verified",
    limitations: ["Archived URLs may no longer exist. None were requested from the target.", ...(urls.length >= limit ? [`Results were capped at ${limit.toLocaleString("en")} URLs for this depth.`] : [])],
    data: { domain, urlsAnalysed: urls.length, ...mined },
  })] };
}

/* ---------- Lookalike domains ---------- */

const HOMOGLYPHS: Record<string, string[]> = { o: ["0"], l: ["1", "i"], i: ["1", "l"], e: ["3"], a: ["4"], s: ["5"], m: ["rn"], w: ["vv"], g: ["q"], b: ["d"], u: ["v"] };
export function lookalikeDomains(domain: string, limit: number) {
  const dot = domain.indexOf("."); const name = domain.slice(0, dot); const suffix = domain.slice(dot);
  const buckets: Array<[string, string[]]> = [
    ["homoglyph", Array.from(name).flatMap((char, index) => (HOMOGLYPHS[char] || []).map(swap => name.slice(0, index) + swap + name.slice(index + 1) + suffix))],
    ["tld-swap", [".com", ".net", ".org", ".co", ".io", ".app", ".info", ".online", ".xyz", ".shop"].filter(tld => tld !== suffix).map(tld => name + tld)],
    ["keyword", ["login", "secure", "support", "account", "verify", "pay"].flatMap(word => [`${name}-${word}${suffix}`, `${word}-${name}${suffix}`])],
    ["omission", Array.from(name).map((_, index) => name.slice(0, index) + name.slice(index + 1) + suffix)],
    ["transposition", Array.from(name).slice(1).map((_, index) => name.slice(0, index) + name[index + 1] + name[index] + name.slice(index + 2) + suffix)],
    ["repetition", Array.from(name).map((char, index) => name.slice(0, index) + char + name.slice(index) + suffix)],
    ["hyphenation", Array.from(name).slice(1).map((_, index) => `${name.slice(0, index + 1)}-${name.slice(index + 1)}${suffix}`)],
  ];
  const seen = new Set([domain]); const output: Array<{ domain: string; technique: string }> = [];
  // Round-robin so a small budget still covers every technique.
  for (let index = 0; output.length < limit && buckets.some(([, values]) => index < values.length); index += 1) for (const [technique, values] of buckets) {
    const value = values[index];
    if (!value || seen.has(value) || output.length >= limit || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\./.test(value)) continue;
    seen.add(value); output.push({ domain: value, technique });
  }
  return output;
}

export async function lookalikeIntelligence(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const domain = domainOf(target);
  const candidates = lookalikeDomains(domain, budget(options, 40, 90, 180));
  let unanswered = 0;
  const missing = (error: unknown) => { if (!isDefinitiveAbsence(error)) unanswered += 1; return []; };
  const [own, checked] = await Promise.all([resolveAddresses(domain).catch(missing) as Promise<string[]>, mapLimit(candidates, 12, async item => {
    const [addresses, mx] = await Promise.all([resolve4(item.domain).catch(missing) as Promise<string[]>, resolveMx(item.domain).catch(missing)]);
    return { ...item, addresses, acceptsMail: mx.some(record => record.exchange && record.exchange !== ".") };
  })]);
  if (unanswered > candidates.length) throw new Error("DNS did not answer most lookups, so lookalikes could not be assessed");
  const active = checked.filter(item => item.addresses.length || item.acceptsMail).map(item => ({ ...item, sharesTargetAddress: item.addresses.some(address => own.includes(address)) }));
  const unexplained = active.filter(item => !item.sharesTargetAddress);
  const mail = unexplained.filter(item => item.acceptsMail);
  return { notices: unanswered ? [`${plural(unanswered, "lookup")} did not complete.`] : undefined, findings: [makeFinding({
    moduleId: "lookalike-domains", category: "Brand Intelligence", title: "Active lookalike domains",
    summary: `${active.length} of ${candidates.length} generated lookalikes of ${domain} are live in DNS; ${mail.length} of those outside the target's own addresses can receive mail.`,
    severity: mail.length ? "medium" : "low", confidence: 70, evidenceQuality: "lead", leadStatus: "review", sourceUrl: `https://dns.google/query?name=${(unexplained[0] || candidates[0])?.domain || domain}`,
    limitations: ["Similar names are often unrelated, legitimate businesses or defensive registrations. No lookalike site was visited."],
    data: { domain, checked: candidates.length, active: active.sort((a, b) => Number(b.acceptsMail) - Number(a.acceptsMail)).slice(0, 80), unexplainedMailCapable: mail.length },
  })] };
}

/* ---------- ASN ---------- */

export async function asnIntelligence(target: ReconTarget): Promise<ModuleResult> {
  const asn = target.normalized.toUpperCase();
  const ripe = <T>(call: string) => apiJson<{ data: T }>(`https://stat.ripe.net/data/${call}/data.json?resource=${asn}`, { timeoutMs: 25_000 }).then(reply => reply.data, () => null);
  const [overview, announced, neighbours] = await Promise.all([ripe<{ holder?: string; announced?: boolean }>("as-overview"), ripe<{ prefixes?: Array<{ prefix: string }> }>("announced-prefixes"), ripe<{ neighbours?: Array<{ asn: number; type: string; power: number }> }>("asn-neighbours")]);
  if (!overview && !announced) throw new Error("RIPEstat did not return routing data");
  const prefixes = (announced?.prefixes || []).map(item => item.prefix);
  const v4 = prefixes.filter(prefix => !prefix.includes(":"));
  const peers = (neighbours?.neighbours || []).sort((a, b) => b.power - a.power);
  return { findings: [makeFinding({
    moduleId: "asn-intelligence", category: "IP Intelligence", title: "Autonomous-system footprint",
    summary: `${asn}${overview?.holder ? ` (${overview.holder})` : ""} announces ${plural(v4.length, "IPv4 prefix", "IPv4 prefixes")} and ${plural(prefixes.length - v4.length, "IPv6 prefix", "IPv6 prefixes")}, with ${plural(peers.length, "observed neighbour")}.`,
    confidence: 94, sourceUrl: `https://stat.ripe.net/${asn}`, sourceCount: [overview, announced, neighbours].filter(Boolean).length,
    limitations: ["Announced prefixes can overlap and can include customer networks."],
    data: { asn, holder: overview?.holder || null, announced: overview?.announced ?? null, ipv4Prefixes: v4.slice(0, 300), ipv6Prefixes: prefixes.filter(prefix => prefix.includes(":")).slice(0, 150), upstream: peers.filter(peer => peer.type === "left").slice(0, 20), downstream: peers.filter(peer => peer.type === "right").slice(0, 20) },
    entities: [{ type: "asn", value: asn, label: overview?.holder || asn, confidence: 98 }],
  })] };
}
