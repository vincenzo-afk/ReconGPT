import type { ReconFinding, RiskLevel } from "../types";
import { severityRank } from "./common";

/**
 * Cross-source correlation. Each rule joins evidence that is unremarkable or
 * incomplete alone and says why the combination matters. Rules read structured
 * finding data only, so results are deterministic and traceable to finding IDs.
 */
export type CorrelatedPattern = { id: string; title: string; severity: RiskLevel; confidence: number; status: "confirmed" | "needs-validation"; rationale: string; nextStep: string; evidence: string[]; assets: string[] };
export type Intelligence = { patterns: CorrelatedPattern[]; surface: { names: number; liveHosts: number; addresses: number; endpoints: number; technologies: number; cves: number; knownExploited: number } };

type Data = Record<string, any>;
const list = (value: unknown): any[] => Array.isArray(value) ? value : [];

export function correlate(findings: ReconFinding[]): Intelligence {
  const pick = (moduleId: string, has: string) => findings.find(item => item.moduleId === moduleId && item.data?.[has] !== undefined);
  const data = (finding?: ReconFinding): Data => (finding?.data || {}) as Data;
  const hosts = pick("subdomain-intelligence", "hosts"), takeover = pick("subdomain-intelligence", "candidates"), services = pick("exposed-services", "vulnerabilities"), mail = pick("mail-spoofing", "spoofable"), lookalike = pick("lookalike-domains", "active");
  const secrets = pick("web-asset-analysis", "matches"), client = pick("web-asset-analysis", "endpoints"), libraries = pick("technology-vulnerabilities", "vulnerable"), stack = pick("technology-vulnerabilities", "technologies"), policy = pick("security-header-audit", "issues"), urls = pick("url-pattern-mining", "patterns"), tls = pick("tls-audit", "issues"), exposure = pick("authorized-exposure", "confirmed");
  const patterns: CorrelatedPattern[] = [];
  const add = (pattern: Omit<CorrelatedPattern, "evidence" | "assets"> & { from: Array<ReconFinding | undefined>; assets?: string[] }) => {
    const { from, assets, ...rest } = pattern;
    patterns.push({ ...rest, assets: Array.from(new Set(assets || [])).slice(0, 12), evidence: from.filter(item => item !== undefined).map(item => item.id) });
  };

  const vulnerabilities = list(data(services).vulnerabilities);
  const exploited = vulnerabilities.filter(item => item.knownExploited);
  if (exploited.length) add({ id: "known-exploited", title: "Internet-facing host matches a known-exploited vulnerability", severity: "critical", confidence: 78, status: "needs-validation", from: [services], assets: exploited.flatMap(item => list(item.addresses)),
    rationale: `${exploited.slice(0, 5).map(item => item.cve).join(", ")} ${exploited.length === 1 ? "is" : "are"} associated with an exposed address and listed by CISA as exploited in the wild${exploited.some(item => item.knownExploited.ransomware) ? ", including in ransomware campaigns" : ""}.`, nextStep: "Confirm the installed version on the host today. Patch or isolate before other work." });
  const confirmed = list(data(exposure).confirmed);
  if (confirmed.length) add({ id: "confirmed-exposure", title: "Sensitive files are publicly readable", severity: exposure!.severity, confidence: 97, status: "confirmed", from: [exposure], assets: confirmed.map(item => item.url), rationale: `Content signatures confirmed ${confirmed.map(item => item.label.toLowerCase()).join(", ")}.`, nextStep: confirmed[0].fix });

  const strongSecrets = list(data(secrets).matches).filter(item => item.severity === "critical" || item.severity === "high");
  const endpoints = list(data(client).endpoints);
  const backend = endpoints.filter(item => ["api", "graphql", "admin", "internal", "auth"].includes(item.kind));
  if (strongSecrets.length) add({ id: "client-credentials", title: backend.length ? "Credential patterns ship alongside the API they may unlock" : "Credential patterns ship to every visitor", severity: strongSecrets.some(item => item.severity === "critical") ? "critical" : "high", confidence: Math.max(...strongSecrets.map(item => item.confidence)), status: "needs-validation", from: [secrets, client], assets: strongSecrets.map(item => item.source),
    rationale: `${strongSecrets.length} high-impact match(es) in public code${backend.length ? `, next to ${backend.length} API, auth, or admin route reference(s)` : ""}.`, nextStep: "Ask the owner to check each value, then rotate it. Do not test the credentials." });
  const candidates = list(data(takeover).candidates);
  if (candidates.length) add({ id: "subdomain-takeover", title: "Trusted hostnames point at unclaimed resources", severity: takeover!.severity, confidence: 80, status: "needs-validation", from: [takeover, mail], assets: candidates.map(item => item.host), rationale: `${candidates.length} CNAME record(s) are dangling. Whoever claims the resource could publish under the organization's own domain and may receive parent-domain cookies.`, nextStep: "Remove the records, or reclaim the resource with the provider." });

  const mailLookalikes = list(data(lookalike).active).filter(item => item.acceptsMail && !item.sharesTargetAddress);
  if (mail && data(mail).spoofable !== "unlikely") add({ id: "mail-impersonation", title: mailLookalikes.length ? "Two open routes for impersonating the organization by mail" : "The domain can be impersonated by mail", severity: data(mail).spoofable === "likely" ? "high" : "medium", confidence: 88, status: "confirmed", from: mailLookalikes.length ? [mail, lookalike] : [mail], assets: [data(mail).domain, ...mailLookalikes.slice(0, 6).map(item => item.domain)],
    rationale: `DMARC does not enforce rejection${mailLookalikes.length ? `, and ${mailLookalikes.length} lookalike domain(s) with working mail exist whose ownership is unknown` : ""}.`, nextStep: "Enforce DMARC in stages and check who owns the listed lookalikes." });

  const services_ = list(data(services).riskyServices);
  if (services_.length) add({ id: "sensitive-services", title: "Management or database services face the internet", severity: services_.some(item => [2375, 6379, 9200, 10250, 11211, 27017, 23, 445].includes(item.port)) ? "high" : "medium", confidence: 80, status: "needs-validation", from: [services], assets: services_.map(item => `${item.address}:${item.port}`), rationale: `Scan data shows ${Array.from(new Set(services_.map(item => item.service))).join(", ")} on addresses linked to the target.`, nextStep: "Confirm the port is still open, then restrict it to a VPN or allowlist." });

  const roles = data(hosts).roles as Record<string, string[]> | undefined;
  const exposedRoles = ["non-production", "administration", "ci-cd", "observability", "data-store"].filter(role => roles?.[role]?.length);
  if (exposedRoles.length) {
    const names = exposedRoles.flatMap(role => roles![role]);
    const vulnerable = new Set(vulnerabilities.flatMap(item => list(item.addresses)));
    const overlap = list(data(hosts).hosts).filter(item => names.includes(item.host) && list(item.addresses).some(address => vulnerable.has(address)));
    add({ id: "shadow-infrastructure", title: overlap.length ? "Internal-looking hosts sit on addresses with known CVEs" : "Internal-looking hosts resolve publicly", severity: overlap.length ? "high" : "medium", confidence: overlap.length ? 74 : 68, status: "needs-validation", from: overlap.length ? [hosts, services] : [hosts], assets: overlap.length ? overlap.map(item => item.host) : names, rationale: `${new Set(names).size} live hostname(s) suggest ${exposedRoles.join(", ")} use. These systems tend to be patched later and monitored less.`, nextStep: "Check each host for an owner and an access control; retire the ones without." });
  }
  const leaks = [...list(data(hosts).internalAddressLeaks).map(item => item.host), ...list(data(client).privateAddresses)];
  if (leaks.length) add({ id: "internal-topology", title: "Internal network layout is visible from outside", severity: "medium", confidence: 86, status: "confirmed", from: [list(data(hosts).internalAddressLeaks).length ? hosts : undefined, list(data(client).privateAddresses).length ? client : undefined], assets: leaks, rationale: "Public DNS or client code reveals private addresses, which helps an intruder plan movement after a first foothold.", nextStep: "Move internal names to split-horizon DNS and strip private addresses from bundles." });

  const libs = list(data(libraries).vulnerable);
  const cspWeak = list(data(policy).issues).filter(item => String(item.id).startsWith("csp-") && item.severity !== "low");
  if (libs.length && cspWeak.length) add({ id: "xss-exposure", title: "Outdated libraries run without an effective script policy", severity: libraries!.severity === "critical" || libraries!.severity === "high" ? "high" : "medium", confidence: 76, status: "needs-validation", from: [libraries, policy], assets: libs.map(item => `${item.package}@${item.version}`), rationale: "Published library flaws remain in use and the Content Security Policy would not contain an injected script.", nextStep: "Upgrade the libraries first, then deploy a nonce-based CSP." });
  const archived = list(data(urls).patterns).filter(item => ["backup-files", "config-files", "log-files", "credential-params", "debug-paths"].includes(item.id));
  if (archived.length) add({ id: "historical-leakage", title: "Archives preserve sensitive-looking URLs", severity: "medium", confidence: 66, status: "needs-validation", from: [urls], assets: archived.flatMap(item => list(item.samples).slice(0, 3)), rationale: `Archived URLs include ${archived.map(item => `${String(item.label).toLowerCase()} (${item.count})`).join(", ")}. Removing a page does not remove its archived copy.`, nextStep: "Check whether each URL still responds, rotate any tokens, and request archive removal where needed." });
  const maps = list(data(client).sourceMaps).filter(item => item.firstParty && item.includesSource);
  if (maps.length) add({ id: "source-disclosure", title: "Original application source can be reconstructed", severity: "medium", confidence: 95, status: "confirmed", from: [client], assets: maps.map(item => item.url), rationale: `${maps.length} production source map(s) include original source, exposing comments, routes, and logic.`, nextStep: "Stop publishing source maps, or upload them privately to the error tracker." });
  const tlsIssues = list(data(tls).issues).filter(item => item.severity !== "low");
  const hsts = list(data(policy).issues).find(item => item.id === "hsts-missing");
  if (tlsIssues.length && hsts) add({ id: "transport-downgrade", title: "Transport protection can be weakened", severity: "medium", confidence: 82, status: "confirmed", from: [tls, policy], assets: [data(tls).host], rationale: `${tlsIssues.map(item => item.label).join("; ")}, and HSTS is not set.`, nextStep: "Fix the TLS issues, then enable HSTS." });

  patterns.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || Number(b.status === "confirmed") - Number(a.status === "confirmed") || b.confidence - a.confidence);
  return { patterns, surface: { names: Number(data(hosts).totalNames || 0), liveHosts: Number(data(hosts).resolved || 0), addresses: new Set(list(data(hosts).hosts).flatMap(item => list(item.addresses))).size, endpoints: endpoints.length, technologies: list(data(stack).technologies).length, cves: Number(data(services).vulnerabilityCount ?? vulnerabilities.length), knownExploited: exploited.length } };
}
