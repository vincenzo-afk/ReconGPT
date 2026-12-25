import { load } from "cheerio";
import { apiJson, mapLimit, readBounded, rootDomainOf, safeFetch } from "../net";
import type { ModuleResult, ReconOptions, ReconTarget, RiskLevel } from "../types";
import { budget, hostOf, makeFinding, maxSeverity, perRun, plural } from "./common";
import { findEndpoints, findInfrastructure, findSecrets, redactUrl } from "./patterns";
import { auditHeaders, detectTechnologies, NPM_PACKAGES } from "./technology";

const MAX_SCRIPT_BYTES = 1_500_000;

async function fetchPage(target: ReconTarget) {
  const candidates = target.type === "url" ? [target.normalized] : [`https://${hostOf(target)}/`, `http://${hostOf(target)}/`];
  let failure: unknown;
  for (const candidate of candidates) {
    try {
      const { response, url, hops } = await safeFetch(candidate, { timeoutMs: 12_000, headers: { Accept: "text/html,application/xhtml+xml,*/*;q=0.5" } });
      const html = /html|xml|text|json/i.test(response.headers.get("content-type") || "text") ? await readBounded(response, 800_000) : "";
      const setCookies = response.headers.getSetCookie();
      return { url, hops, status: response.status, html, headers: Object.fromEntries(response.headers.entries()), setCookies };
    } catch (error) { failure = error; }
  }
  throw failure;
}

/** The entry page plus the scripts a browser would load from it. */
export const collectPage = perRun(async (target: ReconTarget, options: ReconOptions) => {
  const page = await fetchPage(target);
  const $ = load(page.html);
  const sources = $("script[src],link[rel='modulepreload'][href],link[as='script'][href]").map((_, node) => $(node).attr("src") || $(node).attr("href") || "").get();
  const scriptUrls = Array.from(new Set(sources.flatMap(src => { try { return [new URL(src, page.url).toString()]; } catch { return []; } })));
  const inline = $("script:not([src])").map((_, node) => $(node).text()).get().join("\n");
  const root = rootDomainOf(page.url.hostname);
  // First-party bundles hold the application logic, so they use the budget first.
  const ordered = scriptUrls.map(url => ({ url, firstParty: rootDomainOf(new URL(url).hostname) === root })).sort((a, b) => Number(b.firstParty) - Number(a.firstParty));
  const selected = ordered.slice(0, budget(options, 6, 15, 30));
  const scripts = await mapLimit(selected, 4, async script => {
    try {
      const { response } = await safeFetch(script.url, { timeoutMs: 10_000 });
      if (!response.ok || /text\/html/i.test(response.headers.get("content-type") || "")) return { ...script, body: "", error: `HTTP ${response.status}` };
      return { ...script, body: await readBounded(response, MAX_SCRIPT_BYTES), error: undefined as string | undefined };
    } catch (error) { return { ...script, body: "", error: error instanceof Error ? error.message : "request failed" }; }
  });
  return { ...page, root, inline, scripts, scriptUrls };
});

async function inspectSourceMaps(references: Array<{ script: string; map: string }>, limit: number, root: string) {
  const results = await mapLimit(references.slice(0, limit), 2, async ({ script, map }) => {
    try {
      const mapUrl = new URL(map, script).toString();
      const { response } = await safeFetch(mapUrl, { timeoutMs: 10_000 });
      if (!response.ok) return null;
      const parsed = JSON.parse(await readBounded(response, 8_000_000)) as { sources?: string[]; sourcesContent?: Array<string | null> };
      if (!Array.isArray(parsed.sources)) return null;
      const content = (parsed.sourcesContent || []).filter((item): item is string => typeof item === "string").join("\n").slice(0, 6_000_000);
      const own = parsed.sources.filter(source => !source.includes("node_modules"));
      return { url: mapUrl, firstParty: rootDomainOf(new URL(mapUrl).hostname) === root, sourceCount: parsed.sources.length, includesSource: content.length > 0, applicationFiles: own.slice(0, 40), secrets: findSecrets(content) };
    } catch { return null; }
  });
  return results.filter(item => item !== null);
}

export async function webAssetAnalysis(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const page = await collectPage(target, options);
  const loaded = page.scripts.filter(script => script.body);
  const corpus = [{ source: page.url.toString(), firstParty: true, text: page.html }, ...loaded.map(script => ({ source: script.url, firstParty: script.firstParty, text: script.body }))];
  const secrets = corpus.flatMap(item => findSecrets(item.text).map(match => ({ ...match, source: redactUrl(item.source), firstParty: item.firstParty })));
  const own = corpus.filter(item => item.firstParty);
  const firstParty = own.map(item => item.text).join("\n");
  const endpoints = findEndpoints([page.inline, ...loaded.filter(script => script.firstParty).map(script => script.body)].join("\n"));
  const infrastructure = findInfrastructure(firstParty, page.root);
  const mapReferences = loaded.flatMap(script => findInfrastructure(script.body, page.root).sourceMaps.map(map => ({ script: script.url, map })));
  const sourceMaps = await inspectSourceMaps(mapReferences, budget(options, 1, 3, 8), page.root);
  secrets.push(...sourceMaps.flatMap(map => map.secrets.map(match => ({ ...match, source: map.url, firstParty: map.firstParty }))));

  const findings = [];
  const meaningful = secrets.filter(match => match.severity !== "low");
  if (secrets.length) {
    const certain = meaningful.some(match => match.confidence >= 85);
    findings.push(makeFinding({
      moduleId: "web-asset-analysis", category: "Web Intelligence", title: "Credential patterns in public client code",
      summary: `${plural(secrets.length, "credential-shaped value")} found in public HTML, scripts, or source maps: ${Array.from(new Set(secrets.map(match => match.label))).join(", ")}. Values are redacted and were never tested for validity.`,
      severity: maxSeverity(secrets.map(match => match.severity)), confidence: Math.max(...secrets.map(match => match.confidence)), sourceUrl: secrets[0].source,
      evidenceQuality: certain ? "direct" : "lead", leadStatus: "review", sourceCount: new Set(secrets.map(match => match.source)).size,
      limitations: ["Pattern matches can be expired, restricted, public by design, or false positives. Confirm with the owner and rotate anything live."],
      data: { matches: secrets.slice(0, 60), remediation: "Revoke and reissue exposed credentials, move them to server-side configuration, and review access logs." },
    }));
  }
  const kinds = endpoints.reduce<Record<string, number>>((counts, item) => ({ ...counts, [item.kind]: (counts[item.kind] || 0) + 1 }), {});
  const exposedSource = sourceMaps.filter(map => map.firstParty && map.includesSource);
  const thirdParty = Array.from(new Set(page.scripts.filter(script => !script.firstParty).map(script => new URL(script.url).hostname)));
  const severity: RiskLevel = infrastructure.privateAddresses.length || exposedSource.length ? "medium" : "low";
  findings.push(makeFinding({
    moduleId: "web-asset-analysis", category: "Web Intelligence", title: "Client-side attack surface",
    summary: `Analysed ${plural(loaded.length, "script")} and found ${plural(endpoints.length, "endpoint reference")}, ${plural(infrastructure.hosts.length, "related hostname")}, ${plural(infrastructure.buckets.length, "cloud storage reference")}, and ${plural(exposedSource.length, "public source map")} containing original source.`,
    severity, confidence: 90, sourceUrl: page.url.toString(), sourceCount: corpus.length,
    limitations: ["Only the entry page and the scripts it references were read. Endpoints were extracted from code and were not requested."],
    data: { url: page.url.toString(), scriptsReferenced: page.scriptUrls.length, scriptsAnalysed: loaded.length, scriptErrors: page.scripts.filter(script => script.error).map(script => ({ url: script.url, error: script.error })), endpointKinds: kinds, endpoints, ...infrastructure, sourceMaps: sourceMaps.map(({ secrets: _secrets, ...map }) => map), thirdPartyScriptHosts: thirdParty },
    entities: [{ type: "url", value: page.url.toString(), confidence: 96 }, ...infrastructure.hosts.slice(0, 60).map(value => ({ type: "subdomain" as const, value, confidence: 84 })), ...infrastructure.emails.slice(0, 20).map(value => ({ type: "email" as const, value, confidence: 80 }))],
  }));
  return { findings };
}

type OsvVulnerability = { id: string; aliases?: string[]; summary?: string; withdrawn?: string; database_specific?: { severity?: string }; affected?: Array<{ package?: { name?: string }; ranges?: Array<{ events?: Array<{ fixed?: string }> }> }> };
const OSV_SEVERITY: Record<string, RiskLevel> = { LOW: "low", MODERATE: "medium", MEDIUM: "medium", HIGH: "high", CRITICAL: "critical" };

export async function technologyVulnerabilities(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const page = await collectPage(target, options);
  // Banners sit in the first few KB, so whole bundles are not scanned per rule.
  const banners = page.scripts.map(script => script.body.slice(0, 4_000)).join("\n");
  const technologies = detectTechnologies({ html: page.html, headers: page.headers, cookies: page.setCookies.map(value => value.split("=")[0].trim()), scripts: page.scriptUrls, scriptBodies: banners });
  const queryable = technologies.filter(item => item.version && NPM_PACKAGES[item.name]);
  const failures: string[] = [];
  const vulnerable = (await mapLimit(queryable, 3, async item => {
    const name = NPM_PACKAGES[item.name];
    try {
      const reply = await apiJson<{ vulns?: OsvVulnerability[] }>("https://api.osv.dev/v1/query", { method: "POST", body: JSON.stringify({ version: item.version, package: { name, ecosystem: "npm" } }) });
      const advisories = (reply.vulns || []).filter(vuln => !vuln.withdrawn).map(vuln => ({
        id: vuln.id, cve: vuln.aliases?.find(alias => alias.startsWith("CVE-")) || null, summary: vuln.summary || "", severity: OSV_SEVERITY[(vuln.database_specific?.severity || "").toUpperCase()] || ("medium" as RiskLevel),
        fixedIn: Array.from(new Set((vuln.affected || []).filter(entry => entry.package?.name === name).flatMap(entry => entry.ranges || []).flatMap(range => range.events || []).flatMap(event => event.fixed || []))), url: `https://osv.dev/vulnerability/${vuln.id}`,
      }));
      return { technology: item.name, package: name, version: item.version!, advisories };
    } catch { failures.push(item.name); return null; }
  })).filter(item => item !== null && item.advisories.length > 0) as Array<{ technology: string; package: string; version: string; advisories: Array<{ id: string; cve: string | null; summary: string; severity: RiskLevel; fixedIn: string[]; url: string }> }>;

  const findings = [makeFinding({
    moduleId: "technology-vulnerabilities", category: "Infrastructure", title: "Technology inventory",
    summary: technologies.length ? `Identified ${plural(technologies.length, "technology", "technologies")}: ${technologies.slice(0, 12).map(item => `${item.name}${item.version ? ` ${item.version}` : ""}`).join(", ")}${technologies.length > 12 ? "…" : ""}.` : "No technology fingerprint matched the public entry page.",
    confidence: technologies.length ? 88 : 60, sourceUrl: page.url.toString(), limitations: ["Fingerprints reflect public markers, which can be cached, spoofed, or removed."],
    data: { url: page.url.toString(), technologies, versionsChecked: queryable.map(item => `${NPM_PACKAGES[item.name]}@${item.version}`) },
  })];
  if (vulnerable.length) {
    const all = vulnerable.flatMap(item => item.advisories);
    findings.push(makeFinding({
      moduleId: "technology-vulnerabilities", category: "Threat Intelligence", title: "Libraries with published vulnerabilities",
      summary: vulnerable.map(item => `${item.technology} ${item.version} has ${plural(item.advisories.length, "advisory", "advisories")}`).join("; ") + ". Matched by exact version in the OSV database.",
      severity: maxSeverity(all.map(item => item.severity)), confidence: 88, sourceUrl: all[0].url, evidenceQuality: "corroborated", leadStatus: "review", sourceCount: 2,
      limitations: ["A vulnerable version is present. Whether it is exploitable depends on how the application uses the affected function, or whether a backport was applied."],
      data: { vulnerable, remediation: vulnerable.map(item => `Upgrade ${item.package} from ${item.version}.`).join(" ") },
    }));
  }
  return { findings, notices: failures.length ? [`OSV lookup was unavailable for ${failures.join(", ")}; those versions are unassessed.`] : undefined };
}

export async function securityHeaderAudit(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  const page = await collectPage(target, options);
  if (page.status >= 400) return { findings: [], notices: [`The entry page returned HTTP ${page.status}, so its headers were not graded.`] };
  const audit = auditHeaders(page.headers, page.setCookies, page.url.protocol === "https:");
  const plain = page.url.protocol === "http:";
  return { findings: [makeFinding({
    moduleId: "security-header-audit", category: "Infrastructure", title: "Browser security policy audit",
    summary: `Grade ${audit.grade} (${audit.score}/100) with ${plural(audit.issues.length, "issue")}${audit.issues.length ? `: ${audit.issues.slice(0, 4).map(issue => issue.label).join("; ")}` : ""}.${plain ? " The site was served over unencrypted HTTP." : ""}`,
    severity: plain ? "high" : audit.issues.length ? maxSeverity(audit.issues.map(issue => issue.severity)) : "low", confidence: 95, sourceUrl: page.url.toString(),
    limitations: ["Headers can differ between pages, regions, and signed-in states. This grades the public entry page."],
    data: { url: page.url.toString(), status: page.status, redirects: page.hops, grade: audit.grade, score: audit.score, issues: audit.issues, cookies: audit.cookies },
  })] };
}
