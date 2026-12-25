import { ENV } from "../../_core/env";
import { consentGranted } from "../identitySafety";
import { mapLimit, readBounded, safeFetch } from "../net";
import type { ModuleResult, ReconOptions, ReconTarget, RiskLevel } from "../types";
import { budget, hostOf, makeFinding, maxSeverity, plural } from "./common";
import { findSecrets } from "./patterns";

/**
 * Light-touch verification against the target itself. It needs both an operator
 * opt-in (ACTIVE_CHECKS_ENABLED) and the analyst's per-run authorization, so a
 * public deployment stays passive unless its owner decides otherwise.
 * Only GET is used, bodies are capped, and response content is never stored.
 */
type Check = { path: string; label: string; severity: RiskLevel; match: RegExp; fix: string };
export const EXPOSURE_CHECKS: Check[] = [
  { path: "/.git/HEAD", label: "Git repository metadata", severity: "high", match: /^(?:ref: refs\/|[0-9a-f]{40}\s*$)/, fix: "Block /.git and redeploy without repository metadata." },
  { path: "/.env", label: "Environment file", severity: "critical", match: /^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m, fix: "Remove the file and rotate every value in it." },
  { path: "/.svn/entries", label: "Subversion metadata", severity: "high", match: /^\d+\s*\n/, fix: "Block /.svn." },
  { path: "/.DS_Store", label: "macOS directory listing", severity: "low", match: /Bud1/, fix: "Delete the file and exclude it from deploys." },
  { path: "/server-status", label: "Apache server status", severity: "medium", match: /Apache Server Status/i, fix: "Restrict mod_status to localhost." },
  { path: "/phpinfo.php", label: "PHP configuration page", severity: "medium", match: /<title>.*phpinfo\(\)/i, fix: "Delete the file." },
  { path: "/actuator", label: "Spring Boot Actuator index", severity: "medium", match: /"_links"\s*:/, fix: "Expose only health, behind authentication." },
  { path: "/actuator/env", label: "Spring Boot environment", severity: "critical", match: /"propertySources"\s*:/, fix: "Disable the endpoint and rotate exposed values." },
  { path: "/swagger.json", label: "Swagger schema", severity: "low", match: /"(?:swagger|openapi)"\s*:/, fix: "Confirm that the schema is meant to be public." },
  { path: "/openapi.json", label: "OpenAPI schema", severity: "low", match: /"(?:swagger|openapi)"\s*:/, fix: "Confirm that the schema is meant to be public." },
  { path: "/v3/api-docs", label: "OpenAPI schema", severity: "low", match: /"openapi"\s*:/, fix: "Confirm that the schema is meant to be public." },
  { path: "/composer.lock", label: "PHP dependency lockfile", severity: "low", match: /"packages"\s*:/, fix: "Move it outside the web root." },
  { path: "/package-lock.json", label: "npm dependency lockfile", severity: "low", match: /"lockfileVersion"\s*:/, fix: "Exclude it from the published directory." },
  { path: "/backup.sql", label: "Database dump", severity: "critical", match: /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i, fix: "Remove the dump and treat its contents as disclosed." },
  { path: "/dump.sql", label: "Database dump", severity: "critical", match: /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i, fix: "Remove the dump and treat its contents as disclosed." },
  { path: "/debug/pprof/", label: "Go profiler", severity: "medium", match: /Types of profiles available/i, fix: "Bind pprof to an internal listener." },
];

export async function authorizedExposure(target: ReconTarget, options: ReconOptions): Promise<ModuleResult> {
  if (!ENV.activeChecksEnabled) return { findings: [], notices: ["Direct exposure verification is off. The operator can enable it with ACTIVE_CHECKS_ENABLED=true."] };
  if (!consentGranted(options.consent, "target-authorization")) return { findings: [], notices: ["Direct exposure verification was not run. Confirm that you are authorized to research this target to include it."] };
  const origin = target.type === "url" ? new URL(target.normalized).origin : `https://${hostOf(target)}`;
  const checks = EXPOSURE_CHECKS.slice(0, budget(options, 6, 12, EXPOSURE_CHECKS.length));
  // One reachability request first, so an unreachable host is not probed 17 times.
  const probeOrigin = "https://recongpt-cors-check.example";
  const cors = await safeFetch(`${origin}/`, { timeoutMs: 7_000, maxRedirects: 0, headers: { Origin: probeOrigin } }).then(({ response }) => {
    response.body?.cancel().catch(() => undefined);
    return { reflectsOrigin: response.headers.get("access-control-allow-origin") === probeOrigin, allowsCredentials: response.headers.get("access-control-allow-credentials") === "true" };
  });
  let failed = 0;
  const confirmed = (await mapLimit(checks, 2, async check => {
    try {
      const { response } = await safeFetch(origin + check.path, { timeoutMs: 7_000, maxRedirects: 0 });
      if (response.status !== 200) { response.body?.cancel().catch(() => undefined); return null; }
      const body = await readBounded(response, 32_000);
      // A content signature is required, so catch-all pages that return 200 do not match.
      if (!check.match.test(body)) return null;
      return { url: origin + check.path, label: check.label, severity: check.severity, fix: check.fix, credentialPatterns: Array.from(new Set(findSecrets(body).map(secret => secret.label))) };
    } catch { failed += 1; return null; }
  })).filter(item => item !== null);

  if (failed > checks.length / 2) throw new Error(`${failed} of ${checks.length} checks did not complete, so exposure could not be assessed`);
  const findings = [];
  if (confirmed.length) findings.push(makeFinding({
    moduleId: "authorized-exposure", category: "Web Intelligence", title: "Confirmed file and diagnostics exposure",
    summary: `${plural(confirmed.length, "sensitive resource")} returned recognisable content: ${confirmed.map(item => item.label).join(", ")}. Contents were not stored.`,
    severity: maxSeverity(confirmed.map(item => item.severity)), confidence: 97, sourceUrl: confirmed[0].url, consentBasis: "target-authorization",
    limitations: ["Only a short fixed list of paths was requested."], data: { origin, requests: checks.length + 1, confirmed },
  }));
  if (cors.reflectsOrigin) findings.push(makeFinding({
    moduleId: "authorized-exposure", category: "Web Intelligence", title: "CORS reflects arbitrary origins",
    summary: `The entry page echoes any Origin header${cors.allowsCredentials ? " and allows credentials, so another site could read signed-in responses" : ""}.`,
    severity: cors.allowsCredentials ? "high" : "low", confidence: 92, sourceUrl: `${origin}/`, consentBasis: "target-authorization", limitations: ["Only the entry page was tested; API routes may differ."], data: { origin, ...cors, remediation: "Compare Origin against an allowlist." },
  }));
  if (!findings.length) return { findings: [], notices: [`None of ${checks.length - failed} completed checks found an exposure${failed ? `; ${failed} did not complete` : ""}. Other paths were not tested.`] };
  return { findings, notices: failed ? [`${plural(failed, "check")} did not complete.`] : undefined };
}
