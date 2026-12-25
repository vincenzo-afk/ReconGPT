import { MODULES } from "./modules";

/** Added in 3.0. Settings saved earlier are a bare array that could not mention these. */
const ADDED_IN_V3 = ["subdomain-intelligence", "exposed-services", "web-asset-analysis", "technology-vulnerabilities", "security-header-audit", "tls-audit", "mail-spoofing", "url-pattern-mining", "lookalike-domains", "asn-intelligence", "authorized-exposure", "passive-dns-history", "favicon-pivot"];

/** Records which modules existed at save time, so later additions default to on. */
export function serializeEnabledModules(enabled: string[]) {
  return JSON.stringify({ enabled, known: MODULES.map(module => module.id) });
}

export function parseEnabledModules(value: string | null | undefined): string[] {
  const all = MODULES.map(module => module.id);
  if (!value) return all;
  try {
    const saved = JSON.parse(value) as string[] | { enabled?: string[]; known?: string[] };
    const enabled = Array.isArray(saved) ? saved : saved.enabled || [];
    const known = Array.isArray(saved) ? all.filter(id => !ADDED_IN_V3.includes(id)) : saved.known || [];
    return all.filter(id => enabled.includes(id) || !known.includes(id));
  } catch { return all; }
}
