/** Named module sets. A preset narrows what runs; it never bypasses a consent gate. */
export type Preset = { id: string; label: string; description: string; modules: string[] | null };

export const PRESETS: Preset[] = [
  { id: "full", label: "Everything", description: "All modules you have enabled in Settings.", modules: null },
  { id: "surface", label: "Attack surface", description: "Hosts, addresses, services, takeovers and network ownership.", modules: ["subdomain-intelligence", "passive-dns-history", "exposed-services", "dns-posture", "rdap-whois", "routed-prefix", "network-ownership-context", "reverse-ptr", "tls-audit", "asn-intelligence", "asn-research", "shodan", "ipinfo"] },
  { id: "web", label: "Web application", description: "Client code, libraries, headers, archived URLs and favicon pivots.", modules: ["web-asset-analysis", "technology-vulnerabilities", "security-header-audit", "tls-audit", "url-pattern-mining", "public-web-crawl", "public-policy-surface", "structured-web-provenance", "http-fingerprint", "favicon-pivot", "authorized-exposure"] },
  { id: "vulnerabilities", label: "Vulnerabilities", description: "Known CVEs, exploited-in-the-wild status and vulnerable libraries.", modules: ["exposed-services", "technology-vulnerabilities", "tls-audit", "security-header-audit", "subdomain-intelligence", "shodan", "virustotal", "abuseipdb"] },
  { id: "mail", label: "Mail and brand", description: "Spoofing resistance and lookalike domains.", modules: ["mail-spoofing", "dns-posture", "email-disclosure", "lookalike-domains", "defensive-brand-leads", "rdap-whois", "email-context", "email-ownership-posture"] },
];

export const presetById = (id: string | undefined) => PRESETS.find(preset => preset.id === id);

/** Modules for a preset, limited to the ones the analyst left enabled. */
export function modulesForPreset(id: string, enabled: string[]) {
  const wanted = presetById(id)?.modules;
  return wanted ? enabled.filter(module => wanted.includes(module)) : enabled;
}
