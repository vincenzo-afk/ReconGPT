/**
 * Pattern-mining engine. Pure functions over already-collected public text, so
 * every rule can be tested without network access. Secret values are redacted
 * here, before a match can reach storage, the event stream, an LLM, or a report.
 */
import type { RiskLevel } from "../types";

export type SecretMatch = { rule: string; label: string; severity: RiskLevel; confidence: number; redacted: string; line: number; note?: string };
type SecretRule = { id: string; label: string; pattern: RegExp; severity: RiskLevel; confidence: number; group?: number; minEntropy?: number; note?: string };

const RULES: SecretRule[] = [
  { id: "aws-access-key", label: "AWS access key ID", pattern: /\b((?:AKIA|ASIA)[A-Z2-7]{16})\b/g, severity: "critical", confidence: 90 },
  { id: "github-token", label: "GitHub token", pattern: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g, severity: "critical", confidence: 95 },
  { id: "gitlab-token", label: "GitLab personal access token", pattern: /\b(glpat-[A-Za-z0-9_-]{20,})/g, severity: "critical", confidence: 94 },
  { id: "slack-token", label: "Slack token", pattern: /\b(xox[abeoprs]-[A-Za-z0-9-]{12,})/g, severity: "critical", confidence: 92 },
  { id: "slack-webhook", label: "Slack incoming webhook", pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{16,})/g, severity: "high", confidence: 95 },
  { id: "discord-webhook", label: "Discord webhook", pattern: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{16,20}\/[\w-]{50,})/g, severity: "high", confidence: 95 },
  { id: "stripe-secret", label: "Stripe secret or restricted key", pattern: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/g, severity: "critical", confidence: 96 },
  { id: "openai-key", label: "OpenAI API key", pattern: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,})/g, severity: "critical", confidence: 93 },
  { id: "anthropic-key", label: "Anthropic API key", pattern: /\b(sk-ant-[a-z0-9]+-[A-Za-z0-9_-]{60,})/g, severity: "critical", confidence: 95 },
  { id: "groq-key", label: "Groq API key", pattern: /\b(gsk_[A-Za-z0-9]{40,})\b/g, severity: "critical", confidence: 93 },
  { id: "sendgrid-key", label: "SendGrid API key", pattern: /\b(SG\.[\w-]{20,24}\.[\w-]{40,46})/g, severity: "critical", confidence: 95 },
  { id: "npm-token", label: "npm access token", pattern: /\b(npm_[A-Za-z0-9]{36})\b/g, severity: "critical", confidence: 94 },
  { id: "telegram-bot", label: "Telegram bot token", pattern: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b/g, severity: "high", confidence: 88 },
  { id: "private-key", label: "Private key block", pattern: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)\s*[A-Za-z0-9+/=]/g, severity: "critical", confidence: 95 },
  { id: "database-uri", label: "Database URI with credentials", pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/'"`<>]+:[^\s@/'"`<>]{3,}@[^\s/'"`<>]+)/g, severity: "critical", confidence: 90 },
  { id: "basic-auth-url", label: "URL with embedded credentials", pattern: /(https?:\/\/[^\s:@/'"`<>]{2,}:[^\s:@/'"`<>]{4,}@[a-z0-9.-]+\.[a-z]{2,})/gi, severity: "high", confidence: 78 },
  { id: "google-api-key", label: "Google API key", pattern: /\b(AIza[A-Za-z0-9_-]{35})/g, severity: "medium", confidence: 82, note: "Browser keys for Maps or Firebase are designed to be public. Confirm API and referrer restrictions." },
  { id: "stripe-publishable", label: "Stripe publishable key", pattern: /\b(pk_live_[A-Za-z0-9]{20,})\b/g, severity: "low", confidence: 96, note: "Publishable keys are meant to be public; listed for inventory only." },
  { id: "jwt", label: "JSON Web Token", pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g, severity: "medium", confidence: 80, note: "May be a deliberately public anonymous token. Check the role and expiry claims." },
  { id: "generic-secret", label: "Hard-coded credential assignment", pattern: /["']?\b[\w-]*(?:api[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|passwd|password)["']?\s*[:=]\s*["'`]([^\s"'`]{12,120})["'`]/gi, severity: "high", confidence: 60, minEntropy: 3.5 },
];

const PLACEHOLDER = /(?:example|sample|placeholder|changeme|your[_-]?|xxxx|<[^>]+>|\$\{|\{\{|process\.env|undefined|null|test[_-]?key|dummy|redacted|\*{3,})/i;

export function shannonEntropy(value: string) {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
  return Array.from(counts.values()).reduce((sum, count) => { const p = count / value.length; return sum - p * Math.log2(p); }, 0);
}

/** Keeps just enough to locate the value in its public source, never to use it. */
export function redactSecret(value: string) {
  const visible = Math.min(6, Math.floor(value.length / 5));
  return `${value.slice(0, visible)}…[redacted, ${value.length} chars]`;
}

function lineCounter(text: string) {
  let offset = 0; let line = 1;
  return (index: number) => {
    if (index < offset) { offset = 0; line = 1; }
    for (; offset < index; offset += 1) if (text.charCodeAt(offset) === 10) line += 1;
    return line;
  };
}

export function findSecrets(text: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  const seen = new Set<string>();
  for (const rule of RULES) {
    const lineAt = lineCounter(text);
    for (const match of Array.from(text.matchAll(rule.pattern))) {
      const value = match[1];
      if (seen.has(value) || PLACEHOLDER.test(value)) continue;
      if (rule.minEntropy) {
        // Minified bundles are full of label strings such as password:"passwordField".
        if (shannonEntropy(value) < rule.minEntropy || !/\d/.test(value) || !/[a-z]/i.test(value) || /^(?:https?:|\/|\.|#)/.test(value)) continue;
        if (Array.from(seen).some(existing => existing.includes(value) || value.includes(existing))) continue;
      }
      seen.add(value);
      matches.push({ rule: rule.id, label: rule.label, severity: rule.severity, confidence: rule.confidence, redacted: redactSecret(value), line: lineAt(match.index), note: rule.note });
      if (matches.length >= 60) return matches;
    }
  }
  return matches;
}

/** Applied to text previews and URLs that are kept as evidence. */
export function redactText(text: string) {
  return RULES.filter(rule => rule.id !== "generic-secret" && rule.id !== "stripe-publishable").reduce((output, rule) => output.replace(rule.pattern, (whole, value: string) => whole.replace(value, redactSecret(value))), text);
}

const SENSITIVE_PARAM = /^(?:.*(?:token|secret|password|passwd|pwd|session|signature|apikey|api_key|auth|jwt).*|sid|sig|code|key|otp)$/i;
/** Strips values for credential-like query parameters while preserving shape. */
export function redactUrl(value: string) {
  try {
    const url = new URL(value);
    if (url.password) url.password = "redacted";
    for (const name of Array.from(new Set(url.searchParams.keys()))) if (SENSITIVE_PARAM.test(name)) url.searchParams.set(name, "redacted");
    return redactText(url.toString());
  } catch { return redactText(value); }
}

export type EndpointMatch = { value: string; kind: "api" | "graphql" | "auth" | "admin" | "websocket" | "upload" | "internal" | "path" };
const STATIC_ASSET = /\.(?:png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|css|mp[34]|webm|map)(?:[?#]|$)/i;
export function classifyEndpoint(value: string): EndpointMatch["kind"] {
  if (/^wss?:/i.test(value)) return "websocket";
  if (/graphi?ql/i.test(value)) return "graphql";
  if (/\/(?:admin|administrator|dashboard|manage|console|backoffice)(?:[/?#]|$)/i.test(value)) return "admin";
  if (/\/(?:auth|oauth2?|login|signin|sso|saml|token|session|password|reset)(?:[/?#-]|$)/i.test(value)) return "auth";
  if (/\/(?:internal|debug|private|_debug|actuator|metrics)(?:[/?#]|$)/i.test(value)) return "internal";
  if (/\/(?:upload|import|file|attachment)s?(?:[/?#]|$)/i.test(value)) return "upload";
  if (/\/(?:api|rest|v\d+|rpc|trpc)(?:[/?#.]|$)/i.test(value)) return "api";
  return "path";
}

export function findEndpoints(text: string, limit = 200): EndpointMatch[] {
  const values = new Set<string>();
  for (const match of Array.from(text.matchAll(/["'`]((?:wss?|https?):\/\/[^\s"'`<>\\]{4,300}|\/(?!\/)[A-Za-z0-9_][A-Za-z0-9_\-./{}:$]{1,200}(?:\?[^\s"'`<>\\]{0,160})?)["'`]/g))) {
    const value = match[1];
    if (STATIC_ASSET.test(value) || /^https?:\/\/(?:www\.)?(?:w3\.org|schema\.org|reactjs\.org|react\.dev)/i.test(value)) continue;
    values.add(redactUrl(value));
    if (values.size >= limit * 4) break;
  }
  const order: Record<EndpointMatch["kind"], number> = { internal: 0, admin: 1, graphql: 2, auth: 3, upload: 4, websocket: 5, api: 6, path: 7 };
  return Array.from(values).map(value => ({ value, kind: classifyEndpoint(value) })).sort((a, b) => order[a.kind] - order[b.kind]).slice(0, limit);
}

export type InfraReferences = { hosts: string[]; buckets: Array<{ provider: string; name: string }>; privateAddresses: string[]; emails: string[]; sourceMaps: string[] };
const BUCKETS: Array<[string, RegExp]> = [
  ["AWS S3", /\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/gi],
  ["AWS S3", /\/\/s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/gi],
  ["Google Cloud Storage", /\bstorage\.googleapis\.com\/([a-z0-9][\w.-]{1,61})/gi],
  ["Google Cloud Storage", /\b([a-z0-9][\w-]{1,61})\.storage\.googleapis\.com/gi],
  ["Azure Blob", /\b([a-z0-9]{3,24})\.blob\.core\.windows\.net/gi],
  ["DigitalOcean Spaces", /\b([a-z0-9][a-z0-9-]{1,61})\.[a-z]{3}\d\.(?:cdn\.)?digitaloceanspaces\.com/gi],
  ["Firebase", /\b([a-z0-9-]{4,40})\.(?:firebaseio\.com|firebasestorage\.app)/gi],
  ["Supabase", /\b([a-z]{20})\.supabase\.co/gi],
];

export function findInfrastructure(text: string, rootDomain: string): InfraReferences {
  const unique = (values: Iterable<string>, limit: number) => Array.from(new Set(values)).slice(0, limit);
  const escaped = rootDomain.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hosts = unique(Array.from(text.matchAll(new RegExp(`(?<![\\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+${escaped})(?![\\w-]|\\.[a-z])`, "gi")), match => match[1].toLowerCase()), 200);
  const buckets = new Map<string, { provider: string; name: string }>();
  for (const [provider, pattern] of BUCKETS) for (const match of Array.from(text.matchAll(pattern))) buckets.set(`${provider}:${match[1].toLowerCase()}`, { provider, name: match[1].toLowerCase() });
  const privateAddresses = unique(Array.from(text.matchAll(/(?<![\d.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})(?![\d.])/g), match => match[1]).filter(ip => ip.split(".").every(octet => Number(octet) <= 255)), 40);
  const emails = unique(Array.from(text.matchAll(/(?<![\w.+-])([\w.+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,24})(?![\w-])/gi), match => match[1].toLowerCase()).filter(email => (email.endsWith(`@${rootDomain}`) || email.endsWith(`.${rootDomain}`)) && !STATIC_ASSET.test(email)), 60);
  const sourceMaps = unique(Array.from(text.matchAll(/[#@]\s*sourceMappingURL=([^\s*'"]+)/g), match => match[1]).filter(value => !value.startsWith("data:")), 20);
  return { hosts, buckets: Array.from(buckets.values()).slice(0, 40), privateAddresses, emails, sourceMaps };
}

export type UrlPattern = { id: string; label: string; severity: RiskLevel; count: number; samples: string[]; why: string };
const URL_RULES: Array<Omit<UrlPattern, "count" | "samples"> & { test: (url: URL) => boolean }> = [
  { id: "backup-files", label: "Backup or database dump files", severity: "medium", why: "Archived copies often outlive the page that linked them.", test: url => /\.(?:bak|old|orig|backup|sql|sqlite|dump)(?:\.(?:gz|zip))?$|(?:backup|dump|[-_.]bak|database)[^/]*\.(?:tar|tgz|gz|zip|7z|rar)$/i.test(url.pathname) },
  { id: "archive-files", label: "Archive downloads", severity: "low", why: "Usually intentional downloads. Check that no archive contains source or data.", test: url => /\.(?:tar|tgz|gz|zip|7z|rar)$/i.test(url.pathname) },
  { id: "config-files", label: "Configuration or environment files", severity: "medium", why: "Configuration files can contain hostnames and credentials.", test: url => /(?:\/\.env(?:\.|$)|\/\.git\/|\/\.svn\/|\/\.aws\/|\.(?:ini|conf|cfg|ya?ml|toml|properties)$|\/web\.config$|\/wp-config)/i.test(url.pathname) },
  { id: "log-files", label: "Log files", severity: "medium", why: "Logs can disclose users, paths, and stack traces.", test: url => /\.log(?:\.\d+)?$/i.test(url.pathname) },
  { id: "api-docs", label: "API documentation or schemas", severity: "low", why: "Machine-readable schemas enumerate the API surface.", test: url => /(?:swagger|openapi|api-docs|redoc|graphi?ql|\.wsdl$)/i.test(url.pathname) },
  { id: "admin-paths", label: "Administrative interfaces", severity: "low", why: "Management interfaces should be access-restricted.", test: url => classifyEndpoint(url.pathname) === "admin" || /\/(?:phpmyadmin|wp-admin|cpanel|jenkins|grafana|kibana)/i.test(url.pathname) },
  { id: "debug-paths", label: "Debug and diagnostics routes", severity: "medium", why: "Diagnostics can disclose runtime internals.", test: url => /\/(?:phpinfo|server-status|server-info|actuator|debug|trace|elmah\.axd|_profiler|telescope)/i.test(url.pathname) },
  { id: "credential-params", label: "Credential-like values in URLs", severity: "medium", why: "Tokens in URLs persist in archives, logs, and referrers. Rotate any that are still valid.", test: url => Array.from(url.searchParams).some(([name, value]) => /(?:token|secret|passw|pwd|api_?key|session|jwt)/i.test(name) && value.length >= 8) },
  { id: "redirect-params", label: "Redirect-style parameters", severity: "low", why: "Review for open-redirect handling.", test: url => Array.from(url.searchParams.keys()).some(name => /^(?:redirect(?:_?ur[il])?|return(?:_?(?:to|url))?|next|dest(?:ination)?|continue|goto|callback)$/i.test(name)) },
  { id: "url-fetch-params", label: "Parameters accepting a URL or file path", severity: "low", why: "Review for server-side fetch and path handling.", test: url => Array.from(url.searchParams).some(([name, value]) => /^(?:file|path|template|include|page|doc|document|url|uri|feed|proxy)$/i.test(name) && /^(?:https?:|\/|\.\.|[\w-]+\.\w{2,4}$)/i.test(value)) },
  { id: "legacy-tech", label: "Legacy server technology", severity: "low", why: "Legacy handlers may run on unmaintained platforms.", test: url => /\.(?:asp|cfm|cgi|pl|do|action|jsp|php[345])$/i.test(url.pathname) },
];

export function minePatterns(urls: string[]) {
  const buckets = new Map<string, UrlPattern>();
  const parameters = new Map<string, number>();
  const directories = new Map<string, number>();
  const hosts = new Map<string, number>();
  for (const raw of urls) {
    let url: URL; try { url = new URL(raw); } catch { continue; }
    hosts.set(url.hostname, (hosts.get(url.hostname) || 0) + 1);
    const directory = url.pathname.split("/").filter(Boolean)[0];
    if (directory && url.pathname.split("/").length > 2) directories.set(`/${directory}/`, (directories.get(`/${directory}/`) || 0) + 1);
    for (const name of Array.from(new Set(url.searchParams.keys()))) if (/^[\w.[\]-]{1,40}$/.test(name)) parameters.set(name, (parameters.get(name) || 0) + 1);
    for (const { test, ...rule } of URL_RULES) {
      if (!test(url)) continue;
      const entry = buckets.get(rule.id) || { ...rule, count: 0, samples: [] };
      entry.count += 1;
      if (entry.samples.length < 12) entry.samples.push(redactUrl(raw));
      buckets.set(rule.id, entry);
    }
  }
  const top = (map: Map<string, number>, limit: number) => Array.from(map).sort((a, b) => b[1] - a[1]).slice(0, limit).map(([name, count]) => ({ name, count }));
  return { patterns: Array.from(buckets.values()).sort((a, b) => b.count - a.count), parameters: top(parameters, 40), directories: top(directories, 30), hosts: top(hosts, 60) };
}

const HOST_ROLES: Array<[string, RegExp]> = [
  ["non-production", /(?:^|[.-])(?:dev|devel|development|test|testing|qa|uat|stag(?:e|ing)|sandbox|preprod|pre|demo|beta|canary|int|integration|poc)\d*(?:[.-]|$)/],
  ["administration", /(?:^|[.-])(?:admin|manage|mgmt|console|panel|cpanel|portal|backoffice|intranet|internal|corp)\d*(?:[.-]|$)/],
  ["remote-access", /(?:^|[.-])(?:vpn|remote|rdp|citrix|bastion|jump|ssh|gateway|gw)\d*(?:[.-]|$)/],
  ["ci-cd", /(?:^|[.-])(?:jenkins|gitlab|git|ci|cd|build|argocd|sonar|nexus|artifactory|registry|docker|k8s|kube|kubernetes)\d*(?:[.-]|$)/],
  ["observability", /(?:^|[.-])(?:grafana|kibana|prometheus|splunk|sentry|status|monitor(?:ing)?|metrics|logs?|elastic|es)\d*(?:[.-]|$)/],
  ["data-store", /(?:^|[.-])(?:db|database|mysql|postgres|pg|mongo|redis|sql|ftp|sftp|backup|files?|storage|nas)\d*(?:[.-]|$)/],
  ["identity", /(?:^|[.-])(?:sso|auth|login|idp|adfs|okta|accounts?|id|oauth)\d*(?:[.-]|$)/],
  ["mail", /(?:^|[.-])(?:mail|smtp|imap|pop3?|webmail|mx|exchange|autodiscover|owa)\d*(?:[.-]|$)/],
  ["api", /(?:^|[.-])(?:api|apis|graphql|rest|ws)\d*(?:[.-]|$)/],
];
export function classifyHost(hostname: string, rootDomain: string): string[] {
  const label = hostname.toLowerCase().replace(new RegExp(`\\.?${rootDomain.replace(/\./g, "\\.")}$`), "");
  return label ? HOST_ROLES.filter(([, pattern]) => pattern.test(label)).map(([role]) => role) : [];
}

/** Collapses numbered hosts (web01, web02) into naming conventions. */
export function namingConventions(hostnames: string[]) {
  const groups = new Map<string, string[]>();
  for (const host of hostnames) { const key = host.replace(/\d+/g, "#"); if (key !== host) groups.set(key, [...(groups.get(key) || []), host]); }
  return Array.from(groups).filter(([, members]) => members.length > 1).sort((a, b) => b[1].length - a[1].length).slice(0, 25).map(([pattern, members]) => ({ pattern, count: members.length, samples: members.slice(0, 6) }));
}
