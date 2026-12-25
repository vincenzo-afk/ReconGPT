/** Technology fingerprints with version extraction. Group 1, when present, is the version. */
export type PageSignals = { html: string; headers: Record<string, string>; cookies: string[]; scripts: string[]; scriptBodies?: string };
export type Technology = { name: string; category: string; version?: string; evidence: string };
type Rule = { name: string; category: string; header?: [string, RegExp]; cookie?: RegExp; html?: RegExp; script?: RegExp; body?: RegExp };

const V = "(\\d+\\.\\d+(?:\\.\\d+)?)";
const lib = (file: string) => new RegExp(`(?:/|@)${file}(?:@|/|-|\\.)v?${V}[^"']*|/${file}(?:\\.slim)?(?:\\.min)?\\.js(?:\\?v(?:er)?=${V})?`, "i");
const RULES: Rule[] = [
  { name: "Cloudflare", category: "CDN / WAF", header: ["server", /cloudflare/i] }, { name: "Cloudflare", category: "CDN / WAF", header: ["cf-ray", /./] },
  { name: "Akamai", category: "CDN / WAF", header: ["server", /AkamaiGHost|AkamaiNetStorage/i] }, { name: "Fastly", category: "CDN / WAF", header: ["x-served-by", /cache-/i] },
  { name: "Amazon CloudFront", category: "CDN / WAF", header: ["via", /cloudfront/i] }, { name: "Imperva", category: "CDN / WAF", cookie: /^(?:incap_ses|visid_incap)/i }, { name: "Sucuri", category: "CDN / WAF", header: ["x-sucuri-id", /./] },
  { name: "F5 BIG-IP", category: "Load balancer", cookie: /^BIGipServer/ }, { name: "AWS Load Balancer", category: "Load balancer", cookie: /^AWSALB/ },
  { name: "Vercel", category: "Hosting", header: ["x-vercel-id", /./] }, { name: "Netlify", category: "Hosting", header: ["x-nf-request-id", /./] }, { name: "GitHub Pages", category: "Hosting", header: ["server", /GitHub\.com/i] }, { name: "Heroku", category: "Hosting", header: ["via", /vegur|heroku/i] },
  { name: "nginx", category: "Web server", header: ["server", new RegExp(`nginx(?:/${V})?`, "i")] }, { name: "Apache HTTP Server", category: "Web server", header: ["server", new RegExp(`Apache(?!-Coyote)(?:/${V})?`, "i")] },
  { name: "Microsoft IIS", category: "Web server", header: ["server", /Microsoft-IIS\/(\d+\.\d+)/i] }, { name: "LiteSpeed", category: "Web server", header: ["server", /LiteSpeed/i] }, { name: "Caddy", category: "Web server", header: ["server", /Caddy/i] }, { name: "OpenResty", category: "Web server", header: ["server", new RegExp(`openresty(?:/${V})?`, "i")] },
  { name: "Envoy", category: "Proxy", header: ["server", /envoy/i] }, { name: "Varnish", category: "Proxy", header: ["via", /varnish/i] }, { name: "Apache Tomcat", category: "Application server", header: ["server", /Coyote|Tomcat/i] },
  { name: "OpenSSL", category: "Cryptography", header: ["server", /OpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i] },
  { name: "PHP", category: "Runtime", header: ["x-powered-by", new RegExp(`PHP(?:/${V})?`, "i")] }, { name: "PHP", category: "Runtime", cookie: /^PHPSESSID$/ },
  { name: "ASP.NET", category: "Runtime", header: ["x-aspnet-version", new RegExp(V)] }, { name: "ASP.NET", category: "Runtime", header: ["x-powered-by", /ASP\.NET/i] }, { name: "Java", category: "Runtime", cookie: /^JSESSIONID$/ },
  { name: "Express", category: "Web framework", header: ["x-powered-by", /^Express/i] }, { name: "Laravel", category: "Web framework", cookie: /^laravel_session$/ }, { name: "Django", category: "Web framework", cookie: /^csrftoken$/ }, { name: "Ruby on Rails", category: "Web framework", html: /name=["']csrf-param["'][^>]+authenticity_token/i },
  { name: "WordPress", category: "CMS", html: new RegExp(`name=["']generator["'][^>]+content=["']WordPress ${V}`, "i") }, { name: "WordPress", category: "CMS", html: /\/wp-(?:content|includes)\// },
  { name: "Drupal", category: "CMS", header: ["x-generator", /Drupal(?: (\d+))?/i] }, { name: "Drupal", category: "CMS", html: /\/sites\/default\/files\/|drupalSettings/ }, { name: "Joomla", category: "CMS", html: /content=["']Joomla!/i }, { name: "Ghost", category: "CMS", html: new RegExp(`content=["']Ghost ${V}`, "i") }, { name: "Adobe Experience Manager", category: "CMS", html: /\/etc\.clientlibs\// },
  { name: "Shopify", category: "Commerce", html: /cdn\.shopify\.com/i }, { name: "Magento", category: "Commerce", html: /Magento_|\/static\/version\d+\/frontend\// }, { name: "WooCommerce", category: "Commerce", html: new RegExp(`WooCommerce(?: ${V})?`) },
  { name: "Next.js", category: "Front-end framework", html: /\/_next\/static\/|__NEXT_DATA__/, }, { name: "Next.js", category: "Front-end framework", header: ["x-powered-by", new RegExp(`Next\\.js(?: ${V})?`, "i")] }, { name: "Nuxt", category: "Front-end framework", html: /\/_nuxt\/|__NUXT__/ }, { name: "Angular", category: "Front-end framework", html: new RegExp(`ng-version=["']${V}`) }, { name: "SvelteKit", category: "Front-end framework", html: /__sveltekit/ }, { name: "Gatsby", category: "Front-end framework", html: /id=["']___gatsby/ },
  { name: "React", category: "JavaScript library", html: /data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js/ }, { name: "Vue.js", category: "JavaScript library", script: lib("vue") }, { name: "AngularJS", category: "JavaScript library", script: lib("angular(?:js)?") },
  { name: "jQuery", category: "JavaScript library", script: lib("jquery") }, { name: "jQuery", category: "JavaScript library", body: new RegExp(`jQuery (?:JavaScript Library )?v${V}`) }, { name: "jQuery UI", category: "JavaScript library", body: new RegExp(`jQuery UI - v${V}`) }, { name: "jQuery Migrate", category: "JavaScript library", script: lib("jquery-migrate") },
  { name: "Bootstrap", category: "JavaScript library", script: lib("bootstrap") }, { name: "Bootstrap", category: "JavaScript library", body: new RegExp(`Bootstrap v${V} \\(https?://getbootstrap`) }, { name: "Lodash", category: "JavaScript library", script: lib("lodash") }, { name: "Moment.js", category: "JavaScript library", script: lib("moment") }, { name: "Handlebars", category: "JavaScript library", script: lib("handlebars") }, { name: "DOMPurify", category: "JavaScript library", body: new RegExp(`DOMPurify ${V}`) }, { name: "Axios", category: "JavaScript library", script: lib("axios") }, { name: "Axios", category: "JavaScript library", body: new RegExp(`[Aa]xios v${V}`) },
  { name: "Google Tag Manager", category: "Third-party service", html: /googletagmanager\.com/ }, { name: "Google Analytics", category: "Third-party service", html: /google-analytics\.com|gtag\(/ }, { name: "Sentry", category: "Third-party service", html: /browser\.sentry-cdn\.com|ingest\.[a-z.]*sentry\.io/ }, { name: "Stripe", category: "Third-party service", html: /js\.stripe\.com/ }, { name: "Intercom", category: "Third-party service", html: /widget\.intercom\.io/ }, { name: "HubSpot", category: "Third-party service", html: /js\.hs-scripts\.com|js\.hsforms\.net/ }, { name: "Segment", category: "Third-party service", html: /cdn\.segment\.com/ }, { name: "reCAPTCHA", category: "Third-party service", html: /google\.com\/recaptcha/ }, { name: "Hotjar", category: "Third-party service", html: /static\.hotjar\.com/ },
];

/** npm packages that OSV can resolve to exact-version advisories. */
export const NPM_PACKAGES: Record<string, string> = { jQuery: "jquery", "jQuery UI": "jquery-ui", "jQuery Migrate": "jquery-migrate", Bootstrap: "bootstrap", Lodash: "lodash", "Moment.js": "moment", Handlebars: "handlebars", DOMPurify: "dompurify", Axios: "axios", AngularJS: "angular", "Vue.js": "vue", "Next.js": "next", Angular: "@angular/core" };

export function detectTechnologies(signals: PageSignals): Technology[] {
  const found = new Map<string, Technology>();
  const record = (rule: Rule, match: RegExpMatchArray | null, evidence: string) => {
    if (!match) return;
    const version = match.slice(1).find(Boolean);
    const key = version ? `${rule.name}@${version}` : rule.name;
    // An unversioned match adds nothing once a version is known, and vice versa.
    if (!version && Array.from(found.values()).some(item => item.name === rule.name)) return;
    if (version && found.get(rule.name)) found.delete(rule.name);
    if (!found.has(key)) found.set(key, { name: rule.name, category: rule.category, version, evidence });
  };
  for (const rule of RULES) {
    if (rule.header) record(rule, (signals.headers[rule.header[0]] || "").match(rule.header[1]), `${rule.header[0]} response header`);
    if (rule.cookie) record(rule, signals.cookies.find(name => rule.cookie!.test(name)) ? ([""] as RegExpMatchArray) : null, "session cookie name");
    if (rule.html) record(rule, signals.html.match(rule.html), "HTML markup");
    if (rule.script) for (const src of signals.scripts) record(rule, src.match(rule.script), "script URL");
    if (rule.body && signals.scriptBodies) record(rule, signals.scriptBodies.match(rule.body), "script banner");
  }
  return Array.from(found.values());
}

export type PolicyIssue = { id: string; label: string; severity: "low" | "medium" | "high"; detail: string; fix: string };

export function auditHeaders(headers: Record<string, string>, setCookies: string[], https: boolean) {
  const issues: PolicyIssue[] = [];
  const add = (id: string, label: string, severity: PolicyIssue["severity"], detail: string, fix: string) => issues.push({ id, label, severity, detail, fix });
  const hsts = headers["strict-transport-security"];
  const maxAge = Number(hsts?.match(/max-age=["']?(\d+)/i)?.[1] || 0);
  if (https && !hsts) add("hsts-missing", "HSTS is not set", "medium", "Browsers may make a first request over plain HTTP.", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.");
  else if (https && maxAge < 15_552_000) add("hsts-short", "HSTS lifetime is short", "low", `max-age is ${maxAge} seconds.`, "Raise max-age to at least 31536000.");

  const csp = headers["content-security-policy"];
  const directives = new Map((csp || "").split(";").map(part => part.trim().split(/\s+/)).filter(part => part[0]).map(([name, ...values]) => [name.toLowerCase(), values] as const));
  const scriptSrc = directives.get("script-src") || directives.get("default-src");
  if (!csp) add("csp-missing", "No Content Security Policy", "medium", headers["content-security-policy-report-only"] ? "Only a report-only policy is present; it does not block anything." : "Injected scripts would run without a second line of defence.", "Deploy a nonce-based or hash-based script-src.");
  else {
    const strict = scriptSrc?.some(value => /^'(?:nonce-|sha\d+-|strict-dynamic)/.test(value));
    if (!scriptSrc) add("csp-no-script-src", "CSP does not restrict scripts", "medium", "Neither script-src nor default-src is defined.", "Add a script-src directive.");
    if (scriptSrc?.includes("'unsafe-inline'") && !strict) add("csp-unsafe-inline", "CSP allows inline scripts", "medium", "'unsafe-inline' defeats most injection protection.", "Replace 'unsafe-inline' with nonces or hashes.");
    if (scriptSrc?.includes("'unsafe-eval'")) add("csp-unsafe-eval", "CSP allows eval", "low", "'unsafe-eval' permits string-to-code execution.", "Remove 'unsafe-eval'.");
    if (scriptSrc?.some(value => ["*", "https:", "http:", "data:"].includes(value)) && !strict) add("csp-wildcard", "CSP allows scripts from any origin", "medium", "A scheme or wildcard source permits arbitrary script hosts.", "List only the origins that are needed.");
    if (!directives.has("object-src") && !directives.has("default-src")) add("csp-object-src", "CSP omits object-src", "low", "Plugin content is unrestricted.", "Add object-src 'none'.");
    if (!directives.has("base-uri")) add("csp-base-uri", "CSP omits base-uri", "low", "An injected base element could redirect relative script URLs.", "Add base-uri 'none'.");
  }
  if (!headers["x-frame-options"] && !directives.has("frame-ancestors")) add("clickjacking", "Framing is not restricted", "low", "Neither X-Frame-Options nor frame-ancestors is set.", "Add frame-ancestors 'self' to the CSP.");
  if (!/nosniff/i.test(headers["x-content-type-options"] || "")) add("nosniff", "MIME sniffing is not disabled", "low", "X-Content-Type-Options is missing.", "Send X-Content-Type-Options: nosniff.");
  if (!headers["referrer-policy"]) add("referrer-policy", "No Referrer-Policy", "low", "Browser defaults decide what URL data is shared.", "Send Referrer-Policy: strict-origin-when-cross-origin.");
  if (headers["access-control-allow-origin"] === "*" && /true/i.test(headers["access-control-allow-credentials"] || "")) add("cors-credentials", "Contradictory CORS policy", "medium", "A wildcard origin is combined with credentials. Browsers reject this, which suggests a misconfiguration.", "Allow specific origins only.");
  const disclosed = ["server", "x-powered-by", "x-aspnet-version", "x-generator"].filter(name => /\d+\.\d+/.test(headers[name] || ""));
  if (disclosed.length) add("version-disclosure", "Software versions are disclosed", "low", disclosed.map(name => `${name}: ${headers[name]}`).join("; "), "Remove version strings from response headers.");

  const cookies = setCookies.map(raw => {
    const [pair, ...attributes] = raw.split(";").map(part => part.trim());
    const flags = attributes.map(attribute => attribute.toLowerCase());
    return { name: pair.split("=")[0], secure: flags.includes("secure"), httpOnly: flags.includes("httponly"), sameSite: flags.find(flag => flag.startsWith("samesite="))?.slice(9) || null };
  });
  const sessionCookies = cookies.filter(cookie => /sess|auth|token|jwt|^sid$|login/i.test(cookie.name) && !/csrf|xsrf/i.test(cookie.name));
  const weak = sessionCookies.filter(cookie => !cookie.httpOnly || (https && !cookie.secure));
  if (weak.length) add("cookie-flags", "Session-like cookies lack protection flags", "medium", weak.map(cookie => `${cookie.name} (${[!cookie.secure && "no Secure", !cookie.httpOnly && "no HttpOnly"].filter(Boolean).join(", ")})`).join("; "), "Set Secure, HttpOnly, and SameSite on session cookies.");

  const penalty = issues.reduce((sum, issue) => sum + { low: 6, medium: 16, high: 30 }[issue.severity], 0);
  const score = Math.max(0, 100 - penalty);
  return { issues, cookies, score, grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F" };
}
