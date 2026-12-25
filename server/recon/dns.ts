import * as system from "node:dns/promises";
import type { CaaRecord, MxRecord } from "node:dns";

/**
 * Same functions as node:dns/promises, with a DNS-over-HTTPS fallback. Hosts
 * without a usable local resolver otherwise fail every lookup, which collectors
 * would report as missing records. ENOTFOUND and ENODATA always mean a resolver
 * answered; any other code means the state is unknown.
 */
const TYPES = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 } as const;
type RecordType = keyof typeof TYPES;
let systemUnavailable = false;

export const isDefinitiveAbsence = (error: unknown) => ["ENOTFOUND", "ENODATA"].includes((error as NodeJS.ErrnoException)?.code || "");
const dnsError = (code: string, name: string) => Object.assign(new Error(`DNS lookup ${code} ${name}`), { code });

// The retry uses a different operator, so one slow provider is not fatal.
const PROVIDERS = ["https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"];

// Forty modules can start hundreds of lookups at once. Queueing keeps requests
// from timing out against each other, and the cache drops repeated questions.
const MAX_IN_FLIGHT = 12;
const CACHE_MS = 60_000;
let inFlight = 0;
const waiting: Array<() => void> = [];
const cache = new Map<string, { at: number; value: Promise<string[]> }>();
async function queued<T>(work: () => Promise<T>): Promise<T> {
  if (inFlight >= MAX_IN_FLIGHT) await new Promise<void>(ready => waiting.push(ready)); else inFlight += 1;
  try { return await work(); } finally { const next = waiting.shift(); if (next) next(); else inFlight -= 1; }
}
function overHttps(name: string, type: RecordType): Promise<string[]> {
  const key = `${type}:${name.toLowerCase()}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.value;
  if (cache.size > 5_000) cache.clear();
  const value = queued(() => askHttps(name, type));
  cache.set(key, { at: Date.now(), value });
  value.catch(error => { if (!isDefinitiveAbsence(error)) cache.delete(key); });
  return value;
}

async function askHttps(name: string, type: RecordType): Promise<string[]> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      const response = await fetch(`${PROVIDERS[attempt]}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(attempt ? 6_000 : 4_000) });
      if (!response.ok) throw dnsError("ESERVFAIL", name);
      const reply = await response.json() as { Status: number; Answer?: Array<{ type: number; data: string }> };
      if (reply.Status === 3) throw dnsError("ENOTFOUND", name);
      if (reply.Status !== 0) throw dnsError("ESERVFAIL", name);
      const values = (reply.Answer || []).filter(answer => answer.type === TYPES[type]).map(answer => answer.data).filter(value => !value.startsWith("\\#"));
      if (!values.length) throw dnsError("ENODATA", name);
      return values;
    } catch (error) {
      if (isDefinitiveAbsence(error)) throw error;
      if (attempt >= 1) throw (error as NodeJS.ErrnoException).code === "ESERVFAIL" ? error : dnsError("ETIMEOUT", name);
    }
  }
}

async function lookup<T>(name: string, type: RecordType, local: () => Promise<T>, parse: (values: string[]) => T): Promise<T> {
  if (!systemUnavailable) {
    try { return await local(); } catch (error) {
      if (isDefinitiveAbsence(error)) throw error;
      if ((error as NodeJS.ErrnoException).code === "ECONNREFUSED") systemUnavailable = true;
    }
  }
  return parse(await overHttps(name, type));
}

const host = (value: string) => value.replace(/\.$/, "");
// Long TXT values may arrive as several quoted chunks.
const text = (value: string) => value.startsWith('"') ? Array.from(value.matchAll(/"((?:[^"\\]|\\.)*)"/g), match => match[1].replace(/\\(.)/g, "$1")) : [value];
const reverseName = (ip: string) => {
  if (!ip.includes(":")) return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  const [head, tail = ""] = ip.split("::"); const left = head.split(":").filter(Boolean); const right = tail.split(":").filter(Boolean);
  const groups = ip.includes("::") ? [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right] : left;
  return `${groups.map(group => group.padStart(4, "0")).join("").split("").reverse().join(".")}.ip6.arpa`;
};

export const resolve4 = (name: string) => lookup<string[]>(name, "A", () => system.resolve4(name), values => values);
export const resolve6 = (name: string) => lookup<string[]>(name, "AAAA", () => system.resolve6(name), values => values);
export const resolveNs = (name: string) => lookup<string[]>(name, "NS", () => system.resolveNs(name), values => values.map(host));
export const resolveCname = (name: string) => lookup<string[]>(name, "CNAME", () => system.resolveCname(name), values => values.map(host));
export const resolvePtr = (ip: string) => lookup<string[]>(reverseName(ip), "PTR", () => system.reverse(ip), values => values.map(host));
export const resolveTxt = (name: string) => lookup<string[][]>(name, "TXT", () => system.resolveTxt(name), values => values.map(text));
export const resolveMx = (name: string) => lookup<MxRecord[]>(name, "MX", () => system.resolveMx(name), values => values.map(value => { const [priority, exchange] = value.split(/\s+/); return { priority: Number(priority), exchange: host(exchange || "") }; }));
export const resolveCaa = (name: string) => lookup<CaaRecord[]>(name, "CAA", () => system.resolveCaa(name), values => values.map(value => { const [critical, tag, ...rest] = value.split(/\s+/); return { critical: Number(critical), [tag]: rest.join(" ").replace(/^"|"$/g, "") } as CaaRecord; }));

export const resetResolverForTests = () => { systemUnavailable = false; cache.clear(); };
export const reverseNameForTests = reverseName;
