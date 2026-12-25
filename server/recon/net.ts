import { isDefinitiveAbsence, resolve4, resolve6 } from "./dns";
import { BlockList, isIP } from "node:net";
import { getDomain } from "tldts";

/**
 * Shared network boundary for every collector that contacts a target-supplied
 * destination. Each redirect hop is re-validated so a public host cannot bounce
 * the server into a private network or a cloud metadata service.
 */
// Separate lists: Node matches plain IPv4 against IPv4-mapped IPv6 subnets.
const reservedV4 = new BlockList();
const reservedV6 = new BlockList();
const V4_RANGES: Array<[string, number]> = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
// ::/96 and the translation prefixes can embed an arbitrary IPv4 destination.
const V6_RANGES: Array<[string, number]> = [
  ["::", 96], ["::ffff:0:0", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 32], ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
];
V4_RANGES.forEach(([net, prefix]) => reservedV4.addSubnet(net, prefix, "ipv4"));
V6_RANGES.forEach(([net, prefix]) => reservedV6.addSubnet(net, prefix, "ipv6"));

export const stripBrackets = (value: string) => value.replace(/^\[|\]$/g, "");

/** Returns true for anything that is not a globally routable address. */
export function isPrivateAddress(value: string) {
  const address = stripBrackets(value).split("%")[0];
  const family = isIP(address);
  if (family === 0) return true;
  return family === 4 ? reservedV4.check(address, "ipv4") : reservedV6.check(address, "ipv6");
}

export function isBlockedHost(hostname: string) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  return host === "localhost" || [".localhost", ".local", ".internal", ".test", ".invalid", ".home.arpa", ".onion"].some(suffix => host.endsWith(suffix));
}

export const rootDomainOf = (hostname: string) => getDomain(hostname, { allowPrivateDomains: false }) || hostname.toLowerCase();

/** An empty list means the name has no address. A failed lookup throws instead. */
export async function resolveAddresses(hostname: string): Promise<string[]> {
  const host = stripBrackets(hostname);
  if (isIP(host)) return [host];
  let failure: unknown;
  const absent = (error: unknown) => { if (!isDefinitiveAbsence(error)) failure = error; return [] as string[]; };
  const [v4, v6] = await Promise.all([resolve4(host).catch(absent), resolve6(host).catch(absent)]);
  if (!v4.length && !v6.length && failure) throw new Error(`DNS did not answer for ${host}`);
  return Array.from(new Set([...v4, ...v6]));
}

export async function isPublicHost(hostname: string) {
  if (isBlockedHost(hostname)) return false;
  const addresses = await resolveAddresses(hostname);
  return addresses.length > 0 && addresses.every(address => !isPrivateAddress(address));
}

export async function readBytes(response: Response, maxBytes: number) {
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < maxBytes) {
    const next = await reader.read();
    if (next.done) break;
    const chunk = next.value.subarray(0, maxBytes - total);
    chunks.push(chunk);
    total += chunk.byteLength;
  }
  reader.cancel().catch(() => undefined);
  return Buffer.concat(chunks);
}

export const readBounded = async (response: Response, maxBytes: number) => new TextDecoder().decode(await readBytes(response, maxBytes));

export const PUBLIC_AGENT = "ReconGPT/3.0 (authorized-public-research)";

export type SafeResponse = { response: Response; url: URL; hops: string[] };

/** Fetches a target-controlled URL, validating every hop against private networks. */
export async function safeFetch(input: string | URL, init: RequestInit & { timeoutMs?: number; maxRedirects?: number } = {}): Promise<SafeResponse> {
  const { timeoutMs = 8_000, maxRedirects = 4, headers, ...rest } = init;
  const signal = AbortSignal.timeout(timeoutMs);
  let url = new URL(input);
  const hops: string[] = [];
  for (let hop = 0; ; hop += 1) {
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("only HTTP(S) destinations are permitted");
    const addresses = isBlockedHost(url.hostname) ? [] : await resolveAddresses(url.hostname);
    if (isBlockedHost(url.hostname) || addresses.some(isPrivateAddress)) throw new Error(`${url.hostname} is not a permitted public destination`);
    if (!addresses.length) throw new Error(`${url.hostname} could not be resolved`);
    const response = await fetch(url, { ...rest, redirect: "manual", headers: { "User-Agent": PUBLIC_AGENT, ...(headers as Record<string, string> | undefined) }, signal }).catch(error => {
      const cause = error?.cause as NodeJS.ErrnoException | undefined;
      throw new Error(`${url.hostname} did not answer (${cause?.code || cause?.message || error.message})`);
    });
    const location = response.status >= 300 && response.status < 400 ? response.headers.get("location") : null;
    if (!location || maxRedirects === 0) return { response, url, hops };
    if (hop >= maxRedirects) throw new Error("too many redirects");
    response.body?.cancel().catch(() => undefined);
    hops.push(url.toString());
    url = new URL(location, url);
  }
}

/** JSON from a fixed intelligence API. One retry covers transient throttling. */
export async function apiJson<T>(url: string, init: RequestInit & { timeoutMs?: number } = {}): Promise<T> {
  const { timeoutMs = 15_000, headers, ...rest } = init;
  for (let attempt = 0; ; attempt += 1) {
    const response = await fetch(url, { ...rest, headers: { "User-Agent": PUBLIC_AGENT, Accept: "application/json", ...(headers as Record<string, string> | undefined) }, signal: AbortSignal.timeout(timeoutMs) });
    if (response.ok) return response.json() as Promise<T>;
    response.body?.cancel().catch(() => undefined);
    if (attempt === 0 && (response.status === 429 || response.status >= 500)) { await new Promise(done => setTimeout(done, 1_200)); continue; }
    throw new Error(`${new URL(url).hostname} returned ${response.status}`);
  }
}

/** Order-preserving map with a concurrency ceiling. */
export async function mapLimit<T, R>(items: T[], limit: number, worker: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const index = next++; results[index] = await worker(items[index], index); }
  }));
  return results;
}
