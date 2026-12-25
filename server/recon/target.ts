import { isIP } from "node:net";
import { z } from "zod";
import { getPublicSuffix, parse } from "tldts";
import type { ReconTarget, TargetType } from "./types";

const domainPattern = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const phonePattern = /^\+?[1-9]\d{6,14}$/;
const asnPattern = /^AS\d{1,10}$/i;

export const reconRequestSchema = z.object({
  target: z.string().trim().min(2).max(512),
  context: z.string().trim().max(2000).optional().default(""),
  dorkIntensity: z.enum(["focused", "balanced", "deep"]).default("balanced"),
  enabledModules: z.array(z.string()).max(64).optional(),
  targetAuthorization: z.enum(["true", "false"]).optional().transform(value => value === "true"),
  emailOwnershipConfirmed: z.enum(["true", "false"]).optional().transform(value => value === "true"),
  mediaAuthorizationConfirmed: z.enum(["true", "false"]).optional().transform(value => value === "true"),
  communityAdminConfirmed: z.enum(["true", "false"]).optional().transform(value => value === "true"),
});

function normalizeHostname(value: string) {
  return value.toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "").replace(/^www\./, "").replace(/\.$/, "");
}

export function parseTarget(rawInput: string): ReconTarget {
  const raw = rawInput.trim();
  const normalizedCandidate = normalizeHostname(raw);
  // "[2606:4700::1111]:443", "1.1.1.1:80" and "example.com:8080" all carry a port.
  const withoutPort = normalizedCandidate.replace(/^\[([^\]]+)\](?::\d{1,5})?$/, "$1").replace(/^([^:]+):\d{1,5}$/, "$1");
  if (isIP(withoutPort)) return { raw, normalized: withoutPort, type: "ip", hostname: withoutPort };
  if (emailPattern.test(raw)) {
    const normalized = raw.toLowerCase();
    return { raw, normalized, type: "email", domain: normalized.split("@")[1] };
  }
  if (asnPattern.test(raw)) return { raw, normalized: raw.toUpperCase(), type: "asn" };
  if (phonePattern.test(raw.replace(/[\s().-]/g, ""))) return { raw, normalized: raw.replace(/[\s().-]/g, ""), type: "phone" };
  try {
    if (/^https?:\/\//i.test(raw)) {
      const url = new URL(raw);
      return { raw, normalized: url.toString(), type: "url", hostname: url.hostname, domain: normalizeHostname(url.hostname) };
    }
  } catch { /* fall through */ }
  if (domainPattern.test(withoutPort) && getPublicSuffix(withoutPort, { allowPrivateDomains: false }) !== null && parse(withoutPort).isIcann !== false) {
    return { raw, normalized: withoutPort, type: "domain", hostname: withoutPort, domain: withoutPort };
  }
  if (raw.includes(" ")) return { raw, normalized: raw, type: "company" };
  return { raw, normalized: raw.replace(/^@/, "").toLowerCase(), type: "username" };
}

export function moduleApplies(moduleTypes: TargetType[], target: ReconTarget) {
  return moduleTypes.includes(target.type);
}
