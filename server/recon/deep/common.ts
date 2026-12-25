import type { ReconFinding, ReconOptions, ReconTarget } from "../types";

export const hostOf = (target: ReconTarget) => target.hostname || target.domain || target.normalized;
export const budget = (options: ReconOptions, focused: number, balanced: number, deep: number) => options.dorkIntensity === "focused" ? focused : options.dorkIntensity === "deep" ? deep : balanced;
export const plural = (count: number, noun: string, many = `${noun}s`) => `${count} ${count === 1 ? noun : many}`;

type Draft = Omit<ReconFinding, "id" | "collectedAt" | "severity" | "confidence"> & Partial<Pick<ReconFinding, "severity" | "confidence">>;
export function makeFinding(draft: Draft): ReconFinding {
  return { severity: "low", confidence: 85, evidenceQuality: "direct", leadStatus: "verified", sourceCount: draft.sourceUrl ? 1 : 0, ...draft, id: crypto.randomUUID().slice(0, 16), collectedAt: new Date().toISOString() };
}

const SEVERITIES = ["low", "medium", "high", "critical"] as const;
export const severityRank = (value: ReconFinding["severity"]) => SEVERITIES.indexOf(value);
export const maxSeverity = (values: Array<ReconFinding["severity"]>): ReconFinding["severity"] => SEVERITIES[Math.max(0, ...values.map(severityRank))];

/** Lets modules in one run share a collection. Keyed by the run's target object. */
export function perRun<T>(load: (target: ReconTarget, options: ReconOptions) => Promise<T>) {
  const cache = new WeakMap<ReconTarget, Promise<T>>();
  return (target: ReconTarget, options: ReconOptions) => {
    const existing = cache.get(target);
    if (existing) return existing;
    const pending = load(target, options);
    cache.set(target, pending);
    return pending;
  };
}
