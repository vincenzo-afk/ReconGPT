import { useCallback, useEffect, useState } from "react";
import { findingKey } from "@shared/recon/diff";
import type { Finding } from "./model";

export type Verdict = "reviewed" | "dismissed";
type Verdicts = Record<string, Verdict>;
const read = (key: string): Verdicts => { try { return JSON.parse(window.localStorage.getItem(key) || "{}") as Verdicts; } catch { return {}; } };

/** Verdicts are kept in this browser per target, so a dismissed finding stays dismissed on the next run. */
export function useTriage(target: string | undefined) {
  const storageKey = `recongpt:triage:${target || ""}`;
  const [verdicts, setVerdicts] = useState<Verdicts>({});
  useEffect(() => setVerdicts(target ? read(storageKey) : {}), [storageKey, target]);
  const verdictOf = useCallback((finding: Finding) => verdicts[findingKey(finding)], [verdicts]);
  const setVerdict = useCallback((finding: Finding, verdict: Verdict | null) => setVerdicts(previous => {
    const next = { ...previous };
    if (verdict) next[findingKey(finding)] = verdict; else delete next[findingKey(finding)];
    try { window.localStorage.setItem(storageKey, JSON.stringify(next)); } catch { /* Private mode: keep it for this visit only. */ }
    return next;
  }), [storageKey]);
  return { verdictOf, setVerdict };
}
