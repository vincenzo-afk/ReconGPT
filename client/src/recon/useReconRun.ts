import { useCallback, useEffect, useRef, useState } from "react";
import { COOKIE_NAME } from "@/const";
import type { Finding, ModuleCoverage, ReconResult } from "./model";

export type StreamItem = { type: string; runId?: string; moduleId?: string; message: string; data?: unknown; timestamp: string };
type PlannedModule = { id: string; label: string; category: string };
export type LiveRun = { runId: string | null; target: string; startedAt: number; status: "running" | "completed" | "failed"; error?: string; modules: PlannedModule[]; states: Record<string, "started" | "completed" | "failed">; events: StreamItem[]; result: ReconResult };

/** Folds one stream event into the run, so evidence is usable before the run ends. */
export function applyEvent(run: LiveRun, item: StreamItem): LiveRun {
  const next: LiveRun = { ...run, runId: item.runId || run.runId, events: item.type === "finding" ? run.events : [...run.events, item] };
  if (item.type === "queued") {
    const data = item.data as { target?: ReconResult["target"]; activeModules?: PlannedModule[] } | undefined;
    return { ...next, modules: data?.activeModules || [], result: { ...run.result, target: data?.target || run.result.target } };
  }
  if (item.type === "finding" && item.data) return { ...next, result: { ...run.result, findings: [...(run.result.findings || []), item.data as Finding] } };
  if (item.type === "run-completed") return { ...next, status: "completed", result: item.data as ReconResult };
  if (item.type === "failed" && !item.moduleId) return { ...next, status: "failed", error: item.message };
  if (item.moduleId && (item.type === "started" || item.type === "completed" || item.type === "failed")) {
    next.states = { ...run.states, [item.moduleId]: item.type };
    if (item.type !== "started") {
      const module = run.modules.find(entry => entry.id === item.moduleId);
      const findingCount = (run.result.findings || []).filter(entry => entry.moduleId === item.moduleId).length;
      const coverage: ModuleCoverage = { moduleId: item.moduleId, label: module?.label || item.moduleId, category: module?.category || "", status: item.type === "failed" ? "failed" : findingCount ? "completed" : "no-findings", findingCount, notices: run.events.filter(event => event.type === "notice" && event.moduleId === item.moduleId).map(event => event.message), error: item.type === "failed" ? item.message : undefined };
      next.result = { ...run.result, coverage: [...(run.result.coverage || []), coverage] };
    }
  }
  return next;
}

function sessionToken() {
  try { return window.sessionStorage.getItem("manus-cookie")?.split(";").map(part => part.trim()).find(part => part.startsWith(`${COOKIE_NAME}=`))?.slice(COOKIE_NAME.length + 1); } catch { return undefined; }
}

export function useReconRun({ onRunId, onSettled }: { onRunId: (runId: string) => void; onSettled: (run: LiveRun) => void }) {
  const [live, setLive] = useState<LiveRun | null>(null);
  const controller = useRef<AbortController | null>(null);
  const handlers = useRef({ onRunId, onSettled });
  handlers.current = { onRunId, onSettled };
  useEffect(() => () => controller.current?.abort(), []);

  const start = useCallback(async (target: string, params: Record<string, string>) => {
    controller.current?.abort();
    const abort = new AbortController(); controller.current = abort;
    let run: LiveRun = { runId: null, target, startedAt: Date.now(), status: "running", modules: [], states: {}, events: [], result: { target: { normalized: target } } };
    const publish = (next: LiveRun) => { run = next; if (!abort.signal.aborted) setLive(next); };
    publish(run);
    try {
      const token = sessionToken();
      const response = await fetch(`/api/recon/stream?${new URLSearchParams({ target, ...params })}`, { credentials: "include", signal: abort.signal, headers: token ? { Authorization: `Bearer ${token}` } : undefined });
      if (!response.ok || !response.body) throw new Error(`The run could not start (HTTP ${response.status}).`);
      const reader = response.body.getReader(); const decoder = new TextDecoder(); let buffer = "";
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });
        const frames = buffer.split("\n\n"); buffer = frames.pop() || "";
        let next = run;
        for (const frame of frames) {
          const raw = frame.split("\n").find(line => line.startsWith("data: "))?.slice(6);
          if (raw) next = applyEvent(next, JSON.parse(raw) as StreamItem);
        }
        const announced = !run.runId && next.runId;
        if (next !== run) publish(next);
        if (announced && !abort.signal.aborted) handlers.current.onRunId(announced);
      }
      if (run.status === "running") publish({ ...run, status: "failed", error: "The connection closed before the run finished. Check History: the server may still complete it." });
    } catch (error) {
      if (abort.signal.aborted) return;
      publish({ ...run, status: "failed", error: error instanceof Error ? error.message : "The connection was lost." });
    }
    if (!abort.signal.aborted) handlers.current.onSettled(run);
  }, []);
  return { live, start };
}
