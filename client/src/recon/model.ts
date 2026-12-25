import type { Intelligence } from "@/components/PriorityPatterns";
import type { GraphEdge, GraphNode } from "@/components/ReconGraph";
import type { Severity } from "@shared/recon/types";

export type Finding = {
  id: string; moduleId: string; category: string; title: string; summary: string; severity: Severity; confidence: number; sourceUrl?: string;
  evidenceQuality?: "direct" | "corroborated" | "context" | "lead"; leadStatus?: "verified" | "review" | "unverified"; collectedAt?: string; sourceCount?: number; limitations?: string[];
  dataSensitivity?: "public" | "contact" | "location" | "community"; consentBasis?: string; retentionClass?: "standard" | "redacted" | "ephemeral";
  entities?: Array<{ type: string; value: string; confidence?: number }>; data: Record<string, unknown>;
};
export type ModuleCoverage = { moduleId: string; label: string; category: string; status: "completed" | "no-findings" | "failed"; findingCount: number; notices: string[]; error?: string };
export type ReconResult = {
  intelligence?: Intelligence; target?: { normalized?: string; type?: string }; findings?: Finding[]; entities?: GraphNode[]; relationships?: GraphEdge[]; risk?: { score: number; level: string };
  summary?: string; coverage?: ModuleCoverage[]; persistence?: { status: "saved" | "degraded"; warning?: string }; completedAt?: string;
};

export const VIEWS = ["investigate", "findings", "assets", "graph", "analyst", "history", "settings"] as const;
export type View = (typeof VIEWS)[number];
export type Route = { view: View; runId: string | null };

/** The address bar holds the open view and run, so reload, back and bookmarks work. */
export function parseRoute(hash: string): Route {
  const [view, runId] = hash.replace(/^#\/?/, "").split("/");
  return { view: VIEWS.includes(view as View) ? (view as View) : "investigate", runId: /^[\w-]{5,32}$/.test(runId || "") ? runId : null };
}
export const routeHash = ({ view, runId }: Route) => `#/${view}${runId ? `/${runId}` : ""}`;

/** F1 is the first stored finding; the server numbers citations the same way. */
export const findingRef = (result: ReconResult | null, id: string) => `F${(result?.findings || []).findIndex(item => item.id === id) + 1}`;
export const findingByRef = (result: ReconResult | null, ref: string) => result?.findings?.[Number(ref.slice(1)) - 1];

export function suggestedQuestions(result: ReconResult | null): string[] {
  if (!result) return ["How should I map a company's attack surface?", "How do I validate a finding before escalating?"];
  const worst = result.intelligence?.patterns[0];
  return ["What should I fix first, and why?", "Which hosts carry the most risk?", "What changed since the previous run?", ...(worst ? [`How do I validate "${worst.title}"?`] : []), "What did this run fail to check?", "Summarize the risk for a non-technical owner."];
}

/** Infrastructure only: people are never offered as one-click pivots. */
const PIVOT_TYPES = new Set(["domain", "subdomain", "ip", "asn", "url"]);
export const canPivot = (entityType: string) => PIVOT_TYPES.has(entityType);

/** A serverless host can stop a run part-way, which leaves it marked as running. */
export const RUN_LIMIT_MS = 10 * 60_000;
export function runState(run: { status: string; startedAt: Date | string }, now = Date.now()) {
  if (run.status !== "running" && run.status !== "queued") return run.status;
  return now - new Date(run.startedAt).getTime() > RUN_LIMIT_MS ? "interrupted" : "running";
}
export const count = (value: number, noun: string, many = `${noun}s`) => `${value.toLocaleString()} ${value === 1 ? noun : many}`;
