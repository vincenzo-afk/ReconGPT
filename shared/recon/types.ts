/** The stored shape of a run, shared by the browser, the API and the CLI. */
export type Severity = "low" | "medium" | "high" | "critical";
export type SharedFinding = { id: string; moduleId: string; category: string; title: string; summary: string; severity: Severity; confidence: number; sourceUrl?: string; evidenceQuality?: string; leadStatus?: string; collectedAt?: string; data: Record<string, unknown> };
export type SharedPattern = { id: string; title: string; severity: Severity; status: string; confidence: number; rationale: string; nextStep: string; evidence?: string[]; assets: string[] };
export type SharedEntity = { id: string; entityType: string; value: string; label: string; confidence: number };
export type SharedRelationship = { id: string; sourceEntityId: string; targetEntityId: string; relationType: string };
export type SharedCoverage = { moduleId: string; label?: string; status: "completed" | "no-findings" | "failed" };
export type SharedResult = { target?: { normalized?: string; type?: string }; findings?: SharedFinding[]; entities?: SharedEntity[]; relationships?: SharedRelationship[]; intelligence?: { patterns: SharedPattern[] }; coverage?: SharedCoverage[]; risk?: { score: number; level: string }; completedAt?: string };

export const SEVERITY_ORDER: Severity[] = ["low", "medium", "high", "critical"];
export const rankOf = (severity: string) => SEVERITY_ORDER.indexOf(severity as Severity);
export const asList = (value: unknown): any[] => Array.isArray(value) ? value : [];
