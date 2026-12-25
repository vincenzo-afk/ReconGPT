import { nanoid } from "nanoid";
import { correlate } from "./deep/correlation";
import type { parseTarget } from "./target";
import type { ModuleCoverage, ModuleDefinition, ReconEntityInput, ReconFinding, ReconOptions, ReconTarget, StreamEvent } from "./types";

const severityWeight = { low: 1, medium: 4, high: 7, critical: 10 } as const;
const entropy = (value: string) => `${value}`.trim().toLowerCase();

export function calculateRisk(findings: ReconFinding[]) {
  // An unreviewed lead must not raise the score as far as verified evidence.
  const weightOf = (item: ReconFinding) => item.evidenceQuality === "lead" ? Math.min(severityWeight[item.severity], severityWeight.medium) : severityWeight[item.severity];
  const strongest = findings.reduce((max, item) => Math.max(max, weightOf(item)), 0);
  const evidenceCount = findings.filter(item => item.severity !== "low").length;
  // Volume adds at most 12, so the level never exceeds the worst single finding.
  const score = Math.min(100, strongest * 8 + Math.min(12, evidenceCount * 4));
  return { score, level: score >= 72 ? "critical" as const : score >= 48 ? "high" as const : score >= 20 ? "medium" as const : "low" as const };
}

function metadataSourceCount(finding: ReconFinding) {
  const listed = Array.isArray(finding.data.sources) ? finding.data.sources.length : 0;
  const linked = finding.sourceUrl ? 1 : 0;
  return Math.max(listed, linked, finding.sourceCount || 0);
}

export function normalizeEvidenceMetadata(finding: ReconFinding, collectedAt = new Date().toISOString()): ReconFinding {
  const leadModule = ["research-dorks", "exposure-research", "public-advisory-pivots", "defensive-brand-leads", "phone-research", "corporate-research", "asn-research"].includes(finding.moduleId);
  const evidenceQuality = finding.evidenceQuality || (leadModule ? "lead" : finding.sourceUrl ? "direct" : "context");
  const defaultLimitation = evidenceQuality === "lead"
    ? "This is an analyst-review lead, not verified attribution, exposure, ownership, or exploitability."
    : "This is a passive, point-in-time public-source observation and may be incomplete, stale, rate-limited, or scoped differently by the source.";
  return {
    ...finding,
    evidenceQuality,
    leadStatus: finding.leadStatus || (evidenceQuality === "lead" ? "review" : "verified"),
    collectedAt: finding.collectedAt || collectedAt,
    sourceCount: metadataSourceCount(finding),
    limitations: finding.limitations?.length ? finding.limitations : [defaultLimitation],
  };
}

export function graphFor(runId: string, target: ReturnType<typeof parseTarget>, findings: ReconFinding[]) {
  const byValue = new Map<string, { id: string; entity: ReconEntityInput }>();
  const relationships: Array<{ id: string; runId: string; sourceEntityId: string; targetEntityId: string; relationType: string; evidence?: string }> = [];
  const targetEntityType = target.type === "company" ? "organization" : target.type === "url" ? "url" : target.type;
  const rootEntity: ReconEntityInput = { type: targetEntityType, value: target.normalized, label: target.normalized, confidence: 100 };
  const rootKey = `${rootEntity.type}:${entropy(rootEntity.value)}`;
  const rootId = nanoid(14);
  byValue.set(rootKey, { id: rootId, entity: rootEntity });
  const idByValue = new Map([[entropy(rootEntity.value), rootId]]);
  const seen = new Set<string>();
  const link = (sourceEntityId: string, targetEntityId: string, relationType: string, evidence?: string) => {
    const key = `${sourceEntityId}|${targetEntityId}|${relationType}`;
    if (sourceEntityId === targetEntityId || seen.has(key)) return;
    seen.add(key);
    relationships.push({ id: nanoid(14), runId, sourceEntityId, targetEntityId, relationType, evidence });
  };
  for (const current of findings) {
    for (const entity of current.entities || []) {
      const key = `${entity.type}:${entropy(entity.value)}`;
      if (!byValue.has(key)) byValue.set(key, { id: nanoid(14), entity });
      const { id } = byValue.get(key)!;
      if (!idByValue.has(entropy(entity.value))) idByValue.set(entropy(entity.value), id);
      link(rootId, id, "observed-for", current.id);
    }
    for (const relation of current.relationships || []) {
      const source = idByValue.get(entropy(relation.sourceValue)), destination = idByValue.get(entropy(relation.targetValue));
      if (source && destination) link(source, destination, relation.relationType, relation.evidence);
    }
  }
  const entities = Array.from(byValue.values()).map(({ id, entity }) => ({ id, runId, entityType: entity.type, value: entity.value.slice(0, 1024), label: (entity.label || entity.value).slice(0, 1024), confidence: entity.confidence ?? 75, metadataJson: JSON.stringify(entity.metadata || {}) }));
  return { entities, relationships };
}

const MODULE_DEADLINE_MS = 90_000;
/** One stalled source must not hold the whole run open. */
async function withDeadline<T>(work: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try { return await Promise.race([work, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`no result within ${MODULE_DEADLINE_MS / 1000}s`)), MODULE_DEADLINE_MS); })]); }
  finally { clearTimeout(timer); }
}

export type Send = (type: StreamEvent["type"], message: string, moduleId?: string, data?: unknown) => Promise<void> | void;

/** Runs the modules and correlates the evidence. It needs no database, account or AI provider. */
export async function collect(target: ReconTarget, options: ReconOptions, activeModules: ModuleDefinition[], send: Send) {
  const findings: ReconFinding[] = [];
  const coverage: ModuleCoverage[] = [];
  let nextModule = 0;
  const runNextModule = async () => {
    while (nextModule < activeModules.length) {
      const module = activeModules[nextModule++];
      if (!module) return;
      await send("started", `${module.label} is collecting public intelligence.`, module.id);
      try {
        const result = await withDeadline(module.execute(target, options));
        for (const notice of result.notices || []) await send("notice", notice, module.id);
        for (const item of result.findings) {
          const normalizedFinding = normalizeEvidenceMetadata(item);
          findings.push(normalizedFinding);
          await send("finding", normalizedFinding.title, module.id, normalizedFinding);
        }
        coverage.push({ moduleId: module.id, label: module.label, category: module.category, status: result.findings.length ? "completed" : "no-findings", findingCount: result.findings.length, notices: result.notices || [] });
        await send("completed", `${module.label} completed with ${result.findings.length} finding(s).`, module.id);
      } catch (error) {
        const message = error instanceof Error ? error.message : "unknown error";
        coverage.push({ moduleId: module.id, label: module.label, category: module.category, status: "failed", findingCount: 0, notices: [], error: message });
        await send("failed", `${module.label} did not return a result: ${message}.`, module.id);
      }
    }
  };
  const workerCount = Math.min(6, Math.max(1, activeModules.length));
  await Promise.all(Array.from({ length: workerCount }, () => runNextModule()));
  const risk = calculateRisk(findings);
  const intelligence = correlate(findings);
  return { findings, coverage, risk, intelligence };
}
