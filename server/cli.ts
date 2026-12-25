import "dotenv/config";
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { nanoid } from "nanoid";
import { diffRuns, type RunDiff } from "@shared/recon/diff";
import { assetsCsv, findingsCsv, graphGexf, hostList, stixBundle } from "@shared/recon/exports";
import { modulesForPreset, presetById, PRESETS } from "@shared/recon/presets";
import { rankOf, SEVERITY_ORDER, type SharedResult } from "@shared/recon/types";
import { markdownReport } from "../client/src/lib/reportExport";
import { collect, graphFor } from "./recon/collect";
import { MODULES, modulesFor } from "./recon/modules";
import { parseTarget } from "./recon/target";
import type { ReconOptions } from "./recon/types";

const HELP = `Usage: pnpm recon <target> [options]

  --preset <name>       ${PRESETS.map(item => item.id).join(", ")} (default: full)
  --modules <a,b>       run only these modules
  --depth <level>       focused, balanced, deep (default: balanced)
  --format <name>       summary, json, md, csv, assets, hosts, gexf, stix (default: summary)
  --out <file>          write the output to a file instead of stdout
  --baseline <file>     compare with an earlier --format json file
  --fail-on <severity>  exit 2 if a priority pattern is at least this severe
  --fail-on-change      exit 2 if anything differs from the baseline
  --authorized          confirm you are authorized to test this target
  --list-modules        list the modules and exit
  --quiet               hide progress

Exit codes: 0 finished, 1 error, 2 a --fail-on condition matched.`;

const FORMATS: Record<string, (result: SharedResult) => string> = {
  json: result => JSON.stringify(result, null, 2) + "\n",
  md: result => markdownReport(result as Parameters<typeof markdownReport>[0]),
  csv: findingsCsv, assets: assetsCsv, hosts: hostList, gexf: graphGexf, stix: result => stixBundle(result) + "\n",
};

export function describeDiff(diff: RunDiff) {
  const lines: string[] = [];
  const push = (sign: string, label: string, items: string[]) => items.forEach(item => lines.push(`${sign} ${label} ${item}`));
  push("+", "host", diff.hosts.added); push("-", "host", diff.hosts.removed);
  push("+", "service", diff.services.added); push("-", "service", diff.services.removed);
  push("+", "vulnerability", diff.vulnerabilities.added); push("-", "vulnerability", diff.vulnerabilities.removed);
  push("+", "pattern", diff.patterns.added.map(item => `[${item.severity}] ${item.title}`)); push("-", "pattern", diff.patterns.resolved.map(item => item.title));
  push("+", "finding", diff.findings.added.map(item => `[${item.severity}] ${item.title}`)); push("-", "finding", diff.findings.removed.map(item => item.title));
  push("~", "severity", diff.findings.changed.map(item => `${item.title}: ${item.from} to ${item.to}`));
  if (diff.unverifiable.length) lines.push(`? not compared, because the source failed, ran only once or covered different addresses: ${diff.unverifiable.join(", ")}`);
  return lines;
}

function summary(result: SharedResult) {
  const patterns = result.intelligence?.patterns || [];
  const findings = [...(result.findings || [])].sort((a, b) => rankOf(b.severity) - rankOf(a.severity));
  const failed = (result.coverage || []).filter(item => item.status === "failed").map(item => item.moduleId);
  return [`${result.target?.normalized}  score ${result.risk?.score}/100 (${result.risk?.level})`, "",
    "Priority patterns", ...(patterns.length ? patterns.flatMap(item => [`  [${item.severity}] ${item.title} (${item.status === "confirmed" ? "confirmed" : "needs validation"})`, `      ${item.rationale}`, `      Next: ${item.nextStep}`]) : ["  none matched"]), "",
    "Findings", ...findings.map(item => `  [${item.severity}] ${item.title}\n      ${item.summary}`),
    ...(failed.length ? ["", `Unavailable sources: ${failed.join(", ")}`] : [])].join("\n") + "\n";
}

async function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { preset: { type: "string", default: "full" }, modules: { type: "string" }, depth: { type: "string", default: "balanced" }, format: { type: "string", default: "summary" }, out: { type: "string" }, baseline: { type: "string" }, "fail-on": { type: "string" }, "fail-on-change": { type: "boolean" }, authorized: { type: "boolean" }, "list-modules": { type: "boolean" }, quiet: { type: "boolean" }, help: { type: "boolean", short: "h" } } });
  if (values["list-modules"]) { MODULES.forEach(module => console.log(`${module.id.padEnd(30)} ${module.label} (${module.appliesTo.join(", ")})`)); return 0; }
  if (values.help) { console.log(HELP); return 0; }
  if (positionals.length !== 1) throw new Error(`Give exactly one target.\n\n${HELP}`);
  const failOn = values["fail-on"];
  if (!presetById(values.preset)) throw new Error(`Unknown preset "${values.preset}".`);
  if (values.format !== "summary" && !FORMATS[values.format]) throw new Error(`Unknown format "${values.format}".`);
  if (!["focused", "balanced", "deep"].includes(values.depth)) throw new Error(`Unknown depth "${values.depth}".`);
  if (failOn && !SEVERITY_ORDER.includes(failOn as never)) throw new Error(`Unknown severity "${failOn}".`);
  if (values["fail-on-change"] && !values.baseline) throw new Error("--fail-on-change needs --baseline.");
  const all = MODULES.map(module => module.id);
  const requested = values.modules?.split(",").map(id => id.trim()).filter(Boolean);
  const unknown = requested?.filter(id => !all.includes(id)) || [];
  if (unknown.length) throw new Error(`Unknown module: ${unknown.join(", ")}. See --list-modules.`);
  // Read the baseline first, so a wrong path fails before the run and --out may overwrite the same file.
  const baseline = values.baseline ? JSON.parse(readFileSync(values.baseline, "utf8")) as SharedResult : null;

  const target = parseTarget(positionals[0]);
  if (baseline && baseline.target?.normalized !== target.normalized) throw new Error(`The baseline is for ${baseline.target?.normalized || "an unknown target"}, not ${target.normalized}.`);
  const options: ReconOptions = { dorkIntensity: values.depth as ReconOptions["dorkIntensity"], enabledModules: requested || modulesForPreset(values.preset, all), consent: { targetAuthorization: Boolean(values.authorized) } };
  const modules = modulesFor(target, options);
  if (!modules.length) throw new Error(`No selected module applies to a ${target.type} target.`);
  let done = 0;
  const { findings, coverage, risk, intelligence } = await collect(target, options, modules, (type, message) => {
    if (type === "completed" || type === "failed") done += 1;
    if (!values.quiet && type !== "started" && type !== "finding") console.error(`[${done}/${modules.length}] ${message}`);
  });
  const graph = graphFor(nanoid(14), target, findings);
  const result = { target, findings, coverage, risk, intelligence, entities: graph.entities, relationships: graph.relationships, completedAt: new Date().toISOString() } as unknown as SharedResult;
  const output = values.format === "summary" ? summary(result) : FORMATS[values.format](result);
  if (values.out) writeFileSync(values.out, output); else await new Promise<void>(resolve => process.stdout.write(output, () => resolve()));

  let matched = false;
  if (baseline) {
    const diff = diffRuns(baseline, result);
    console.error(diff.total ? "\nChanges since the baseline:" : "\nNo changes since the baseline.");
    describeDiff(diff).forEach(line => console.error(`  ${line}`));
    matched = Boolean(values["fail-on-change"]) && diff.total > 0;
  }
  if (failOn && intelligence.patterns.some(item => rankOf(item.severity) >= rankOf(failOn))) matched = true;
  return matched ? 2 : 0;
}

// Timed-out modules can leave sockets open, so exit explicitly.
main().then(code => process.exit(code), error => { console.error(error instanceof Error ? error.message : error); process.exit(1); });
