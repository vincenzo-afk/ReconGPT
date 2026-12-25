import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import History from "lucide-react/dist/esm/icons/history";
import Loader2 from "lucide-react/dist/esm/icons/loader-2";
import MessageSquare from "lucide-react/dist/esm/icons/message-square";
import Network from "lucide-react/dist/esm/icons/network";
import Play from "lucide-react/dist/esm/icons/play";
import Search from "lucide-react/dist/esm/icons/search";
import Server from "lucide-react/dist/esm/icons/server";
import Settings from "lucide-react/dist/esm/icons/settings";
import ShieldAlert from "lucide-react/dist/esm/icons/shield-alert";
import Terminal from "lucide-react/dist/esm/icons/terminal";
import { assetInventory } from "@shared/recon/assets";
import { modulesForPreset } from "@shared/recon/presets";
import type { SharedResult } from "@shared/recon/types";
import { useAuth } from "@/_core/hooks/useAuth";
import { ReconGraph, type GraphNode } from "@/components/ReconGraph";
import { SIGN_IN_PROBLEMS, type SignInProblem } from "@shared/const";
import { startLogin } from "@/const";
import { trpc } from "@/lib/trpc";
import { AnalystView } from "@/recon/AnalystView";
import { AssetsView } from "@/recon/AssetsView";
import { CommandMenu } from "@/recon/CommandMenu";
import { ExportMenu } from "@/recon/ExportMenu";
import { FindingsView } from "@/recon/FindingsView";
import { HistoryView } from "@/recon/HistoryView";
import { LaunchView, type LaunchForm } from "@/recon/LaunchView";
import { canPivot, findingByRef, parseRoute, routeHash, runState, type ReconResult, type Route, type View } from "@/recon/model";
import { SettingsView } from "@/recon/SettingsView";
import { useAnalyst } from "@/recon/useAnalyst";
import { useReconRun } from "@/recon/useReconRun";
import "@/recon/station.css";

const NAV: Array<[View, string, typeof Play]> = [["investigate", "Investigate", Play], ["findings", "Findings", ShieldAlert], ["assets", "Assets", Server], ["graph", "Graph", Network], ["analyst", "Analyst", MessageSquare], ["history", "History", History], ["settings", "Settings", Settings]];
const RUN_VIEWS: View[] = ["findings", "assets", "graph", "analyst"];
const QUALITY = { direct: 4, corroborated: 3, context: 2, lead: 1 } as const;
const emptyForm: LaunchForm = { target: "", context: "", preset: "full", depth: null, consent: { targetAuthorization: false, emailOwnershipConfirmed: false, mediaAuthorizationConfirmed: false, communityAdminConfirmed: false } };

function useRoute() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  useEffect(() => { const sync = () => setRoute(parseRoute(window.location.hash)); window.addEventListener("hashchange", sync); return () => window.removeEventListener("hashchange", sync); }, []);
  const go = useCallback((next: Route, replace = false) => { window.history[replace ? "replaceState" : "pushState"](null, "", routeHash(next)); setRoute(next); if (!replace) window.scrollTo(0, 0); }, []);
  return [route, go] as const;
}

export default function Home() {
  const { user, loading, isAuthenticated, logout } = useAuth();
  const utils = trpc.useUtils();
  const [route, go] = useRoute();
  const [form, setForm] = useState<LaunchForm>(emptyForm);
  const [menuOpen, setMenuOpen] = useState(false);
  const [cited, setCited] = useState<string | null>(null);
  const analyst = useAnalyst(user?.id);
  const targetInput = useRef<HTMLInputElement>(null);
  const routeRef = useRef(route); routeRef.current = route;

  const settings = trpc.settings.get.useQuery(undefined, { enabled: isAuthenticated });
  const modules = trpc.recon.modules.useQuery(undefined, { staleTime: 5 * 60_000 });
  const history = trpc.recon.list.useQuery(undefined, { enabled: isAuthenticated });
  const { live, start } = useReconRun({
    onRunId: runId => go({ ...routeRef.current, runId }, true),
    onSettled: run => { utils.recon.list.invalidate(); if (run.status === "completed") toast.success(`Finished ${run.target}.`); else toast.error(run.error || "The run stopped."); },
  });
  const isLive = Boolean(live && (route.runId === live.runId || !route.runId));
  const stored = trpc.recon.get.useQuery({ runId: route.runId || "invalid" }, { enabled: isAuthenticated && Boolean(route.runId) && !isLive, refetchInterval: query => query.state.data && runState(query.state.data) === "running" ? 5_000 : false });
  const result = isLive ? live!.result : (stored.data?.results as ReconResult | null | undefined) || null;
  const running = isLive && live!.status === "running";
  const complete = Boolean(result?.completedAt);
  // The saved default applies until a depth is picked, even if settings load late.
  const depth = form.depth || settings.data?.dorkIntensity || "balanced";
  const enabledModules = settings.data?.enabledModules || (modules.data || []).map(module => module.id);

  useEffect(() => {
    const url = new URL(window.location.href), problem = url.searchParams.get("signin");
    if (!problem) return;
    url.searchParams.delete("signin"); window.history.replaceState(null, "", url);
    // The toaster mounts with this page, so wait for it.
    window.setTimeout(() => toast.error(Object.hasOwn(SIGN_IN_PROBLEMS, problem) ? SIGN_IN_PROBLEMS[problem as SignInProblem] : SIGN_IN_PROBLEMS.failed, { duration: 12_000 }));
  }, []);
  useEffect(() => { document.title = result?.target?.normalized && RUN_VIEWS.includes(route.view) ? `${result.target.normalized} · ReconGPT` : "ReconGPT"; }, [result?.target?.normalized, route.view]);
  const prepare = useCallback((target: string, context = "") => { setForm(previous => ({ ...previous, target, context })); go({ view: "investigate", runId: routeRef.current.runId }); window.requestAnimationFrame(() => targetInput.current?.focus()); }, [go]);
  const pivot = (target: string) => prepare(target, result?.target?.normalized ? `Pivot from ${result.target.normalized}` : "");
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const typing = (event.target as HTMLElement).closest?.("input, textarea, select, [contenteditable]");
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setMenuOpen(open => !open); }
      else if (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) { event.preventDefault(); go({ view: "investigate", runId: routeRef.current.runId }); window.requestAnimationFrame(() => targetInput.current?.focus()); }
    };
    window.addEventListener("keydown", onKey); return () => window.removeEventListener("keydown", onKey);
  }, [go]);

  const launch = () => {
    const target = form.target.trim();
    if (!isAuthenticated) { startLogin(); return; }
    if (target.length < 2) { toast.error("Enter a target first."); targetInput.current?.focus(); return; }
    const selected = modulesForPreset(form.preset, enabledModules);
    // An empty list means "all" to the server, so it must never be sent for a narrower choice.
    if (!selected.length) { toast.error("Every module in this preset is turned off in Settings."); return; }
    go({ view: "investigate", runId: null }, true);
    void start(target, { context: form.context, dorkIntensity: depth, modules: selected.join(","), ...Object.fromEntries(Object.entries(form.consent).map(([key, value]) => [key, String(value)])) });
  };

  const graphNodes = useMemo<GraphNode[]>(() => {
    if (route.view !== "graph") return [];
    const byEntity = new Map<string, NonNullable<ReconResult["findings"]>>();
    for (const finding of result?.findings || []) for (const entity of finding.entities || []) { const key = `${entity.type}:${entity.value.toLowerCase()}`; const linked = byEntity.get(key) || []; if (!linked.includes(finding)) byEntity.set(key, [...linked, finding]); }
    return (result?.entities || []).map(node => {
      const linked = byEntity.get(`${node.entityType}:${node.value.toLowerCase()}`);
      if (!linked) return node;
      const best = [...linked].sort((a, b) => QUALITY[b.evidenceQuality || "context"] - QUALITY[a.evidenceQuality || "context"])[0];
      return { ...node, evidence: { evidenceQuality: best.evidenceQuality || "context", leadStatus: linked.every(item => item.leadStatus === "review") ? "review" as const : best.leadStatus || "verified", collectedAt: best.collectedAt, limitations: (best.limitations || []).slice(0, 2), findingTitles: Array.from(new Set(linked.map(item => item.title))) } };
    });
  }, [route.view, result?.entities, result?.findings]);
  const hosts = useMemo(() => menuOpen ? assetInventory(result as SharedResult | null).map(row => row.host) : [], [menuOpen, result]);

  const ask = (question: string) => { void analyst.ask(route.runId, question); };
  const cite = (ref: string) => { const finding = findingByRef(result, ref); if (!finding) return; setCited(finding.id); go({ view: "findings", runId: route.runId }); };

  if (loading) return <div className="boot"><Loader2 className="spin" /> Loading ReconGPT</div>;
  const title = NAV.find(([view]) => view === route.view)![1];
  const onRunView = RUN_VIEWS.includes(route.view);
  const storedState = stored.data ? runState(stored.data) : null;
  const missing = onRunView && route.runId && !isLive && !result;

  return <div className="shell">
    <a className="skip-link" href="#content" onClick={event => { event.preventDefault(); document.getElementById("content")?.focus(); }}>Skip to content</a>
    <aside className="sidebar">
      <div className="brand"><Terminal size={20} /><strong>ReconGPT</strong></div>
      <nav aria-label="Main">{NAV.map(([view, label, Icon]) => <a key={view} title={label} className={`nav-${view}`} href={routeHash({ view, runId: route.runId })} aria-current={route.view === view ? "page" : undefined}><Icon size={18} /><span>{label}</span>{view === "investigate" && live?.status === "running" ? <Loader2 size={14} className="spin" aria-label="Run in progress" /> : null}</a>)}</nav>
      <div className="account"><a className="icon-button account-settings" href={routeHash({ view: "settings", runId: route.runId })} aria-label="Settings"><Settings size={18} /></a>{isAuthenticated ? <><strong>{user?.name || "Analyst"}</strong><button type="button" className="link-button" onClick={() => logout()}>Sign out</button></> : <button type="button" className="button" onClick={() => startLogin()}>Sign in</button>}</div>
    </aside>
    <main id="content" tabIndex={-1}>
      <header className="topbar">
        <div><h1>{onRunView && result?.target?.normalized ? result.target.normalized : title}</h1>{onRunView && result ? <p className="muted">{title}{result.completedAt ? `, ${new Date(result.completedAt).toLocaleString()}` : running ? ", still collecting" : ""}</p> : null}</div>
        <div className="topbar-actions">
          {onRunView && result?.risk ? <span className={`score tag-${result.risk.level}`} title="Evidence score, driven by the worst finding"><strong>{result.risk.score}</strong>/100 {result.risk.level}</span> : null}
          {onRunView ? <ExportMenu result={result} disabled={!complete} /> : null}
          <button type="button" className="button" onClick={() => setMenuOpen(true)}><Search size={16} /> <span>Search</span> <kbd>Ctrl K</kbd></button>
        </div>
      </header>
      <div className="stack">
        {missing ? <section className="panel empty"><h2>{!isAuthenticated ? "Sign in to open this run" : stored.isLoading ? "Opening run" : storedState === "running" ? "This run is still collecting" : storedState === "interrupted" ? "This run was interrupted" : storedState === "completed" ? "This run was not saved in full" : "Run not found"}</h2><p>{storedState === "running" ? "Results open here when it finishes." : storedState === "interrupted" ? "The server stopped before it finished. Run it again from History." : storedState === "completed" ? "Its evidence could not be stored. Run it again from History." : stored.error ? stored.error.message : ""}</p></section> : null}
        {route.view === "investigate" ? <LaunchView form={form} depth={depth} onChange={patch => setForm(previous => ({ ...previous, ...patch }))} onLaunch={launch} enabledModules={enabledModules} live={live} signedIn={isAuthenticated} inputRef={targetInput} onOpenRun={runId => go({ view: "findings", runId })} onOpenFindings={() => go({ view: "findings", runId: live?.runId || null })} /> : null}
        {route.view === "findings" && !missing ? <FindingsView result={result} runId={route.runId} running={running} focusId={cited} onFocused={() => setCited(null)} onAsk={isAuthenticated && complete && !analyst.busy ? question => { ask(question); go({ view: "analyst", runId: route.runId }); } : undefined} /> : null}
        {route.view === "assets" && !missing ? <AssetsView result={result} onPivot={pivot} /> : null}
        {route.view === "graph" && !missing ? <ReconGraph key={route.runId} nodes={graphNodes} edges={result?.relationships || []} canPivot={canPivot} onPivot={pivot} /> : null}
        {route.view === "analyst" && !missing ? <AnalystView key={route.runId} result={result} running={running} signedIn={isAuthenticated} messages={analyst.messagesFor(route.runId)} pending={analyst.pendingFor(route.runId)} busy={analyst.busy} onAsk={ask} onClear={() => analyst.clear(route.runId)} onCite={cite} /> : null}
        {route.view === "history" ? <HistoryView signedIn={isAuthenticated} activeRunId={route.runId} onOpen={runId => go({ view: "findings", runId })} onRerun={run => prepare(run.target, run.context || "")} onRemoved={runId => { if (routeRef.current.runId === runId) go({ view: "history", runId: null }, true); }} /> : null}
        {route.view === "settings" ? <SettingsView signedIn={isAuthenticated} /> : null}
      </div>
    </main>
    <CommandMenu open={menuOpen} onOpenChange={setMenuOpen} runs={(history.data || []).filter(run => run.status === "completed")} hosts={hosts} onView={view => go({ view, runId: route.runId })} onRun={runId => go({ view: "findings", runId })} onTarget={pivot} />
  </div>;
}
