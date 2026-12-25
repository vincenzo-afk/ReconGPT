import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { trpc } from "@/lib/trpc";

type Scope = { provider: "discord" | "telegram"; scopeId: string; label: string };
type Controls = { connectorEnabled: boolean; paused: boolean; retentionDays: number; scopes: Scope[]; audit: Array<{ at: string; action: string; scopeCount: number }> };
const PROVIDERS: Record<string, string> = { shodan: "Shodan", virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", urlscan: "urlscan.io", ipinfo: "IPinfo", externalLlm: "OpenAI or Groq", customLlm: "Your own model endpoint", builtInAnalysis: "Built-in analyst", activeChecks: "Direct checks" };

function CommunityControls({ initial }: { initial: Controls }) {
  const utils = trpc.useUtils();
  const [controls, setControls] = useState(initial);
  const [draft, setDraft] = useState<Scope>({ provider: "discord", scopeId: "", label: "" });
  const done = (message: string) => (data: { controls: Controls }) => { setControls(data.controls); toast.success(message); utils.settings.get.invalidate(); };
  const failed = { onError: (error: { message: string }) => { toast.error(error.message); } };
  const save = trpc.settings.saveCommunity.useMutation({ onSuccess: done("Community controls saved. No connector was started."), ...failed });
  const purge = trpc.settings.purgeCommunity.useMutation({ onSuccess: done("Community scopes removed."), ...failed });
  const patch = (value: Partial<Controls>) => setControls(previous => ({ ...previous, ...value }));
  const add = () => {
    const scope = { ...draft, scopeId: draft.scopeId.trim(), label: draft.label.trim() };
    if (!scope.scopeId || !scope.label) { toast.error("Enter a scope ID and a label."); return; }
    if (controls.scopes.length >= 10) { toast.error("You can select up to 10 scopes."); return; }
    if (controls.scopes.some(item => item.provider === scope.provider && item.scopeId === scope.scopeId)) { toast.error("That scope is already selected."); return; }
    patch({ scopes: [...controls.scopes, scope] }); setDraft({ ...draft, scopeId: "", label: "" });
  };
  return <><div className="consents"><label className="check"><input type="checkbox" checked={controls.connectorEnabled} onChange={event => patch({ connectorEnabled: event.target.checked })} /> Mark scopes ready for an owner-installed connector</label><label className="check"><input type="checkbox" checked={controls.paused} onChange={event => patch({ paused: event.target.checked })} /> Pause all scopes</label><label className="check">Keep data for <input type="number" min="1" max="30" value={controls.retentionDays} onChange={event => patch({ retentionDays: Math.max(1, Math.min(30, Number(event.target.value) || 7)) })} /> days</label></div>
    <div className="toolbar"><select aria-label="Provider" value={draft.provider} onChange={event => setDraft({ ...draft, provider: event.target.value as Scope["provider"] })}><option value="discord">Discord</option><option value="telegram">Telegram</option></select><input aria-label="Scope ID" placeholder="Scope ID" value={draft.scopeId} onChange={event => setDraft({ ...draft, scopeId: event.target.value })} /><input aria-label="Scope label" placeholder="Label" value={draft.label} onChange={event => setDraft({ ...draft, label: event.target.value })} /><button type="button" className="button" onClick={add}>Add scope</button></div>
    {controls.scopes.length ? <ul className="chips">{controls.scopes.map(scope => <li key={`${scope.provider}-${scope.scopeId}`}>{scope.provider}: {scope.label} <button type="button" className="link-button" onClick={() => patch({ scopes: controls.scopes.filter(item => item !== scope) })}>Remove</button></li>)}</ul> : <p className="muted">No scopes selected.</p>}
    <div className="finding-actions"><button type="button" className="button" disabled={save.isPending} onClick={() => save.mutate(controls)}>Save community controls</button><button type="button" className="button button-danger" disabled={purge.isPending} onClick={() => purge.mutate()}>Remove all scopes</button></div>
    {controls.audit.length ? <p className="muted">Recent changes: {controls.audit.slice(-3).reverse().map(entry => `${entry.action} on ${new Date(entry.at).toLocaleString()}`).join("; ")}.</p> : null}</>;
}

export function SettingsView({ signedIn }: { signedIn: boolean }) {
  const utils = trpc.useUtils();
  const settings = trpc.settings.get.useQuery(undefined, { enabled: signedIn });
  const modules = trpc.recon.modules.useQuery(undefined, { staleTime: 5 * 60_000 });
  const [enabled, setEnabled] = useState<string[]>([]);
  const [depth, setDepth] = useState<"focused" | "balanced" | "deep">("balanced");
  const [model, setModel] = useState("built-in");
  const [query, setQuery] = useState("");
  const save = trpc.settings.save.useMutation({ onSuccess: () => { toast.success("Settings saved."); utils.settings.get.invalidate(); }, onError: error => toast.error(error.message) });
  useEffect(() => { if (settings.data) { setEnabled(settings.data.enabledModules); setDepth(settings.data.dorkIntensity); setModel(settings.data.preferredModel); } }, [settings.data]);
  const groups = useMemo(() => { const map = new Map<string, NonNullable<typeof modules.data>>(); for (const module of modules.data || []) if (`${module.label} ${module.category} ${module.id}`.toLowerCase().includes(query.trim().toLowerCase())) map.set(module.category, [...(map.get(module.category) || []), module]); return Array.from(map).sort(([a], [b]) => a.localeCompare(b)); }, [modules.data, query]);
  if (!signedIn) return <section className="panel empty"><h2>Sign in to change settings</h2><p>Settings are saved to your account.</p></section>;
  if (!settings.data) return <p className="empty-line">{settings.error ? `Settings could not be loaded: ${settings.error.message}` : "Loading settings"}</p>;
  const saved = settings.data;
  const dirty = depth !== saved.dorkIntensity || model !== saved.preferredModel || [...enabled].sort().join() !== [...saved.enabledModules].sort().join();
  const toggle = (ids: string[], on: boolean) => setEnabled(previous => on ? Array.from(new Set([...previous, ...ids])) : previous.filter(id => !ids.includes(id)));
  return <>
    <section className="panel"><header className="panel-head"><div><h2>Modules</h2><p className="muted">{enabled.length} of {modules.data?.length || 0} on. Presets only use modules that are on.</p></div><input type="search" aria-label="Search modules" placeholder="Search modules" value={query} onChange={event => setQuery(event.target.value)} /></header>
      <div className="module-groups">{groups.map(([category, items]) => { const ids = items.map(item => item.id); const all = ids.every(id => enabled.includes(id)); return <fieldset key={category}><legend>{category} <button type="button" className="link-button" onClick={() => toggle(ids, !all)}>{all ? "Turn all off" : "Turn all on"}</button></legend>{items.map(item => <label className="check" key={item.id}><input type="checkbox" checked={enabled.includes(item.id)} onChange={event => toggle([item.id], event.target.checked)} /> {item.label}{item.requiresKey && !saved.providerStatus[item.requiresKey] ? <span className="muted"> needs a key</span> : null}</label>)}</fieldset>; })}</div>
    </section>
    <section className="panel"><header className="panel-head"><h2>Defaults</h2></header><div className="launch-options"><label>Depth<select value={depth} onChange={event => setDepth(event.target.value as typeof depth)}><option value="focused">Focused</option><option value="balanced">Balanced</option><option value="deep">Deep</option></select></label><label>Analyst model<select value={model} onChange={event => setModel(event.target.value)}><option value="built-in">Built-in</option><option value="external:custom" disabled={!saved.providerStatus.customLlm}>Your own endpoint</option><option value="external:openai:gpt-4o-mini" disabled={!saved.providerStatus.externalLlm}>OpenAI GPT-4o mini</option><option value="external:groq:llama-3.3-70b-versatile" disabled={!saved.providerStatus.externalLlm}>Groq Llama 3.3 70B</option></select></label></div></section>
    {saved.providerStatus.aiAvailable ? null : <p className="notice">No AI provider is configured on this server. The analyst still answers from stored evidence. An operator can connect a provider, or a local model, with <code>EXTERNAL_LLM_BASE_URL</code> and <code>EXTERNAL_LLM_MODEL</code>.</p>}
    <div className="save-bar"><button type="button" className="button button-primary" disabled={!dirty || !enabled.length || save.isPending} onClick={() => save.mutate({ enabledModules: enabled, dorkIntensity: depth, preferredModel: model })}>{save.isPending ? "Saving" : "Save settings"}</button><span className="muted">{!enabled.length ? "Turn on at least one module." : dirty ? "You have unsaved changes." : "Everything is saved."}</span></div>
    <section className="panel"><header className="panel-head"><div><h2>Providers</h2><p className="muted">Keys are set on the server and never sent to the browser.</p></div></header><ul className="provider-list">{Object.entries(saved.providerStatus).filter(([name]) => name !== "aiAvailable").map(([name, on]) => <li key={name}><strong>{PROVIDERS[name] || name}</strong><span className={on ? "tag tag-ok" : "tag"}>{name === "activeChecks" ? on ? "On, needs authorization per run" : "Off, set by the operator" : on ? "Ready" : name === "customLlm" ? "Not set" : "No key"}</span></li>)}</ul></section>
    <details className="panel"><summary><h2>Community connectors</h2><span className="muted">Discord and Telegram scopes for administrators</span></summary><p className="muted">This only records which scopes are approved. ReconGPT does not start a connector, list members or collect messages.</p>{saved.canManageCommunity ? <CommunityControls initial={saved.communityControls as Controls} /> : <p>Only an administrator can change these.</p>}</details>
  </>;
}
