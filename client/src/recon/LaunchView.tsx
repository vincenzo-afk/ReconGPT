import { useState, type RefObject } from "react";
import Play from "lucide-react/dist/esm/icons/play";
import { toast } from "sonner";
import { modulesForPreset, PRESETS } from "@shared/recon/presets";
import { AIChatBox, type Message } from "@/components/AIChatBox";
import { trpc } from "@/lib/trpc";
import { count, runState } from "./model";
import type { LiveRun } from "./useReconRun";

export type Consent = { targetAuthorization: boolean; emailOwnershipConfirmed: boolean; mediaAuthorizationConfirmed: boolean; communityAdminConfirmed: boolean };
export type Depth = "focused" | "balanced" | "deep";
export type LaunchForm = { target: string; context: string; preset: string; depth: Depth | null; consent: Consent };
const CONSENTS: Array<[keyof Consent, string]> = [["targetAuthorization", "I am authorized to research this target"], ["emailOwnershipConfirmed", "I own or am authorized for this email address"], ["mediaAuthorizationConfirmed", "I am authorized to inspect the media I provide"], ["communityAdminConfirmed", "I administer the selected community scope"]];
const DEPTHS: Array<[Depth, string]> = [["focused", "Focused: fastest"], ["balanced", "Balanced"], ["deep", "Deep: most hosts and scripts"]];

function RunProgress({ live, onOpenFindings }: { live: LiveRun; onOpenFindings: () => void }) {
  const total = live.modules.length;
  const done = Object.values(live.states).filter(state => state !== "started").length;
  const failed = Object.values(live.states).filter(state => state === "failed").length;
  const findings = live.result.findings || [];
  const waiting = live.modules.filter(module => live.states[module.id] === "started").map(module => module.label);
  const heading = live.status === "running" ? `Investigating ${live.target}` : live.status === "completed" ? `Finished ${live.target}` : `Run stopped: ${live.target}`;
  return <section className="panel run-progress">
    <header className="panel-head"><div><h2>{heading}</h2><p className="muted" role="status">{total ? `${done} of ${count(total, "source")} finished, ${count(findings.length, "finding")}${failed ? `, ${failed} unavailable` : ""}` : "Connecting"}</p></div>{findings.length ? <button type="button" className="button" onClick={onOpenFindings}>Open findings</button> : null}</header>
    {live.error ? <p className="notice notice-error">{live.error}</p> : null}
    <progress max={total || 1} value={live.status === "completed" ? total || 1 : done} aria-label="Sources finished" />
    {live.status === "running" ? <p className="muted">{waiting.length ? `Waiting for ${waiting.slice(0, 4).join(", ")}${waiting.length > 4 ? ` and ${waiting.length - 4} more` : ""}` : total && done === total ? "Correlating the evidence and writing the assessment" : ""}</p> : null}
    {findings.length ? <ul className="run-feed">{findings.slice(-8).reverse().map(item => <li key={item.id}><span className={`tag tag-${item.severity}`}>{item.severity}</span>{item.title}</li>)}</ul> : null}
    <details><summary>Event log ({live.events.length})</summary><ol className="event-log">{live.events.slice().reverse().map((event, index) => <li key={index} className={event.type === "failed" ? "event-failed" : ""}><time>{new Date(event.timestamp).toLocaleTimeString()}</time>{event.message}</li>)}</ol></details>
  </section>;
}

type Props = { form: LaunchForm; depth: Depth; onChange: (patch: Partial<LaunchForm>) => void; onLaunch: () => void; enabledModules: string[]; live: LiveRun | null; signedIn: boolean; inputRef: RefObject<HTMLInputElement | null>; onOpenRun: (runId: string) => void; onOpenFindings: () => void };

export function LaunchView({ form, depth, onChange, onLaunch, enabledModules, live, signedIn, inputRef, onOpenRun, onOpenFindings }: Props) {
  const running = live?.status === "running";
  const [messages, setMessages] = useState<Message[]>([]);
  const history = trpc.recon.list.useQuery(undefined, { enabled: signedIn });
  const chat = trpc.ai.chat.useMutation();
  const media = trpc.media.inspectMetadata.useMutation({ onSuccess: () => toast.success("Metadata read. The image was not stored."), onError: error => toast.error(error.message) });
  const inspect = (file: File | undefined) => {
    if (!file) return;
    if (file.size > 12 * 1024 * 1024) { toast.error("Choose an image smaller than 12 MB."); return; }
    const reader = new FileReader();
    reader.onload = () => media.mutate({ filename: file.name, mime: file.type as "image/jpeg", bytesBase64: String(reader.result || "").split(",")[1] || "", mediaAuthorizationConfirmed: true });
    reader.readAsDataURL(file);
  };
  const ask = (content: string) => {
    const next: Message[] = [...messages, { role: "user", content }];
    setMessages(next);
    // The endpoint takes the last ten turns of up to 3,000 characters.
    chat.mutate({ messages: next.slice(-10).map(item => ({ role: item.role === "assistant" ? "assistant" as const : "user" as const, content: item.content.slice(0, 3000) })) }, { onSuccess: reply => setMessages(previous => [...previous, { role: "assistant", content: reply.content }]), onError: error => toast.error(`The analyst could not answer: ${error.message}`) });
  };
  const preset = PRESETS.find(item => item.id === form.preset) || PRESETS[0];
  const recent = (history.data || []).filter(run => runState(run) === "completed").slice(0, 6);
  return <div className="launch-grid"><div className="stack">
    <section className="panel launch">
      <form onSubmit={event => { event.preventDefault(); if (!running) onLaunch(); }}>
        <label className="target-label" htmlFor="target">Target</label>
        <div className="target-row"><input id="target" ref={inputRef} value={form.target} onChange={event => onChange({ target: event.target.value })} placeholder="example.com, 203.0.113.7, AS64500, https://…" autoComplete="off" autoCapitalize="none" spellCheck={false} /><button type="submit" className="button button-primary" disabled={running}><Play size={16} /> {running ? "Running" : signedIn ? "Investigate" : "Sign in to investigate"}</button></div>
        <p className="muted">Also accepts an email address, username, organization or phone number.</p>
        <fieldset className="presets"><legend>What to look for</legend>{PRESETS.map(item => <label key={item.id} className={item.id === preset.id ? "preset preset-active" : "preset"}><input type="radio" name="preset" value={item.id} checked={item.id === preset.id} onChange={() => onChange({ preset: item.id })} /><strong>{item.label}</strong><span>{item.description}</span></label>)}</fieldset>
        <div className="launch-options"><label>Depth<select value={depth} onChange={event => onChange({ depth: event.target.value as Depth })}>{DEPTHS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label><label>Case note<input value={form.context} maxLength={2000} onChange={event => onChange({ context: event.target.value })} placeholder="Scope or ticket reference (optional)" /></label></div>
        <p className="muted">{count(modulesForPreset(preset.id, enabledModules).length, "module")} selected; only those that fit the target run.</p>
        <details><summary>Authorization{Object.values(form.consent).some(Boolean) ? ` (${Object.values(form.consent).filter(Boolean).length} confirmed)` : ""}</summary><p className="muted">Some modules stay off until you confirm. Everything else reads public sources.</p><div className="consents">{CONSENTS.map(([key, label]) => <label className="check" key={key}><input type="checkbox" checked={form.consent[key]} onChange={event => onChange({ consent: { ...form.consent, [key]: event.target.checked } })} /> {label}</label>)}</div></details>
      </form>
    </section>
    {live ? <RunProgress live={live} onOpenFindings={onOpenFindings} /> : null}
    {recent.length && !running ? <section className="panel"><header className="panel-head"><h2>Recent runs</h2></header><ul className="run-list">{recent.map(run => <li key={run.id}><button type="button" className="run-open" onClick={() => onOpenRun(run.id)}><strong>{run.target}</strong><span>{new Date(run.startedAt).toLocaleString()}</span></button><span className={`tag tag-${run.riskLevel}`}>{run.riskScore}/100</span></li>)}</ul></section> : null}
  </div>
  <div className="stack">
    <section className="panel"><header className="panel-head"><div><h2>Ask the analyst</h2><p className="muted">Plan research or talk through a finding.</p></div></header>{signedIn ? <AIChatBox messages={messages} onSendMessage={ask} isLoading={chat.isPending} height="340px" className="chat" placeholder="Ask a question" emptyStateMessage="Paste a finding or ask how to approach a target." suggestedPrompts={["How should I map a company's attack surface?", "How do I validate a finding before escalating?"]} /> : <p className="muted">Sign in to use the analyst.</p>}</section>
    <details className="panel"><summary><h2>Image metadata</h2><span className="muted">Read EXIF from a photo you may inspect</span></summary>
      <label className="check"><input type="checkbox" checked={form.consent.mediaAuthorizationConfirmed} onChange={event => onChange({ consent: { ...form.consent, mediaAuthorizationConfirmed: event.target.checked } })} /> {CONSENTS[2][1]}</label>
      <input type="file" aria-label="Image to inspect" accept="image/jpeg,image/png,image/webp,image/tiff" disabled={!signedIn || !form.consent.mediaAuthorizationConfirmed || media.isPending} onChange={event => inspect(event.target.files?.[0])} />
      <p className="muted">JPEG, PNG, WebP or TIFF, up to 12 MB. The image is read once and not kept.</p>
      {media.data ? <pre>{JSON.stringify(media.data, null, 2)}</pre> : null}
    </details>
  </div></div>;
}
