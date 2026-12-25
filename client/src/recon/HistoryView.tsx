import { useState } from "react";
import Trash2 from "lucide-react/dist/esm/icons/trash-2";
import { toast } from "sonner";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { trpc } from "@/lib/trpc";
import { ChangesPanel } from "./ChangesPanel";
import { count, runState } from "./model";

type Props = { signedIn: boolean; activeRunId: string | null; onOpen: (runId: string) => void; onRerun: (run: { target: string; context: string | null }) => void; onRemoved: (runId: string) => void };

export function HistoryView({ signedIn, activeRunId, onOpen, onRerun, onRemoved }: Props) {
  const utils = trpc.useUtils();
  const history = trpc.recon.list.useQuery(undefined, { enabled: signedIn });
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [removing, setRemoving] = useState<{ id: string; target: string } | null>(null);
  const runs = (history.data || []).filter(run => run.target.toLowerCase().includes(query.trim().toLowerCase()));
  // The list is newest first, so the later index is the older run.
  const order = (id: string) => (history.data || []).findIndex(run => run.id === id);
  const [newer, older] = [...picked].sort((a, b) => order(a) - order(b));
  const compare = trpc.recon.compare.useQuery({ olderRunId: older || "invalid", newerRunId: newer || "invalid" }, { enabled: picked.length === 2 });
  const remove = trpc.recon.remove.useMutation({
    onSuccess: (_, { runId }) => { setPicked(previous => previous.filter(id => id !== runId)); onRemoved(runId); utils.recon.list.invalidate(); toast.success("Run deleted."); },
    onError: error => toast.error(error.message),
  });
  const pick = (id: string) => setPicked(previous => previous.includes(id) ? previous.filter(item => item !== id) : [...previous.slice(-1), id]);
  if (!signedIn) return <section className="panel empty"><h2>Sign in to see your runs</h2><p>Runs are saved to your account.</p></section>;
  return <>
    <section className="panel">
      <header className="panel-head"><div><h2>Runs</h2><p className="muted">Your latest 50. Select two to compare them.</p></div><input type="search" aria-label="Filter runs by target" placeholder="Filter by target" value={query} onChange={event => setQuery(event.target.value)} /></header>
      {history.isLoading ? <p className="empty-line">Loading runs</p> : history.error ? <p className="notice notice-error">Runs could not be loaded: {history.error.message}</p> : !runs.length ? <p className="empty-line">{query ? "No run matches that target." : "No runs yet. Start one from Investigate."}</p> :
        <ul className="run-list">{runs.map(run => { const state = runState(run); return <li key={run.id} className={activeRunId === run.id ? "run-active" : ""}>
          <input type="checkbox" aria-label={`Select ${run.target} from ${new Date(run.startedAt).toLocaleString()} to compare`} checked={picked.includes(run.id)} disabled={state !== "completed"} onChange={() => pick(run.id)} />
          <button type="button" className="run-open" onClick={() => onOpen(run.id)}><strong>{run.target}</strong><span>{run.targetType}, {new Date(run.startedAt).toLocaleString()}</span></button>
          {state === "completed" ? <span className={`tag tag-${run.riskLevel}`}>{run.riskScore}/100</span> : <span className="tag">{state}</span>}
          <button type="button" className="link-button" onClick={() => onRerun(run)}>Run again</button>
          <button type="button" className="icon-button" aria-label={`Delete run of ${run.target}`} disabled={state === "running"} onClick={() => setRemoving({ id: run.id, target: run.target })}><Trash2 size={16} /></button>
        </li>; })}</ul>}
      {picked.length === 1 ? <p className="muted">{count(1, "run")} selected. Pick one more to compare.</p> : null}
    </section>
    {picked.length === 2 ? compare.data ? <ChangesPanel diff={compare.data} title={`${new Date(compare.data.older.startedAt).toLocaleString()} to ${new Date(compare.data.newer.startedAt).toLocaleString()}`} /> : <p className="empty-line">{compare.error ? `The runs could not be compared: ${compare.error.message}` : "Comparing"}</p> : null}
    <AlertDialog open={removing !== null} onOpenChange={open => { if (!open) setRemoving(null); }}><AlertDialogContent>
      <AlertDialogHeader><AlertDialogTitle>Delete the run of {removing?.target}?</AlertDialogTitle><AlertDialogDescription>Its findings, entities and event log are removed permanently.</AlertDialogDescription></AlertDialogHeader>
      <AlertDialogFooter><AlertDialogCancel>Keep run</AlertDialogCancel><AlertDialogAction onClick={() => { if (removing) remove.mutate({ runId: removing.id }); }}>Delete run</AlertDialogAction></AlertDialogFooter>
    </AlertDialogContent></AlertDialog>
  </>;
}
