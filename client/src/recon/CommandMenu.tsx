import { CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { VIEWS, type View } from "./model";

type Run = { id: string; target: string; startedAt: Date };
export function CommandMenu({ open, onOpenChange, runs, hosts, onView, onRun, onTarget }: { open: boolean; onOpenChange: (open: boolean) => void; runs: Run[]; hosts: string[]; onView: (view: View) => void; onRun: (id: string) => void; onTarget: (target: string) => void }) {
  const pick = (action: () => void) => () => { onOpenChange(false); action(); };
  return <CommandDialog open={open} onOpenChange={onOpenChange} title="Command menu" description="Go to a view, open a run, or investigate a host">
    <CommandInput placeholder="Go to a view, open a run, or investigate a host" />
    <CommandList>
      <CommandEmpty>Nothing matches.</CommandEmpty>
      <CommandGroup heading="Go to">{VIEWS.map(view => <CommandItem key={view} value={`go ${view}`} onSelect={pick(() => onView(view))}>{view[0].toUpperCase() + view.slice(1)}</CommandItem>)}</CommandGroup>
      {runs.length ? <CommandGroup heading="Runs">{runs.slice(0, 20).map(run => <CommandItem key={run.id} value={`run ${run.target} ${run.id}`} onSelect={pick(() => onRun(run.id))}>{run.target}<span className="muted">{new Date(run.startedAt).toLocaleString()}</span></CommandItem>)}</CommandGroup> : null}
      {hosts.length ? <CommandGroup heading="Investigate a host from this run">{hosts.slice(0, 200).map(host => <CommandItem key={host} value={`host ${host}`} onSelect={pick(() => onTarget(host))}>{host}</CommandItem>)}</CommandGroup> : null}
    </CommandList>
  </CommandDialog>;
}
