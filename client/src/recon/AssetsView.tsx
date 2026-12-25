import { useMemo, useState } from "react";
import Copy from "lucide-react/dist/esm/icons/copy";
import { toast } from "sonner";
import { assetInventory, type AssetRow } from "@shared/recon/assets";
import type { SharedResult } from "@shared/recon/types";
import { count, type ReconResult } from "./model";

const FILTERS: Array<{ id: string; label: string; test: (row: AssetRow) => boolean }> = [
  { id: "all", label: "All", test: () => true },
  { id: "exploited", label: "Known exploited", test: row => row.exploited > 0 },
  { id: "cves", label: "With CVEs", test: row => row.cves.length > 0 },
  { id: "takeover", label: "Possible takeover", test: row => row.takeover },
  { id: "roles", label: "Sensitive role", test: row => row.roles.length > 0 },
  { id: "ports", label: "Open ports", test: row => row.ports.length > 0 },
];

export function AssetsView({ result, onPivot }: { result: ReconResult | null; onPivot: (target: string) => void }) {
  const rows = useMemo(() => assetInventory(result as SharedResult | null), [result]);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [limit, setLimit] = useState(100);
  const active = FILTERS.find(item => item.id === filter)!;
  const needle = query.trim().toLowerCase();
  const visible = rows.filter(row => active.test(row) && (!needle || [row.host, ...row.addresses, ...row.ports.map(String), ...row.cves, ...row.roles, row.cname || ""].some(value => value.toLowerCase().includes(needle))));
  if (!rows.length) return <section className="panel empty"><h2>No assets in this run</h2><p>Hosts and addresses come from the Subdomain Surface and Exposed Services modules. Use the Attack surface preset to run both.</p></section>;
  const copy = () => navigator.clipboard.writeText(visible.map(row => row.host).join("\n")).then(() => toast.success(`Copied ${count(visible.length, "host")}.`), () => toast.error("The browser blocked clipboard access."));
  return <section className="panel">
    <header className="panel-head"><div><h2>Asset inventory</h2><p className="muted">{count(rows.length, "asset")}, riskiest first. Ports and CVEs come from third-party scan data and are not verified.</p></div><button type="button" className="button" onClick={copy}><Copy size={16} /> Copy {count(visible.length, "host")}</button></header>
    <div className="toolbar">
      <input type="search" aria-label="Search assets" placeholder="Search host, address, port or CVE" value={query} onChange={event => setQuery(event.target.value)} />
      <div className="segmented" role="group" aria-label="Filter assets">{FILTERS.map(item => { const total = rows.filter(item.test).length; return <button type="button" key={item.id} aria-pressed={filter === item.id} disabled={total === 0} onClick={() => setFilter(item.id)}>{item.label} <span>{total}</span></button>; })}</div>
    </div>
    <div className="table-scroll"><table className="data-table assets-table"><thead><tr><th scope="col">Host</th><th scope="col">Addresses</th><th scope="col">Ports</th><th scope="col">CVEs</th><th scope="col">Role</th><th scope="col">Seen by</th><th><span className="sr-only">Actions</span></th></tr></thead>
      <tbody>{visible.slice(0, limit).map(row => <tr key={row.host}>
        <th scope="row"><code>{row.host}</code>{row.takeover ? <span className="tag tag-high">Possible takeover</span> : null}{row.cname ? <small>alias of {row.cname}</small> : null}</th>
        <td data-label="Addresses">{row.addresses.length ? row.addresses.slice(0, 3).join(", ") : <span className="muted">does not resolve</span>}{row.addresses.length > 3 ? ` +${row.addresses.length - 3}` : ""}</td>
        <td data-label="Ports">{row.ports.join(", ")}</td>
        <td data-label="CVEs">{row.cves.length ? <span>{row.exploited ? <span className="tag tag-critical">{row.exploited} exploited</span> : null}<span title={row.cves.join(", ")}>{row.cves.length}</span></span> : null}</td>
        <td data-label="Role">{row.roles.join(", ")}</td><td data-label="Seen by" title={row.sources.join(", ")}>{count(row.sources.length, "source")}</td>
        <td><button type="button" className="link-button" aria-label={`Investigate ${row.host}`} onClick={() => onPivot(row.host)}>Investigate</button></td>
      </tr>)}</tbody></table></div>
    {!visible.length ? <p className="empty-line">No asset matches.</p> : null}
    {visible.length > limit ? <button type="button" className="link-button" onClick={() => setLimit(limit + 200)}>Show more ({visible.length - limit} left)</button> : null}
  </section>;
}
