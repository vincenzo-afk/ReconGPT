import { useEffect, useMemo, useRef, useState, type PointerEvent } from "react";
import { layoutGraph, MAX_NODES, WORLD } from "@/lib/graphLayout";

export type GraphEvidence = { evidenceQuality: "direct" | "corroborated" | "context" | "lead"; leadStatus: "verified" | "review" | "unverified"; collectedAt?: string; limitations: string[]; findingTitles: string[] };
export type GraphNode = { id: string; entityType: string; value: string; label: string; confidence: number; evidence?: GraphEvidence };
export type GraphEdge = { id: string; sourceEntityId: string; targetEntityId: string; relationType: string };

// Entity types differ by shape and fill, so the graph reads without colour.
const SHAPES = { circle: "M-1 0a1 1 0 1 0 2 0a1 1 0 1 0-2 0Z", square: "M-.9-.9H.9V.9H-.9Z", diamond: "M0-1.25L1.25 0L0 1.25L-1.25 0Z", up: "M0-1.2L1.15.85H-1.15Z", down: "M0 1.2L1.15-.85H-1.15Z" };
const MARKS: Record<string, [keyof typeof SHAPES, boolean]> = { domain: ["circle", true], subdomain: ["circle", false], ip: ["square", true], url: ["square", false], asn: ["diamond", true], certificate: ["diamond", false], organization: ["up", true], email: ["up", false], username: ["down", true], phone: ["down", false] };
const markOf = (type: string) => { const [shape, filled] = MARKS[type] || ["circle", false]; return { d: SHAPES[shape], className: filled ? "mark mark-filled" : "mark" }; };
const short = (value: string) => value.length > 26 ? `${value.slice(0, 24)}…` : value;
const HOME = { x: 0, y: 0, scale: 1 };

export function ReconGraph({ nodes, edges, canPivot, onPivot }: { nodes: GraphNode[]; edges: GraphEdge[]; canPivot: (type: string) => boolean; onPivot: (value: string) => void }) {
  const [type, setType] = useState("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [camera, setCamera] = useState(HOME);
  // The canvas scales to the screen, so marks and labels are drawn larger on a phone.
  const [narrow, setNarrow] = useState(() => window.innerWidth <= 600);
  useEffect(() => { const sync = () => setNarrow(window.innerWidth <= 600); window.addEventListener("resize", sync); return () => window.removeEventListener("resize", sync); }, []);
  const unit = (narrow ? 2 : 1) / Math.sqrt(camera.scale);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  const types = useMemo(() => Array.from(new Set(nodes.map(node => node.entityType))).sort(), [nodes]);
  const root = nodes[0];
  const matching = useMemo(() => nodes.filter(node => node === root || type === "all" || node.entityType === type), [nodes, type, root]);
  // Layout cost is quadratic. The first node is the target; the rest rank by confidence.
  const visible = useMemo(() => matching.length <= MAX_NODES ? matching : [matching[0], ...matching.slice(1).sort((a, b) => b.confidence - a.confidence).slice(0, MAX_NODES - 1)], [matching]);
  const shownEdges = useMemo(() => { const ids = new Set(visible.map(node => node.id)); return edges.filter(edge => ids.has(edge.sourceEntityId) && ids.has(edge.targetEntityId)); }, [edges, visible]);
  const positions = useMemo(() => layoutGraph(visible.map(node => node.id), shownEdges, root?.id), [visible, shownEdges, root]);
  const neighbours = useMemo(() => { const map = new Map<string, Array<{ id: string; relation: string }>>(); const add = (from: string, id: string, relation: string) => map.set(from, [...(map.get(from) || []), { id, relation }]); for (const edge of edges) { add(edge.sourceEntityId, edge.targetEntityId, edge.relationType); add(edge.targetEntityId, edge.sourceEntityId, edge.relationType); } return map; }, [edges]);
  const byId = useMemo(() => new Map(nodes.map(node => [node.id, node])), [nodes]);
  const active = selected ? byId.get(selected) : undefined;
  const near = new Set(selected ? [selected, ...(neighbours.get(selected) || []).map(item => item.id)] : []);
  const needle = query.trim().toLowerCase();
  const hits = needle ? visible.filter(node => node.value.toLowerCase().includes(needle)) : [];

  const zoom = (factor: number, at = { x: WORLD.width / 2, y: WORLD.height / 2 }) => setCamera(previous => {
    const scale = Math.max(0.4, Math.min(6, previous.scale * factor)); const change = scale / previous.scale;
    return { scale, x: at.x - (at.x - previous.x) * change, y: at.y - (at.y - previous.y) * change };
  });
  const toWorld = (clientX: number, clientY: number) => { const box = svg.current!.getScreenCTM()!.inverse(); return new DOMPoint(clientX, clientY).matrixTransform(box); };
  useEffect(() => {
    const element = svg.current;
    if (!element) return;
    // React registers wheel listeners as passive, which would scroll the page while zooming.
    const onWheel = (event: WheelEvent) => { if (!event.ctrlKey && !event.metaKey) return; event.preventDefault(); zoom(event.deltaY < 0 ? 1.15 : 1 / 1.15, toWorld(event.clientX, event.clientY)); };
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, [nodes.length > 0]);
  const move = (event: PointerEvent) => {
    if (!drag.current) return;
    const from = toWorld(drag.current.x, drag.current.y), to = toWorld(event.clientX, event.clientY);
    if (!drag.current.moved && Math.hypot(event.clientX - drag.current.x, event.clientY - drag.current.y) < 4) return;
    if (!drag.current.moved) svg.current!.setPointerCapture(event.pointerId);
    drag.current = { x: event.clientX, y: event.clientY, moved: true };
    setCamera(previous => ({ ...previous, x: previous.x + to.x - from.x, y: previous.y + to.y - from.y }));
  };
  const focus = (id: string) => { const point = positions.get(id); setSelected(id); if (point) setCamera({ scale: 2, x: WORLD.width / 2 - point.x * 2, y: WORLD.height / 2 - point.y * 2 }); };

  if (!nodes.length) return <section className="panel empty"><h2>No entities to map</h2><p>Open or start a run to see how its hosts, addresses and networks connect.</p></section>;
  return <section className="panel graph">
    <header className="panel-head"><div><h2>Entity graph</h2><p className="muted">{visible.length < matching.length ? `${visible.length} of ${matching.length} entities shown; filter by type to see the rest.` : `${matching.length} entities.`} {narrow ? "Select one to see its name and links." : "Drag to move, Ctrl and scroll to zoom."}</p></div></header>
    <form className="toolbar" onSubmit={event => { event.preventDefault(); if (hits[0]) focus(hits[0].id); }}>
      <input type="search" aria-label="Find an entity" placeholder="Find an entity, then press Enter" value={query} onChange={event => setQuery(event.target.value)} />{needle ? <span className="muted">{hits.length} found</span> : null}
      <select aria-label="Filter entities by type" value={type} onChange={event => { setType(event.target.value); setSelected(null); setCamera(HOME); }}><option value="all">All types</option>{types.map(item => <option key={item}>{item}</option>)}</select>
      <div className="segmented"><button type="button" aria-label="Zoom out" onClick={() => zoom(1 / 1.3)}>−</button><button type="button" aria-label="Zoom in" onClick={() => zoom(1.3)}>+</button><button type="button" onClick={() => { setCamera(HOME); setSelected(null); }}>Reset</button></div>
    </form>
    <div className="graph-layout">
      <svg ref={svg} className="graph-canvas" viewBox={`0 0 ${WORLD.width} ${WORLD.height}`} role="group" aria-label="Entity relationships" onPointerDown={event => { drag.current = { x: event.clientX, y: event.clientY, moved: false }; }} onPointerMove={move} onPointerUp={() => { drag.current = null; }} onPointerLeave={() => { if (!drag.current?.moved) drag.current = null; }}>
        <g transform={`translate(${camera.x} ${camera.y}) scale(${camera.scale})`}>
          {shownEdges.map(edge => { const a = positions.get(edge.sourceEntityId)!, b = positions.get(edge.targetEntityId)!; const lit = selected !== null && (edge.sourceEntityId === selected || edge.targetEntityId === selected); return <line key={edge.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={lit ? "edge edge-lit" : selected ? "edge edge-dim" : "edge"} />; })}
          {visible.map(node => { const point = positions.get(node.id)!; const isRoot = node === root; const hit = needle !== "" && hits.includes(node); const dim = selected !== null ? !near.has(node.id) : needle !== "" && !hit; const label = isRoot || node.id === selected || hit || (selected !== null ? near.has(node.id) && near.size <= (narrow ? 8 : 30) : (!narrow && visible.length <= 30) || camera.scale >= 1.8); return <g key={node.id} transform={`translate(${point.x} ${point.y})`} className={`node ${dim ? "node-dim" : ""}`} tabIndex={0} role="button" aria-pressed={node.id === selected} aria-label={`${node.entityType} ${node.label}`} onClick={() => setSelected(node.id === selected ? null : node.id)} onKeyDown={event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setSelected(node.id === selected ? null : node.id); } }}>
            <path d={markOf(node.entityType).d} transform={`scale(${(isRoot ? 13 : 7) * unit})`} className={`${markOf(node.entityType).className} ${node.id === selected ? "node-selected" : ""}`} />
            {label ? <text y={(isRoot ? 31 : 23) * unit} fontSize={15 * unit} textAnchor="middle">{short(node.label)}</text> : null}
          </g>; })}
        </g>
      </svg>
      <aside className="graph-detail" aria-live="polite">{active ? <>
        <p className="muted">{active.entityType}, {active.confidence}% confidence</p><h3>{active.value}</h3>
        {canPivot(active.entityType) && active !== root ? <button type="button" className="button button-primary" onClick={() => onPivot(active.value)}>Investigate this</button> : null}
        {active.evidence ? <><p>Seen in {active.evidence.findingTitles.slice(0, 4).join("; ")}{active.evidence.findingTitles.length > 4 ? ` and ${active.evidence.findingTitles.length - 4} more` : ""}.</p><p className="muted">{active.evidence.evidenceQuality} evidence, {active.evidence.leadStatus === "review" ? "needs review" : active.evidence.leadStatus}. {active.evidence.limitations.join(" ")}</p></> : null}
        <h4>Connected to</h4><ul>{(neighbours.get(active.id) || []).slice(0, 40).map((item, index) => { const node = byId.get(item.id); return node ? <li key={index}><button type="button" className="link-button" onClick={() => setSelected(node.id)}>{node.label}</button> <span className="muted">{item.relation.replaceAll("-", " ")}</span></li> : null; })}</ul>
      </> : <><p>Select an entity to see its evidence, its connections, and whether you can investigate it next.</p><ul className="legend">{types.map(item => <li key={item}><svg viewBox="-1.5 -1.5 3 3" aria-hidden="true"><path {...markOf(item)} /></svg>{item} <span className="muted">{nodes.filter(node => node.entityType === item).length}</span></li>)}</ul></>}</aside>
    </div>
  </section>;
}
