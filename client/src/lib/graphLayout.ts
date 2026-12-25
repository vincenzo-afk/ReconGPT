export const MAX_NODES = 220;
export const WORLD = { width: 1000, height: 820 };
type Edge = { sourceEntityId: string; targetEntityId: string };

/** Force layout around a fixed root, then scaled to fill the canvas. Deterministic for the same input. */
export function layoutGraph(ids: string[], edges: Edge[], rootId?: string) {
  const count = ids.length;
  const points = ids.map((id, index) => { const angle = index * 2.399963; const radius = 24 * Math.sqrt(index); return { id, x: Math.cos(angle) * radius, y: Math.sin(angle) * radius, vx: 0, vy: 0 }; });
  const byId = new Map(points.map(point => [point.id, point]));
  const degree = new Map<string, number>();
  for (const edge of edges) for (const id of [edge.sourceEntityId, edge.targetEntityId]) degree.set(id, (degree.get(id) || 0) + 1);
  const ticks = count > 120 ? 160 : 260;
  for (let tick = 0; tick < ticks; tick += 1) {
    const heat = 1 - tick / ticks;
    for (let i = 0; i < count; i += 1) for (let j = i + 1; j < count; j += 1) {
      const a = points[i], b = points[j]; const dx = a.x - b.x || 0.1, dy = a.y - b.y || 0.1; const force = Math.min(6, 1400 / (dx * dx + dy * dy)); const distance = Math.hypot(dx, dy);
      a.vx += dx / distance * force; a.vy += dy / distance * force; b.vx -= dx / distance * force; b.vy -= dy / distance * force;
    }
    for (const edge of edges) {
      const a = byId.get(edge.sourceEntityId), b = byId.get(edge.targetEntityId); if (!a || !b) continue;
      const dx = b.x - a.x, dy = b.y - a.y, distance = Math.max(1, Math.hypot(dx, dy));
      // Hubs hold their spokes loosely, otherwise everything collapses onto the target.
      const force = (distance - 90) * 0.12 / Math.sqrt(Math.max(1, Math.min(degree.get(a.id)!, degree.get(b.id)!)));
      a.vx += dx / distance * force; a.vy += dy / distance * force; b.vx -= dx / distance * force; b.vy -= dy / distance * force;
    }
    for (const point of points) {
      const speed = Math.hypot(point.vx, point.vy), cap = 2 + 18 * heat, limit = speed > cap ? cap / speed : 1;
      if (point.id === rootId) { point.x = 0; point.y = 0; } else { point.x += point.vx * limit; point.y += point.vy * limit; }
      point.vx *= 0.6; point.vy *= 0.6;
    }
  }
  const xs = points.map(point => point.x), ys = points.map(point => point.y);
  const left = Math.min(...xs, 0), right = Math.max(...xs, 0), top = Math.min(...ys, 0), bottom = Math.max(...ys, 0);
  const fit = (span: number, size: number) => span > 1 ? size / span : Infinity;
  const cap = (value: number) => Math.min(6, value);
  const sx = cap(fit(right - left, WORLD.width - 160)), sy = cap(fit(bottom - top, WORLD.height - 90));
  return new Map(points.map(point => [point.id, { x: WORLD.width / 2 + (point.x - (left + right) / 2) * sx, y: WORLD.height / 2 - 8 + (point.y - (top + bottom) / 2) * sy }]));
}
