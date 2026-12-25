import { describe, expect, it } from "vitest";
import { layoutGraph, WORLD } from "../lib/graphLayout";
import { parseRoute, routeHash, runState } from "./model";
import { applyEvent, type LiveRun } from "./useReconRun";

const run: LiveRun = { runId: null, target: "example.com", startedAt: 0, status: "running", modules: [], states: {}, events: [], result: {} };
const event = (type: string, extra = {}) => ({ type, runId: "run-12345", message: type, timestamp: "2026-01-01T00:00:00Z", ...extra });

describe("routes", () => {
  it("round-trips and rejects unknown input", () => {
    expect(parseRoute(routeHash({ view: "graph", runId: "abc_123-x" }))).toEqual({ view: "graph", runId: "abc_123-x" });
    expect(parseRoute("#/nope/<script>")).toEqual({ view: "investigate", runId: null });
  });
  it("marks a run that outlived the limit as interrupted", () => {
    expect(runState({ status: "running", startedAt: new Date(0) }, 60_000)).toBe("running");
    expect(runState({ status: "running", startedAt: new Date(0) }, 3_600_000)).toBe("interrupted");
  });
});

describe("live run", () => {
  it("shows findings and coverage before the run completes", () => {
    const events = [event("queued", { moduleId: "orchestrator", data: { activeModules: [{ id: "a", label: "Alpha", category: "Test" }] } }), event("started", { moduleId: "a" }), event("finding", { moduleId: "a", data: { id: "1", moduleId: "a" } }), event("completed", { moduleId: "a" })];
    const next = events.reduce(applyEvent, run);
    expect(next.runId).toBe("run-12345");
    expect(next.result.findings).toHaveLength(1);
    expect(next.result.coverage).toEqual([expect.objectContaining({ label: "Alpha", status: "completed", findingCount: 1 })]);
    expect(next.status).toBe("running");
  });
  it("separates a failed module from a failed run", () => {
    expect(applyEvent(run, event("failed", { moduleId: "a" })).status).toBe("running");
    expect(applyEvent(run, event("failed")).status).toBe("failed");
  });
});

it("lays out a hub inside the canvas without overlaps", () => {
  const ids = Array.from({ length: 60 }, (_, index) => `n${index}`);
  const points = Array.from(layoutGraph(ids, ids.slice(1).map(id => ({ sourceEntityId: "n0", targetEntityId: id })), "n0").values());
  expect(points.every(point => point.x >= 0 && point.x <= WORLD.width && point.y >= 0 && point.y <= WORLD.height)).toBe(true);
  const nearest = Math.min(...points.flatMap((a, i) => points.slice(i + 1).map(b => Math.hypot(a.x - b.x, a.y - b.y))));
  expect(nearest).toBeGreaterThan(14);
  expect(layoutGraph(["only"], [], "only").get("only")).toEqual({ x: WORLD.width / 2, y: WORLD.height / 2 - 8 });
});
