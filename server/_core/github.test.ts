import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

const users = new Map<string, { id: number; openId: string; name: string }>();
let databaseUp = true;
vi.mock("../db", () => ({
  upsertUser: vi.fn(async (user: { openId: string; name?: string }) => { if (!databaseUp) throw new Error("down"); users.set(user.openId, { id: 1, openId: user.openId, name: user.name ?? users.get(user.openId)?.name ?? "" }); }),
  getUserByOpenId: vi.fn(async (openId: string) => users.get(openId)),
}));

const realFetch = globalThis.fetch;
const settings = { GITHUB_CLIENT_ID: "client", GITHUB_CLIENT_SECRET: "for-tests", GITHUB_ALLOWED_USERS: "Octo-Analyst, 77", JWT_SECRET: "x".repeat(40), DATABASE_URL: "mysql://unused", VITE_APP_ID: "", OAUTH_SERVER_URL: "" };
let server: Server | undefined;

async function start(overrides: Partial<typeof settings> = {}, profile = { id: 42, login: "octo-analyst" }) {
  for (const [name, value] of Object.entries({ ...settings, ...overrides })) vi.stubEnv(name, value);
  vi.resetModules();
  const github = vi.fn(async (input: string) => Response.json(input.includes("access_token") ? { access_token: "grant" } : profile));
  vi.stubGlobal("fetch", github);
  const [{ registerGithubRoutes }, { sdk }] = await Promise.all([import("./github"), import("./sdk")]);
  const app = express(); registerGithubRoutes(app);
  app.get("/me", async (req, res) => { res.json(await sdk.authenticateRequest(req).catch(() => null)); });
  server = app.listen(0, "127.0.0.1");
  await new Promise(resolve => server!.once("listening", resolve));
  const base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
  const get = (path: string, cookie = "") => realFetch(base + path, { redirect: "manual", headers: { cookie } });
  const begin = async () => { const response = await get("/api/auth/github"); return { state: new URL(response.headers.get("location")!, base).searchParams.get("state") || "", cookie: response.headers.get("set-cookie")?.split(";")[0] || "", response }; };
  const signIn = async () => { const { state, cookie } = await begin(); return get(`/api/auth/github/callback?code=abc&state=${state}`, cookie); };
  const sessionOf = (response: Response) => response.headers.getSetCookie().find(item => item.startsWith("app_session_id="))?.split(";")[0] || "";
  const me = async (cookie: string) => (await get("/me", cookie)).json();
  return { get, begin, signIn, sessionOf, me, github };
}

// The first import compiles the modules, which can outlast a single test.
beforeAll(async () => { await import("./sdk"); }, 60_000);
afterEach(async () => { await new Promise(resolve => server ? server.close(resolve) : resolve(null)); server = undefined; users.clear(); databaseUp = true; vi.unstubAllEnvs(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("GitHub sign-in", () => {
  it("signs an allowed user in, ignoring username case", async () => {
    const app = await start();
    const { response } = await app.begin();
    expect(response.headers.get("location")).toMatch(/^https:\/\/github\.com\/login\/oauth\/authorize\?client_id=client&state=/);
    expect(response.headers.get("set-cookie")).toMatch(/HttpOnly; Secure; SameSite=Lax/);
    const done = await app.signIn();
    expect(done.headers.get("location")).toBe("/");
    expect(await app.me(app.sessionOf(done))).toMatchObject({ openId: "github:42", name: "octo-analyst" });
  });
  it("accepts a numeric account ID and refuses everyone else", async () => {
    let app = await start({}, { id: 77, login: "renamed" });
    expect((await app.signIn()).headers.get("location")).toBe("/");
    server!.close();
    app = await start({}, { id: 78, login: "stranger" });
    const refused = await app.signIn();
    expect(refused.headers.get("location")).toBe("/?signin=not-allowed");
    expect(app.sessionOf(refused)).toBe(""); expect(users.has("github:78")).toBe(false);
  });
  it("rejects a state from another browser without contacting GitHub", async () => {
    const app = await start(); const { state, cookie } = await app.begin();
    for (const [path, jar] of [[`code=a&state=${state}`, ""], ["code=a&state=forged", cookie], ["code=a", cookie]]) expect((await app.get(`/api/auth/github/callback?${path}`, jar)).headers.get("location")).toBe("/?signin=expired");
    expect((await app.get(`/api/auth/github/callback?error=access_denied&state=${state}`, cookie)).headers.get("location")).toBe("/?signin=cancelled");
    expect(app.github).not.toHaveBeenCalled();
  });
  it.each([{ GITHUB_ALLOWED_USERS: " , " }, { JWT_SECRET: "short" }, { DATABASE_URL: "" }, { GITHUB_CLIENT_SECRET: "" }])("does not start with incomplete settings %o", async missing => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect((await (await start(missing)).get("/api/auth/github")).headers.get("location")).toBe("/?signin=not-configured");
  });
  it("reports a database failure without creating a session", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {}); databaseUp = false;
    const app = await start(); const response = await app.signIn();
    expect(response.headers.get("location")).toBe("/?signin=database"); expect(app.sessionOf(response)).toBe("");
  });
  it("ends the session of a user removed from the list", async () => {
    let app = await start(); const session = app.sessionOf(await app.signIn()); server!.close();
    app = await start({ GITHUB_ALLOWED_USERS: "someone-else" });
    expect(await app.me(session)).toBeNull();
  });
  it("closes the Manus route, which has no allowed list", async () => {
    const paths = async (clientId: string) => { for (const [name, value] of Object.entries({ ...settings, GITHUB_CLIENT_ID: clientId })) vi.stubEnv(name, value); vi.resetModules(); const app = (await import("./app")).createApiApp(); return JSON.stringify((app as unknown as { _router: { stack: Array<{ route?: { path: string } }> } })._router.stack.map(layer => layer.route?.path)); };
    expect(await paths("client")).not.toContain("/api/oauth/callback");
    expect(await paths("")).toContain("/api/oauth/callback");
  }, 60_000);
});

describe("provider key names", () => {
  it("accepts the names used in Vercel, and keeps a Groq key away from other endpoints", async () => {
    vi.stubEnv("EXTERNAL_LLM_API_KEY", ""); vi.stubEnv("EXTERNAL_LLM_BASE_URL", ""); vi.stubEnv("SHODAN_API_KEY", ""); vi.stubEnv("groqKey", "g"); vi.stubEnv("shodanKey", "s"); vi.resetModules();
    expect((await import("./env")).ENV).toMatchObject({ externalLlmApiKey: "g", shodanApiKey: "s" });
    vi.stubEnv("EXTERNAL_LLM_BASE_URL", "http://localhost:1/v1"); vi.resetModules();
    expect((await import("./env")).ENV.externalLlmApiKey).toBe("");
  });
});
