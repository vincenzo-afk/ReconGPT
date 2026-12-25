import { randomBytes, timingSafeEqual } from "node:crypto";
import { parse as parseCookieHeader } from "cookie";
import type { Express, Request, Response } from "express";
import { COOKIE_NAME, OAUTH_STATE_COOKIE, type SignInProblem } from "@shared/const";
import * as db from "../db";
import { getSessionCookieOptions } from "./cookies";
import { ENV } from "./env";
import { sdk } from "./sdk";

const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
export const GITHUB_PREFIX = "github:";
export const githubEnabled = () => Boolean(ENV.githubClientId && ENV.githubClientSecret);

/** Fails closed: an empty list lets nobody in. Entries are usernames or numeric account IDs. */
export function isAllowedGithubUser(login: string, id: string) {
  return ENV.githubAllowedUsers.some(entry => entry === login.toLowerCase() || entry === id);
}

function missingSettings() {
  return [["GITHUB_CLIENT_ID", ENV.githubClientId], ["GITHUB_CLIENT_SECRET", ENV.githubClientSecret], ["GITHUB_ALLOWED_USERS", ENV.githubAllowedUsers.length], ["DATABASE_URL", ENV.databaseUrl], ["JWT_SECRET (32 characters or more)", ENV.cookieSecret.length >= 32]].filter(([, value]) => !value).map(([name]) => name);
}

const same = (a: string, b: string) => { const left = Buffer.from(a), right = Buffer.from(b); return left.length === right.length && timingSafeEqual(left, right); };
const text = (value: unknown) => typeof value === "string" ? value : "";

async function fetchProfile(code: string) {
  const exchange = await fetch("https://github.com/login/oauth/access_token", { method: "POST", headers: { accept: "application/json", "content-type": "application/json" }, body: JSON.stringify({ client_id: ENV.githubClientId, client_secret: ENV.githubClientSecret, code }), signal: AbortSignal.timeout(10_000) });
  const grant = await exchange.json() as { access_token?: string; error?: string };
  if (!grant.access_token) throw new Error(`GitHub refused the code: ${grant.error || exchange.status}`);
  const response = await fetch("https://api.github.com/user", { headers: { accept: "application/vnd.github+json", authorization: `Bearer ${grant.access_token}`, "user-agent": "ReconGPT" }, signal: AbortSignal.timeout(10_000) });
  const profile = await response.json() as { id?: number; login?: string };
  if (!response.ok || !Number.isSafeInteger(profile.id) || !profile.login) throw new Error(`GitHub did not return a profile (${response.status})`);
  // The access token is dropped here. Only the public account identity is kept.
  return { id: String(profile.id), login: profile.login };
}

export function registerGithubRoutes(app: Express) {
  const fail = (res: Response, problem: SignInProblem) => { res.redirect(302, `/?signin=${problem}`); };

  app.get("/api/auth/github", (_req: Request, res: Response) => {
    res.set("Cache-Control", "no-store");
    const missing = missingSettings();
    if (missing.length) { console.error("[Auth] GitHub sign-in needs these settings:", missing.join(", ")); fail(res, "not-configured"); return; }
    const state = randomBytes(32).toString("base64url");
    res.cookie(OAUTH_STATE_COOKIE, state, { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 10 * 60 * 1000 });
    const url = new URL("https://github.com/login/oauth/authorize");
    // No scope is requested, and GitHub uses the callback registered on the OAuth app.
    url.searchParams.set("client_id", ENV.githubClientId);
    url.searchParams.set("state", state);
    res.redirect(302, url.toString());
  });

  app.get("/api/auth/github/callback", async (req: Request, res: Response) => {
    res.set("Cache-Control", "no-store");
    const state = text(req.query.state), code = text(req.query.code);
    const expected = parseCookieHeader(req.headers.cookie ?? "")[OAUTH_STATE_COOKIE] || "";
    res.clearCookie(OAUTH_STATE_COOKIE, { path: "/", secure: true, sameSite: "lax" });
    if (missingSettings().length) { fail(res, "not-configured"); return; }
    if (!state || !expected || !same(state, expected)) { fail(res, "expired"); return; }
    if (!code) { fail(res, "cancelled"); return; }
    try {
      const { id, login } = await fetchProfile(code);
      if (!isAllowedGithubUser(login, id)) { fail(res, "not-allowed"); return; }
      const openId = `${GITHUB_PREFIX}${id}`;
      try {
        await db.upsertUser({ openId, name: login, loginMethod: "github", lastSignedIn: new Date() });
        if (!await db.getUserByOpenId(openId)) throw new Error("the user was not stored");
      } catch (error) {
        console.error("[Auth] Sign-in could not reach the database:", error instanceof Error ? error.message : error);
        fail(res, "database"); return;
      }
      const session = await sdk.createSessionToken(openId, { name: login, expiresInMs: SESSION_MS });
      res.cookie(COOKIE_NAME, session, { ...getSessionCookieOptions(req), sameSite: "lax", maxAge: SESSION_MS });
      res.redirect(302, "/");
    } catch (error) {
      console.error("[Auth] GitHub sign-in failed:", error instanceof Error ? error.message : error);
      fail(res, "failed");
    }
  });
}
