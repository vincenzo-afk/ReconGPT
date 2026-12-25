import { COOKIE_NAME } from "@shared/const";
import { getSessionCookieOptions } from "./_core/cookies";
import { systemRouter } from "./_core/systemRouter";
import { adminProcedure, protectedProcedure, publicProcedure, router } from "./_core/trpc";
import { TRPCError } from "@trpc/server";
import { diffRuns } from "@shared/recon/diff";
import type { SharedResult } from "@shared/recon/types";
import { z } from "zod";
import * as db from "./db";
import { MODULES } from "./recon/modules";
import { parseEnabledModules, serializeEnabledModules } from "./recon/modulePreferences";
import { answerQuestion } from "./recon/analyst";
import { providerStatus } from "./recon/service";
import { extractProvidedImageMetadata } from "./recon/mediaMetadata";
import { defaultCommunityControls, normalizeCommunityScopes, parseCommunityControls, recordCommunityAudit } from "./recon/identitySafety";

async function saveCommunityControls(userId: number, config: ReturnType<typeof parseCommunityControls>) {
  const current = await db.getAnalystSettings(userId);
  await db.saveAnalystSettings({
    userId,
    enabledModulesJson: current?.enabledModulesJson || serializeEnabledModules(MODULES.map(module => module.id)),
    dorkIntensity: current?.dorkIntensity || "balanced",
    preferredModel: current?.preferredModel || "built-in",
    communityControlsJson: JSON.stringify(config),
  });
  return config;
}

const runIdSchema = z.string().min(5).max(32);
type StoredRun = NonNullable<Awaited<ReturnType<typeof db.getReconRunForUser>>>;
const parseResult = (run: StoredRun): SharedResult => ({ ...(JSON.parse(run.resultsJson || "{}") as SharedResult), risk: { score: run.riskScore, level: run.riskLevel } });
function compareRuns(older: StoredRun, newer: StoredRun) {
  const meta = (run: StoredRun) => ({ id: run.id, target: run.target, startedAt: run.startedAt });
  return { older: meta(older), newer: meta(newer), ...diffRuns(parseResult(older), parseResult(newer)) };
}

export const appRouter = router({
    // if you need to use socket.io, read and register route in server/_core/index.ts, all api should start with '/api/' so that the gateway can route correctly
  system: systemRouter,
  auth: router({
    me: publicProcedure.query(opts => opts.ctx.user),
    logout: publicProcedure.mutation(({ ctx }) => {
      const cookieOptions = getSessionCookieOptions(ctx.req);
      ctx.res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: -1 });
      return {
        success: true,
      } as const;
    }),
  }),
  recon: router({
    modules: publicProcedure.query(() => MODULES.map(module => ({ id: module.id, label: module.label, category: module.category, appliesTo: module.appliesTo, requiresKey: module.requiresKey || null }))),
    providers: protectedProcedure.query(() => providerStatus()),
    list: protectedProcedure.query(({ ctx }) => db.getReconRunsForUser(ctx.user.id)),
    get: protectedProcedure.input(z.object({ runId: z.string().min(5).max(32) })).query(async ({ ctx, input }) => {
      const run = await db.getReconRunForUser(ctx.user.id, input.runId);
      if (!run) return null;
      const events = await db.getReconEventsForRun(run.id);
      return { ...run, events, results: run.resultsJson ? JSON.parse(run.resultsJson) : null };
    }),
    compare: protectedProcedure.input(z.object({ olderRunId: runIdSchema, newerRunId: runIdSchema })).query(async ({ ctx, input }) => {
      const [older, newer] = await Promise.all([db.getReconRunForUser(ctx.user.id, input.olderRunId), db.getReconRunForUser(ctx.user.id, input.newerRunId)]);
      return older && newer ? compareRuns(older, newer) : null;
    }),
    /** What changed since the previous completed run of the same target. */
    changes: protectedProcedure.input(z.object({ runId: runIdSchema })).query(async ({ ctx, input }) => {
      const newer = await db.getReconRunForUser(ctx.user.id, input.runId);
      const older = newer && await db.getPreviousReconRun(newer);
      return older ? compareRuns(older, newer) : null;
    }),
    remove: protectedProcedure.input(z.object({ runId: runIdSchema })).mutation(async ({ ctx, input }) => {
      if (!await db.deleteReconRun(ctx.user.id, input.runId)) throw new TRPCError({ code: "NOT_FOUND", message: "That run does not exist or is not yours." });
      return { success: true } as const;
    }),
  }),
  settings: router({
    get: protectedProcedure.query(async ({ ctx }) => {
      const settings = await db.getAnalystSettings(ctx.user.id);
      const isCommunityAdmin = ctx.user.role === "admin";
      return { enabledModules: parseEnabledModules(settings?.enabledModulesJson), dorkIntensity: settings?.dorkIntensity || "balanced", preferredModel: settings?.preferredModel || "built-in", providerStatus: providerStatus(), canManageCommunity: isCommunityAdmin, communityControls: isCommunityAdmin ? parseCommunityControls(settings?.communityControlsJson) : defaultCommunityControls() };
    }),
    save: protectedProcedure.input(z.object({ enabledModules: z.array(z.string()).max(64), dorkIntensity: z.enum(["focused", "balanced", "deep"]), preferredModel: z.string().max(128).optional() })).mutation(async ({ ctx, input }) => {
      await db.saveAnalystSettings({ userId: ctx.user.id, enabledModulesJson: serializeEnabledModules(input.enabledModules), dorkIntensity: input.dorkIntensity, preferredModel: input.preferredModel || "built-in" });
      return { success: true } as const;
    }),
    saveCommunity: adminProcedure.input(z.object({ connectorEnabled: z.boolean(), paused: z.boolean(), retentionDays: z.number().int().min(1).max(30), scopes: z.array(z.object({ provider: z.enum(["discord", "telegram"]), scopeId: z.string().trim().min(1).max(128), label: z.string().trim().min(1).max(128) })).max(10) })).mutation(async ({ ctx, input }) => {
      const current = parseCommunityControls((await db.getAnalystSettings(ctx.user.id))?.communityControlsJson);
      const scopes = normalizeCommunityScopes(input.scopes);
      const config = recordCommunityAudit({ ...current, connectorEnabled: input.connectorEnabled && scopes.length > 0, paused: input.paused, retentionDays: input.retentionDays, scopes }, ctx.user.id, input.paused ? "paused" : current.paused && !input.paused ? "resumed" : "configured");
      await saveCommunityControls(ctx.user.id, config);
      return { success: true, controls: config } as const;
    }),
    purgeCommunity: adminProcedure.mutation(async ({ ctx }) => {
      const current = parseCommunityControls((await db.getAnalystSettings(ctx.user.id))?.communityControlsJson);
      const purged = recordCommunityAudit({ ...current, connectorEnabled: false, paused: true, scopes: [], lastPurgeAt: new Date().toISOString() }, ctx.user.id, "purged");
      await saveCommunityControls(ctx.user.id, purged);
      return { success: true, controls: purged, note: "Selected scope configuration was removed. ReconGPT stores no connected community messages or member data." } as const;
    }),
  }),
  ai: router({
    /** Answers from one stored run when runId is given. The run must belong to the caller. */
    chat: protectedProcedure.input(z.object({ runId: runIdSchema.optional(), messages: z.array(z.object({ role: z.enum(["user", "assistant"]), content: z.string().min(1).max(6000) })).min(1).max(12) }).refine(value => value.messages[value.messages.length - 1].role === "user", "The last message must be a question.")).mutation(async ({ ctx, input }) => {
      const settings = await db.getAnalystSettings(ctx.user.id);
      const stored = input.runId ? await db.getReconRunForUser(ctx.user.id, input.runId) : null;
      if (input.runId && !stored?.resultsJson) throw new TRPCError({ code: "NOT_FOUND", message: "That run has no saved evidence to answer from." });
      const earlier = stored ? await db.getPreviousReconRun(stored) : null;
      return answerQuestion({ messages: input.messages, run: stored ? parseResult(stored) : null, previous: earlier ? parseResult(earlier) : null, preferredModel: settings?.preferredModel || "built-in" });
    }),
  }),
  media: router({
    inspectMetadata: protectedProcedure.input(z.object({ filename: z.string().min(1).max(180), mime: z.enum(["image/jpeg", "image/png", "image/webp", "image/tiff"]), bytesBase64: z.string().min(1).max(16_800_000), mediaAuthorizationConfirmed: z.literal(true) })).mutation(async ({ input }) => {
      const bytes = Buffer.from(input.bytesBase64, "base64");
      return extractProvidedImageMetadata(bytes, input.mime, { mediaAuthorizationConfirmed: true });
    }),
  }),
});

export type AppRouter = typeof appRouter;
