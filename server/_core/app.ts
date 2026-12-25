import express from "express";
import { createExpressMiddleware } from "@trpc/server/adapters/express";
import { githubEnabled, registerGithubRoutes } from "./github";
import { registerOAuthRoutes } from "./oauth";
import { registerStorageProxy } from "./storageProxy";
import { appRouter } from "../routers";
import { createContext } from "./context";
import { registerReconStream } from "../recon/routes";

/**
 * Creates the HTTP application shared by the long-running development server
 * and the Vercel serverless adapter. Static-file delivery remains a concern of
 * the respective runtime so API execution never exposes the server bundle.
 */
export function createApiApp() {
  const app = express();

  app.use(express.json({ limit: "50mb" }));
  app.use(express.urlencoded({ limit: "50mb", extended: true }));

  registerStorageProxy(app);
  registerGithubRoutes(app);
  // Manus accepts any account, which would bypass the GitHub allowed list.
  if (!githubEnabled()) registerOAuthRoutes(app);
  registerReconStream(app);
  app.use(
    "/api/trpc",
    createExpressMiddleware({
      router: appRouter,
      createContext,
    })
  );

  return app;
}
