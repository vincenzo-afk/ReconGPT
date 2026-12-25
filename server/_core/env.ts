// The lower-case names are the ones already used in the Vercel project.
export const ENV = {
  appId: process.env.VITE_APP_ID ?? "",
  cookieSecret: process.env.JWT_SECRET ?? "",
  databaseUrl: process.env.DATABASE_URL ?? "",
  oAuthServerUrl: process.env.OAUTH_SERVER_URL ?? "",
  ownerOpenId: process.env.OWNER_OPEN_ID ?? "",
  githubClientId: process.env.GITHUB_CLIENT_ID ?? "",
  githubClientSecret: process.env.GITHUB_CLIENT_SECRET ?? "",
  /** Usernames or numeric account IDs, separated by commas. */
  githubAllowedUsers: (process.env.GITHUB_ALLOWED_USERS ?? "").split(",").map(item => item.trim().toLowerCase()).filter(Boolean),
  isProduction: process.env.NODE_ENV === "production",
  forgeApiUrl: process.env.BUILT_IN_FORGE_API_URL ?? "",
  forgeApiKey: process.env.BUILT_IN_FORGE_API_KEY ?? "",
  shodanApiKey: process.env.SHODAN_API_KEY || process.env.shodanKey || "",
  virustotalApiKey: process.env.VIRUSTOTAL_API_KEY || process.env.vtKey || "",
  abuseIpdbApiKey: process.env.ABUSEIPDB_API_KEY || process.env.abuseKey || "",
  urlscanApiKey: process.env.URLSCAN_API_KEY || process.env.urlscanKey || "",
  ipinfoToken: process.env.IPINFO_API_KEY || process.env.IPINFO_TOKEN || process.env.ipinfoToken || "",
  activeChecksEnabled: process.env.ACTIVE_CHECKS_ENABLED === "true",
  // groqKey belongs to Groq, so it is never sent to a custom endpoint.
  externalLlmApiKey: process.env.EXTERNAL_LLM_API_KEY || (process.env.EXTERNAL_LLM_BASE_URL ? "" : process.env.groqKey) || "",
  /** OpenAI-compatible base URL, for example http://localhost:11434/v1 for Ollama. */
  externalLlmBaseUrl: process.env.EXTERNAL_LLM_BASE_URL ?? "",
  externalLlmModel: process.env.EXTERNAL_LLM_MODEL ?? "",
} as const;
