import { invokeLLM, type Message, type Tool, type ToolCall } from "../_core/llm";
import { ENV } from "../_core/env";

export type ModelMessage = Message & { tool_calls?: ToolCall[] };
type Reply = { content: string; toolCalls: ToolCall[] };
type Provider = { label: string; call: (messages: ModelMessage[], tools?: Tool[]) => Promise<Reply> };

const readReply = (payload: { choices?: Array<{ message?: { content?: unknown; tool_calls?: ToolCall[] } }> }): Reply => {
  const message = payload.choices?.[0]?.message;
  return { content: typeof message?.content === "string" ? message.content.trim() : "", toolCalls: message?.tool_calls || [] };
};

/** Any service that speaks the OpenAI chat format, including a local Ollama or vLLM. */
function compatible(label: string, endpoint: string, model: string, key: string): Provider {
  return { label, call: async (messages, tools) => {
    const response = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json", ...(key ? { authorization: `Bearer ${key}` } : {}) }, body: JSON.stringify({ model, messages, temperature: 0.2, ...(tools?.length ? { tools } : {}) }), signal: AbortSignal.timeout(60_000) });
    if (!response.ok) throw new Error(`${label} returned ${response.status}`);
    return readReply(await response.json());
  } };
}

const custom = () => ENV.externalLlmBaseUrl && ENV.externalLlmModel ? compatible(ENV.externalLlmModel, `${ENV.externalLlmBaseUrl.replace(/\/+$/, "")}/chat/completions`, ENV.externalLlmModel, ENV.externalLlmApiKey) : null;
function hosted(name?: string, model?: string) {
  // With a custom endpoint the key belongs to that endpoint, so it must not go to anyone else.
  if (!ENV.externalLlmApiKey || ENV.externalLlmBaseUrl) return null;
  // The key decides the service, so a mismatched preference cannot send it to the wrong company.
  const groq = ENV.externalLlmApiKey.startsWith("gsk_");
  if (name !== (groq ? "groq" : "openai")) model = undefined;
  return groq ? compatible("Groq", "https://api.groq.com/openai/v1/chat/completions", model || "llama-3.3-70b-versatile", ENV.externalLlmApiKey) : compatible("OpenAI", "https://api.openai.com/v1/chat/completions", model || "gpt-4o-mini", ENV.externalLlmApiKey);
}
const builtIn = (model?: string): Provider | null => ENV.forgeApiKey ? { label: "Built-in model", call: async (messages, tools) => readReply(await invokeLLM({ model, messages, tools })) } : null;

/** The analyst's choice if it is configured, otherwise whichever provider is. */
export function resolveProvider(preferred = "built-in"): Provider | null {
  const [kind, name, ...rest] = preferred.split(":");
  const chosen = kind === "external" ? name === "custom" ? custom() : hosted(name, rest.join(":")) : builtIn(preferred.startsWith("built-in:") ? preferred.slice(9) : undefined);
  return chosen || custom() || hosted() || builtIn();
}

export async function completeAnalysis(messages: ModelMessage[], preferred = "built-in") {
  const provider = resolveProvider(preferred);
  if (!provider) throw new Error("No AI provider is configured.");
  const { content } = await provider.call(messages);
  if (!content) throw new Error(`${provider.label} returned no content.`);
  return content;
}
