import { useCallback, useEffect, useState } from "react";
import { trpc } from "@/lib/trpc";

export type AnalystMessage = { role: "user" | "assistant"; content: string; source?: string; grounded?: boolean; unsupported?: string[]; steps?: string[]; failed?: boolean };
const GENERAL = "general";

/** One conversation per run. It lives above the views, so opening a cited finding does not lose it. */
export function useAnalyst(userId: number | string | undefined) {
  const [chats, setChats] = useState<Record<string, AnalystMessage[]>>({});
  const [pending, setPending] = useState<string | null>(null);
  const { mutateAsync } = trpc.ai.chat.useMutation();
  useEffect(() => { setChats({}); setPending(null); }, [userId]);
  const messagesFor = (runId: string | null) => chats[runId || GENERAL] || [];
  const ask = useCallback(async (runId: string | null, content: string) => {
    const key = runId || GENERAL;
    const next: AnalystMessage[] = [...(chats[key] || []), { role: "user", content }];
    const append = (message: AnalystMessage) => setChats(previous => ({ ...previous, [key]: [...(previous[key] || []), message] }));
    setChats(previous => ({ ...previous, [key]: next })); setPending(key);
    try {
      // The endpoint takes the last twelve turns of up to 6,000 characters.
      const reply = await mutateAsync({ runId: runId || undefined, messages: next.filter(item => !item.failed).slice(-12).map(item => ({ role: item.role, content: item.content.slice(0, 6000) })) });
      append({ role: "assistant", ...reply });
    } catch (error) {
      append({ role: "assistant", failed: true, content: error instanceof Error ? error.message : "The analyst could not answer." });
    } finally { setPending(null); }
  }, [chats, mutateAsync]);
  return { messagesFor, ask, pendingFor: (runId: string | null) => pending === (runId || GENERAL), busy: pending !== null, clear: (runId: string | null) => setChats(previous => ({ ...previous, [runId || GENERAL]: [] })) };
}
