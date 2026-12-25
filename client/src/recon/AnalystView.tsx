import { useEffect, useRef, useState } from "react";
import Copy from "lucide-react/dist/esm/icons/copy";
import Loader2 from "lucide-react/dist/esm/icons/loader-2";
import Send from "lucide-react/dist/esm/icons/send";
import { toast } from "sonner";
import { MarkdownContent } from "@/components/MarkdownContent";
import { count, suggestedQuestions, type ReconResult } from "./model";
import type { AnalystMessage } from "./useAnalyst";

type Props = { result: ReconResult | null; running: boolean; signedIn: boolean; messages: AnalystMessage[]; pending: boolean; busy: boolean; onAsk: (question: string) => void; onClear: () => void; onCite: (ref: string) => void };

export function AnalystView({ result, running, signedIn, messages, pending, busy, onAsk, onClear, onCite }: Props) {
  const [draft, setDraft] = useState("");
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { if (messages.length) end.current?.scrollIntoView({ block: "nearest" }); }, [messages.length, pending]);
  if (!signedIn) return <section className="panel empty"><h2>Sign in to use the analyst</h2><p>It answers from your saved runs and links each claim to its evidence.</p></section>;
  if (running) return <section className="panel empty"><h2>The run is still collecting</h2><p>The analyst reads the finished evidence. Ask again when the run is done.</p></section>;
  const send = () => { const question = draft.trim(); if (!question || busy) return; onAsk(question); setDraft(""); };
  const copy = (text: string) => navigator.clipboard.writeText(text).then(() => toast.success("Answer copied."), () => toast.error("The browser blocked clipboard access."));
  return <section className="panel analyst">
    <header className="panel-head"><div><h2>Ask about this {result ? "run" : "topic"}</h2><p className="muted">{result ? `Answers come from ${count(result.findings?.length || 0, "stored finding")}. Select a reference such as F1 to open its evidence.` : "No run is open, so answers are general. Open a run from History to ask about its evidence."}</p></div>{messages.length ? <button type="button" className="button" disabled={busy} onClick={onClear}>Clear</button> : null}</header>
    <div className="chat-log" role="log" aria-label="Conversation">
      {messages.map((message, index) => message.role === "user" ? <p key={index} className="chat-question">{message.content}</p> : <article key={index} className="chat-answer">
        {message.failed ? <p className="notice notice-error">{message.content}</p> : <>
          <MarkdownContent content={message.content} onCite={message.grounded ? onCite : undefined} />
          {message.unsupported?.length ? <p className="notice notice-error"><strong>Not in this run's evidence:</strong> {message.unsupported.join(", ")}. Check before relying on it.</p> : null}
          <footer><span className="muted">{message.source}{message.steps?.length ? `. ${message.steps.join(", ")}` : ""}</span><button type="button" className="icon-button" aria-label="Copy answer" onClick={() => copy(message.content)}><Copy size={16} /></button></footer>
        </>}
      </article>)}
      {pending ? <p className="muted chat-wait" role="status"><Loader2 size={16} className="spin" /> Reading the evidence</p> : null}
      <div ref={end} />
    </div>
    <div className="suggestions">{suggestedQuestions(result).filter(question => !messages.some(item => item.content === question)).slice(0, messages.length ? 3 : 6).map(question => <button type="button" key={question} className="button" disabled={busy} onClick={() => onAsk(question)}>{question}</button>)}</div>
    <form className="chat-form" onSubmit={event => { event.preventDefault(); send(); }}>
      <textarea aria-label="Question" rows={2} maxLength={3000} placeholder={result ? "Ask about a host, a finding, or what to do next" : "Ask how to approach passive research"} value={draft} onChange={event => setDraft(event.target.value)} onKeyDown={event => { if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) { event.preventDefault(); send(); } }} />
      <button type="submit" className="button button-primary" disabled={!draft.trim() || busy}><Send size={16} /> Ask</button>
    </form>
  </section>;
}
