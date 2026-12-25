import React from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

type MarkdownContentProps = { content: string; className?: string; /** Turns references such as [F3] into buttons. */ onCite?: (ref: string) => void };

function safeHref(value?: string) {
  return value && /^https?:\/\//i.test(value) ? value : undefined;
}
const linkCitations = (content: string) => content.replace(/\[(F\d+)\](?![(:])/g, "[$1](#$1)");

export function MarkdownContent({ content, className = "", onCite }: MarkdownContentProps) {
  return <div className={`analyst-markdown ${className}`.trim()}>
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      skipHtml
      components={{
        a: ({ href, children }) => onCite && /^#F\d+$/.test(href || "")
          ? <button type="button" className="cite" aria-label={`Open evidence ${href!.slice(1)}`} onClick={() => onCite(href!.slice(1))}>{children}</button>
          : <a href={safeHref(href)} target="_blank" rel="noreferrer">{children}</a>,
        code: ({ className: codeClass, children }) => <code className={codeClass}>{children}</code>,
      }}
    >
      {onCite ? linkCitations(content) : content}
    </ReactMarkdown>
  </div>;
}
