import { useState } from "react";

const words = (key: string) => key.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_-]/g, " ").replace(/^./, char => char.toUpperCase());
const isScalar = (value: unknown) => value === null || typeof value !== "object";
const isEmpty = (value: unknown) => value === null || value === undefined || value === "" || (Array.isArray(value) && value.length === 0) || (typeof value === "object" && Object.keys(value as object).length === 0);

function Scalar({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <span className="muted">none</span>;
  if (typeof value === "boolean") return <>{value ? "yes" : "no"}</>;
  const text = String(value);
  return /^https?:\/\/[^\s]+$/.test(text) ? <a href={text} target="_blank" rel="noreferrer">{text}</a> : <>{text}</>;
}

/** One table cell: nested values collapse to a short readable form. */
function Cell({ value }: { value: unknown }) {
  if (isScalar(value)) return <Scalar value={value} />;
  if (isEmpty(value)) return <span className="muted">none</span>;
  if (Array.isArray(value)) return value.every(isScalar) ? <>{value.slice(0, 8).join(", ")}{value.length > 8 ? ` and ${value.length - 8} more` : ""}</> : <>{value.length} items</>;
  return <>{Object.entries(value as object).filter(([, item]) => isScalar(item) && !isEmpty(item)).slice(0, 4).map(([key, item]) => `${words(key)}: ${String(item)}`).join("; ")}</>;
}

function More({ shown, total, onClick }: { shown: number; total: number; onClick: () => void }) {
  return total > shown ? <button type="button" className="link-button" onClick={onClick}>Show all {total}</button> : null;
}

function List({ items }: { items: unknown[] }) {
  const [all, setAll] = useState(false);
  const rows = items.filter(item => item && typeof item === "object" && !Array.isArray(item)) as Array<Record<string, unknown>>;
  const limit = all ? Infinity : rows.length ? 15 : 40;
  if (rows.length && rows.length >= items.length - 1) {
    const columns = Array.from(new Set(rows.slice(0, 50).flatMap(row => Object.keys(row)))).filter(key => rows.some(row => !isEmpty(row[key]))).slice(0, 7);
    return <><div className="table-scroll"><table className="data-table"><thead><tr>{columns.map(key => <th key={key} scope="col">{words(key)}</th>)}</tr></thead><tbody>{rows.slice(0, limit).map((row, index) => <tr key={index}>{columns.map(key => <td key={key}><Cell value={row[key]} /></td>)}</tr>)}</tbody></table></div><More shown={limit} total={rows.length} onClick={() => setAll(true)} /></>;
  }
  return <><ul className="chips">{items.slice(0, limit).map((item, index) => <li key={index}><Cell value={item} /></li>)}</ul><More shown={limit} total={items.length} onClick={() => setAll(true)} /></>;
}

function Value({ value, depth }: { value: unknown; depth: number }) {
  if (isScalar(value)) return <Scalar value={value} />;
  if (Array.isArray(value)) return <List items={value} />;
  return depth > 2 ? <Cell value={value} /> : <Fields data={value as Record<string, unknown>} depth={depth + 1} />;
}

function Fields({ data, depth = 0 }: { data: Record<string, unknown>; depth?: number }) {
  return <dl className="fields">{Object.entries(data).filter(([, value]) => !isEmpty(value)).map(([key, value]) => <div key={key} className={isScalar(value) ? "" : "field-block"}><dt>{words(key)}</dt><dd><Value value={value} depth={depth} /></dd></div>)}</dl>;
}

/** Structured evidence as fields and tables, with the raw record one click away. */
export function EvidenceData({ data }: { data: Record<string, unknown> }) {
  const [raw, setRaw] = useState(false);
  return <div className="evidence-data"><Fields data={data} /><button type="button" className="link-button" aria-expanded={raw} onClick={() => setRaw(!raw)}>{raw ? "Hide raw record" : "Show raw record"}</button>{raw ? <pre>{JSON.stringify(data, null, 2)}</pre> : null}</div>;
}
