/** Inventories that exports and run comparison need whole. */
const LONG_LISTS = new Set(["hosts", "vulnerabilities"]);

export function compactValue(value: unknown, depth = 0, keepInventories = false, limit = 80): unknown {
  if (typeof value === "string") return value.length > 4_000 ? `${value.slice(0, 4_000)}… [truncated ${value.length - 4_000} characters]` : value;
  if (value === null || typeof value !== "object") return value;
  if (depth >= 6) return "[nested evidence truncated]";
  if (Array.isArray(value)) {
    const items = value.slice(0, limit).map(item => compactValue(item, depth + 1, keepInventories));
    return value.length > limit ? [...items, `[${value.length - limit} additional item(s) omitted]`] : items;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  const keyLimit = 60;
  const compacted = Object.fromEntries(entries.slice(0, keyLimit).map(([key, item]) => [key, compactValue(item, depth + 1, keepInventories, keepInventories && LONG_LISTS.has(key) ? 500 : 80)])) as Record<string, unknown>;
  if (entries.length > keyLimit) compacted._truncatedKeys = `${entries.length - keyLimit} additional key(s) omitted`;
  return compacted;
}
