import { markdownEn, type MarkdownDict } from "./en";
import { markdownZh } from "./zh";

export type { MarkdownDict };

export function getMarkdownDict(locale: string): MarkdownDict {
  const norm = String(locale || "en").toLowerCase();
  if (norm.startsWith("zh")) return markdownZh;
  return markdownEn;
}
