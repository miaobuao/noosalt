import { SearchQuery } from "@codemirror/search";
import type { EditorState } from "@codemirror/state";

export interface FindQueryState {
  search: string;
  replace: string;
  caseSensitive: boolean;
  wholeWord: boolean;
  regexp: boolean;
}

export type SearchStats =
  | { kind: "empty" }
  | { kind: "invalid-regex" }
  | { kind: "matches"; total: number; activeIndex: number | null };

export const EMPTY_SEARCH_STATS: SearchStats = { kind: "empty" };

const MAX_COUNTED_MATCHES = 10_000;

export function buildSearchQuery(q: FindQueryState): SearchQuery {
  return new SearchQuery({
    search: q.search,
    caseSensitive: q.caseSensitive,
    wholeWord: q.wholeWord,
    regexp: q.regexp,
    literal: !q.regexp,
    replace: q.replace,
  });
}

export function computeSearchStats(
  state: EditorState,
  query: SearchQuery,
  raw: FindQueryState,
): SearchStats {
  if (!raw.search) {
    return { kind: "empty" };
  }
  if (!query.valid) {
    return raw.regexp
      ? { kind: "invalid-regex" }
      : { kind: "matches", total: 0, activeIndex: null };
  }
  const cursor = query.getCursor(state);
  const main = state.selection.main;
  let total = 0;
  let activeIndex: number | null = null;
  let step = cursor.next();
  while (!step.done && total < MAX_COUNTED_MATCHES) {
    total++;
    const { from, to } = step.value;
    if (
      activeIndex === null &&
      ((from === main.from && to === main.to) ||
        (main.empty && main.head >= from && main.head <= to))
    ) {
      activeIndex = total;
    }
    step = cursor.next();
  }
  return { kind: "matches", total, activeIndex };
}
