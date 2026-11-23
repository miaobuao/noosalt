import { SearchQuery } from "@codemirror/search";
import type { EditorState } from "@codemirror/state";

export interface FindQueryState {
  search: string;
  replace: string;
  caseSensitive: boolean;
  wholeWord: boolean;
  regexp: boolean;
}

export interface SearchStats {
  activeIndex: number; // 1-based when > 0
  total: number;
  invalidRegex: boolean;
}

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
    return { activeIndex: 0, total: 0, invalidRegex: false };
  }
  if (!query.valid) {
    return { activeIndex: 0, total: 0, invalidRegex: raw.regexp };
  }
  const cursor = query.getCursor(state);
  const main = state.selection.main;
  let total = 0;
  let activeIndex = 0;
  let step = cursor.next();
  while (!step.done && total < MAX_COUNTED_MATCHES) {
    total++;
    const { from, to } = step.value;
    if (
      activeIndex === 0 &&
      ((from === main.from && to === main.to) ||
        (main.empty && main.head >= from && main.head <= to))
    ) {
      activeIndex = total;
    }
    step = cursor.next();
  }
  return { activeIndex, total, invalidRegex: false };
}
