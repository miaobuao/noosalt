import { EditorSelection } from "@codemirror/state";
import type { EditorView } from "@codemirror/view";

export type MarkdownFormatAction =
  | "h1"
  | "h2"
  | "h3"
  | "bold"
  | "italic"
  | "strike"
  | "code"
  | "quote"
  | "bullet"
  | "task"
  | "codeblock"
  | "table"
  | "link"
  | "hr";

/**
 * Toggle symmetric inline wrapper markers (e.g. `**`, `*`, `~~`, `` ` ``).
 */
export function toggleInlineWrap(view: EditorView, marker: string): boolean {
  const { from, to } = view.state.selection.main;
  const len = marker.length;
  const selected = view.state.sliceDoc(from, to);

  // Unwrap if already wrapped just outside selection.
  if (
    from >= len &&
    to + len <= view.state.doc.length &&
    view.state.sliceDoc(from - len, from) === marker &&
    view.state.sliceDoc(to, to + len) === marker
  ) {
    view.dispatch({
      changes: [
        { from: from - len, to: from, insert: "" },
        { from: to, to: to + len, insert: "" },
      ],
      selection: EditorSelection.range(from - len, to - len),
    });
    view.focus();
    return true;
  }

  // Unwrap if marker is inside the selection itself.
  if (
    selected.length >= len * 2 &&
    selected.startsWith(marker) &&
    selected.endsWith(marker)
  ) {
    const inner = selected.slice(len, selected.length - len);
    view.dispatch({
      changes: { from, to, insert: inner },
      selection: EditorSelection.range(from, from + inner.length),
    });
    view.focus();
    return true;
  }

  const insert = `${marker}${selected}${marker}`;
  view.dispatch({
    changes: { from, to, insert },
    selection: EditorSelection.range(from + len, from + len + selected.length),
  });
  view.focus();
  return true;
}

export function toggleHeadingLevel(view: EditorView, level: 1 | 2 | 3): boolean {
  const main = view.state.selection.main;
  const line = view.state.doc.lineAt(main.head);
  const prefix = `${"#".repeat(level)} `;
  const existing = /^(#{1,6}\s+)/.exec(line.text);
  if (existing && existing[1]) {
    const oldLen = existing[1].length;
    if (existing[1] === prefix) {
      view.dispatch({
        changes: { from: line.from, to: line.from + oldLen, insert: "" },
      });
    } else {
      view.dispatch({
        changes: { from: line.from, to: line.from + oldLen, insert: prefix },
      });
    }
  } else {
    view.dispatch({
      changes: { from: line.from, to: line.from, insert: prefix },
    });
  }
  view.focus();
  return true;
}

export function toggleLinePrefix(view: EditorView, prefix: string): boolean {
  const { from, to } = view.state.selection.main;
  const startLine = view.state.doc.lineAt(from).number;
  const endLine = view.state.doc.lineAt(to).number;
  const changes: { from: number; to: number; insert: string }[] = [];

  let allPrefixed = true;
  for (let n = startLine; n <= endLine; n++) {
    const line = view.state.doc.line(n);
    if (!line.text.startsWith(prefix)) {
      allPrefixed = false;
      break;
    }
  }

  for (let n = startLine; n <= endLine; n++) {
    const line = view.state.doc.line(n);
    if (allPrefixed) {
      changes.push({
        from: line.from,
        to: line.from + prefix.length,
        insert: "",
      });
    } else {
      changes.push({
        from: line.from,
        to: line.from,
        insert: prefix,
      });
    }
  }

  view.dispatch({ changes });
  view.focus();
  return true;
}

export function insertMarkdownLink(view: EditorView): boolean {
  const { from, to } = view.state.selection.main;
  const selected = view.state.sliceDoc(from, to);
  if (/^https?:\/\/\S+$/.test(selected)) {
    const insert = `[link](${selected})`;
    view.dispatch({
      changes: { from, to, insert },
      selection: EditorSelection.range(from + 1, from + 5),
    });
  } else {
    const label = selected || "link";
    const insert = `[${label}](https://)`;
    const urlStart = from + label.length + 3;
    view.dispatch({
      changes: { from, to, insert },
      selection: EditorSelection.range(urlStart, urlStart + 8),
    });
  }
  view.focus();
  return true;
}

export function insertCodeBlock(view: EditorView): boolean {
  const { from, to } = view.state.selection.main;
  const selected = view.state.sliceDoc(from, to);
  const line = view.state.doc.lineAt(from);
  const needsLeadingNewline = from > line.from;
  const lead = needsLeadingNewline ? "\n" : "";
  const body = selected || "";
  const insert = `${lead}\`\`\`\n${body}\n\`\`\`\n`;
  const cursorPos = from + lead.length + 3;
  view.dispatch({
    changes: { from, to, insert },
    selection: EditorSelection.cursor(cursorPos),
  });
  view.focus();
  return true;
}

export function insertMarkdownTable(view: EditorView): boolean {
  const { from, to } = view.state.selection.main;
  const line = view.state.doc.lineAt(from);
  const lead = line.text.trim().length > 0 ? "\n\n" : "";
  const table = `${lead}| Column 1 | Column 2 | Column 3 |\n| --- | --- | --- |\n| Cell 1 | Cell 2 | Cell 3 |\n`;
  const firstHeaderStart = from + lead.length + 2;
  view.dispatch({
    changes: { from, to, insert: table },
    selection: EditorSelection.range(firstHeaderStart, firstHeaderStart + 8),
  });
  view.focus();
  return true;
}

export function insertHorizontalRule(view: EditorView): boolean {
  const { from, to } = view.state.selection.main;
  const line = view.state.doc.lineAt(from);
  const lead = line.text.trim().length > 0 ? "\n\n" : "";
  const insert = `${lead}---\n\n`;
  view.dispatch({
    changes: { from, to, insert },
    selection: EditorSelection.cursor(from + insert.length),
  });
  view.focus();
  return true;
}

export function applyMarkdownFormat(
  view: EditorView,
  action: MarkdownFormatAction,
): boolean {
  switch (action) {
    case "h1":
      return toggleHeadingLevel(view, 1);
    case "h2":
      return toggleHeadingLevel(view, 2);
    case "h3":
      return toggleHeadingLevel(view, 3);
    case "bold":
      return toggleInlineWrap(view, "**");
    case "italic":
      return toggleInlineWrap(view, "*");
    case "strike":
      return toggleInlineWrap(view, "~~");
    case "code":
      return toggleInlineWrap(view, "`");
    case "quote":
      return toggleLinePrefix(view, "> ");
    case "bullet":
      return toggleLinePrefix(view, "- ");
    case "task":
      return toggleLinePrefix(view, "- [ ] ");
    case "codeblock":
      return insertCodeBlock(view);
    case "table":
      return insertMarkdownTable(view);
    case "link":
      return insertMarkdownLink(view);
    case "hr":
      return insertHorizontalRule(view);
  }
}
