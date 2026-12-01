import { syntaxTree } from "@codemirror/language";
import {
  EditorSelection,
  EditorState,
  StateField,
  type Extension,
  type Range,
} from "@codemirror/state";
import {
  Decoration,
  EditorView,
  WidgetType,
  type DecorationSet,
} from "@codemirror/view";
import {
  isMermaidLanguage,
  mountMermaidSvgInto,
  renderMermaidSvg,
} from "@spacekernel/ui/mermaid";
import { parseMarkdownTable, type ParsedMarkdownTable } from "./markdownUtils";

export interface LivePreviewOptions {
  readingOnly: boolean;
  writable: boolean;
  clickToEditTableHint: string;
  clickToEditDiagramHint: string;
}

class CheckboxWidget extends WidgetType {
  constructor(
    readonly checked: boolean,
    readonly pos: number,
    readonly writable: boolean,
  ) {
    super();
  }

  override eq(other: CheckboxWidget): boolean {
    return (
      other.checked === this.checked &&
      other.pos === this.pos &&
      other.writable === this.writable
    );
  }

  override toDOM(view: EditorView): HTMLElement {
    const label = document.createElement("label");
    label.className = `cm-md-checkbox-wrap${this.checked ? " checked" : ""}`;
    const input = document.createElement("input");
    input.type = "checkbox";
    input.className = "cm-md-checkbox";
    input.checked = this.checked;
    input.disabled = !this.writable;
    input.setAttribute("aria-label", this.checked ? "Completed task" : "Task");
    input.addEventListener("mousedown", (e) => {
      e.preventDefault();
    });
    input.addEventListener("change", () => {
      if (!this.writable) return;
      const current = view.state.sliceDoc(this.pos, this.pos + 3);
      if (current !== "[ ]" && current !== "[x]" && current !== "[X]") return;
      view.dispatch({
        changes: {
          from: this.pos,
          to: this.pos + 3,
          insert: this.checked ? "[ ]" : "[x]",
        },
      });
    });
    label.appendChild(input);
    return label;
  }

  override ignoreEvent(): boolean {
    return true;
  }
}

class BulletWidget extends WidgetType {
  override eq(): boolean {
    return true;
  }

  override toDOM(): HTMLElement {
    const span = document.createElement("span");
    span.className = "cm-md-bullet";
    span.setAttribute("aria-hidden", "true");
    span.textContent = "•";
    return span;
  }
}

class HorizontalRuleWidget extends WidgetType {
  override eq(): boolean {
    return true;
  }

  override toDOM(): HTMLElement {
    const wrap = document.createElement("div");
    wrap.className = "cm-md-hr-wrap";
    const hr = document.createElement("hr");
    hr.className = "cm-md-hr";
    wrap.appendChild(hr);
    return wrap;
  }
}

class CodeLangBadgeWidget extends WidgetType {
  constructor(readonly lang: string) {
    super();
  }

  override eq(other: CodeLangBadgeWidget): boolean {
    return other.lang === this.lang;
  }

  override toDOM(): HTMLElement {
    const badge = document.createElement("span");
    badge.className = "cm-md-code-lang";
    badge.textContent = this.lang;
    return badge;
  }
}

/**
 * Safely render simple inline markdown (`**bold**`, `*italic*`, `` `code` ``, `~~strike~~`)
 * into DOM nodes without ever touching `innerHTML`.
 */
function appendSafeInlineCell(container: HTMLElement, raw: string): void {
  const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*|~~[^~]+~~|\*[^*]+\*)/g;
  let lastIndex = 0;
  let match = tokenRe.exec(raw);
  while (match !== null) {
    if (match.index > lastIndex) {
      container.appendChild(
        document.createTextNode(raw.slice(lastIndex, match.index)),
      );
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      const el = document.createElement("code");
      el.className = "cm-md-code";
      el.textContent = token.slice(1, -1);
      container.appendChild(el);
    } else if (token.startsWith("**") && token.endsWith("**")) {
      const el = document.createElement("strong");
      el.textContent = token.slice(2, -2);
      container.appendChild(el);
    } else if (token.startsWith("~~") && token.endsWith("~~")) {
      const el = document.createElement("del");
      el.textContent = token.slice(2, -2);
      container.appendChild(el);
    } else if (token.startsWith("*") && token.endsWith("*")) {
      const el = document.createElement("em");
      el.textContent = token.slice(1, -1);
      container.appendChild(el);
    } else {
      container.appendChild(document.createTextNode(token));
    }
    lastIndex = match.index + token.length;
    match = tokenRe.exec(raw);
  }
  if (lastIndex < raw.length) {
    container.appendChild(document.createTextNode(raw.slice(lastIndex)));
  }
}

class TableWidget extends WidgetType {
  constructor(
    readonly raw: string,
    readonly parsed: ParsedMarkdownTable,
    readonly tableFrom: number,
    readonly readingOnly: boolean,
    readonly clickHint: string,
  ) {
    super();
  }

  override eq(other: TableWidget): boolean {
    return (
      other.raw === this.raw &&
      other.tableFrom === this.tableFrom &&
      other.readingOnly === this.readingOnly
    );
  }

  override toDOM(view: EditorView): HTMLElement {
    const wrap = document.createElement("div");
    wrap.className = "cm-md-table-wrap";
    if (!this.readingOnly) {
      wrap.title = this.clickHint;
      wrap.addEventListener("mousedown", (e) => {
        e.preventDefault();
        view.dispatch({
          selection: EditorSelection.cursor(this.tableFrom),
        });
        view.focus();
      });
    }

    const table = document.createElement("table");
    table.className = "cm-md-table";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    this.parsed.headers.forEach((cell, i) => {
      const th = document.createElement("th");
      th.style.textAlign = this.parsed.alignments[i] ?? "left";
      appendSafeInlineCell(th, cell);
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    if (this.parsed.rows.length > 0) {
      const tbody = document.createElement("tbody");
      for (const row of this.parsed.rows) {
        const tr = document.createElement("tr");
        row.forEach((cell, i) => {
          const td = document.createElement("td");
          td.style.textAlign = this.parsed.alignments[i] ?? "left";
          appendSafeInlineCell(td, cell);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
    }

    wrap.appendChild(table);
    return wrap;
  }

  override ignoreEvent(): boolean {
    return !this.readingOnly;
  }
}

class MermaidWidget extends WidgetType {
  private disposed = false;

  constructor(
    readonly source: string,
    readonly blockFrom: number,
    readonly readingOnly: boolean,
    readonly clickHint: string,
  ) {
    super();
  }

  override eq(other: MermaidWidget): boolean {
    return (
      other.source === this.source &&
      other.blockFrom === this.blockFrom &&
      other.readingOnly === this.readingOnly
    );
  }

  override toDOM(view: EditorView): HTMLElement {
    const wrap = document.createElement("div");
    wrap.className = "cm-md-mermaid-wrap";
    wrap.setAttribute("data-mermaid-widget", "true");
    wrap.setAttribute("data-mermaid-rendered", "false");
    if (!this.readingOnly) {
      wrap.title = this.clickHint;
      wrap.addEventListener("mousedown", (e) => {
        e.preventDefault();
        view.dispatch({
          selection: EditorSelection.cursor(this.blockFrom),
        });
        view.focus();
      });
    }

    const fallbackPre = document.createElement("pre");
    fallbackPre.className = "cm-md-mermaid-fallback";
    const fallbackCode = document.createElement("code");
    fallbackCode.textContent = this.source;
    fallbackPre.appendChild(fallbackCode);
    wrap.appendChild(fallbackPre);

    void renderMermaidSvg(this.source).then((result) => {
      if (this.disposed || !result.ok) return;
      const canvas = document.createElement("div");
      canvas.className = "ns-mermaid-canvas cm-md-mermaid-canvas";
      if (!mountMermaidSvgInto(canvas, result.svg)) return;
      wrap.replaceChildren(canvas);
      wrap.setAttribute("data-mermaid-rendered", "true");
      view.requestMeasure();
    });

    return wrap;
  }

  override destroy(): void {
    this.disposed = true;
  }

  override ignoreEvent(): boolean {
    return !this.readingOnly;
  }
}

function selectionTouchesRange(
  state: EditorState,
  from: number,
  to: number,
): boolean {
  for (const r of state.selection.ranges) {
    if (r.from <= to && r.to >= from) return true;
  }
  return false;
}

function selectionTouchesLineRange(
  state: EditorState,
  from: number,
  to: number,
): boolean {
  const startLine = state.doc.lineAt(from).from;
  const endLine = state.doc.lineAt(to).to;
  return selectionTouchesRange(state, startLine, endLine);
}

function findFrontmatterRange(state: EditorState): { from: number; to: number } | null {
  if (state.doc.lines < 3) return null;
  const first = state.doc.line(1);
  if (first.text.trim() !== "---") return null;
  const maxScan = Math.min(state.doc.lines, 80);
  for (let n = 2; n <= maxScan; n++) {
    const line = state.doc.line(n);
    const t = line.text.trim();
    if (t === "---" || t === "...") {
      return { from: first.from, to: line.to };
    }
  }
  return null;
}

function buildLiveDecorations(
  state: EditorState,
  opts: LivePreviewOptions,
): DecorationSet {
  const decos: Range<Decoration>[] = [];
  const doc = state.doc;

  const frontmatter = findFrontmatterRange(state);
  if (frontmatter) {
    const startLine = doc.lineAt(frontmatter.from).number;
    const endLine = doc.lineAt(frontmatter.to).number;
    for (let n = startLine; n <= endLine; n++) {
      const line = doc.line(n);
      const cls =
        n === startLine
          ? "cm-md-frontmatter cm-md-frontmatter-start"
          : n === endLine
            ? "cm-md-frontmatter cm-md-frontmatter-end"
            : "cm-md-frontmatter";
      decos.push(Decoration.line({ class: cls }).range(line.from));
    }
  }

  const tree = syntaxTree(state);

  tree.iterate({
    enter(node) {
      const { from, to, name } = node;
      if (frontmatter && from >= frontmatter.from && to <= frontmatter.to) {
        return false;
      }

      // GFM Table -> visual TableWidget when cursor is outside (or Reading Mode).
      if (name === "Table") {
        const active =
          !opts.readingOnly && selectionTouchesLineRange(state, from, to);
        if (!active) {
          const raw = doc.sliceString(from, to);
          const parsed = parseMarkdownTable(raw);
          if (parsed) {
            decos.push(
              Decoration.replace({
                widget: new TableWidget(
                  raw,
                  parsed,
                  from,
                  opts.readingOnly,
                  opts.clickToEditTableHint,
                ),
                block: true,
              }).range(from, to),
            );
            return false;
          }
        }
        return true;
      }

      // Horizontal rule -> clean hairline widget when inactive.
      if (name === "HorizontalRule") {
        const active =
          !opts.readingOnly && selectionTouchesLineRange(state, from, to);
        if (!active) {
          decos.push(
            Decoration.replace({
              widget: new HorizontalRuleWidget(),
              block: false,
            }).range(from, to),
          );
        } else {
          decos.push(Decoration.mark({ class: "cm-md-syntax" }).range(from, to));
        }
        return false;
      }

      // ATX Headings (# .. ######)
      if (name.startsWith("ATXHeading")) {
        const level = Number.parseInt(name.slice("ATXHeading".length), 10);
        if (level >= 1 && level <= 6) {
          const line = doc.lineAt(from);
          decos.push(
            Decoration.line({ class: `cm-md-h cm-md-h${level}` }).range(
              line.from,
            ),
          );
          const active =
            !opts.readingOnly && selectionTouchesLineRange(state, from, to);
          const headerMark = node.node.getChild("HeaderMark");
          if (headerMark) {
            const hideEnd =
              headerMark.to < line.to &&
              doc.sliceString(headerMark.to, headerMark.to + 1) === " "
                ? headerMark.to + 1
                : headerMark.to;
            if (!active) {
              decos.push(Decoration.replace({}).range(headerMark.from, hideEnd));
            } else {
              decos.push(
                Decoration.mark({ class: "cm-md-syntax" }).range(
                  headerMark.from,
                  headerMark.to,
                ),
              );
            }
          }
        }
        return true;
      }

      // Blockquote lines & `>` marker hiding
      if (name === "Blockquote") {
        const startLine = doc.lineAt(from).number;
        const endLine = doc.lineAt(to).number;
        for (let n = startLine; n <= endLine; n++) {
          const line = doc.line(n);
          const cls =
            n === startLine && n === endLine
              ? "cm-md-quote cm-md-quote-single"
              : n === startLine
                ? "cm-md-quote cm-md-quote-start"
                : n === endLine
                  ? "cm-md-quote cm-md-quote-end"
                  : "cm-md-quote";
          decos.push(Decoration.line({ class: cls }).range(line.from));
        }
        return true;
      }

      if (name === "QuoteMark") {
        const line = doc.lineAt(from);
        const active =
          !opts.readingOnly && selectionTouchesLineRange(state, from, to);
        const hideEnd =
          to < line.to && doc.sliceString(to, to + 1) === " " ? to + 1 : to;
        if (!active) {
          decos.push(Decoration.replace({}).range(from, hideEnd));
        } else {
          decos.push(Decoration.mark({ class: "cm-md-syntax" }).range(from, to));
        }
        return false;
      }

      // Fenced Code Blocks (Mermaid diagram widget when inactive, otherwise code card)
      if (name === "FencedCode") {
        const startLine = doc.lineAt(from).number;
        const endLine = doc.lineAt(to).number;
        const active =
          !opts.readingOnly && selectionTouchesLineRange(state, from, to);
        const openLine = doc.line(startLine);
        const closeLine = doc.line(endLine);
        const infoNode = node.node.getChild("CodeInfo");
        const langLabel = infoNode
          ? doc.sliceString(infoNode.from, infoNode.to).trim()
          : "";

        if (
          !active &&
          isMermaidLanguage(langLabel) &&
          endLine > startLine + 1 &&
          /^\s*(?:`{3,}|~{3,})\s*$/.test(closeLine.text)
        ) {
          const innerFrom = doc.line(startLine + 1).from;
          const innerTo = doc.line(endLine - 1).to;
          const source = doc.sliceString(innerFrom, innerTo);
          if (source.trim().length > 0) {
            decos.push(
              Decoration.replace({
                widget: new MermaidWidget(
                  source,
                  from,
                  opts.readingOnly,
                  opts.clickToEditDiagramHint,
                ),
                block: true,
              }).range(from, to),
            );
            return false;
          }
        }

        for (let n = startLine; n <= endLine; n++) {
          const line = doc.line(n);
          const parts = ["cm-md-codeblock"];
          if (n === startLine) parts.push("cm-md-codeblock-start");
          if (n === endLine) parts.push("cm-md-codeblock-end");
          if (!active && (n === startLine || n === endLine)) {
            parts.push("cm-md-codeblock-fence-muted");
          }
          decos.push(Decoration.line({ class: parts.join(" ") }).range(line.from));
        }

        if (!active) {
          if (openLine.from < openLine.to) {
            decos.push(
              Decoration.replace({
                widget: langLabel
                  ? new CodeLangBadgeWidget(langLabel)
                  : undefined,
              }).range(openLine.from, openLine.to),
            );
          }
          if (endLine > startLine && closeLine.from < closeLine.to) {
            decos.push(
              Decoration.replace({}).range(closeLine.from, closeLine.to),
            );
          }
        }
        return true;
      }

      // Task list checkbox (`- [ ]` / `- [x]`)
      if (name === "TaskMarker") {
        const raw = doc.sliceString(from, to);
        const checked = raw === "[x]" || raw === "[X]";
        decos.push(
          Decoration.replace({
            widget: new CheckboxWidget(checked, from, opts.writable),
          }).range(from, to),
        );
        if (checked) {
          const line = doc.lineAt(to);
          if (to < line.to) {
            decos.push(
              Decoration.mark({ class: "cm-md-task-done" }).range(to, line.to),
            );
          }
        }
        return false;
      }

      // List item marker (`-`, `*`, `+`)
      if (name === "ListMark") {
        const raw = doc.sliceString(from, to);
        if (raw === "-" || raw === "*" || raw === "+") {
          const line = doc.lineAt(from);
          const after = doc.sliceString(to, Math.min(line.to, to + 5));
          const isTaskLine = /^\s*\[[ xX]\]/.test(after);
          const active =
            !opts.readingOnly && selectionTouchesLineRange(state, from, to);
          if (isTaskLine) {
            // Hide the `- ` prefix before interactive checkbox when inactive.
            const hideEnd =
              to < line.to && doc.sliceString(to, to + 1) === " " ? to + 1 : to;
            if (!active) {
              decos.push(Decoration.replace({}).range(from, hideEnd));
            } else {
              decos.push(
                Decoration.mark({ class: "cm-md-syntax" }).range(from, to),
              );
            }
          } else if (!active) {
            decos.push(
              Decoration.replace({
                widget: new BulletWidget(),
              }).range(from, to),
            );
          } else {
            decos.push(
              Decoration.mark({ class: "cm-md-syntax" }).range(from, to),
            );
          }
        }
        return false;
      }

      // Inline formatting: StrongEmphasis, Emphasis, Strikethrough, InlineCode
      if (
        name === "StrongEmphasis" ||
        name === "Emphasis" ||
        name === "Strikethrough" ||
        name === "InlineCode"
      ) {
        const active =
          !opts.readingOnly && selectionTouchesRange(state, from, to);
        const cls =
          name === "StrongEmphasis"
            ? "cm-md-strong"
            : name === "Emphasis"
              ? "cm-md-em"
              : name === "Strikethrough"
                ? "cm-md-strike"
                : "cm-md-code";
        const markName =
          name === "InlineCode"
            ? "CodeMark"
            : name === "Strikethrough"
              ? "StrikethroughMark"
              : "EmphasisMark";

        const marks: { from: number; to: number }[] = [];
        for (let child = node.node.firstChild; child; child = child.nextSibling) {
          if (child.name === markName) {
            marks.push({ from: child.from, to: child.to });
          }
        }
        const firstMark = marks[0];
        const lastMark = marks.length >= 2 ? marks[marks.length - 1] : null;
        if (firstMark && lastMark && firstMark.to < lastMark.from) {
          decos.push(
            Decoration.mark({ class: cls }).range(firstMark.to, lastMark.from),
          );
          if (!active) {
            decos.push(Decoration.replace({}).range(firstMark.from, firstMark.to));
            decos.push(Decoration.replace({}).range(lastMark.from, lastMark.to));
          } else {
            decos.push(
              Decoration.mark({ class: "cm-md-syntax" }).range(
                firstMark.from,
                firstMark.to,
              ),
            );
            decos.push(
              Decoration.mark({ class: "cm-md-syntax" }).range(
                lastMark.from,
                lastMark.to,
              ),
            );
          }
        }
        return name !== "InlineCode";
      }

      // Links: `[label](url)` -> clean styled label with URL tooltip when inactive.
      if (name === "Link") {
        const active =
          !opts.readingOnly && selectionTouchesRange(state, from, to);
        const urlNode = node.node.getChild("URL");
        const marks: { from: number; to: number }[] = [];
        for (let child = node.node.firstChild; child; child = child.nextSibling) {
          if (child.name === "LinkMark") {
            marks.push({ from: child.from, to: child.to });
          }
        }
        // Standard inline link has 4 LinkMarks: `[`, `]`, `(`, `)`.
        if (marks.length >= 4 && urlNode) {
          const openBracket = marks[0]!;
          const closeBracket = marks[1]!;
          const closeParen = marks[marks.length - 1]!;
          const url = doc.sliceString(urlNode.from, urlNode.to);
          if (openBracket.to < closeBracket.from) {
            decos.push(
              Decoration.mark({
                class: "cm-md-link",
                attributes: { title: url },
              }).range(openBracket.to, closeBracket.from),
            );
          }
          if (!active) {
            decos.push(
              Decoration.replace({}).range(openBracket.from, openBracket.to),
            );
            decos.push(
              Decoration.replace({}).range(closeBracket.from, closeParen.to),
            );
          } else {
            decos.push(
              Decoration.mark({ class: "cm-md-syntax" }).range(
                openBracket.from,
                openBracket.to,
              ),
            );
            decos.push(
              Decoration.mark({ class: "cm-md-syntax" }).range(
                closeBracket.from,
                closeParen.to,
              ),
            );
          }
          return false;
        }
        return true;
      }

      return true;
    },
  });

  return Decoration.set(decos, true);
}

/**
 * Create the Obsidian-style Live Preview / Reading decoration extension.
 * Uses a `StateField` so multi-line block widgets (GFM tables) are supported cleanly.
 */
export function createLivePreviewExtension(opts: LivePreviewOptions): Extension {
  return StateField.define<DecorationSet>({
    create(state) {
      return buildLiveDecorations(state, opts);
    },
    update(prev, tr) {
      if (
        tr.docChanged ||
        tr.selection ||
        syntaxTree(tr.startState) !== syntaxTree(tr.state)
      ) {
        return buildLiveDecorations(tr.state, opts);
      }
      return prev;
    },
    provide: (f) => EditorView.decorations.from(f),
  });
}
