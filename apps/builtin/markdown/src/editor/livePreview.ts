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
import {
  isExternalHref,
  isSafeRasterDataUri,
  parseMarkdownTable,
  type ParsedMarkdownTable,
} from "./markdownUtils";

export interface LivePreviewOptions {
  readingOnly: boolean;
  writable: boolean;
  clickToEditTableHint: string;
  clickToEditDiagramHint: string;
  clickToEditImageHint?: string;
  openLinkHint?: string;
  externalImageNotice?: string;
  imageUnavailableNotice?: string;
  onOpenLink?: (url: string) => void;
  resolveImageUrl?: (src: string) => Promise<string | null>;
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
 * Safely render simple inline markdown (`**bold**`, `*italic*`, `` `code` ``, `~~strike~~`, `[label](url)`)
 * into DOM nodes without ever touching `innerHTML`.
 */
function appendSafeInlineCell(
  container: HTMLElement,
  raw: string,
  onOpenLink?: (url: string) => void,
): void {
  const tokenRe = /(`[^`]+`|\[[^\]\n]+\]\([^\s)\n]+\)|\*\*[^*]+\*\*|~~[^~]+~~|\*[^*]+\*)/g;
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
    } else if (token.startsWith("[") && token.endsWith(")")) {
      const sep = token.indexOf("](");
      const label = sep > 1 ? token.slice(1, sep) : "";
      const url = sep > 1 ? token.slice(sep + 2, -1).trim() : "";
      if (label && url && (isExternalHref(url) || url.startsWith("#"))) {
        const el = document.createElement("span");
        el.className = "cm-md-link cm-md-link-clickable";
        el.setAttribute("role", "link");
        el.setAttribute("tabindex", "0");
        el.title = url;
        el.textContent = label;
        const activate = (ev: Event) => {
          ev.preventDefault();
          ev.stopPropagation();
          onOpenLink?.(url);
        };
        el.addEventListener("mousedown", (ev) => ev.stopPropagation());
        el.addEventListener("click", activate);
        el.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") activate(ev);
        });
        container.appendChild(el);
      } else {
        container.appendChild(document.createTextNode(token));
      }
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
    readonly onOpenLink?: (url: string) => void,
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
      appendSafeInlineCell(th, cell, this.onOpenLink);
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
          appendSafeInlineCell(td, cell, this.onOpenLink);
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

class LinkLaunchWidget extends WidgetType {
  constructor(
    readonly url: string,
    readonly hint: string,
    readonly onOpenLink: (url: string) => void,
  ) {
    super();
  }

  override eq(other: LinkLaunchWidget): boolean {
    return other.url === this.url && other.hint === this.hint;
  }

  override toDOM(): HTMLElement {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "cm-md-link-launch";
    btn.title = this.hint ? `${this.hint}: ${this.url}` : this.url;
    btn.setAttribute("aria-label", btn.title);
    btn.textContent = "↗";
    btn.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
      this.onOpenLink(this.url);
    });
    return btn;
  }

  override ignoreEvent(): boolean {
    return true;
  }
}

class ImageWidget extends WidgetType {
  private disposed = false;

  constructor(
    readonly alt: string,
    readonly src: string,
    readonly nodeFrom: number,
    readonly readingOnly: boolean,
    readonly isBlock: boolean,
    readonly clickHint: string,
    readonly externalNotice: string,
    readonly unavailableNotice: string,
    readonly resolveImageUrl?: (src: string) => Promise<string | null>,
    readonly onOpenLink?: (url: string) => void,
  ) {
    super();
  }

  override eq(other: ImageWidget): boolean {
    return (
      other.alt === this.alt &&
      other.src === this.src &&
      other.nodeFrom === this.nodeFrom &&
      other.readingOnly === this.readingOnly &&
      other.isBlock === this.isBlock
    );
  }

  override toDOM(view: EditorView): HTMLElement {
    const wrap = document.createElement(this.isBlock ? "figure" : "span");
    wrap.className = this.isBlock
      ? "cm-md-image-wrap cm-md-image-block"
      : "cm-md-image-wrap cm-md-image-inline";
    wrap.setAttribute("data-md-image-src", this.src);

    const focusSource = (e: MouseEvent) => {
      if (this.readingOnly) return;
      e.preventDefault();
      view.dispatch({
        selection: EditorSelection.cursor(this.nodeFrom),
      });
      view.focus();
    };

    if (!this.readingOnly && this.clickHint) {
      wrap.title = this.clickHint;
    }

    const mountImg = (resolvedSrc: string) => {
      const img = document.createElement("img");
      img.className = "cm-md-image";
      img.src = resolvedSrc;
      img.alt = this.alt;
      img.decoding = "async";
      img.addEventListener("load", () => {
        if (!this.disposed) view.requestMeasure();
      });
      img.addEventListener("error", () => {
        if (!this.disposed) mountPlaceholder(this.unavailableNotice);
      });
      img.addEventListener("mousedown", focusSource);
      wrap.replaceChildren(img);
      if (this.isBlock && this.alt.trim()) {
        const cap = document.createElement("figcaption");
        cap.className = "cm-md-image-caption";
        cap.textContent = this.alt.trim();
        cap.addEventListener("mousedown", focusSource);
        wrap.appendChild(cap);
      }
      view.requestMeasure();
    };

    const mountPlaceholder = (statusText: string, externalHref?: string) => {
      const card = document.createElement("span");
      card.className = "cm-md-image-fallback";
      card.addEventListener("mousedown", focusSource);

      const label = document.createElement("span");
      label.className = "cm-md-image-fallback-title";
      label.textContent = this.alt.trim() || this.src;
      card.appendChild(label);

      const meta = document.createElement("span");
      meta.className = "cm-md-image-fallback-meta";
      meta.textContent = statusText;
      card.appendChild(meta);

      if (externalHref && this.onOpenLink) {
        const openBtn = document.createElement("button");
        openBtn.type = "button";
        openBtn.className = "cm-md-image-open-btn";
        openBtn.textContent = "↗";
        openBtn.title = externalHref;
        openBtn.setAttribute("aria-label", externalHref);
        openBtn.addEventListener("mousedown", (e) => {
          e.preventDefault();
          e.stopPropagation();
          this.onOpenLink?.(externalHref);
        });
        card.appendChild(openBtn);
      }
      wrap.replaceChildren(card);
      view.requestMeasure();
    };

    const trimmedSrc = this.src.trim();
    if (isSafeRasterDataUri(trimmedSrc)) {
      mountImg(trimmedSrc);
    } else if (isExternalHref(trimmedSrc)) {
      let host = trimmedSrc;
      try {
        host = new URL(trimmedSrc).host || trimmedSrc;
      } catch {
        // Keep raw fallback label
      }
      mountPlaceholder(`${this.externalNotice} · ${host}`, trimmedSrc);
    } else if (this.resolveImageUrl) {
      mountPlaceholder("…");
      void this.resolveImageUrl(trimmedSrc)
        .then((resolved) => {
          if (this.disposed) return;
          if (resolved) {
            mountImg(resolved);
          } else {
            mountPlaceholder(this.unavailableNotice);
          }
        })
        .catch(() => {
          if (!this.disposed) {
            mountPlaceholder(this.unavailableNotice);
          }
        });
    } else {
      mountPlaceholder(this.unavailableNotice);
    }

    return wrap;
  }

  override destroy(): void {
    this.disposed = true;
  }

  override ignoreEvent(): boolean {
    return true;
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
                  opts.onOpenLink,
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

      // Images: `![alt](src)` -> live raster figure or safe external placeholder when inactive.
      if (name === "Image") {
        const active =
          !opts.readingOnly && selectionTouchesRange(state, from, to);
        const urlNode = node.node.getChild("URL");
        const marks: { from: number; to: number }[] = [];
        for (let child = node.node.firstChild; child; child = child.nextSibling) {
          if (child.name === "LinkMark") {
            marks.push({ from: child.from, to: child.to });
          }
        }
        if (marks.length >= 4 && urlNode) {
          const openMark = marks[0]!;
          const closeBracket = marks[1]!;
          const src = doc.sliceString(urlNode.from, urlNode.to).trim();
          const alt = doc.sliceString(openMark.to, closeBracket.from);
          if (!active && src) {
            const line = doc.lineAt(from);
            const standalone =
              line.from <= from &&
              line.to >= to &&
              line.text.trim() === doc.sliceString(from, to).trim();
            decos.push(
              Decoration.replace({
                widget: new ImageWidget(
                  alt,
                  src,
                  from,
                  opts.readingOnly,
                  standalone,
                  opts.clickToEditImageHint ?? "Click to edit image Markdown",
                  opts.externalImageNotice ?? "External image",
                  opts.imageUnavailableNotice ?? "Image unavailable",
                  opts.resolveImageUrl,
                  opts.onOpenLink,
                ),
                block: standalone,
              }).range(from, to),
            );
            return false;
          }
          decos.push(Decoration.mark({ class: "cm-md-syntax" }).range(from, to));
          return false;
        }
        return true;
      }

      // Links: `[label](url)` -> clean styled clickable label when inactive.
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
          const url = doc.sliceString(urlNode.from, urlNode.to).trim();
          const canLaunch =
            Boolean(opts.onOpenLink) && (isExternalHref(url) || url.startsWith("#"));
          const titleHint =
            canLaunch && opts.openLinkHint
              ? `${url} — ${opts.openLinkHint}`
              : url;
          if (openBracket.to < closeBracket.from) {
            decos.push(
              Decoration.mark({
                class: opts.readingOnly && canLaunch ? "cm-md-link cm-md-link-clickable" : "cm-md-link",
                attributes: {
                  title: titleHint,
                  "data-md-href": url,
                },
              }).range(openBracket.to, closeBracket.from),
            );
          }
          if (!active) {
            decos.push(
              Decoration.replace({}).range(openBracket.from, openBracket.to),
            );
            if (!opts.readingOnly && canLaunch && opts.onOpenLink) {
              decos.push(
                Decoration.replace({
                  widget: new LinkLaunchWidget(
                    url,
                    opts.openLinkHint ?? "Open link",
                    opts.onOpenLink,
                  ),
                }).range(closeBracket.from, closeParen.to),
              );
            } else {
              decos.push(
                Decoration.replace({}).range(closeBracket.from, closeParen.to),
              );
            }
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
  const field = StateField.define<DecorationSet>({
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

  if (!opts.onOpenLink) return field;

  const onOpenLink = opts.onOpenLink;
  const linkHandlers = EditorView.domEventHandlers({
    mousedown(event) {
      const target = event.target instanceof HTMLElement ? event.target : null;
      const linkEl = target?.closest<HTMLElement>(".cm-md-link[data-md-href]");
      if (!linkEl) return false;
      const href = linkEl.getAttribute("data-md-href")?.trim();
      if (!href) return false;
      if (opts.readingOnly || event.metaKey || event.ctrlKey) {
        event.preventDefault();
        onOpenLink(href);
        return true;
      }
      return false;
    },
  });

  return [field, linkHandlers];
}
