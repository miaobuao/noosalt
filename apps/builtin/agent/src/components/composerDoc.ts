import {
  Extension,
  Node as TiptapNode,
  type Editor,
  type EditorEvents,
  type Extensions,
  type JSONContent,
} from "@tiptap/core";
import { TaskItem } from "@tiptap/extension-task-item";
import { TaskList } from "@tiptap/extension-task-list";
import {
  Fragment,
  type Node as ProseMirrorNode,
} from "@tiptap/pm/model";
import {
  Plugin,
  PluginKey,
  TextSelection,
  type EditorState,
  type Transaction,
} from "@tiptap/pm/state";
import { Decoration, DecorationSet } from "@tiptap/pm/view";
import { StarterKit } from "@tiptap/starter-kit";
import { middleTruncateAttachmentName } from "../attachments/attachmentStore.ts";

export interface ComposerInlineRef {
  id: string;
  kind: "image" | "file";
  label: string;
  vfsPath: string;
  previewUrl?: string;
  sizeBytes?: number;
}

export interface ComposerAttachmentInsertion {
  insert: (refs: readonly ComposerInlineRef[]) => boolean;
  dispose: () => void;
}

export interface ComposerExtensionCallbacks {
  removeLabel: string;
  createFileChipIcon?: () => Node;
  onRemoveAttachment?: (attachmentId: string) => void;
  onPreviewImage?: (image: { src: string; alt: string }) => void;
}

export const COMPOSER_CLIPBOARD_FRAGMENT_MIME =
  "application/x-spacekernel-composer-fragment+json";

const ATTACHMENT_NODE_NAME = "composerAttachment";
const MENTION_NODE_NAME = "composerMention";
const INSERTION_ORDER_META = "spaceComposerInsertionOrder";
const CHIP_SELECTION_KEY = new PluginKey<DecorationSet>("composerChipRangeSelection");

let nextInsertionOrder = 0;

function sanitizeLabelText(raw: string): string {
  return raw.replace(/[[\]\r\n]/g, " ").trim() || "attachment";
}

export function createComposerAttachmentExtension(
  callbacks: ComposerExtensionCallbacks,
) {
  return TiptapNode.create({
    name: ATTACHMENT_NODE_NAME,
    group: "inline",
    inline: true,
    atom: true,
    selectable: true,

    addAttributes() {
      return {
        id: { default: "" },
        kind: { default: "file" },
        label: { default: "attachment" },
        vfsPath: { default: "" },
        previewUrl: { default: "" },
        sizeBytes: { default: 0 },
      };
    },

    parseHTML() {
      return [{ tag: "span[data-composer-attachment]" }];
    },

    renderHTML({ HTMLAttributes }) {
      return [
        "span",
        {
          "data-composer-attachment": "",
          "data-ref-id": HTMLAttributes.id ?? "",
          "data-ref-kind": HTMLAttributes.kind ?? "file",
          "data-ref-label": HTMLAttributes.label ?? "attachment",
          "data-ref-path": HTMLAttributes.vfsPath ?? "",
        },
      ];
    },

    renderText({ node }) {
      const kind = node.attrs.kind === "image" ? "image" : "file";
      const label = sanitizeLabelText(String(node.attrs.label ?? "attachment"));
      const path = String(node.attrs.vfsPath ?? "");
      return kind === "image" ? `![${label}](${path})` : `[${label}](${path})`;
    },

    addNodeView() {
      return ({ node, editor, getPos }) => {
        const id = String(node.attrs.id ?? "");
        const kind = node.attrs.kind === "image" ? "image" : "file";
        const label = String(node.attrs.label ?? "attachment");
        const vfsPath = String(node.attrs.vfsPath ?? "");
        const previewUrl = String(node.attrs.previewUrl ?? "");

        const chip = document.createElement("span");
        chip.className = `composer-chip ${kind === "image" ? "is-image" : "is-file"}`;
        chip.setAttribute("contenteditable", "false");
        chip.dataset.composerAttachment = "";
        chip.dataset.refId = id;
        chip.dataset.refKind = kind;
        chip.dataset.refLabel = label;
        chip.dataset.refPath = vfsPath;
        chip.title = vfsPath;

        if (kind === "image" && previewUrl) {
          const img = document.createElement("img");
          img.className = "composer-chip-thumb";
          img.src = previewUrl;
          img.alt = label;
          img.draggable = false;
          img.addEventListener("click", (ev) => {
            ev.preventDefault();
            ev.stopPropagation();
            callbacks.onPreviewImage?.({ src: previewUrl, alt: label });
          });
          chip.appendChild(img);
        } else {
          const iconNode = callbacks.createFileChipIcon?.();
          if (iconNode) {
            const iconWrap = document.createElement("span");
            iconWrap.className = "composer-chip-icon";
            iconWrap.appendChild(iconNode);
            chip.appendChild(iconWrap);
          }
        }

        const labelEl = document.createElement("span");
        labelEl.className = "composer-chip-label";
        labelEl.textContent = middleTruncateAttachmentName(label, 34);
        chip.appendChild(labelEl);

        const removeBtn = document.createElement("button");
        removeBtn.type = "button";
        removeBtn.className = "composer-chip-remove";
        removeBtn.tabIndex = -1;
        removeBtn.setAttribute("aria-label", callbacks.removeLabel);
        removeBtn.title = callbacks.removeLabel;
        removeBtn.textContent = "×";
        removeBtn.addEventListener("mousedown", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
        });
        removeBtn.addEventListener("click", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          const pos = typeof getPos === "function" ? getPos() : null;
          if (typeof pos !== "number") return;
          const after = pos + node.nodeSize;
          const nextChar = editor.state.doc.textBetween(after, Math.min(after + 1, editor.state.doc.content.size));
          const deleteTo = nextChar === " " ? after + 1 : after;
          editor
            .chain()
            .focus()
            .deleteRange({ from: pos, to: deleteTo })
            .run();
          if (id) callbacks.onRemoveAttachment?.(id);
        });
        chip.appendChild(removeBtn);

        return {
          dom: chip,
          stopEvent: (ev: Event) => {
            const target = ev.target;
            return (
              typeof HTMLElement !== "undefined" &&
              target instanceof HTMLElement &&
              Boolean(target.closest("button, img"))
            );
          },
          ignoreMutation: () => true,
        };
      };
    },
  });
}

export function createComposerMentionExtension() {
  return TiptapNode.create({
    name: MENTION_NODE_NAME,
    group: "inline",
    inline: true,
    atom: true,
    selectable: true,

    addAttributes() {
      return {
        path: { default: "" },
      };
    },

    parseHTML() {
      return [{ tag: "span[data-composer-mention]" }];
    },

    renderHTML({ HTMLAttributes }) {
      return [
        "span",
        {
          "data-composer-mention": "",
          "data-mention-path": HTMLAttributes.path ?? "",
        },
      ];
    },

    renderText({ node }) {
      return `@${String(node.attrs.path ?? "")}`;
    },

    addNodeView() {
      return ({ node }) => {
        const path = String(node.attrs.path ?? "");
        const base = path.split("/").pop() || path;
        const chip = document.createElement("span");
        chip.className = "composer-chip is-mention";
        chip.setAttribute("contenteditable", "false");
        chip.dataset.composerMention = "";
        chip.dataset.mentionPath = path;
        chip.title = path;

        const atEl = document.createElement("span");
        atEl.className = "composer-chip-at";
        atEl.textContent = "@";
        chip.appendChild(atEl);

        const labelEl = document.createElement("span");
        labelEl.className = "composer-chip-label";
        labelEl.textContent = middleTruncateAttachmentName(base, 34);
        chip.appendChild(labelEl);

        return {
          dom: chip,
          ignoreMutation: () => true,
        };
      };
    },
  });
}

function isChipAtomNode(node: ProseMirrorNode): boolean {
  return (
    node.type.name === ATTACHMENT_NODE_NAME ||
    node.type.name === MENTION_NODE_NAME
  );
}

function chipSelectionDecorations(state: EditorState): DecorationSet {
  const { from, to, empty } = state.selection;
  if (empty) return DecorationSet.empty;
  const decorations: Decoration[] = [];
  state.doc.nodesBetween(from, to, (node, pos) => {
    if (isChipAtomNode(node) && pos >= from && pos + node.nodeSize <= to) {
      decorations.push(
        Decoration.node(pos, pos + node.nodeSize, {
          "data-composer-chip-selected": "true",
        }),
      );
      return false;
    }
    return true;
  });
  return DecorationSet.create(state.doc, decorations);
}

const ComposerChipSelectionExtension = Extension.create({
  name: "composerChipRangeSelection",
  addProseMirrorPlugins() {
    return [
      new Plugin<DecorationSet>({
        key: CHIP_SELECTION_KEY,
        state: {
          init: (_, state) => chipSelectionDecorations(state),
          apply: (tr, prev, _, state) =>
            tr.docChanged || tr.selectionSet
              ? chipSelectionDecorations(state)
              : prev,
        },
        props: {
          decorations: (state) => CHIP_SELECTION_KEY.getState(state),
          handleDOMEvents: {
            // Chrome IME sometimes fails to delete a selection touching a user-select:none chip.
            compositionstart: (view) => {
              const decos = CHIP_SELECTION_KEY.getState(view.state);
              if (decos && decos.find().length > 0) {
                view.dispatch(view.state.tr.deleteSelection());
              }
              return false;
            },
          },
        },
      }),
    ];
  },
});

export function createComposerExtensions(
  callbacks: ComposerExtensionCallbacks = { removeLabel: "Remove" },
): Extensions {
  return [
    StarterKit.configure({
      heading: { levels: [1, 2, 3] },
      link: false,
      underline: false,
      dropcursor: false,
      gapcursor: false,
      trailingNode: false,
    }),
    TaskList,
    TaskItem.configure({ nested: false }),
    createComposerAttachmentExtension(callbacks),
    createComposerMentionExtension(),
    ComposerChipSelectionExtension,
  ];
}

// ---------- Lossless ProseMirror -> Markdown Serialization ----------

type RichTextMarkName = "strike" | "bold" | "italic" | "code";
const MARK_ORDER: RichTextMarkName[] = ["strike", "bold", "italic", "code"];
const MARK_SYNTAX: Record<RichTextMarkName, string> = {
  strike: "~~",
  bold: "**",
  italic: "*",
  code: "`",
};

function inlineCodeFence(text: string): string {
  let maxRun = 0;
  let curRun = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === "`") {
      curRun += 1;
      if (curRun > maxRun) maxRun = curRun;
    } else {
      curRun = 0;
    }
  }
  return "`".repeat(maxRun + 1);
}

function serializeInlineContainer(container: ProseMirrorNode): string {
  // Split leading/trailing whitespace outside non-code inline marks so `**hello** `
  // serializes cleanly instead of `**hello **`.
  const fragments: ProseMirrorNode[] = [];
  container.forEach((child) => {
    if (!child.isText || child.marks.some((m) => m.type.name === "code")) {
      fragments.push(child);
      return;
    }
    const text = child.text ?? "";
    const leadingLen = text.length - text.trimStart().length;
    const trailingStart = Math.max(leadingLen, text.trimEnd().length);
    let offset = 0;
    for (const boundary of [leadingLen, trailingStart, text.length]) {
      if (boundary > offset) {
        fragments.push(child.cut(offset, boundary));
        offset = boundary;
      }
    }
  });

  // Strip marks from whitespace runs at the outer edges of marked sequences
  for (const markName of MARK_ORDER) {
    if (markName === "code") continue;
    for (const dir of [1, -1]) {
      let hasInnerContent = false;
      for (
        let i = dir === 1 ? 0 : fragments.length - 1;
        i >= 0 && i < fragments.length;
        i += dir
      ) {
        const frag = fragments[i]!;
        const hasMark = frag.marks.some((m) => m.type.name === markName);
        if (frag.type.name === "hardBreak" || !hasMark) {
          hasInnerContent = false;
        } else if (
          frag.isText &&
          !frag.marks.some((m) => m.type.name === "code") &&
          /^\s+$/.test(frag.text ?? "")
        ) {
          if (!hasInnerContent) {
            fragments[i] = frag.mark(
              frag.marks.filter((m) => m.type.name !== markName),
            );
          }
        } else {
          hasInnerContent = true;
        }
      }
    }
  }

  let out = "";
  const activeStack: RichTextMarkName[] = [];

  const markSetAt = (idx: number): Set<RichTextMarkName> => {
    const set = new Set<RichTextMarkName>();
    if (idx < 0 || idx >= fragments.length) return set;
    const frag = fragments[idx]!;
    if (frag.type.name === "hardBreak") return set;
    for (const m of frag.marks) {
      if (MARK_ORDER.includes(m.type.name as RichTextMarkName)) {
        set.add(m.type.name as RichTextMarkName);
      }
    }
    return set;
  };

  for (let i = 0; i < fragments.length; i += 1) {
    const frag = fragments[i]!;
    const wanted = markSetAt(i);

    // Close inner-most active marks that are no longer present
    while (activeStack.length > 0) {
      const top = activeStack[activeStack.length - 1]!;
      const mustClose = !wanted.has(top);
      const innerChanged = activeStack.some((m) => !wanted.has(m));
      if (!mustClose && !innerChanged) break;
      activeStack.pop();
      out += MARK_SYNTAX[top];
    }

    // Inline code handles its own adaptive backtick fence atomically
    if (frag.isText && wanted.has("code")) {
      for (const m of MARK_ORDER) {
        if (m !== "code" && wanted.has(m) && !activeStack.includes(m)) {
          activeStack.push(m);
          out += MARK_SYNTAX[m];
        }
      }
      const txt = frag.text ?? "";
      const fence = inlineCodeFence(txt);
      const pad = txt.startsWith("`") || txt.endsWith("`") ? " " : "";
      out += `${fence}${pad}${txt}${pad}${fence}`;
      continue;
    }

    for (const m of MARK_ORDER) {
      if (m !== "code" && wanted.has(m) && !activeStack.includes(m)) {
        activeStack.push(m);
        out += MARK_SYNTAX[m];
      }
    }

    if (frag.isText) {
      out += frag.text ?? "";
    } else if (frag.type.name === "hardBreak") {
      out += "\n";
    } else if (frag.type.name === ATTACHMENT_NODE_NAME) {
      const kind = frag.attrs.kind === "image" ? "image" : "file";
      const label = sanitizeLabelText(String(frag.attrs.label ?? "attachment"));
      const vfsPath = String(frag.attrs.vfsPath ?? "");
      out += kind === "image" ? `![${label}](${vfsPath})` : `[${label}](${vfsPath})`;
    } else if (frag.type.name === MENTION_NODE_NAME) {
      out += `@${String(frag.attrs.path ?? "")}`;
    } else if (frag.isAtom) {
      out += frag.textContent;
    }
  }

  while (activeStack.length > 0) {
    const top = activeStack.pop()!;
    out += MARK_SYNTAX[top];
  }

  return out;
}

function serializeCodeBlock(node: ProseMirrorNode): string {
  const lang = String(node.attrs.language ?? "").trim();
  const body = node.textContent ?? "";
  let maxBackticks = 2;
  let cur = 0;
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] === "`") {
      cur += 1;
      if (cur > maxBackticks) maxBackticks = cur;
    } else {
      cur = 0;
    }
  }
  const fence = "`".repeat(maxBackticks + 1);
  return `${fence}${lang}\n${body}${body.endsWith("\n") ? "" : "\n"}${fence}`;
}

function serializeBlockList(
  blocks: ProseMirrorNode[],
  indent = "",
): string {
  const parts: string[] = [];
  for (let i = 0; i < blocks.length; i += 1) {
    const block = blocks[i]!;
    const name = block.type.name;
    if (name === "paragraph") {
      parts.push(serializeInlineContainer(block));
    } else if (name === "heading") {
      const level = Math.min(6, Math.max(1, Number(block.attrs.level ?? 1)));
      parts.push(`${"#".repeat(level)} ${serializeInlineContainer(block)}`);
    } else if (name === "codeBlock") {
      parts.push(serializeCodeBlock(block));
    } else if (name === "horizontalRule") {
      parts.push("---");
    } else if (name === "blockquote") {
      const inner: ProseMirrorNode[] = [];
      block.content.forEach((c) => inner.push(c));
      const innerMd = serializeBlockList(inner, "");
      const quoted = innerMd
        .split("\n")
        .map((line) => (line.length > 0 ? `> ${line}` : ">"))
        .join("\n");
      parts.push(quoted);
    } else if (
      name === "bulletList" ||
      name === "orderedList" ||
      name === "taskList"
    ) {
      const startNum = Number(block.attrs.start ?? 1);
      const listLines: string[] = [];
      let idx = 0;
      block.content.forEach((item) => {
        const marker =
          name === "orderedList"
            ? `${startNum + idx}. `
            : name === "taskList"
              ? item.attrs.checked
                ? "- [x] "
                : "- [ ] "
              : "- ";
        idx += 1;
        const itemChildren: ProseMirrorNode[] = [];
        item.content.forEach((c) => itemChildren.push(c));
        const itemLines: string[] = [];
        itemChildren.forEach((child, childIdx) => {
          if (child.type.name === "paragraph") {
            const line = serializeInlineContainer(child);
            if (childIdx === 0) {
              itemLines.push(`${indent}${marker}${line}`);
            } else {
              itemLines.push(`${indent}${" ".repeat(marker.length)}${line}`);
            }
          } else {
            itemLines.push(
              serializeBlockList([child], `${indent}${" ".repeat(marker.length)}`),
            );
          }
        });
        listLines.push(itemLines.join("\n"));
      });
      parts.push(listLines.join("\n"));
    } else {
      parts.push(block.textContent ?? "");
    }
  }
  return parts.join("\n");
}

/**
 * Serializes a ProseMirror document into clean Markdown, preserving inline chips,
 * headings, lists, blockquotes, fenced code blocks, and inline marks.
 */
export function serializeProseMirrorDocToMarkdown(doc: ProseMirrorNode): string {
  if (doc.childCount === 0) return "";
  if (
    doc.childCount === 1 &&
    doc.firstChild?.type.name === "paragraph" &&
    doc.firstChild.childCount === 0
  ) {
    return "";
  }
  const blocks: ProseMirrorNode[] = [];
  doc.content.forEach((node) => blocks.push(node));
  return serializeBlockList(blocks);
}

/**
 * Serializes an arbitrary ProseMirror selection back to canonical Markdown
 * (used for clipboard copy/cut fidelity).
 */
export function serializeProseMirrorSelectionToMarkdown(
  doc: ProseMirrorNode,
  from: number,
  to: number,
): string {
  if (from >= to) return "";
  const slice = doc.slice(from, to);
  let content: Fragment | ProseMirrorNode = slice.content;
  if (slice.content.firstChild?.isInline) {
    content = doc.type.schema.nodes.paragraph!.create(null, slice.content);
  }
  const wrapper = doc.type.createAndFill(null, content);
  return wrapper ? serializeProseMirrorDocToMarkdown(wrapper) : "";
}

export function buildProseMirrorDocFromPlainText(text: string): JSONContent {
  if (!text) {
    return { type: "doc", content: [{ type: "paragraph" }] };
  }
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  return {
    type: "doc",
    content: lines.map((line) =>
      line.length > 0
        ? { type: "paragraph", content: [{ type: "text", text: line }] }
        : { type: "paragraph" },
    ),
  };
}

export function collectAttachmentIdsFromDoc(doc: ProseMirrorNode): string[] {
  const ids: string[] = [];
  const seen = new Set<string>();
  doc.descendants((node) => {
    if (node.type.name === ATTACHMENT_NODE_NAME) {
      const id = String(node.attrs.id ?? "");
      if (id && !seen.has(id)) {
        seen.add(id);
        ids.push(id);
      }
    }
    return true;
  });
  return ids;
}

export function collectAttachmentRefsFromSlice(
  fragment: Fragment,
): ComposerInlineRef[] {
  const refs: ComposerInlineRef[] = [];
  const seen = new Set<string>();
  fragment.descendants((node) => {
    if (node.type.name === ATTACHMENT_NODE_NAME) {
      const id = String(node.attrs.id ?? "");
      if (id && !seen.has(id)) {
        seen.add(id);
        refs.push({
          id,
          kind: node.attrs.kind === "image" ? "image" : "file",
          label: String(node.attrs.label ?? "attachment"),
          vfsPath: String(node.attrs.vfsPath ?? ""),
          previewUrl: String(node.attrs.previewUrl ?? "") || undefined,
          sizeBytes: Number(node.attrs.sizeBytes ?? 0) || undefined,
        });
      }
    }
    return true;
  });
  return refs;
}

/**
 * Pure position-mapping helper used by captureAttachmentInsertion (ported from T3 Code)
 * so asynchronous file/image staging inserts back at the original paste caret even if
 * the user kept typing meanwhile.
 */
export function applyMappedAttachmentInsertion(
  state: EditorState,
  fromInput: number,
  toInput: number,
  refs: readonly ComposerInlineRef[],
  order = 0,
): Transaction | null {
  const schema = state.schema;
  const attachmentType = schema.nodes[ATTACHMENT_NODE_NAME];
  if (!attachmentType || refs.length === 0) return null;

  const docSize = state.doc.content.size;
  const from = Math.max(0, Math.min(docSize, fromInput));
  const to = Math.max(from, Math.min(docSize, toInput));

  const resolved = state.doc.resolve(from);
  const resolvedTo = state.doc.resolve(to);
  const acceptsNode =
    resolved.parent.type.contentMatch.matchType(attachmentType) !== null;
  const parentBefore =
    resolved.parentOffset > 0
      ? resolved.parent.textBetween(
          Math.max(0, resolved.parentOffset - 1),
          resolved.parentOffset,
          "\n",
          " ",
        )
      : "";
  const needsLeadingSpace =
    parentBefore.length > 0 && !/\s$/.test(parentBefore);
  const parentAfter =
    resolvedTo.parentOffset < resolvedTo.parent.content.size
      ? resolvedTo.parent.textBetween(
          resolvedTo.parentOffset,
          Math.min(resolvedTo.parent.content.size, resolvedTo.parentOffset + 1),
          "\n",
          "",
        )
      : "";
  const replaceTo =
    parentAfter === " " ? Math.min(docSize, to + 1) : to;

  const nodes: ProseMirrorNode[] = [];
  if (acceptsNode) {
    if (needsLeadingSpace) nodes.push(schema.text(" "));
    for (const ref of refs) {
      nodes.push(
        attachmentType.create({
          id: ref.id,
          kind: ref.kind,
          label: ref.label,
          vfsPath: ref.vfsPath,
          previewUrl: ref.previewUrl ?? "",
          sizeBytes: ref.sizeBytes ?? 0,
        }),
      );
      nodes.push(schema.text(" "));
    }
  } else {
    const md = refs
      .map((ref) => {
        const label = sanitizeLabelText(ref.label);
        return ref.kind === "image"
          ? `![${label}](${ref.vfsPath})`
          : `[${label}](${ref.vfsPath})`;
      })
      .join(" ");
    nodes.push(schema.text(`${needsLeadingSpace ? " " : ""}${md} `));
  }

  let tr = state.tr.replaceWith(from, replaceTo, nodes);
  const endPos = tr.mapping.map(replaceTo, 1);
  if (endPos <= tr.doc.content.size) {
    tr = tr.setSelection(TextSelection.create(tr.doc, endPos));
  }
  return tr.setMeta(INSERTION_ORDER_META, { order, from, end: endPos });
}

export function captureAttachmentInsertion(
  editor: Editor,
): ComposerAttachmentInsertion {
  const order = nextInsertionOrder++;
  let { from, to } = editor.state.selection;
  let lost = false;

  const track = ({
    transaction,
    appendedTransactions,
  }: EditorEvents["transaction"]) => {
    for (const tr of [transaction, ...appendedTransactions]) {
      const meta = tr.getMeta(INSERTION_ORDER_META) as
        | { order: number; from: number; end: number }
        | undefined;
      const followsEarlier = meta !== undefined && meta.order < order;
      const mappedStart = tr.mapping.mapResult(from, followsEarlier ? 1 : -1);
      const mappedEnd = tr.mapping.mapResult(to, followsEarlier ? 1 : -1);
      if (followsEarlier && meta && from === to && from === meta.from) {
        from = meta.end;
        to = meta.end;
        continue;
      }
      lost ||= mappedStart.deletedAcross || mappedEnd.deletedAcross;
      from = mappedStart.pos;
      to = mappedEnd.deletedAfter || mappedEnd.deletedBefore ? from : mappedEnd.pos;
    }
  };

  editor.on("transaction", track);
  const dispose = () => {
    editor.off("transaction", track);
  };

  return {
    insert: (refs: readonly ComposerInlineRef[]): boolean => {
      dispose();
      if (editor.isDestroyed || refs.length === 0) return false;
      const targetFrom = lost ? editor.state.selection.from : from;
      const targetTo = lost ? editor.state.selection.to : to;
      const tr = applyMappedAttachmentInsertion(
        editor.state,
        targetFrom,
        targetTo,
        refs,
        order,
      );
      if (!tr) return false;
      editor.view.dispatch(tr);
      return true;
    },
    dispose,
  };
}
