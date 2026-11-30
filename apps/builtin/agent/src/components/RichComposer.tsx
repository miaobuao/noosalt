import { Editor } from "@tiptap/core";
import { TextSelection } from "@tiptap/pm/state";
import { FileIcon } from "@spacekernel/ui";
import { createEffect, onCleanup, onMount } from "solid-js";
import { render } from "solid-js/web";
import {
  LARGE_TEXT_PASTE_BYTES,
  type AttachmentOrigin,
} from "../attachments/attachmentStore";
import {
  COMPOSER_CLIPBOARD_FRAGMENT_MIME,
  buildProseMirrorDocFromPlainText,
  captureAttachmentInsertion,
  collectAttachmentIdsFromDoc,
  collectAttachmentRefsFromSlice,
  createComposerExtensions,
  serializeProseMirrorDocToMarkdown,
  serializeProseMirrorSelectionToMarkdown,
  type ComposerAttachmentInsertion,
  type ComposerInlineRef,
} from "./composerDoc";

export type { ComposerAttachmentInsertion, ComposerInlineRef };

export interface RichComposerHandle {
  focus: () => void;
  clear: () => void;
  getText: () => string;
  setPlainText: (text: string) => void;
  captureInsertionPoint: () => ComposerAttachmentInsertion | null;
  insertAtCompletion: (path: string) => void;
  insertAttachmentChip: (ref: ComposerInlineRef) => void;
  getReferencedIds: () => string[];
}

export interface RichComposerProps {
  placeholder: string;
  disabled?: boolean;
  removeLabel: string;
  onRefReady?: (handle: RichComposerHandle) => void;
  onChangeText: (markdownText: string, textBeforeCaret: string) => void;
  onPreKeyDown?: (ev: KeyboardEvent) => boolean;
  onSubmit?: (mode: "steer" | "followUp") => void;
  onFilesPastedOrDropped: (
    files: File[],
    insertion: ComposerAttachmentInsertion,
    origin: AttachmentOrigin,
  ) => void;
  onRemoveAttachment?: (attachmentId: string) => void;
  onPreviewImage?: (image: { src: string; alt: string }) => void;
  onFocus?: () => void;
  onDragStateChange?: (isOver: boolean) => void;
}

function extractFilesFromDataTransfer(dt: DataTransfer | null): File[] {
  if (!dt) return [];
  const files: File[] = [];
  if (dt.items && dt.items.length > 0) {
    for (let i = 0; i < dt.items.length; i += 1) {
      const item = dt.items[i];
      if (item && item.kind === "file") {
        const f = item.getAsFile();
        if (f) files.push(f);
      }
    }
  }
  if (files.length === 0 && dt.files && dt.files.length > 0) {
    for (let i = 0; i < dt.files.length; i += 1) {
      const f = dt.files[i];
      if (f) files.push(f);
    }
  }
  return files;
}

export function RichComposer(props: RichComposerProps) {
  let hostEl: HTMLDivElement | undefined;
  let editor: Editor | undefined;
  let dragDepth = 0;

  function syncDomMetadata(ed: Editor) {
    const dom = ed.view.dom;
    const md = serializeProseMirrorDocToMarkdown(ed.state.doc);
    dom.setAttribute("data-empty", md.length === 0 ? "true" : "false");
    dom.setAttribute("data-placeholder", props.placeholder);
    dom.setAttribute("aria-label", props.placeholder);
  }

  function getTextBeforeCaret(ed: Editor): string {
    const { $from } = ed.state.selection;
    return $from.parent.textBetween(0, $from.parentOffset, "\n", " ");
  }

  function emitChange(ed: Editor) {
    syncDomMetadata(ed);
    const md = serializeProseMirrorDocToMarkdown(ed.state.doc);
    const before = getTextBeforeCaret(ed);
    props.onChangeText(md, before);
  }

  function flushDomObserver(ed: Editor) {
    const viewWithObserver = ed.view as unknown as {
      domObserver?: { flush?: () => void };
    };
    viewWithObserver.domObserver?.flush?.();
  }

  function handleClipboardWrite(
    ed: Editor,
    event: ClipboardEvent,
    isCut: boolean,
  ): boolean {
    const { from, to, empty } = ed.state.selection;
    if (empty || !event.clipboardData) return false;
    const md = serializeProseMirrorSelectionToMarkdown(ed.state.doc, from, to);
    const slice = ed.state.doc.slice(from, to);
    const refs = collectAttachmentRefsFromSlice(slice.content);
    event.preventDefault();
    event.clipboardData.setData("text/plain", md);
    if (refs.length > 0) {
      event.clipboardData.setData(
        COMPOSER_CLIPBOARD_FRAGMENT_MIME,
        JSON.stringify({ markdown: md, refs }),
      );
    }
    if (isCut) {
      ed.view.dispatch(ed.state.tr.deleteSelection().scrollIntoView());
    }
    return true;
  }

  function insertPlainTextCleanly(ed: Editor, plainText: string) {
    const lines = plainText.replace(/\r\n?/g, "\n").split("\n");
    if (lines.length === 1) {
      ed.view.dispatch(ed.state.tr.insertText(lines[0]!));
      return;
    }
    const { schema } = ed.state;
    const hardBreak = schema.nodes.hardBreak;
    const nodes = [];
    for (let i = 0; i < lines.length; i += 1) {
      if (i > 0 && hardBreak) {
        nodes.push(hardBreak.create());
      }
      if (lines[i]!.length > 0) {
        nodes.push(schema.text(lines[i]!));
      }
    }
    ed.view.dispatch(
      ed.state.tr.replaceSelectionWith(
        nodes.length === 1 ? nodes[0]! : schema.nodes.paragraph!.create(null, nodes),
      ),
    );
  }

  function handleEditorPaste(ed: Editor, event: ClipboardEvent): boolean {
    if (props.disabled) return false;
    const dt = event.clipboardData;
    if (!dt) return false;

    const files = extractFilesFromDataTransfer(dt);
    if (files.length > 0) {
      event.preventDefault();
      const insertion = captureAttachmentInsertion(ed);
      props.onFilesPastedOrDropped(files, insertion, "paste");
      return true;
    }

    const fragmentRaw = dt.getData(COMPOSER_CLIPBOARD_FRAGMENT_MIME);
    if (fragmentRaw) {
      try {
        const parsed = JSON.parse(fragmentRaw) as {
          markdown?: string;
          refs?: ComposerInlineRef[];
        };
        if (Array.isArray(parsed.refs) && parsed.refs.length > 0) {
          event.preventDefault();
          const insertion = captureAttachmentInsertion(ed);
          insertion.insert(parsed.refs);
          return true;
        }
      } catch {
        // Ignore malformed custom fragment payload and fall back to text/plain
      }
    }

    const plainText = dt.getData("text/plain");
    if (typeof plainText === "string" && plainText.length > 0) {
      event.preventDefault();
      const byteLen = new TextEncoder().encode(plainText).byteLength;
      if (byteLen >= LARGE_TEXT_PASTE_BYTES) {
        const insertion = captureAttachmentInsertion(ed);
        const txtFile = new File([plainText], "pasted-text.txt", {
          type: "text/plain",
        });
        props.onFilesPastedOrDropped([txtFile], insertion, "paste");
        return true;
      }
      insertPlainTextCleanly(ed, plainText);
      return true;
    }
    return false;
  }

  function handleEditorDrop(ed: Editor, event: DragEvent): boolean {
    const dt = event.dataTransfer;
    if (!dt) return false;
    const files = extractFilesFromDataTransfer(dt);
    if (files.length === 0) return false;
    event.preventDefault();
    dragDepth = 0;
    props.onDragStateChange?.(false);

    const dropCoords = ed.view.posAtCoords({
      left: event.clientX,
      top: event.clientY,
    });
    if (dropCoords) {
      const tr = ed.state.tr.setSelection(
        TextSelection.create(ed.state.doc, dropCoords.pos),
      );
      ed.view.dispatch(tr);
    }
    const insertion = captureAttachmentInsertion(ed);
    props.onFilesPastedOrDropped(files, insertion, "attachment");
    return true;
  }

  function isEnterMultilineContext(ed: Editor): boolean {
    const { $from } = ed.state.selection;
    for (let depth = $from.depth; depth > 0; depth -= 1) {
      const name = $from.node(depth).type.name;
      if (name === "codeBlock") return true;
      if (
        (name === "listItem" || name === "taskItem") &&
        $from.parent.textContent.trim().length > 0
      ) {
        return true;
      }
    }
    return false;
  }

  function handleEditorKeyDown(ed: Editor, event: KeyboardEvent): boolean {
    if (props.disabled) return false;
    if (props.onPreKeyDown?.(event)) {
      return true;
    }

    if (event.key === "Enter" && !event.isComposing) {
      if (event.ctrlKey || event.metaKey) {
        event.preventDefault();
        props.onSubmit?.("steer");
        return true;
      }
      if (event.altKey && !event.shiftKey) {
        event.preventDefault();
        props.onSubmit?.("followUp");
        return true;
      }
      if (!event.shiftKey && !event.altKey && !isEnterMultilineContext(ed)) {
        event.preventDefault();
        props.onSubmit?.("steer");
        return true;
      }
    }
    return false;
  }

  onMount(() => {
    if (!hostEl) return;
    const iconTplHost = document.createElement("span");
    const disposeIconTpl = render(
      () => <FileIcon size={12} strokeWidth={2} />,
      iconTplHost,
    );
    const createFileChipIcon = (): Node => {
      const svg = iconTplHost.firstElementChild;
      return svg ? svg.cloneNode(true) : document.createDocumentFragment();
    };

    const ed = new Editor({
      element: hostEl,
      injectCSS: false,
      editable: !props.disabled,
      extensions: createComposerExtensions({
        removeLabel: props.removeLabel,
        createFileChipIcon,
        onRemoveAttachment: (id) => props.onRemoveAttachment?.(id),
        onPreviewImage: (img) => props.onPreviewImage?.(img),
      }),
      content: buildProseMirrorDocFromPlainText(""),
      editorProps: {
        attributes: {
          class: "composer-rich-input",
          "data-testid": "agent-composer-input",
          role: "textbox",
          "aria-multiline": "true",
          "aria-label": props.placeholder,
          "data-placeholder": props.placeholder,
          "data-empty": "true",
          spellcheck: "false",
        },
        clipboardTextSerializer: (slice, view) => {
          const { from, to } = view.state.selection;
          return (
            serializeProseMirrorSelectionToMarkdown(view.state.doc, from, to) ||
            slice.content.textBetween(0, slice.content.size, "\n")
          );
        },
        handleDOMEvents: {
          copy: (_view, event) =>
            handleClipboardWrite(ed, event as ClipboardEvent, false),
          cut: (_view, event) =>
            handleClipboardWrite(ed, event as ClipboardEvent, true),
        },
        handleKeyDown: (_view, event) => handleEditorKeyDown(ed, event),
        handlePaste: (_view, event) => handleEditorPaste(ed, event),
        handleDrop: (_view, event) => handleEditorDrop(ed, event),
      },
      onUpdate: () => emitChange(ed),
      onFocus: () => props.onFocus?.(),
    });
    editor = ed;
    syncDomMetadata(ed);

    const handle: RichComposerHandle = {
      focus: () => ed.commands.focus(),
      clear: () => {
        ed.commands.setContent(buildProseMirrorDocFromPlainText(""));
        emitChange(ed);
      },
      getText: () => {
        flushDomObserver(ed);
        return serializeProseMirrorDocToMarkdown(ed.state.doc);
      },
      setPlainText: (text: string) => {
        ed.commands.setContent(buildProseMirrorDocFromPlainText(text));
        ed.commands.focus("end");
        emitChange(ed);
      },
      captureInsertionPoint: () => captureAttachmentInsertion(ed),
      insertAtCompletion: (path: string) => {
        const mentionType = ed.state.schema.nodes.composerMention;
        const { $from } = ed.state.selection;
        const beforeText = $from.parent.textBetween(
          0,
          $from.parentOffset,
          "\n",
          " ",
        );
        const match = /@([^\s]*)$/.exec(beforeText);
        if (mentionType) {
          const replaceFrom = match ? $from.pos - match[0].length : $from.pos;
          const nodes = [
            mentionType.create({ path }),
            ed.state.schema.text(" "),
          ];
          const tr = ed.state.tr.replaceWith(replaceFrom, $from.pos, nodes);
          ed.view.dispatch(tr.scrollIntoView());
          ed.commands.focus();
          return;
        }
        ed.chain().focus().insertContent(`@${path} `).run();
      },
      insertAttachmentChip: (ref: ComposerInlineRef) => {
        const ins = captureAttachmentInsertion(ed);
        ins.insert([ref]);
        ed.commands.focus();
      },
      getReferencedIds: () => collectAttachmentIdsFromDoc(ed.state.doc),
    };
    props.onRefReady?.(handle);

    onCleanup(() => {
      disposeIconTpl();
      ed.destroy();
      editor = undefined;
    });
  });

  createEffect(() => {
    const placeholder = props.placeholder;
    const disabled = Boolean(props.disabled);
    if (!editor) return;
    editor.setEditable(!disabled);
    editor.view.dom.setAttribute("data-placeholder", placeholder);
    editor.view.dom.setAttribute("aria-label", placeholder);
    syncDomMetadata(editor);
  });

  return (
    <div
      ref={hostEl}
      class="w-full min-w-0"
      onDragEnter={(ev) => {
        if (!ev.dataTransfer?.types?.includes("Files")) return;
        ev.preventDefault();
        dragDepth += 1;
        props.onDragStateChange?.(true);
      }}
      onDragOver={(ev) => {
        if (!ev.dataTransfer?.types?.includes("Files")) return;
        ev.preventDefault();
        if (ev.dataTransfer) ev.dataTransfer.dropEffect = "copy";
      }}
      onDragLeave={(ev) => {
        if (!ev.dataTransfer?.types?.includes("Files")) return;
        ev.preventDefault();
        dragDepth = Math.max(0, dragDepth - 1);
        if (dragDepth === 0) props.onDragStateChange?.(false);
      }}
    />
  );
}
