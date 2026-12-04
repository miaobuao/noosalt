import {
  closeBrackets,
  closeBracketsKeymap,
} from "@codemirror/autocomplete";
import {
  defaultKeymap,
  history,
  historyKeymap,
  indentWithTab,
  redo,
  redoDepth,
  undo,
  undoDepth,
} from "@codemirror/commands";
import { markdown, markdownLanguage } from "@codemirror/lang-markdown";
import {
  bracketMatching,
  foldGutter,
  foldKeymap,
  indentOnInput,
} from "@codemirror/language";
import {
  SearchQuery,
  closeSearchPanel,
  findNext as cmFindNext,
  findPrevious as cmFindPrev,
  highlightSelectionMatches,
  openSearchPanel,
  replaceAll as cmReplaceAll,
  replaceNext as cmReplaceNext,
  search,
  selectNextOccurrence,
  setSearchQuery,
} from "@codemirror/search";
import {
  Compartment,
  EditorSelection,
  EditorState,
  type Extension,
} from "@codemirror/state";
import {
  EditorView,
  drawSelection,
  dropCursor,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  placeholder,
} from "@codemirror/view";
import {
  attachPinchFontZoom,
  buildSearchQuery,
  computeSearchStats,
  createSyntaxHighlightExtension,
  getMarkdownCodeLanguages,
  type CollabEditorBinding,
  type FindQueryState,
  type SearchStats,
} from "@spacekernel/editor-core";
import { Show, createEffect, createSignal, onCleanup, onMount } from "solid-js";
import {
  applyMarkdownFormat,
  type MarkdownFormatAction,
} from "../editor/formatting";
import { createLivePreviewExtension } from "../editor/livePreview";
import {
  MAX_MD_FONT_SIZE,
  MIN_MD_FONT_SIZE,
  type MarkdownViewMode,
} from "../storage/localPrefs";

export interface MarkdownMetricsSnapshot {
  line: number;
  col: number;
  lineCount: number;
  canUndo: boolean;
  canRedo: boolean;
}

export interface MarkdownEditorController {
  loadDocument: (
    text: string,
    opts?: { preserveScroll?: boolean; resetHistory?: boolean },
  ) => void;
  attachCollab: (
    binding: CollabEditorBinding | null,
    opts?: { preserveScroll?: boolean },
  ) => void;
  getText: () => string;
  getDocLength: () => number;
  getSelectionSingleLine: () => string;
  focus: () => void;
  undo: () => void;
  redo: () => void;
  gotoLine: (line: number, col?: number) => void;
  format: (action: MarkdownFormatAction) => void;
  applySearch: (query: FindQueryState) => SearchStats;
  clearSearch: () => void;
  findNext: (query: FindQueryState) => SearchStats;
  findPrev: (query: FindQueryState) => SearchStats;
  replaceCurrent: (query: FindQueryState) => SearchStats;
  replaceAllMatches: (query: FindQueryState) => SearchStats;
}

export interface MarkdownEditorProps {
  mode: MarkdownViewMode;
  isDark: boolean;
  readOnly: boolean;
  fontSize: number;
  readableWidth: boolean;
  showSourceLineNumbers: boolean;
  largeFileMode: boolean;
  placeholderText: string;
  clickToEditTableHint: string;
  clickToEditDiagramHint: string;
  clickToEditImageHint?: string;
  openLinkHint?: string;
  externalImageNotice?: string;
  imageUnavailableNotice?: string;
  onOpenLink?: (url: string) => void;
  resolveImageUrl?: (src: string) => Promise<string | null>;
  visible: boolean;
  onControllerReady: (controller: MarkdownEditorController) => void;
  onDocChange: (docLength: number) => void;
  onMetricsChange: (metrics: MarkdownMetricsSnapshot) => void;
  onRequestSave: () => void;
  onRequestSaveAs: () => void;
  onRequestFind: (withReplace: boolean) => void;
  onRequestGoto: () => void;
  onRequestToggleMode: () => void;
  onRequestToggleOutline: () => void;
  onFontSizeChange?: (nextSize: number) => void;
}

function createMarkdownSurfaceTheme(
  mode: MarkdownViewMode,
  fontSize: number,
  readableWidth: boolean,
): Extension {
  const isSource = mode === "source";
  return EditorView.theme({
    "&": {
      height: "100%",
      width: "100%",
      backgroundColor: "var(--ui-surface)",
      color: "var(--ui-ink)",
      fontSize: `${isSource ? Math.max(12, fontSize - 1) : fontSize}px`,
      fontFamily: isSource ? "var(--ui-font-mono)" : "var(--ui-font-sans)",
    },
    "&.cm-focused": {
      outline: "none",
    },
    ".cm-scroller": {
      overflow: "auto",
      fontFamily: isSource ? "var(--ui-font-mono)" : "var(--ui-font-sans)",
      lineHeight: isSource ? "1.64" : "1.78",
      scrollbarWidth: "thin",
      scrollbarColor: "var(--ui-outline-variant) transparent",
    },
    ".cm-content": {
      padding: isSource ? "14px 0 40px 0" : "28px 24px 72px 24px",
      maxWidth: !isSource && readableWidth ? "780px" : "none",
      margin: !isSource && readableWidth ? "0 auto" : "0",
      width: "100%",
      caretColor: "var(--ui-primary)",
    },
    ".cm-line": {
      padding: isSource ? "0 20px 0 12px" : "2px 4px",
    },
    ".cm-cursor, .cm-dropCursor": {
      borderLeftColor: "var(--ui-primary)",
      borderLeftWidth: "2px",
    },
    ".cm-selectionBackground": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-primary) 18%, transparent)",
    },
    "&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-primary) 26%, transparent)",
    },
    ".cm-activeLine": {
      backgroundColor: isSource
        ? "color-mix(in srgb, var(--ui-ink) 3.5%, transparent)"
        : "transparent",
    },
    ".cm-gutters": {
      backgroundColor: "var(--ui-surface-low)",
      color: "var(--ui-muted)",
      borderRight: "1px solid var(--ui-border)",
      userSelect: "none",
      paddingLeft: "4px",
    },
    ".cm-lineNumbers .cm-gutterElement": {
      minWidth: "3.1em",
      padding: "0 8px 0 6px",
      fontFamily: "var(--ui-font-mono)",
      fontVariantNumeric: "tabular-nums",
      fontSize: "0.86em",
      opacity: "0.78",
    },
    ".cm-activeLineGutter": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-ink) 5%, transparent)",
      color: "var(--ui-ink)",
      fontWeight: "600",
    },
    ".cm-searchMatch": {
      backgroundColor: "rgba(245, 158, 11, 0.24)",
      outline: "1px solid rgba(245, 158, 11, 0.55)",
      borderRadius: "2px",
    },
    ".cm-searchMatch.cm-searchMatch-selected": {
      backgroundColor: "rgba(245, 158, 11, 0.52)",
      outline: "1px solid rgba(217, 119, 6, 0.9)",
    },
    ".cm-placeholder": {
      color: "var(--ui-muted)",
      opacity: "0.7",
    },
  });
}

function extractMetrics(
  state: EditorState,
  collab: CollabEditorBinding | null,
): MarkdownMetricsSnapshot {
  const main = state.selection.main;
  const lineInfo = state.doc.lineAt(main.head);
  return {
    line: lineInfo.number,
    col: main.head - lineInfo.from + 1,
    lineCount: state.doc.lines,
    canUndo: collab ? collab.undoManager.undoStack.length > 0 : undoDepth(state) > 0,
    canRedo: collab ? collab.undoManager.redoStack.length > 0 : redoDepth(state) > 0,
  };
}

export function MarkdownEditor(props: MarkdownEditorProps) {
  let hostEl: HTMLDivElement | undefined;
  let view: EditorView | null = null;
  let activeCollab: CollabEditorBinding | null = null;
  let suppressChangeEvent = false;
  let zoomHudTimer: ReturnType<typeof setTimeout> | null = null;
  const [zoomHudSize, setZoomHudSize] = createSignal<number | null>(null);

  const collabComp = new Compartment();
  const surfaceThemeComp = new Compartment();
  const syntaxThemeComp = new Compartment();
  const modeDecorComp = new Compartment();
  const readOnlyComp = new Compartment();
  const gutterComp = new Compartment();
  const placeholderComp = new Compartment();

  function isEditableNow(): boolean {
    return !props.readOnly && props.mode !== "reading";
  }

  function buildModeDecorationExt(): Extension {
    if (props.largeFileMode || props.mode === "source") {
      return [
        highlightActiveLine(),
        bracketMatching(),
        closeBrackets(),
        highlightSelectionMatches(),
      ];
    }
    return [
      createLivePreviewExtension({
        readingOnly: props.mode === "reading",
        writable: !props.readOnly,
        clickToEditTableHint: props.clickToEditTableHint,
        clickToEditDiagramHint: props.clickToEditDiagramHint,
        clickToEditImageHint: props.clickToEditImageHint,
        openLinkHint: props.openLinkHint,
        externalImageNotice: props.externalImageNotice,
        imageUnavailableNotice: props.imageUnavailableNotice,
        onOpenLink: props.onOpenLink,
        resolveImageUrl: props.resolveImageUrl,
      }),
      ...(props.mode === "live" ? [closeBrackets()] : []),
    ];
  }

  function buildGutterExt(): Extension {
    if (props.mode !== "source" || !props.showSourceLineNumbers) return [];
    return [
      lineNumbers(),
      ...(props.largeFileMode ? [] : [foldGutter()]),
      highlightActiveLineGutter(),
    ];
  }

  function buildReadOnlyExt(): Extension {
    const editable = isEditableNow();
    return [
      EditorState.readOnly.of(!editable),
      EditorView.editable.of(editable),
    ];
  }

  function buildState(doc: string): EditorState {
    const shortcutKeymap = keymap.of([
      {
        key: "Mod-s",
        preventDefault: true,
        run: () => {
          props.onRequestSave();
          return true;
        },
      },
      {
        key: "Mod-Shift-s",
        preventDefault: true,
        run: () => {
          props.onRequestSaveAs();
          return true;
        },
      },
      {
        key: "Mod-f",
        preventDefault: true,
        run: () => {
          props.onRequestFind(false);
          return true;
        },
      },
      {
        key: "Mod-h",
        preventDefault: true,
        run: () => {
          props.onRequestFind(true);
          return true;
        },
      },
      {
        key: "Mod-g",
        preventDefault: true,
        run: () => {
          props.onRequestGoto();
          return true;
        },
      },
      {
        key: "Mod-e",
        preventDefault: true,
        run: () => {
          props.onRequestToggleMode();
          return true;
        },
      },
      {
        key: "Mod-Shift-o",
        preventDefault: true,
        run: () => {
          props.onRequestToggleOutline();
          return true;
        },
      },
      {
        key: "Mod-b",
        preventDefault: true,
        run: (v) => (isEditableNow() ? applyMarkdownFormat(v, "bold") : false),
      },
      {
        key: "Mod-i",
        preventDefault: true,
        run: (v) =>
          isEditableNow() ? applyMarkdownFormat(v, "italic") : false,
      },
      {
        key: "Mod-Shift-x",
        preventDefault: true,
        run: (v) =>
          isEditableNow() ? applyMarkdownFormat(v, "strike") : false,
      },
      {
        key: "Mod-k",
        preventDefault: true,
        run: (v) => (isEditableNow() ? applyMarkdownFormat(v, "link") : false),
      },
      {
        key: "Mod-d",
        preventDefault: true,
        run: selectNextOccurrence,
      },
    ]);

    const mdLang = markdown({
      base: markdownLanguage,
      codeLanguages: getMarkdownCodeLanguages(),
    });

    const historyOrCollabExt: Extension = activeCollab
      ? activeCollab.extension
      : [history(), keymap.of(historyKeymap)];

    const extensions: Extension[] = [
      shortcutKeymap,
      keymap.of([
        ...closeBracketsKeymap,
        ...defaultKeymap,
        ...foldKeymap,
        indentWithTab,
      ]),
      collabComp.of(historyOrCollabExt),
      drawSelection(),
      dropCursor(),
      indentOnInput(),
      EditorView.lineWrapping,
      EditorState.allowMultipleSelections.of(true),
      search({
        top: true,
        createPanel: () => {
          const dom = document.createElement("div");
          dom.style.display = "none";
          return { dom };
        },
      }),
      mdLang,
      surfaceThemeComp.of(
        createMarkdownSurfaceTheme(
          props.mode,
          props.fontSize,
          props.readableWidth,
        ),
      ),
      syntaxThemeComp.of(createSyntaxHighlightExtension(props.isDark)),
      modeDecorComp.of(buildModeDecorationExt()),
      readOnlyComp.of(buildReadOnlyExt()),
      gutterComp.of(buildGutterExt()),
      placeholderComp.of(placeholder(props.placeholderText)),
      EditorView.updateListener.of((update) => {
        if (update.docChanged && !suppressChangeEvent) {
          props.onDocChange(update.state.doc.length);
        }
        if (update.docChanged || update.selectionSet) {
          props.onMetricsChange(extractMetrics(update.state, activeCollab));
        }
      }),
    ];

    return EditorState.create({ doc, extensions });
  }

  onMount(() => {
    if (!hostEl) return;
    const editorView = new EditorView({
      state: buildState(""),
      parent: hostEl,
    });
    view = editorView;
    props.onMetricsChange(extractMetrics(editorView.state, activeCollab));

    const controller: MarkdownEditorController = {
      loadDocument(text, opts) {
        if (!view) return;
        const resetHistory = opts?.resetHistory ?? true;
        const preserveScroll = opts?.preserveScroll ?? false;
        const prevScrollTop = preserveScroll ? view.scrollDOM.scrollTop : 0;
        const prevLineNum = preserveScroll
          ? view.state.doc.lineAt(view.state.selection.main.head).number
          : 1;

        suppressChangeEvent = true;
        try {
          if (resetHistory) {
            activeCollab = null;
            view.setState(buildState(text));
          } else {
            view.dispatch({
              changes: { from: 0, to: view.state.doc.length, insert: text },
            });
          }
          if (preserveScroll) {
            const clamped = Math.min(prevLineNum, view.state.doc.lines);
            const pos = view.state.doc.line(clamped).from;
            view.dispatch({ selection: EditorSelection.cursor(pos) });
            requestAnimationFrame(() => {
              if (view) view.scrollDOM.scrollTop = prevScrollTop;
            });
          }
          props.onMetricsChange(extractMetrics(view.state, activeCollab));
        } finally {
          suppressChangeEvent = false;
        }
      },

      attachCollab(binding, opts) {
        if (!view) return;
        const preserveScroll = opts?.preserveScroll ?? false;
        const prevScrollTop = preserveScroll ? view.scrollDOM.scrollTop : 0;
        const prevLineNum = preserveScroll
          ? view.state.doc.lineAt(view.state.selection.main.head).number
          : 1;
        const nextDoc = binding ? binding.ytext.toString() : view.state.doc.toString();

        activeCollab = binding;
        suppressChangeEvent = true;
        try {
          view.setState(buildState(nextDoc));
          if (preserveScroll) {
            const clamped = Math.min(prevLineNum, view.state.doc.lines);
            const pos = view.state.doc.line(clamped).from;
            view.dispatch({ selection: EditorSelection.cursor(pos) });
            requestAnimationFrame(() => {
              if (view) view.scrollDOM.scrollTop = prevScrollTop;
            });
          }
          props.onMetricsChange(extractMetrics(view.state, activeCollab));
        } finally {
          suppressChangeEvent = false;
        }
      },

      getText() {
        return view ? view.state.doc.toString() : "";
      },

      getDocLength() {
        return view ? view.state.doc.length : 0;
      },

      getSelectionSingleLine() {
        if (!view) return "";
        const main = view.state.selection.main;
        if (main.empty) return "";
        const text = view.state.sliceDoc(main.from, main.to);
        if (text.includes("\n") || text.length > 200) return "";
        return text;
      },

      focus() {
        view?.focus();
      },

      undo() {
        if (!view || !isEditableNow()) return;
        if (activeCollab) {
          activeCollab.undoManager.undo();
          props.onMetricsChange(extractMetrics(view.state, activeCollab));
        } else {
          undo(view);
        }
        view.focus();
      },

      redo() {
        if (!view || !isEditableNow()) return;
        if (activeCollab) {
          activeCollab.undoManager.redo();
          props.onMetricsChange(extractMetrics(view.state, activeCollab));
        } else {
          redo(view);
        }
        view.focus();
      },

      gotoLine(line, col = 1) {
        if (!view) return;
        const clamped = Math.max(1, Math.min(view.state.doc.lines, line));
        const info = view.state.doc.line(clamped);
        const pos = Math.min(info.from + Math.max(0, col - 1), info.to);
        view.dispatch({
          selection: EditorSelection.cursor(pos),
          effects: EditorView.scrollIntoView(pos, { y: "center" }),
        });
        view.focus();
      },

      format(action) {
        if (!view || !isEditableNow()) return;
        applyMarkdownFormat(view, action);
      },

      applySearch(raw) {
        if (!view) return { kind: "empty" };
        if (raw.search) {
          openSearchPanel(view);
        } else {
          closeSearchPanel(view);
        }
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        return computeSearchStats(view.state, q, raw);
      },

      clearSearch() {
        if (!view) return;
        view.dispatch({
          effects: setSearchQuery.of(new SearchQuery({ search: "" })),
        });
        closeSearchPanel(view);
      },

      findNext(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid) cmFindNext(view);
        return computeSearchStats(view.state, q, raw);
      },

      findPrev(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid) cmFindPrev(view);
        return computeSearchStats(view.state, q, raw);
      },

      replaceCurrent(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid && isEditableNow()) cmReplaceNext(view);
        return computeSearchStats(view.state, q, raw);
      },

      replaceAllMatches(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid && isEditableNow()) cmReplaceAll(view);
        return computeSearchStats(view.state, q, raw);
      },
    };

    props.onControllerReady(controller);

    const detachPinch = attachPinchFontZoom(hostEl, {
      getFontSize: () => props.fontSize,
      min: MIN_MD_FONT_SIZE,
      max: MAX_MD_FONT_SIZE,
      onChange: (nextSize) => {
        props.onFontSizeChange?.(nextSize);
      },
      onZoomActivity: (size) => {
        setZoomHudSize(size);
        if (zoomHudTimer !== null) clearTimeout(zoomHudTimer);
        zoomHudTimer = setTimeout(() => {
          zoomHudTimer = null;
          setZoomHudSize(null);
        }, 900);
      },
    });

    onCleanup(() => {
      detachPinch();
      if (zoomHudTimer !== null) {
        clearTimeout(zoomHudTimer);
        zoomHudTimer = null;
      }
      editorView.destroy();
      view = null;
    });
  });

  createEffect(() => {
    const mode = props.mode;
    const size = props.fontSize;
    const width = props.readableWidth;
    view?.dispatch({
      effects: surfaceThemeComp.reconfigure(
        createMarkdownSurfaceTheme(mode, size, width),
      ),
    });
  });

  createEffect(() => {
    const dark = props.isDark;
    view?.dispatch({
      effects: syntaxThemeComp.reconfigure(createSyntaxHighlightExtension(dark)),
    });
  });

  createEffect(() => {
    // Track reactive dependencies for mode, readOnly, largeFileMode, hint.
    void props.mode;
    void props.readOnly;
    void props.largeFileMode;
    void props.clickToEditTableHint;
    void props.clickToEditDiagramHint;
    void props.showSourceLineNumbers;
    view?.dispatch({
      effects: [
        modeDecorComp.reconfigure(buildModeDecorationExt()),
        readOnlyComp.reconfigure(buildReadOnlyExt()),
        gutterComp.reconfigure(buildGutterExt()),
      ],
    });
  });

  createEffect(() => {
    const text = props.placeholderText;
    view?.dispatch({
      effects: placeholderComp.reconfigure(placeholder(text)),
    });
  });

  return (
    <div
      id="editor"
      class={
        props.visible
          ? `mode-${props.mode} relative flex min-h-0 flex-1 flex-col overflow-hidden bg-ui-surface`
          : "hidden"
      }
    >
      <div ref={hostEl} class="min-h-0 h-full w-full flex-1 overflow-hidden" />
      <Show when={zoomHudSize() !== null}>
        <div
          id="editorZoomHud"
          role="status"
          aria-live="polite"
          class="pointer-events-none absolute top-2.5 left-1/2 z-20 -translate-x-1/2 rounded-full border border-ui-border bg-ui-surface/94 px-2.5 py-0.5 font-mono text-[0.75rem] font-semibold text-ui-ink shadow-[0_4px_14px_rgba(15,23,42,0.12)] backdrop-blur-md tabular-nums"
        >
          {zoomHudSize()}px
        </div>
      </Show>
    </div>
  );
}
