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
import {
  bracketMatching,
  foldGutter,
  foldKeymap,
  indentOnInput,
  indentUnit,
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
  crosshairCursor,
  drawSelection,
  dropCursor,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  keymap,
  lineNumbers,
  placeholder,
  rectangularSelection,
} from "@codemirror/view";
import {
  attachPinchFontZoom,
  buildSearchQuery,
  computeSearchStats,
  createEditorBaseTheme,
  createSyntaxHighlightExtension,
  loadLanguageExtension,
  type CollabEditorBinding,
  type FindQueryState,
  type LanguageId,
  type SearchStats,
} from "@spacekernel/editor-core";
import { Show, createEffect, createSignal, onCleanup, onMount } from "solid-js";
import { MAX_FONT_SIZE, MIN_FONT_SIZE } from "../storage/localPrefs";
import type { CursorSnapshot } from "./StatusBar";

export interface EditorMetricsSnapshot {
  cursor: CursorSnapshot;
  lineCount: number;
  charCount: number;
  canUndo: boolean;
  canRedo: boolean;
}

export interface EditorController {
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
  applySearch: (query: FindQueryState) => SearchStats;
  clearSearch: () => void;
  findNext: (query: FindQueryState) => SearchStats;
  findPrev: (query: FindQueryState) => SearchStats;
  replaceCurrent: (query: FindQueryState) => SearchStats;
  replaceAllMatches: (query: FindQueryState) => SearchStats;
}

export interface CodeEditorProps {
  isDark: boolean;
  readOnly: boolean;
  wordWrap: boolean;
  tabSize: 2 | 4;
  indentWithTabs: boolean;
  fontSize: number;
  showLineNumbers: boolean;
  highlightActiveLine: boolean;
  languageId: LanguageId;
  largeFileMode: boolean;
  placeholderText: string;
  visible: boolean;
  onControllerReady: (controller: EditorController) => void;
  onDocChange: (docLength: number) => void;
  onMetricsChange: (metrics: EditorMetricsSnapshot) => void;
  onRequestSave: () => void;
  onRequestSaveAs: () => void;
  onRequestFind: (withReplace: boolean) => void;
  onRequestGoto: () => void;
  onRequestToggleWrap: () => void;
  onFontSizeChange?: (nextSize: number) => void;
}

function extractMetrics(
  state: EditorState,
  collab: CollabEditorBinding | null,
): EditorMetricsSnapshot {
  const main = state.selection.main;
  const lineInfo = state.doc.lineAt(main.head);
  let selectionChars = 0;
  for (const range of state.selection.ranges) {
    selectionChars += Math.abs(range.to - range.from);
  }
  return {
    cursor: {
      line: lineInfo.number,
      col: main.head - lineInfo.from + 1,
      selectionChars,
      selectionCount: state.selection.ranges.length,
    },
    lineCount: state.doc.lines,
    charCount: state.doc.length,
    canUndo: collab ? collab.undoManager.undoStack.length > 0 : undoDepth(state) > 0,
    canRedo: collab ? collab.undoManager.redoStack.length > 0 : redoDepth(state) > 0,
  };
}

export function CodeEditor(props: CodeEditorProps) {
  let hostEl: HTMLDivElement | undefined;
  let view: EditorView | null = null;
  let activeCollab: CollabEditorBinding | null = null;
  let suppressChangeEvent = false;
  let langLoadSeq = 0;
  let zoomHudTimer: ReturnType<typeof setTimeout> | null = null;
  const [zoomHudSize, setZoomHudSize] = createSignal<number | null>(null);

  const collabComp = new Compartment();
  const baseThemeComp = new Compartment();
  const syntaxThemeComp = new Compartment();
  const languageComp = new Compartment();
  const readOnlyComp = new Compartment();
  const wrapComp = new Compartment();
  const indentComp = new Compartment();
  const gutterComp = new Compartment();
  const activeLineComp = new Compartment();
  const extrasComp = new Compartment();
  const placeholderComp = new Compartment();

  function buildGutterExtension(): Extension {
    if (!props.showLineNumbers) return [];
    const exts: Extension[] = [lineNumbers()];
    if (!props.largeFileMode) {
      exts.push(foldGutter());
    }
    if (props.highlightActiveLine) {
      exts.push(highlightActiveLineGutter());
    }
    return exts;
  }

  function buildActiveLineExtension(): Extension {
    return props.highlightActiveLine ? highlightActiveLine() : [];
  }

  function buildIndentExtension(): Extension {
    const unit = props.indentWithTabs ? "\t" : " ".repeat(props.tabSize);
    return [EditorState.tabSize.of(props.tabSize), indentUnit.of(unit)];
  }

  function buildExtrasExtension(): Extension {
    if (props.largeFileMode) return [];
    return [
      bracketMatching(),
      closeBrackets(),
      indentOnInput(),
      highlightSelectionMatches(),
    ];
  }

  function buildReadOnlyExtension(): Extension {
    return [
      EditorState.readOnly.of(props.readOnly),
      EditorView.editable.of(!props.readOnly),
    ];
  }

  function buildState(doc: string, loadedLang: Extension = []): EditorState {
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
        key: "Alt-z",
        preventDefault: true,
        run: () => {
          props.onRequestToggleWrap();
          return true;
        },
      },
      {
        key: "Mod-d",
        preventDefault: true,
        run: selectNextOccurrence,
      },
    ]);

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
      EditorState.allowMultipleSelections.of(true),
      rectangularSelection(),
      crosshairCursor(),
      highlightSpecialChars(),
      search({
        top: true,
        createPanel: () => {
          const dom = document.createElement("div");
          dom.style.display = "none";
          return { dom };
        },
      }),
      baseThemeComp.of(createEditorBaseTheme(props.fontSize)),
      syntaxThemeComp.of(createSyntaxHighlightExtension(props.isDark)),
      languageComp.of(props.largeFileMode ? [] : loadedLang),
      readOnlyComp.of(buildReadOnlyExtension()),
      wrapComp.of(props.wordWrap ? EditorView.lineWrapping : []),
      indentComp.of(buildIndentExtension()),
      gutterComp.of(buildGutterExtension()),
      activeLineComp.of(buildActiveLineExtension()),
      extrasComp.of(buildExtrasExtension()),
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

  let currentLangExt: Extension = [];

  async function syncLanguage(langId: LanguageId, largeFile: boolean) {
    const seq = ++langLoadSeq;
    if (largeFile || langId === "plain") {
      currentLangExt = [];
      view?.dispatch({ effects: languageComp.reconfigure([]) });
      return;
    }
    const ext = await loadLanguageExtension(langId);
    if (seq !== langLoadSeq || !view) return;
    currentLangExt = ext;
    view.dispatch({ effects: languageComp.reconfigure(ext) });
  }

  onMount(() => {
    if (!hostEl) return;
    const editorView = new EditorView({
      state: buildState(""),
      parent: hostEl,
    });
    view = editorView;
    props.onMetricsChange(extractMetrics(editorView.state, activeCollab));

    const controller: EditorController = {
      loadDocument(text, opts) {
        if (!view) return;
        const resetHistory = opts?.resetHistory ?? true;
        const preserveScroll = opts?.preserveScroll ?? false;
        const prevScrollTop = preserveScroll ? view.scrollDOM.scrollTop : 0;
        const prevScrollLeft = preserveScroll ? view.scrollDOM.scrollLeft : 0;
        const prevMain = view.state.selection.main;
        const prevLine = preserveScroll
          ? view.state.doc.lineAt(prevMain.head)
          : null;
        const prevCol = prevLine ? prevMain.head - prevLine.from : 0;

        suppressChangeEvent = true;
        try {
          if (resetHistory) {
            activeCollab = null;
            const nextState = buildState(text, currentLangExt);
            view.setState(nextState);
          } else {
            view.dispatch({
              changes: { from: 0, to: view.state.doc.length, insert: text },
            });
          }

          if (preserveScroll && prevLine) {
            const clampedLineNum = Math.min(prevLine.number, view.state.doc.lines);
            const targetLine = view.state.doc.line(clampedLineNum);
            const targetPos = Math.min(targetLine.from + prevCol, targetLine.to);
            view.dispatch({
              selection: EditorSelection.cursor(targetPos),
            });
            requestAnimationFrame(() => {
              if (!view) return;
              view.scrollDOM.scrollTop = prevScrollTop;
              view.scrollDOM.scrollLeft = prevScrollLeft;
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
        const prevScrollLeft = preserveScroll ? view.scrollDOM.scrollLeft : 0;
        const prevMain = view.state.selection.main;
        const prevLine = preserveScroll
          ? view.state.doc.lineAt(prevMain.head)
          : null;
        const prevCol = prevLine ? prevMain.head - prevLine.from : 0;
        const nextDoc = binding ? binding.ytext.toString() : view.state.doc.toString();

        activeCollab = binding;
        suppressChangeEvent = true;
        try {
          view.setState(buildState(nextDoc, currentLangExt));
          if (preserveScroll && prevLine) {
            const clampedLineNum = Math.min(prevLine.number, view.state.doc.lines);
            const targetLine = view.state.doc.line(clampedLineNum);
            const targetPos = Math.min(targetLine.from + prevCol, targetLine.to);
            view.dispatch({
              selection: EditorSelection.cursor(targetPos),
            });
            requestAnimationFrame(() => {
              if (!view) return;
              view.scrollDOM.scrollTop = prevScrollTop;
              view.scrollDOM.scrollLeft = prevScrollLeft;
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
        if (!view) return;
        if (activeCollab) {
          activeCollab.undoManager.undo();
          props.onMetricsChange(extractMetrics(view.state, activeCollab));
        } else {
          undo(view);
        }
        view.focus();
      },

      redo() {
        if (!view) return;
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
        const clampedLine = Math.max(1, Math.min(view.state.doc.lines, line));
        const info = view.state.doc.line(clampedLine);
        const pos = Math.min(info.from + Math.max(0, col - 1), info.to);
        view.dispatch({
          selection: EditorSelection.cursor(pos),
          effects: EditorView.scrollIntoView(pos, { y: "center" }),
        });
        view.focus();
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
        if (q.valid) {
          cmFindNext(view);
        }
        return computeSearchStats(view.state, q, raw);
      },

      findPrev(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid) {
          cmFindPrev(view);
        }
        return computeSearchStats(view.state, q, raw);
      },

      replaceCurrent(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid && !props.readOnly) {
          cmReplaceNext(view);
        }
        return computeSearchStats(view.state, q, raw);
      },

      replaceAllMatches(raw) {
        if (!view) return { kind: "empty" };
        const q = buildSearchQuery(raw);
        view.dispatch({ effects: setSearchQuery.of(q) });
        if (q.valid && !props.readOnly) {
          cmReplaceAll(view);
        }
        return computeSearchStats(view.state, q, raw);
      },
    };

    props.onControllerReady(controller);

    const detachPinch = attachPinchFontZoom(hostEl, {
      getFontSize: () => props.fontSize,
      min: MIN_FONT_SIZE,
      max: MAX_FONT_SIZE,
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
      langLoadSeq++;
      editorView.destroy();
      view = null;
    });
  });

  createEffect(() => {
    const size = props.fontSize;
    view?.dispatch({
      effects: baseThemeComp.reconfigure(createEditorBaseTheme(size)),
    });
  });

  createEffect(() => {
    const dark = props.isDark;
    view?.dispatch({
      effects: syntaxThemeComp.reconfigure(createSyntaxHighlightExtension(dark)),
    });
  });

  createEffect(() => {
    const langId = props.languageId;
    const large = props.largeFileMode;
    void syncLanguage(langId, large);
  });

  createEffect(() => {
    const ro = props.readOnly;
    view?.dispatch({
      effects: readOnlyComp.reconfigure([
        EditorState.readOnly.of(ro),
        EditorView.editable.of(!ro),
      ]),
    });
  });

  createEffect(() => {
    const wrap = props.wordWrap;
    view?.dispatch({
      effects: wrapComp.reconfigure(wrap ? EditorView.lineWrapping : []),
    });
  });

  createEffect(() => {
    const size = props.tabSize;
    const tabs = props.indentWithTabs;
    const unit = tabs ? "\t" : " ".repeat(size);
    view?.dispatch({
      effects: indentComp.reconfigure([
        EditorState.tabSize.of(size),
        indentUnit.of(unit),
      ]),
    });
  });

  createEffect(() => {
    const showNums = props.showLineNumbers;
    const large = props.largeFileMode;
    const activeLine = props.highlightActiveLine;
    const gutterExts: Extension[] = showNums
      ? [
          lineNumbers(),
          ...(large ? [] : [foldGutter()]),
          ...(activeLine ? [highlightActiveLineGutter()] : []),
        ]
      : [];
    view?.dispatch({
      effects: [
        gutterComp.reconfigure(gutterExts),
        activeLineComp.reconfigure(activeLine ? highlightActiveLine() : []),
      ],
    });
  });

  createEffect(() => {
    const large = props.largeFileMode;
    view?.dispatch({
      effects: extrasComp.reconfigure(
        large
          ? []
          : [
              bracketMatching(),
              closeBrackets(),
              indentOnInput(),
              highlightSelectionMatches(),
            ],
      ),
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
          ? "relative flex min-h-0 flex-1 flex-col overflow-hidden bg-ui-surface"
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
