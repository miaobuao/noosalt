import { Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  EMPTY_SEARCH_STATS,
  FileTooLargeError,
  FindReplaceBar,
  GoToLineBar,
  HistoryList,
  LARGE_FILE_THRESHOLD_BYTES,
  MAX_EDITABLE_BYTES,
  decodeDocumentBytes,
  detectLanguageId,
  encodeDocumentText,
  formatByteSize,
  readFileBytesStreamed,
  type DocumentLoadState,
  type EditorBanner,
  type EditorOverlay,
  type EolStyle,
  type FindQueryState,
  type LanguageId,
  type SearchStats,
} from "@noosalt/editor-core";
import {
  isNoosaltError,
  noosalt,
  type FileVersion,
  type OpenTarget,
} from "@noosalt/sdk";
import { useLocale, useNoosaltEnv } from "@noosalt/sdk-solid";
import {
  CodeIcon,
  FileTypeIcon,
  NsButton,
  NsIconButton,
  RefreshCwIcon,
  SearchIcon,
  SegmentedControl,
  UndoIcon,
  cn,
} from "@noosalt/ui";
import {
  CodeEditor,
  type EditorController,
  type EditorMetricsSnapshot,
} from "./components/CodeEditor";
import { EditorPrefsPopover } from "./components/EditorPrefsPopover";
import { StatusBar, type CursorSnapshot } from "./components/StatusBar";
import { getTextEditorDict } from "./locales";
import {
  clampFontSize,
  createTextEditorPrefsSaver,
  defaultTextEditorPrefs,
  loadTextEditorPrefs,
  type TextEditorPrefs,
} from "./storage/localPrefs";

export function App() {
  const locale = useLocale();
  const env = useNoosaltEnv();
  const dict = createMemo(() => getTextEditorDict(locale()));

  const [target, setTarget] = createSignal<OpenTarget | null>(null);
  const [savedText, setSavedText] = createSignal("");
  const [savedEol, setSavedEol] = createSignal<EolStyle>("LF");
  const [currentEol, setCurrentEol] = createSignal<EolStyle>("LF");
  const [hasBom, setHasBom] = createSignal(false);
  const [isDirty, setIsDirty] = createSignal(false);

  const [docState, setDocState] = createSignal<DocumentLoadState>({
    kind: "ready",
  });
  const [byteLength, setByteLength] = createSignal(0);
  const [loadedVersionHex, setLoadedVersionHex] = createSignal<string | null>(
    null,
  );
  const [activeTab, setActiveTab] = createSignal<"content" | "history">(
    "content",
  );
  const [banner, setBanner] = createSignal<EditorBanner | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [versions, setVersions] = createSignal<FileVersion[]>([]);

  const [prefs, setPrefs] = createSignal<TextEditorPrefs>(
    defaultTextEditorPrefs(),
  );
  const [overlay, setOverlay] = createSignal<EditorOverlay>("none");
  const [languageId, setLanguageId] = createSignal<LanguageId>("plain");

  const [cursor, setCursor] = createSignal<CursorSnapshot>({
    line: 1,
    col: 1,
    selectionChars: 0,
    selectionCount: 1,
  });
  const [lineCount, setLineCount] = createSignal(1);
  const [canUndo, setCanUndo] = createSignal(false);
  const [canRedo, setCanRedo] = createSignal(false);

  const [findFocusSeq, setFindFocusSeq] = createSignal(0);
  const [findQuery, setFindQuery] = createSignal<FindQueryState>({
    search: "",
    replace: "",
    caseSensitive: false,
    wholeWord: false,
    regexp: false,
  });
  const [searchStats, setSearchStats] = createSignal<SearchStats>(EMPTY_SEARCH_STATS);

  const findOpen = () => overlay() === "find" || overlay() === "replace";
  const showReplace = () => overlay() === "replace";
  const gotoOpen = () => overlay() === "goto";
  const prefsOpen = () => overlay() === "prefs";

  const prefsSaver = createTextEditorPrefsSaver();
  let controller: EditorController | null = null;
  let pendingInitialDoc: string | null = null;
  let openSeq = 0;
  let loadAbort: AbortController | null = null;
  let syncRetryTimer: ReturnType<typeof setTimeout> | null = null;

  function clearSyncRetryTimer() {
    if (syncRetryTimer !== null) {
      clearTimeout(syncRetryTimer);
      syncRetryTimer = null;
    }
  }

  function abortPendingLoad() {
    if (loadAbort) {
      loadAbort.abort();
      loadAbort = null;
    }
  }

  const canWrite = createMemo(() => {
    if (env().canWriteSpace === false) return false;
    const t = target();
    if (!t) return true;
    return !!t.writable;
  });

  const isLargeFile = createMemo(
    () => byteLength() > LARGE_FILE_THRESHOLD_BYTES,
  );

  const isEditorVisible = createMemo(
    () => activeTab() === "content" && docState().kind === "ready",
  );

  const canSave = createMemo(() => {
    if (!canWrite() || activeTab() !== "content" || docState().kind !== "ready" || saving()) {
      return false;
    }
    return target() ? isDirty() : true;
  });

  function updatePrefs(patch: Partial<TextEditorPrefs>) {
    setPrefs((prev) => {
      const next: TextEditorPrefs = {
        ...prev,
        ...patch,
        fontSize:
          patch.fontSize !== undefined
            ? clampFontSize(patch.fontSize)
            : prev.fontSize,
      };
      prefsSaver.schedule(next);
      return next;
    });
  }

  function recomputeDirty(docLen?: number) {
    if (docState().kind !== "ready") {
      setIsDirty(false);
      return;
    }
    if (currentEol() !== savedEol()) {
      setIsDirty(true);
      return;
    }
    const saved = savedText();
    const currentLen = docLen ?? controller?.getDocLength() ?? 0;
    if (currentLen !== saved.length) {
      setIsDirty(true);
      return;
    }
    const current = controller ? controller.getText() : "";
    setIsDirty(current !== saved);
  }

  function handleDocChange(docLength: number) {
    if (banner()?.kind === "save-error") setBanner(null);
    recomputeDirty(docLength);
    setByteLength(docLength);
    if (findOpen() && findQuery().search && controller) {
      setSearchStats(controller.applySearch(findQuery()));
    }
  }

  function handleMetricsChange(metrics: EditorMetricsSnapshot) {
    setCursor(metrics.cursor);
    setLineCount(metrics.lineCount);
    setCanUndo(metrics.canUndo);
    setCanRedo(metrics.canRedo);
  }

  function openFindBar(withReplace: boolean) {
    if (!isEditorVisible()) return;
    const sel = controller?.getSelectionSingleLine() || "";
    if (sel) {
      const nextQuery: FindQueryState = { ...findQuery(), search: sel };
      setFindQuery(nextQuery);
      if (controller) {
        setSearchStats(controller.applySearch(nextQuery));
      }
    } else if (findQuery().search && controller) {
      setSearchStats(controller.applySearch(findQuery()));
    }
    setOverlay(withReplace && canWrite() ? "replace" : "find");
    setFindFocusSeq((n) => n + 1);
  }

  function closeFindBar() {
    setOverlay("none");
    controller?.clearSearch();
    controller?.focus();
  }

  function updateFindQuery(patch: Partial<FindQueryState>) {
    const next = { ...findQuery(), ...patch };
    setFindQuery(next);
    if (controller) {
      setSearchStats(controller.applySearch(next));
    }
  }

  function openGotoBar() {
    if (!isEditorVisible()) return;
    controller?.clearSearch();
    setOverlay("goto");
  }

  async function loadHistory() {
    const tgt = target();
    if (!tgt || !tgt.path) {
      setVersions([]);
      return;
    }
    try {
      const list = await noosalt.vfs.history(tgt.path);
      setVersions(list || []);
    } catch {
      setVersions([]);
    }
  }

  async function loadTargetFile(
    nextTarget: OpenTarget,
    opts?: { preserveScroll?: boolean; keepLanguage?: boolean },
  ) {
    if (!nextTarget || !nextTarget.path) return;
    clearSyncRetryTimer();
    abortPendingLoad();

    const seq = ++openSeq;
    const prev = target();
    const isNewTarget = !prev || prev.path !== nextTarget.path;
    const abortController = new AbortController();
    loadAbort = abortController;

    setTarget(nextTarget);
    if (isNewTarget || !opts?.keepLanguage) {
      setLanguageId(detectLanguageId(nextTarget.name, nextTarget.mime));
    }
    if (isNewTarget || docState().kind !== "ready") {
      setDocState({ kind: "loading" });
      setBanner(null);
      setLoadedVersionHex(null);
    }

    try {
      const st = await noosalt.vfs.stat(nextTarget.path, {
        signal: abortController.signal,
      });
      if (seq !== openSeq) return;
      const versionHex = st.kind === "File" ? (st.versionHex ?? null) : null;

      if (typeof st.size === "number" && st.size > MAX_EDITABLE_BYTES) {
        setByteLength(st.size);
        setLoadedVersionHex(versionHex);
        setDocState({ kind: "too-large", byteLength: st.size });
        setIsDirty(false);
        return;
      }

      const bytes = await readFileBytesStreamed(
        noosalt,
        nextTarget.path,
        abortController.signal,
      );
      if (seq !== openSeq) return;

      const decoded = decodeDocumentBytes(bytes);
      setBanner(null);
      setLoadedVersionHex(versionHex);
      setByteLength(decoded.byteLength);

      if (decoded.kind === "binary") {
        setDocState({ kind: "binary", byteLength: decoded.byteLength });
        setSavedText("");
        setSavedEol("LF");
        setCurrentEol("LF");
        setHasBom(false);
        setIsDirty(false);
      } else {
        setSavedText(decoded.text);
        setSavedEol(decoded.eol);
        setCurrentEol(decoded.eol);
        setHasBom(decoded.hasBom);
        setIsDirty(false);
        setDocState({ kind: "ready" });
        if (controller) {
          controller.loadDocument(decoded.text, {
            resetHistory: true,
            preserveScroll: !!opts?.preserveScroll && !isNewTarget,
          });
        } else {
          pendingInitialDoc = decoded.text;
        }
      }

      if (activeTab() === "history") {
        await loadHistory().catch(() => {});
      }
    } catch (err) {
      if (seq !== openSeq || abortController.signal.aborted) return;
      if (err instanceof FileTooLargeError) {
        setByteLength(err.actualBytes);
        setDocState({ kind: "too-large", byteLength: err.actualBytes });
        setIsDirty(false);
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      if (
        isNoosaltError(err, "MissingObject") ||
        /missingObject|still syncing/i.test(msg)
      ) {
        setDocState({ kind: "syncing" });
        setLoadedVersionHex(null);
        syncRetryTimer = setTimeout(() => {
          syncRetryTimer = null;
          const active = target();
          if (
            active &&
            active.path === nextTarget.path &&
            docState().kind === "syncing"
          ) {
            void loadTargetFile(active, { keepLanguage: true });
          }
        }, 1000);
      } else {
        setDocState({ kind: "error", message: msg });
      }
    }
  }

  async function saveAsNewFile() {
    if (!canWrite() || docState().kind !== "ready" || saving()) return;
    setSaving(true);
    setBanner(null);
    try {
      const text = controller ? controller.getText() : "";
      const eol = currentEol();
      const bom = hasBom();
      const bytes = encodeDocumentText(text, eol, bom);
      const suggested = target()?.name || "untitled.txt";
      const createdTarget = await noosalt.sys.saveAs(suggested, bytes);
      if (createdTarget && createdTarget.path) {
        setTarget(createdTarget);
        setLanguageId(detectLanguageId(createdTarget.name, createdTarget.mime));
        setSavedText(text);
        setSavedEol(eol);
        setByteLength(bytes.byteLength);
        setIsDirty(false);
        const st = await noosalt.vfs.stat(createdTarget.path).catch(() => null);
        setLoadedVersionHex(st?.kind === "File" ? (st.versionHex ?? null) : null);
        setBanner(null);
      }
    } catch {
      // Cancelled or rejected by user.
    } finally {
      setSaving(false);
    }
  }

  async function saveCurrentFile() {
    if (!canWrite() || docState().kind !== "ready" || saving()) return;
    const curTarget = target();
    if (!curTarget) {
      await saveAsNewFile();
      return;
    }
    if (!isDirty()) return;

    setSaving(true);
    setBanner(null);
    try {
      const nextText = controller ? controller.getText() : "";
      const nextEol = currentEol();
      const nextBytes = encodeDocumentText(nextText, nextEol, hasBom());
      const nextVer = await noosalt.vfs.writeCas(
        curTarget.path,
        nextBytes,
        loadedVersionHex(),
      );
      setSavedText(nextText);
      setSavedEol(nextEol);
      setByteLength(nextBytes.byteLength);
      setIsDirty(false);
      if (nextVer) {
        setLoadedVersionHex(nextVer);
      } else {
        const st = await noosalt.vfs.stat(curTarget.path).catch(() => null);
        if (st?.kind === "File" && st.versionHex) {
          setLoadedVersionHex(st.versionHex);
        }
      }
      setBanner(null);
      if (activeTab() === "history") {
        await loadHistory().catch(() => {});
      }
    } catch (err) {
      if (isNoosaltError(err, "Conflict")) {
        setBanner({ kind: "remote-conflict" });
      } else {
        setBanner({
          kind: "save-error",
          message: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleRemoteSync() {
    const cur = target();
    if (!cur || !cur.path) return;
    const curKind = docState().kind;
    if (curKind === "syncing" || curKind === "error") {
      clearSyncRetryTimer();
      await loadTargetFile(cur, { keepLanguage: true });
      return;
    }
    try {
      const st = await noosalt.vfs.stat(cur.path);
      if (st.kind === "File" && st.versionHex && st.versionHex !== loadedVersionHex()) {
        if (isDirty()) {
          setBanner({ kind: "remote-updated" });
        } else {
          await loadTargetFile(cur, {
            preserveScroll: true,
            keepLanguage: true,
          });
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isNoosaltError(err, "NotFound") || /notFound|not found/i.test(msg)) {
        setBanner({ kind: "remote-removed" });
      }
    }
  }

  function cycleIndent() {
    const cur = prefs();
    if (!cur.indentWithTabs && cur.tabSize === 2) {
      updatePrefs({ indentWithTabs: false, tabSize: 4 });
    } else if (!cur.indentWithTabs && cur.tabSize === 4) {
      updatePrefs({ indentWithTabs: true, tabSize: 2 });
    } else if (cur.indentWithTabs && cur.tabSize === 2) {
      updatePrefs({ indentWithTabs: true, tabSize: 4 });
    } else {
      updatePrefs({ indentWithTabs: false, tabSize: 2 });
    }
  }

  function toggleEol() {
    if (!canWrite()) return;
    const next: EolStyle = currentEol() === "LF" ? "CRLF" : "LF";
    setCurrentEol(next);
    recomputeDirty();
  }

  onMount(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      const key = e.key.toLowerCase();
      if (mod && key === "s") {
        e.preventDefault();
        if (e.shiftKey) {
          void saveAsNewFile();
        } else {
          void saveCurrentFile();
        }
      } else if (mod && key === "f") {
        e.preventDefault();
        openFindBar(false);
      } else if (mod && key === "h") {
        e.preventDefault();
        openFindBar(true);
      } else if (mod && key === "g") {
        e.preventDefault();
        openGotoBar();
      } else if (e.altKey && !mod && key === "z") {
        e.preventDefault();
        updatePrefs({ wordWrap: !prefs().wordWrap });
      }
    };
    document.addEventListener("keydown", onKeyDown);

    const offSpace = noosalt.onSpaceChange(() => {
      void handleRemoteSync();
    });
    const offTarget = noosalt.onOpenTarget((nextTarget) => {
      if (nextTarget && nextTarget.path) {
        setActiveTab("content");
        setOverlay("none");
        void loadTargetFile(nextTarget);
      }
    });

    onCleanup(() => {
      clearSyncRetryTimer();
      abortPendingLoad();
      prefsSaver.dispose();
      document.removeEventListener("keydown", onKeyDown);
      offSpace();
      offTarget();
    });

    void noosalt.ready().then(async (readyMeta) => {
      const loadedPrefs = await loadTextEditorPrefs();
      setPrefs(loadedPrefs);
      const initial = readyMeta?.launchTarget;
      if (initial && initial.path) {
        await loadTargetFile(initial);
      }
    });
  });

  const showStatusCard = () => {
    if (activeTab() !== "content") return false;
    const k = docState().kind;
    return k === "loading" || k === "syncing" || k === "error" || k === "too-large";
  };

  const bannerText = () => {
    const b = banner();
    if (!b) return "";
    switch (b.kind) {
      case "save-error":
        return b.message;
      case "remote-conflict":
        return dict().remoteConflict;
      case "remote-updated":
        return dict().remoteUpdated;
      case "remote-removed":
        return dict().remoteRemoved;
    }
  };

  const bannerIsWarn = () => {
    const b = banner();
    return (
      b !== null &&
      (b.kind === "save-error" ||
        b.kind === "remote-conflict" ||
        b.kind === "remote-removed")
    );
  };

  return (
    <div class="relative flex min-h-0 flex-1 flex-col">
      <header class="ns-bar relative justify-between gap-2.5 max-[560px]:h-[38px] max-[560px]:min-h-[38px] max-[560px]:gap-1.5 max-[560px]:px-2">
        <div class="flex min-w-0 flex-1 items-center gap-2 max-[560px]:flex-initial">
          <span class="inline-flex shrink-0 max-[560px]:hidden">
            <FileTypeIcon
              name={target()?.name || "untitled.txt"}
              isDir={false}
              size={24}
            />
          </span>
          <span
            class="ns-truncate text-[0.9063rem] font-bold text-ui-ink max-[560px]:hidden"
            id="activeFileTitle"
          >
            {target() ? target()!.name : dict().untitled}
          </span>
          <span
            class={isDirty() ? "ns-dot-unsaved max-[560px]:hidden" : "hidden"}
            id="unsavedDot"
            title={dict().unsaved}
          />
          <Show when={!canWrite()}>
            <span class="ns-pill">{dict().readOnly}</span>
          </Show>
          <span
            class={
              target()?.displayPath
                ? "ns-pill ns-truncate max-w-[180px] max-[680px]:hidden"
                : "hidden"
            }
            id="pathHintPill"
            title={target()?.displayPath || ""}
          >
            {target()?.displayPath || ""}
          </span>
        </div>

        <div class="flex shrink-0 items-center gap-1.5 max-[560px]:w-full max-[560px]:justify-between">
          <div class="flex items-center gap-1.5 max-[560px]:order-2">
          <Show when={isEditorVisible()}>
            <div class="inline-flex items-center gap-0.5 max-[680px]:hidden">
              <NsIconButton
                size="sm"
                title={dict().undoTitle}
                aria-label={dict().undoTitle}
                disabled={!canWrite() || !canUndo()}
                onClick={() => controller?.undo()}
              >
                <UndoIcon size={15} strokeWidth={2} />
              </NsIconButton>
              <NsIconButton
                size="sm"
                title={dict().redoTitle}
                aria-label={dict().redoTitle}
                disabled={!canWrite() || !canRedo()}
                onClick={() => controller?.redo()}
              >
                <svg
                  width="15"
                  height="15"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d="M21 7v6h-6" />
                  <path d="M3 17a9 9 0 0 1 9-9 9 9 0 0 1 6 2.3L21 13" />
                </svg>
              </NsIconButton>
            </div>

            <div class="inline-flex items-center gap-0.5">
              <NsIconButton
                size="sm"
                class={cn(
                  findOpen() &&
                    "bg-ui-secondary-container text-ui-on-secondary-container",
                )}
                title={dict().findTitle}
                aria-label={dict().findTitle}
                onClick={() => {
                  if (findOpen()) {
                    closeFindBar();
                  } else {
                    openFindBar(false);
                  }
                }}
              >
                <SearchIcon size={15} strokeWidth={2} />
              </NsIconButton>

              <div class="relative inline-flex">
                <EditorPrefsPopover
                  open={prefsOpen()}
                  prefs={prefs()}
                  canWrite={canWrite()}
                  hasTarget={!!target()}
                  dict={dict()}
                  onUpdate={updatePrefs}
                  onSaveAs={() => {
                    void saveAsNewFile();
                  }}
                  onOpenChange={(open) => setOverlay(open ? "prefs" : "none")}
                />
              </div>
            </div>
            <span
              class="mx-0.5 h-[18px] w-px shrink-0 bg-ui-border max-[680px]:hidden"
              aria-hidden="true"
            />
          </Show>

          <NsButton
            id="saveBtn"
            size="sm"
            variant={
              isDirty() || (!target() && canWrite()) ? "primary" : "tonal"
            }
            class={
              canWrite()
                ? "max-[560px]:!min-h-[30px] max-[560px]:!px-3 max-[560px]:!text-[0.75rem]"
                : "!hidden"
            }
            disabled={!canSave()}
            onClick={() => {
              void saveCurrentFile();
            }}
          >
            <Show when={isDirty()}>
              <span
                class="hidden h-1.5 w-1.5 rounded-full bg-current opacity-85 max-[560px]:inline-block"
                aria-hidden="true"
              />
            </Show>
            {saving()
              ? dict().saving
              : target()
                ? dict().save
                : dict().saveAs}
          </NsButton>
          </div>

          <div class="max-[560px]:order-1">
          <SegmentedControl
            value={activeTab()}
            onChange={(next) => {
              if (next === "history") {
                if (!target()) return;
                setActiveTab("history");
                void loadHistory();
              } else {
                setActiveTab("content");
              }
            }}
            options={[
              { id: "tabContentBtn", value: "content", label: dict().content },
              {
                id: "tabHistoryBtn",
                value: "history",
                label: dict().history,
                disabled: !target(),
              },
            ]}
          />
          </div>
        </div>
      </header>

      <div
        class={
          banner() === null
            ? "hidden"
            : `ns-banner${bannerIsWarn() ? " warn" : ""}`
        }
        id="remoteBanner"
      >
        <span class="flex-1" id="remoteBannerText">
          {bannerText()}
        </span>
        <div class="inline-flex shrink-0 items-center gap-1">
          <Show
            when={
              canWrite() &&
              (banner()?.kind === "remote-conflict" ||
                banner()?.kind === "remote-removed")
            }
          >
            <NsButton
              variant="text"
              size="sm"
              class="min-h-7"
              onClick={() => {
                void saveAsNewFile();
              }}
            >
              {dict().saveCopy}
            </NsButton>
          </Show>
          <NsButton
            variant="text"
            size="sm"
            id="reloadFileBtn"
            class={
              banner()?.kind === "remote-updated" ||
              banner()?.kind === "remote-conflict"
                ? "min-h-7"
                : "!hidden"
            }
            onClick={() => {
              const cur = target();
              if (cur) {
                void loadTargetFile(cur, {
                  preserveScroll: true,
                  keepLanguage: true,
                });
              }
            }}
          >
            {dict().reload}
          </NsButton>
        </div>
      </div>

      <FindReplaceBar
        open={findOpen() && isEditorVisible()}
        showReplace={showReplace()}
        readOnly={!canWrite()}
        query={findQuery()}
        stats={searchStats()}
        focusSeq={findFocusSeq()}
        dict={dict()}
        onQueryChange={updateFindQuery}
        onToggleReplace={() =>
          setOverlay((cur) => (cur === "replace" ? "find" : "replace"))
        }
        onFindNext={() => {
          if (controller) {
            setSearchStats(controller.findNext(findQuery()));
          }
        }}
        onFindPrev={() => {
          if (controller) {
            setSearchStats(controller.findPrev(findQuery()));
          }
        }}
        onReplaceOne={() => {
          if (controller) {
            setSearchStats(controller.replaceCurrent(findQuery()));
          }
        }}
        onReplaceAll={() => {
          if (controller) {
            setSearchStats(controller.replaceAllMatches(findQuery()));
          }
        }}
        onClose={closeFindBar}
      />

      <GoToLineBar
        open={gotoOpen() && isEditorVisible()}
        maxLine={lineCount()}
        currentLine={cursor().line}
        dict={dict()}
        onJump={(line, col) => controller?.gotoLine(line, col)}
        onClose={() => {
          setOverlay("none");
          controller?.focus();
        }}
      />

      <CodeEditor
        isDark={env().isDark}
        readOnly={!canWrite()}
        wordWrap={prefs().wordWrap}
        tabSize={prefs().tabSize}
        indentWithTabs={prefs().indentWithTabs}
        fontSize={prefs().fontSize}
        showLineNumbers={prefs().showLineNumbers}
        highlightActiveLine={prefs().highlightActiveLine}
        languageId={languageId()}
        largeFileMode={isLargeFile()}
        placeholderText={dict().startWriting}
        visible={isEditorVisible()}
        onControllerReady={(ctrl) => {
          controller = ctrl;
          if (pendingInitialDoc !== null) {
            const doc = pendingInitialDoc;
            pendingInitialDoc = null;
            ctrl.loadDocument(doc, { resetHistory: true });
          }
        }}
        onDocChange={handleDocChange}
        onMetricsChange={handleMetricsChange}
        onRequestSave={() => {
          void saveCurrentFile();
        }}
        onRequestSaveAs={() => {
          void saveAsNewFile();
        }}
        onRequestFind={(withReplace) => openFindBar(withReplace)}
        onRequestGoto={() => openGotoBar()}
        onRequestToggleWrap={() =>
          updatePrefs({ wordWrap: !prefs().wordWrap })
        }
        onFontSizeChange={(fontSize) => updatePrefs({ fontSize })}
      />

      <div
        class={
          activeTab() === "content" && docState().kind === "binary"
            ? "ns-empty"
            : "hidden"
        }
        id="binaryView"
      >
        <div class="ns-card flex max-w-[360px] flex-col items-center gap-2.5 text-center">
          <div class="ns-empty-icon">
            <CodeIcon size={24} strokeWidth={1.9} />
          </div>
          <div
            class="ns-truncate max-w-full text-[0.9063rem] font-bold text-ui-ink"
            id="binaryTitle"
          >
            {target()?.name || ""}
          </div>
          <div class="ns-muted" id="binaryMeta">
            {dict().binaryLabel(formatByteSize(byteLength()))}
          </div>
          <div class="text-[0.75rem] text-ui-muted">
            {dict().binaryHint}
          </div>
        </div>
      </div>

      <div
        class={showStatusCard() ? "ns-empty" : "hidden"}
        id="fileStatusView"
      >
        <div class="ns-card flex max-w-[360px] flex-col items-center gap-2.5 text-center">
          <div class="ns-empty-icon">
            <RefreshCwIcon size={24} strokeWidth={1.9} />
          </div>
          <div class="ns-empty-title" id="fileStatusText">
            {(() => {
              const st = docState();
              switch (st.kind) {
                case "loading":
                  return dict().loadingFile;
                case "syncing":
                  return dict().syncingBlocks;
                case "too-large":
                  return dict().tooLargeTitle;
                case "error":
                  return st.message;
                default:
                  return "";
              }
            })()}
          </div>
          <Show when={docState().kind === "too-large"}>
            <div class="text-[0.7813rem] text-ui-muted">
              {dict().tooLargeHint(
                formatByteSize(byteLength()),
                formatByteSize(MAX_EDITABLE_BYTES),
              )}
            </div>
          </Show>
          <Show when={docState().kind === "error"}>
            <NsButton
              variant="tonal"
              id="retryFileBtn"
              onClick={() => {
                const cur = target();
                if (cur) void loadTargetFile(cur, { keepLanguage: true });
              }}
            >
              {dict().retry}
            </NsButton>
          </Show>
        </div>
      </div>

      <HistoryList
        versions={versions()}
        myUserHex={env().userHex || ""}
        dict={dict()}
        visible={activeTab() === "history"}
      />

      <Show when={isEditorVisible()}>
        <StatusBar
          cursor={cursor()}
          lineCount={lineCount()}
          byteLength={byteLength()}
          languageId={languageId()}
          eol={currentEol()}
          hasBom={hasBom()}
          tabSize={prefs().tabSize}
          indentWithTabs={prefs().indentWithTabs}
          wordWrap={prefs().wordWrap}
          largeFileMode={isLargeFile()}
          readOnly={!canWrite()}
          dict={dict()}
          onOpenGoto={() => openGotoBar()}
          onLanguageChange={(lang) => setLanguageId(lang)}
          onToggleEol={() => toggleEol()}
          onCycleIndent={() => cycleIndent()}
          onToggleWrap={() => updatePrefs({ wordWrap: !prefs().wordWrap })}
        />
      </Show>
    </div>
  );
}
