import { Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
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

  const [fileState, setFileState] = createSignal<
    "ready" | "loading" | "syncing" | "binary" | "too-large" | "error"
  >("ready");
  const [byteLength, setByteLength] = createSignal(0);
  const [loadedVersionHex, setLoadedVersionHex] = createSignal<string | null>(
    null,
  );
  const [activeTab, setActiveTab] = createSignal<"content" | "history">(
    "content",
  );
  const [remoteBannerKind, setRemoteBannerKind] = createSignal<
    "updated" | "conflict" | "removed" | null
  >(null);
  const [saveError, setSaveError] = createSignal<string | null>(null);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [versions, setVersions] = createSignal<FileVersion[]>([]);

  const [prefs, setPrefs] = createSignal<TextEditorPrefs>(
    defaultTextEditorPrefs(),
  );
  const [prefsOpen, setPrefsOpen] = createSignal(false);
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

  const [findOpen, setFindOpen] = createSignal(false);
  const [showReplace, setShowReplace] = createSignal(false);
  const [findFocusSeq, setFindFocusSeq] = createSignal(0);
  const [findQuery, setFindQuery] = createSignal<FindQueryState>({
    search: "",
    replace: "",
    caseSensitive: false,
    wholeWord: false,
    regexp: false,
  });
  const [searchStats, setSearchStats] = createSignal<SearchStats>({
    activeIndex: 0,
    total: 0,
    invalidRegex: false,
  });
  const [gotoOpen, setGotoOpen] = createSignal(false);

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
    () => activeTab() === "content" && fileState() === "ready",
  );

  const canSave = createMemo(() => {
    if (!canWrite() || activeTab() !== "content" || fileState() !== "ready" || saving()) {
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
    if (fileState() !== "ready") {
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
    if (saveError()) setSaveError(null);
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
    setGotoOpen(false);
    setPrefsOpen(false);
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
    setFindOpen(true);
    if (withReplace && canWrite()) {
      setShowReplace(true);
    }
    setFindFocusSeq((n) => n + 1);
  }

  function closeFindBar() {
    setFindOpen(false);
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
    setFindOpen(false);
    setPrefsOpen(false);
    controller?.clearSearch();
    setGotoOpen(true);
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
    if (isNewTarget || fileState() !== "ready") {
      setFileState("loading");
      setLoadError(null);
      setSaveError(null);
      setLoadedVersionHex(null);
      setRemoteBannerKind(null);
    }

    try {
      const st = await noosalt.vfs.stat(nextTarget.path, {
        signal: abortController.signal,
      });
      if (seq !== openSeq) return;

      if (typeof st.size === "number" && st.size > MAX_EDITABLE_BYTES) {
        setByteLength(st.size);
        setLoadedVersionHex(st.versionHex || null);
        setFileState("too-large");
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
      setLoadError(null);
      setSaveError(null);
      setLoadedVersionHex(st.versionHex || null);
      setRemoteBannerKind(null);
      setByteLength(decoded.byteLength);

      if (decoded.isBinary) {
        setFileState("binary");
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
        setFileState("ready");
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
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "__TOO_LARGE__") {
        setFileState("too-large");
        setIsDirty(false);
        return;
      }
      if (
        isNoosaltError(err, "MissingObject") ||
        /missingObject|still syncing/i.test(msg)
      ) {
        setFileState("syncing");
        setLoadError(null);
        setLoadedVersionHex(null);
        syncRetryTimer = setTimeout(() => {
          syncRetryTimer = null;
          const active = target();
          if (
            active &&
            active.path === nextTarget.path &&
            fileState() === "syncing"
          ) {
            void loadTargetFile(active, { keepLanguage: true });
          }
        }, 1000);
      } else {
        setFileState("error");
        setLoadError(msg);
      }
    }
  }

  async function saveAsNewFile() {
    if (!canWrite() || fileState() !== "ready" || saving()) return;
    setSaving(true);
    setSaveError(null);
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
        setLoadedVersionHex(st?.versionHex || null);
        setRemoteBannerKind(null);
      }
    } catch {
      // Cancelled or rejected by user.
    } finally {
      setSaving(false);
    }
  }

  async function saveCurrentFile() {
    if (!canWrite() || fileState() !== "ready" || saving()) return;
    const curTarget = target();
    if (!curTarget) {
      await saveAsNewFile();
      return;
    }
    if (!isDirty()) return;

    setSaving(true);
    setSaveError(null);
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
        if (st?.versionHex) setLoadedVersionHex(st.versionHex);
      }
      setRemoteBannerKind(null);
      if (activeTab() === "history") {
        await loadHistory().catch(() => {});
      }
    } catch (err) {
      if (isNoosaltError(err, "Conflict")) {
        setRemoteBannerKind("conflict");
      } else {
        setSaveError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleRemoteSync() {
    const cur = target();
    if (!cur || !cur.path) return;
    if (fileState() === "syncing" || fileState() === "error") {
      clearSyncRetryTimer();
      await loadTargetFile(cur, { keepLanguage: true });
      return;
    }
    try {
      const st = await noosalt.vfs.stat(cur.path);
      if (st.versionHex && st.versionHex !== loadedVersionHex()) {
        if (isDirty()) {
          setRemoteBannerKind("updated");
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
        setRemoteBannerKind("removed");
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
        setFindOpen(false);
        setGotoOpen(false);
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

  const showStatusCard = () =>
    activeTab() === "content" &&
    (fileState() === "loading" ||
      fileState() === "syncing" ||
      fileState() === "error" ||
      fileState() === "too-large");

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
            class="ns-truncate text-[14.5px] font-bold text-ns-ink max-[560px]:hidden"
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
                    "bg-ns-secondary-container text-ns-on-secondary-container",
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
                  onOpenChange={setPrefsOpen}
                />
              </div>
            </div>
            <span
              class="mx-0.5 h-[18px] w-px shrink-0 bg-ns-border max-[680px]:hidden"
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
                ? "max-[560px]:!min-h-[30px] max-[560px]:!px-3 max-[560px]:!text-[12px]"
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
          remoteBannerKind() === null && !saveError()
            ? "hidden"
            : `ns-banner${
                remoteBannerKind() === "removed" ||
                remoteBannerKind() === "conflict" ||
                !!saveError()
                  ? " warn"
                  : ""
              }`
        }
        id="remoteBanner"
      >
        <span class="flex-1" id="remoteBannerText">
          {saveError()
            ? saveError()!
            : remoteBannerKind() === "conflict"
              ? dict().remoteConflict
              : remoteBannerKind() === "updated"
                ? dict().remoteUpdated
                : remoteBannerKind() === "removed"
                  ? dict().remoteRemoved
                  : ""}
        </span>
        <div class="inline-flex shrink-0 items-center gap-1">
          <Show
            when={
              canWrite() &&
              (remoteBannerKind() === "conflict" ||
                remoteBannerKind() === "removed")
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
              remoteBannerKind() === "updated" ||
              remoteBannerKind() === "conflict"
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
        onToggleReplace={() => setShowReplace((v) => !v)}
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
          setGotoOpen(false);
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
          activeTab() === "content" && fileState() === "binary"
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
            class="ns-truncate max-w-full text-[14.5px] font-bold text-ns-ink"
            id="binaryTitle"
          >
            {target()?.name || ""}
          </div>
          <div class="ns-muted" id="binaryMeta">
            {dict().binaryLabel(formatByteSize(byteLength()))}
          </div>
          <div class="text-[12px] text-ns-muted">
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
            {fileState() === "loading"
              ? dict().loadingFile
              : fileState() === "syncing"
                ? dict().syncingBlocks
                : fileState() === "too-large"
                  ? dict().tooLargeTitle
                  : loadError() || ""}
          </div>
          <Show when={fileState() === "too-large"}>
            <div class="text-[12.5px] text-ns-muted">
              {dict().tooLargeHint(
                formatByteSize(byteLength()),
                formatByteSize(MAX_EDITABLE_BYTES),
              )}
            </div>
          </Show>
          <Show when={fileState() === "error" && !!loadError()}>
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
