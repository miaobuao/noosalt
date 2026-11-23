import { Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  FindReplaceBar,
  GoToLineBar,
  HistoryList,
  LARGE_FILE_THRESHOLD_BYTES,
  MAX_EDITABLE_BYTES,
  decodeDocumentBytes,
  encodeDocumentText,
  formatByteSize,
  readFileBytesStreamed,
  type EolStyle,
  type FindQueryState,
  type SearchStats,
} from "@noosalt/editor-core";
import {
  isNoosaltError,
  noosalt,
  type FileVersion,
  type OpenTarget,
} from "@noosalt/sdk";
import { useLocale, useNoosaltEnv } from "@noosalt/sdk-solid";
import { FileTypeIcon, SegmentedControl } from "@noosalt/ui";
import { FormatToolbar } from "./components/FormatToolbar";
import {
  MarkdownEditor,
  type MarkdownEditorController,
  type MarkdownMetricsSnapshot,
} from "./components/MarkdownEditor";
import { MarkdownPrefsPopover } from "./components/MarkdownPrefsPopover";
import { OutlinePanel } from "./components/OutlinePanel";
import {
  computeMarkdownStats,
  extractOutline,
  type MarkdownDocStats,
  type OutlineItem,
} from "./editor/markdownUtils";
import { getMarkdownDict } from "./locales";
import {
  clampMdFontSize,
  createMarkdownPrefsSaver,
  defaultMarkdownPrefs,
  loadMarkdownPrefs,
  type MarkdownPrefs,
  type MarkdownViewMode,
} from "./storage/localPrefs";

export function App() {
  const locale = useLocale();
  const env = useNoosaltEnv();
  const dict = createMemo(() => getMarkdownDict(locale()));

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
  const [activeTab, setActiveTab] = createSignal<"editor" | "history">(
    "editor",
  );
  const [viewMode, setViewMode] = createSignal<MarkdownViewMode>("live");
  const [remoteBannerKind, setRemoteBannerKind] = createSignal<
    "updated" | "conflict" | "removed" | null
  >(null);
  const [saveError, setSaveError] = createSignal<string | null>(null);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [versions, setVersions] = createSignal<FileVersion[]>([]);

  const [prefs, setPrefs] = createSignal<MarkdownPrefs>(defaultMarkdownPrefs());
  const [prefsOpen, setPrefsOpen] = createSignal(false);

  const [metrics, setMetrics] = createSignal<MarkdownMetricsSnapshot>({
    line: 1,
    col: 1,
    lineCount: 1,
    canUndo: false,
    canRedo: false,
  });
  const [outline, setOutline] = createSignal<OutlineItem[]>([]);
  const [docStats, setDocStats] = createSignal<MarkdownDocStats>({
    words: 0,
    chars: 0,
    lines: 1,
    readingMinutes: 0,
  });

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

  const prefsSaver = createMarkdownPrefsSaver();
  let controller: MarkdownEditorController | null = null;
  let pendingInitialDoc: string | null = null;
  let openSeq = 0;
  let loadAbort: AbortController | null = null;
  let syncRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let statsTimer: ReturnType<typeof setTimeout> | null = null;

  function clearSyncRetryTimer() {
    if (syncRetryTimer !== null) {
      clearTimeout(syncRetryTimer);
      syncRetryTimer = null;
    }
  }

  function clearStatsTimer() {
    if (statsTimer !== null) {
      clearTimeout(statsTimer);
      statsTimer = null;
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
    () => activeTab() === "editor" && fileState() === "ready",
  );

  const canSave = createMemo(() => {
    if (!canWrite() || fileState() !== "ready" || saving()) {
      return false;
    }
    return target() ? isDirty() : true;
  });

  function refreshDerivedMetadata(text: string) {
    setOutline(extractOutline(text));
    setDocStats(computeMarkdownStats(text));
  }

  function scheduleMetadataRefresh() {
    clearStatsTimer();
    statsTimer = setTimeout(() => {
      statsTimer = null;
      if (controller) {
        refreshDerivedMetadata(controller.getText());
      }
    }, 140);
  }

  function updatePrefs(patch: Partial<MarkdownPrefs>) {
    setPrefs((prev) => {
      const next: MarkdownPrefs = {
        ...prev,
        ...patch,
        fontSize:
          patch.fontSize !== undefined
            ? clampMdFontSize(patch.fontSize)
            : prev.fontSize,
      };
      prefsSaver.schedule(next);
      return next;
    });
  }

  function setMode(next: MarkdownViewMode) {
    setViewMode(next);
    setActiveTab("editor");
    if (next !== "reading") {
      updatePrefs({ defaultMode: next });
    }
  }

  function toggleLiveAndSource() {
    const cur = viewMode();
    setMode(cur === "source" ? "live" : "source");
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
    scheduleMetadataRefresh();
    if (findOpen() && findQuery().search && controller) {
      setSearchStats(controller.applySearch(findQuery()));
    }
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
    if (withReplace && canWrite() && viewMode() !== "reading") {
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
    opts?: { preserveScroll?: boolean },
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
        setOutline([]);
      } else {
        setSavedText(decoded.text);
        setSavedEol(decoded.eol);
        setCurrentEol(decoded.eol);
        setHasBom(decoded.hasBom);
        setIsDirty(false);
        setFileState("ready");
        refreshDerivedMetadata(decoded.text);
        if (controller) {
          controller.loadDocument(decoded.text, {
            resetHistory: true,
            preserveScroll: !!opts?.preserveScroll && !isNewTarget,
          });
        } else {
          pendingInitialDoc = decoded.text;
        }
        if (isNewTarget && !nextTarget.writable) {
          setViewMode("reading");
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
            void loadTargetFile(active);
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
      const bytes = encodeDocumentText(text, eol, hasBom());
      const suggested = target()?.name || "untitled.md";
      const createdTarget = await noosalt.sys.saveAs(suggested, bytes);
      if (createdTarget && createdTarget.path) {
        setTarget(createdTarget);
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
      await loadTargetFile(cur);
      return;
    }
    try {
      const st = await noosalt.vfs.stat(cur.path);
      if (st.versionHex && st.versionHex !== loadedVersionHex()) {
        if (isDirty()) {
          setRemoteBannerKind("updated");
        } else {
          await loadTargetFile(cur, { preserveScroll: true });
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isNoosaltError(err, "NotFound") || /notFound|not found/i.test(msg)) {
        setRemoteBannerKind("removed");
      }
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
      } else if (mod && key === "e") {
        e.preventDefault();
        toggleLiveAndSource();
      } else if (mod && e.shiftKey && key === "o") {
        e.preventDefault();
        updatePrefs({ showOutline: !prefs().showOutline });
      }
    };
    document.addEventListener("keydown", onKeyDown);

    const offSpace = noosalt.onSpaceChange(() => {
      void handleRemoteSync();
    });
    const offTarget = noosalt.onOpenTarget((nextTarget) => {
      if (nextTarget && nextTarget.path) {
        setActiveTab("editor");
        setFindOpen(false);
        setGotoOpen(false);
        void loadTargetFile(nextTarget);
      }
    });

    onCleanup(() => {
      clearSyncRetryTimer();
      clearStatsTimer();
      abortPendingLoad();
      prefsSaver.dispose();
      document.removeEventListener("keydown", onKeyDown);
      offSpace();
      offTarget();
    });

    void noosalt.ready().then(async (readyMeta) => {
      const loadedPrefs = await loadMarkdownPrefs();
      setPrefs(loadedPrefs);
      setViewMode(loadedPrefs.defaultMode);
      const initial = readyMeta?.launchTarget;
      if (initial && initial.path) {
        await loadTargetFile(initial);
      }
    });
  });

  const showStatusCard = () =>
    activeTab() === "editor" &&
    (fileState() === "loading" ||
      fileState() === "syncing" ||
      fileState() === "error" ||
      fileState() === "too-large");

  const modeLabelFull = () => {
    const m = viewMode();
    if (m === "source") return dict().modeSourceFull;
    if (m === "reading") return dict().modeReadingFull;
    return dict().modeLiveFull;
  };

  return (
    <div class="md-app-wrap">
      <header class="ns-bar md-top-bar">
        <div class="file-title-group">
          <button
            type="button"
            class={`ns-icon-btn${prefs().showOutline && isEditorVisible() ? " active" : ""}`}
            title={dict().outlineTitle}
            aria-label={dict().outlineTitle}
            onClick={() => updatePrefs({ showOutline: !prefs().showOutline })}
          >
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <line x1="4" y1="6" x2="20" y2="6" />
              <line x1="4" y1="12" x2="15" y2="12" />
              <line x1="4" y1="18" x2="18" y2="18" />
            </svg>
          </button>

          <FileTypeIcon
            name={target()?.name || "untitled.md"}
            isDir={false}
            size={24}
          />
          <span class="file-title ns-truncate" id="activeFileTitle">
            {target() ? target()!.name : dict().untitled}
          </span>
          <span
            class={`ns-dot-unsaved${isDirty() ? "" : " hidden"}`}
            id="unsavedDot"
            title={dict().unsaved}
          />
          <Show when={!canWrite()}>
            <span class="ns-pill">{dict().readOnly}</span>
          </Show>
        </div>

        <div class="bar-right">
          <SegmentedControl
            id="modeSwitch"
            value={activeTab() === "history" ? "reading" : viewMode()}
            onChange={(next) => setMode(next)}
            options={[
              {
                id: "modeLiveBtn",
                value: "live",
                label: dict().modeLive,
              },
              {
                id: "modeSourceBtn",
                value: "source",
                label: dict().modeSource,
              },
              {
                id: "modeReadBtn",
                value: "reading",
                label: dict().modeReading,
              },
            ]}
          />

          <div class="bar-tool-group">
            <button
              type="button"
              class={`ns-icon-btn${findOpen() && isEditorVisible() ? " active" : ""}`}
              title={dict().findTitle}
              aria-label={dict().findTitle}
              disabled={!isEditorVisible()}
              onClick={() => {
                if (findOpen()) {
                  closeFindBar();
                } else {
                  openFindBar(false);
                }
              }}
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
                <circle cx="11" cy="11" r="7" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
            </button>

            <button
              type="button"
              id="tabHistoryBtn"
              class={`ns-icon-btn${activeTab() === "history" ? " active" : ""}`}
              title={dict().historyTitle}
              aria-label={dict().historyTitle}
              disabled={!target()}
              onClick={() => {
                if (activeTab() === "history") {
                  setActiveTab("editor");
                } else {
                  setActiveTab("history");
                  void loadHistory();
                }
              }}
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
                <polyline points="1 4 1 10 7 10" />
                <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
                <polyline points="12 7 12 12 15 14" />
              </svg>
            </button>

            <div class="prefs-anchor">
              <button
                type="button"
                class={`ns-icon-btn${prefsOpen() ? " active" : ""}`}
                title={dict().prefsTitle}
                aria-label={dict().prefsTitle}
                aria-expanded={prefsOpen()}
                onClick={() => setPrefsOpen((v) => !v)}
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
                  <line x1="4" y1="21" x2="4" y2="14" />
                  <line x1="4" y1="10" x2="4" y2="3" />
                  <line x1="12" y1="21" x2="12" y2="12" />
                  <line x1="12" y1="8" x2="12" y2="3" />
                  <line x1="20" y1="21" x2="20" y2="16" />
                  <line x1="20" y1="12" x2="20" y2="3" />
                  <line x1="1" y1="14" x2="7" y2="14" />
                  <line x1="9" y1="8" x2="15" y2="8" />
                  <line x1="17" y1="16" x2="23" y2="16" />
                </svg>
              </button>
              <MarkdownPrefsPopover
                open={prefsOpen()}
                prefs={prefs()}
                canWrite={canWrite()}
                hasTarget={!!target()}
                dict={dict()}
                onUpdate={updatePrefs}
                onSaveAs={() => {
                  void saveAsNewFile();
                }}
                onClose={() => setPrefsOpen(false)}
              />
            </div>
          </div>

          <button
            type="button"
            id="saveBtn"
            class={`${
              isDirty() || (!target() && canWrite())
                ? "ns-btn ns-btn-primary"
                : "ns-btn ns-btn-tonal"
            }${canWrite() ? "" : " hidden"}`}
            disabled={!canSave()}
            onClick={() => {
              void saveCurrentFile();
            }}
          >
            {saving()
              ? dict().saving
              : target()
                ? dict().save
                : dict().saveAs}
          </button>
        </div>
      </header>

      <div
        class={`ns-banner${
          remoteBannerKind() === "removed" ||
          remoteBannerKind() === "conflict" ||
          !!saveError()
            ? " warn"
            : remoteBannerKind() === "updated"
              ? ""
              : " hidden"
        }`}
        id="remoteBanner"
      >
        <span style={{ flex: "1" }} id="remoteBannerText">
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
        <div class="banner-actions">
          <Show
            when={
              canWrite() &&
              (remoteBannerKind() === "conflict" ||
                remoteBannerKind() === "removed")
            }
          >
            <button
              type="button"
              class="ns-btn ns-btn-text"
              style={{ "min-height": "28px" }}
              onClick={() => {
                void saveAsNewFile();
              }}
            >
              {dict().saveCopy}
            </button>
          </Show>
          <button
            type="button"
            class={`ns-btn ns-btn-text${
              remoteBannerKind() === "updated" ||
              remoteBannerKind() === "conflict"
                ? ""
                : " hidden"
            }`}
            id="reloadFileBtn"
            style={{ "min-height": "28px" }}
            onClick={() => {
              const cur = target();
              if (cur) void loadTargetFile(cur, { preserveScroll: true });
            }}
          >
            {dict().reload}
          </button>
        </div>
      </div>

      <FormatToolbar
        visible={
          isEditorVisible() &&
          canWrite() &&
          viewMode() !== "reading" &&
          prefs().showFormatBar
        }
        dict={dict()}
        onAction={(action) => controller?.format(action)}
      />

      <FindReplaceBar
        open={findOpen() && isEditorVisible()}
        showReplace={showReplace()}
        readOnly={!canWrite() || viewMode() === "reading"}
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
        maxLine={metrics().lineCount}
        currentLine={metrics().line}
        dict={dict()}
        onJump={(line, col) => controller?.gotoLine(line, col)}
        onClose={() => {
          setGotoOpen(false);
          controller?.focus();
        }}
      />

      <div class="md-workspace">
        <OutlinePanel
          open={isEditorVisible() && prefs().showOutline}
          items={outline()}
          currentLine={metrics().line}
          dict={dict()}
          onSelectLine={(line) => controller?.gotoLine(line, 1)}
        />

        <div class="md-main-col">
          <MarkdownEditor
            mode={viewMode()}
            isDark={env().isDark}
            readOnly={!canWrite()}
            fontSize={prefs().fontSize}
            readableWidth={prefs().readableWidth}
            showSourceLineNumbers={prefs().showSourceLineNumbers}
            largeFileMode={isLargeFile()}
            placeholderText={dict().startWriting}
            clickToEditTableHint={dict().clickToEditTable}
            visible={isEditorVisible()}
            onControllerReady={(ctrl) => {
              controller = ctrl;
              if (pendingInitialDoc !== null) {
                const doc = pendingInitialDoc;
                pendingInitialDoc = null;
                ctrl.loadDocument(doc, { resetHistory: true });
                refreshDerivedMetadata(doc);
              }
            }}
            onDocChange={handleDocChange}
            onMetricsChange={setMetrics}
            onRequestSave={() => {
              void saveCurrentFile();
            }}
            onRequestSaveAs={() => {
              void saveAsNewFile();
            }}
            onRequestFind={(withReplace) => openFindBar(withReplace)}
            onRequestGoto={() => openGotoBar()}
            onRequestToggleMode={() => toggleLiveAndSource()}
            onRequestToggleOutline={() =>
              updatePrefs({ showOutline: !prefs().showOutline })
            }
          />

          <div
            class={`ns-empty${
              activeTab() === "editor" && fileState() === "binary"
                ? ""
                : " hidden"
            }`}
            id="binaryView"
          >
            <div class="status-card ns-card">
              <div class="file-title ns-truncate">
                {target()?.name || ""}
              </div>
              <div class="ns-muted">
                {dict().binaryLabel(formatByteSize(byteLength()))}
              </div>
              <div class="ns-muted" style={{ "font-size": "12px" }}>
                {dict().binaryHint}
              </div>
            </div>
          </div>

          <div
            class={`ns-empty${showStatusCard() ? "" : " hidden"}`}
            id="fileStatusView"
          >
            <div class="status-card ns-card">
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
                <div class="ns-muted" style={{ "font-size": "12.5px" }}>
                  {dict().tooLargeHint(
                    formatByteSize(byteLength()),
                    formatByteSize(MAX_EDITABLE_BYTES),
                  )}
                </div>
              </Show>
              <Show when={fileState() === "error" && !!loadError()}>
                <button
                  type="button"
                  class="ns-btn ns-btn-tonal"
                  id="retryFileBtn"
                  onClick={() => {
                    const cur = target();
                    if (cur) void loadTargetFile(cur);
                  }}
                >
                  {dict().retry}
                </button>
              </Show>
            </div>
          </div>

          <HistoryList
            versions={versions()}
            myUserHex={env().userHex || ""}
            dict={dict()}
            visible={activeTab() === "history"}
          />
        </div>
      </div>

      <Show when={isEditorVisible()}>
        <footer class="status-bar" aria-label="Markdown status">
          <div class="status-group status-left">
            <span class="status-item status-mono">
              {dict().wordsCount(docStats().words)}
            </span>
            <span class="status-item status-hide-xs">
              {dict().readingTime(docStats().readingMinutes)}
            </span>
            <button
              type="button"
              class="status-btn status-mono status-hide-sm"
              title={dict().gotoTitle}
              onClick={() => openGotoBar()}
            >
              {dict().cursorPos(metrics().line, metrics().col)}
            </button>
            <Show when={isLargeFile()}>
              <span
                class="status-badge warn"
                title={dict().largeFileTooltip}
              >
                {dict().largeFileMode}
              </span>
            </Show>
          </div>

          <div class="status-group status-right">
            <button
              type="button"
              class="status-btn active"
              title={dict().toggleModeHint}
              onClick={() => toggleLiveAndSource()}
            >
              {modeLabelFull()}
            </button>
            <button
              type="button"
              class="status-btn status-mono status-hide-xs"
              title={dict().eolLabel}
              disabled={!canWrite()}
              onClick={() => toggleEol()}
            >
              {currentEol()}
            </button>
            <span class="status-item status-mono status-hide-sm">
              {hasBom() ? dict().utf8Bom : dict().utf8}
            </span>
          </div>
        </footer>
      </Show>
    </div>
  );
}
