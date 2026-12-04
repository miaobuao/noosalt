import { Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  CollabPresenceAvatars,
  EMPTY_SEARCH_STATS,
  FileTooLargeError,
  FindReplaceBar,
  GoToLineBar,
  HistoryList,
  LARGE_FILE_THRESHOLD_BYTES,
  MAX_EDITABLE_BYTES,
  autoMergeLocalConflictCrdt,
  autoMergeMultiTipCrdt,
  createEditorCollabSession,
  decodeDocumentBytes,
  encodeDocumentText,
  formatByteSize,
  readFileBytesStreamed,
  type CollabEditorBinding,
  type CollabPeer,
  type DocumentLoadState,
  type EditorBanner,
  type EditorCollabSession,
  type EditorOverlay,
  type EolStyle,
  type FindQueryState,
  type SearchStats,
} from "@spacekernel/editor-core";
import {
  isSpaceKernelError,
  localizeError,
  spacekernel,
  type FileVersion,
  type OpenTarget,
  type PubsubServiceConnection,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelEnv } from "@spacekernel/sdk-solid";
import {
  HistoryIcon,
  NsButton,
  NsDialog,
  NsIconButton,
  SearchIcon,
  SegmentedControl,
  cn,
} from "@spacekernel/ui";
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
  findHeadingLineBySlug,
  inferSafeRasterMime,
  isExternalHref,
  resolveMarkdownImagePath,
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
  const env = useSpaceKernelEnv();
  const dict = createMemo(() => getMarkdownDict(locale()));

  const [sdkReady, setSdkReady] = createSignal(false);
  const [target, setTarget] = createSignal<OpenTarget | null>(null);
  const [savedText, setSavedText] = createSignal("");
  const [savedEol, setSavedEol] = createSignal<EolStyle>("LF");
  const [currentEol, setCurrentEol] = createSignal<EolStyle>("LF");
  const [hasBom, setHasBom] = createSignal(false);
  const [isDirty, setIsDirty] = createSignal(false);

  const [docState, setDocState] = createSignal<DocumentLoadState>({
    kind: "loading",
  });
  const [byteLength, setByteLength] = createSignal(0);
  const [loadedVersionHex, setLoadedVersionHex] = createSignal<string | null>(
    null,
  );
  const [activeTab, setActiveTab] = createSignal<"editor" | "history">(
    "editor",
  );
  const [viewMode, setViewMode] = createSignal<MarkdownViewMode>("live");
  const [banner, setBanner] = createSignal<EditorBanner | null>(null);
  const [confirmReloadOpen, setConfirmReloadOpen] = createSignal(false);
  const [pendingOpenTarget, setPendingOpenTarget] = createSignal<OpenTarget | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [versions, setVersions] = createSignal<FileVersion[]>([]);
  const [collabPeers, setCollabPeers] = createSignal<CollabPeer[]>([]);

  const [prefs, setPrefs] = createSignal<MarkdownPrefs>(defaultMarkdownPrefs());
  const [narrowPane, setNarrowPane] = createSignal(
    typeof window !== "undefined" ? window.matchMedia("(max-width: 760px)").matches : false,
  );
  const [outlineSessionOverride, setOutlineSessionOverride] = createSignal<boolean | null>(null);
  const [overlay, setOverlay] = createSignal<EditorOverlay>("none");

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

  const prefsSaver = createMarkdownPrefsSaver();
  let controller: MarkdownEditorController | null = null;
  let pendingInitialDoc: string | null = null;
  let pendingInitialCollab: CollabEditorBinding | null = null;
  let pubsubConn: PubsubServiceConnection | null = null;
  let collabSession: EditorCollabSession | null = null;
  let openSeq = 0;
  let loadAbort: AbortController | null = null;
  let syncRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let statsTimer: ReturnType<typeof setTimeout> | null = null;
  const imageBlobCache = new Map<string, string | null>();
  const MAX_INLINE_IMAGE_BYTES = 16 * 1024 * 1024;

  function clearImageBlobCache() {
    for (const url of imageBlobCache.values()) {
      if (url) URL.revokeObjectURL(url);
    }
    imageBlobCache.clear();
  }

  async function resolveMarkdownImageUrl(rawSrc: string): Promise<string | null> {
    const resolvedPath = resolveMarkdownImagePath(target()?.path, rawSrc);
    if (!resolvedPath) return null;
    if (imageBlobCache.has(resolvedPath)) {
      return imageBlobCache.get(resolvedPath) ?? null;
    }
    const mime = inferSafeRasterMime(resolvedPath);
    if (!mime) return null;
    try {
      const st = await spacekernel.fs.stat(resolvedPath);
      if (st.kind !== "File" || st.size <= 0 || st.size > MAX_INLINE_IMAGE_BYTES) {
        imageBlobCache.set(resolvedPath, null);
        return null;
      }
      const bytes = await spacekernel.fs.readBytes(resolvedPath);
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      const url = URL.createObjectURL(new Blob([copy], { type: mime }));
      imageBlobCache.set(resolvedPath, url);
      return url;
    } catch {
      return null;
    }
  }

  function handleOpenMarkdownLink(rawUrl: string) {
    const trimmed = rawUrl.trim();
    if (!trimmed) return;
    if (trimmed.startsWith("#")) {
      const line = findHeadingLineBySlug(outline(), trimmed);
      if (line !== null) {
        controller?.gotoLine(line, 1);
      }
      return;
    }
    if (isExternalHref(trimmed)) {
      void spacekernel.sys.open({ url: trimmed }).catch(() => {});
    }
  }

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

  function disposeCollabSession() {
    if (collabSession) {
      collabSession.dispose();
      collabSession = null;
    }
    pendingInitialCollab = null;
    setCollabPeers([]);
  }

  function startCollabSession(
    filePath: string,
    versionHex: string | null,
    initialText: string,
    preserveScroll: boolean,
  ) {
    disposeCollabSession();
    const selfHex = (env().userHex || "").trim();
    const session = createEditorCollabSession({
      path: filePath,
      baseVersionHex: versionHex,
      baseText: initialText,
      writable: canWrite(),
      identity: {
        userHex: selfHex,
      },
      pubsub: pubsubConn,
      onPeersChange: (peers) => setCollabPeers(peers),
      onRemoteCommitted: (newVer) => {
        if (collabSession !== session || target()?.path !== filePath) return;
        setLoadedVersionHex(newVer);
        void spacekernel.fs.versions
          .readText(filePath, newVer)
          .then((committedText) => {
            if (collabSession !== session || target()?.path !== filePath) return;
            setSavedText(committedText);
            recomputeDirty();
            if (activeTab() === "history") {
              void loadHistory().catch(() => {});
            }
          })
          .catch(() => {});
      },
      onEpochAdopted: (nextBinding) => {
        if (collabSession !== session) return;
        const adoptedText = nextBinding.ytext.toString();
        refreshDerivedMetadata(adoptedText);
        if (controller) {
          controller.attachCollab(nextBinding, { preserveScroll: true });
        } else {
          pendingInitialCollab = nextBinding;
        }
        recomputeDirty(adoptedText.length);
      },
    });
    collabSession = session;
    const binding = session.getBinding();
    if (controller) {
      controller.attachCollab(binding, { preserveScroll });
    } else {
      pendingInitialCollab = binding;
      pendingInitialDoc = null;
    }
  }

  const isEditorVisible = createMemo(
    () => activeTab() === "editor" && docState().kind === "ready",
  );

  const effectiveOutlineOpen = createMemo(() => {
    if (!isEditorVisible()) return false;
    const override = outlineSessionOverride();
    if (override !== null) return override;
    return !narrowPane() && prefs().showOutline;
  });

  function toggleOutline() {
    if (narrowPane()) {
      setOutlineSessionOverride(!effectiveOutlineOpen());
    } else {
      setOutlineSessionOverride(null);
      updatePrefs({ showOutline: !prefs().showOutline });
    }
  }

  const canSave = createMemo(() => {
    if (
      !sdkReady() ||
      !canWrite() ||
      docState().kind !== "ready" ||
      saving()
    ) {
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

  function currentEditorText(): string {
    return controller ? controller.getText() : savedText();
  }

  function handleDocChange(docLength: number) {
    if (banner()?.kind === "save-error") setBanner(null);
    recomputeDirty(docLength);
    setByteLength(docLength);
    scheduleMetadataRefresh();
    if (findOpen() && findQuery().search && controller) {
      setSearchStats(controller.applySearch(findQuery()));
    }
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
    const openReplace = withReplace && canWrite() && viewMode() !== "reading";
    setOverlay(openReplace ? "replace" : "find");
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
      const list = await spacekernel.fs.versions.list(tgt.path);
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
    if (isNewTarget) {
      clearImageBlobCache();
    }
    if (isNewTarget || docState().kind !== "ready") {
      setDocState({ kind: "loading" });
      setBanner(null);
      setLoadedVersionHex(null);
    }

    try {
      const st = await spacekernel.fs.stat(nextTarget.path, {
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

      const bytes = await readFileBytesStreamed(spacekernel,
        nextTarget.path,
        abortController.signal,
      );
      if (seq !== openSeq) return;

      const decoded = decodeDocumentBytes(bytes);
      setBanner(null);
      setLoadedVersionHex(versionHex);
      setByteLength(decoded.byteLength);

      if (decoded.kind === "binary") {
        disposeCollabSession();
        setDocState({ kind: "binary", byteLength: decoded.byteLength });
        setSavedText("");
        setSavedEol("LF");
        setCurrentEol("LF");
        setHasBom(false);
        setIsDirty(false);
        setOutline([]);
      } else {
        let effectiveText = decoded.text;
        let effectiveVersionHex = versionHex;
        let effectiveByteLen = decoded.byteLength;
        let bannerAfter: EditorBanner | null = null;

        const tips = await spacekernel.fs.versions
          .tips(nextTarget.path, { signal: abortController.signal })
          .catch(() => []);
        if (seq !== openSeq) return;
        if (tips.length >= 2) {
          if (canWrite()) {
            try {
              const autoMerged = await autoMergeMultiTipCrdt(
                spacekernel.fs,
                nextTarget.path,
                (text) => encodeDocumentText(text, decoded.eol, decoded.hasBom),
                { signal: abortController.signal },
              );
              if (seq !== openSeq) return;
              if (autoMerged) {
                effectiveText = autoMerged.mergedText;
                effectiveByteLen = encodeDocumentText(
                  effectiveText,
                  decoded.eol,
                  decoded.hasBom,
                ).byteLength;
                effectiveVersionHex =
                  autoMerged.versionHex ??
                  (await spacekernel.fs
                    .stat(nextTarget.path, { signal: abortController.signal })
                    .then((s) => (s.kind === "File" ? (s.versionHex ?? null) : null))
                    .catch(() => versionHex));
                bannerAfter = { kind: "auto-merged" };
              }
            } catch {
              bannerAfter = { kind: "multi-tip-conflict", tipCount: tips.length };
            }
          } else {
            bannerAfter = { kind: "multi-tip-conflict", tipCount: tips.length };
          }
        }

        setLoadedVersionHex(effectiveVersionHex);
        setByteLength(effectiveByteLen);
        setSavedText(effectiveText);
        setSavedEol(decoded.eol);
        setCurrentEol(decoded.eol);
        setHasBom(decoded.hasBom);
        setIsDirty(false);
        setDocState({ kind: "ready" });
        setBanner(bannerAfter);
        refreshDerivedMetadata(effectiveText);
        startCollabSession(
          nextTarget.path,
          effectiveVersionHex,
          effectiveText,
          !!opts?.preserveScroll && !isNewTarget,
        );
        if (isNewTarget && !nextTarget.writable) {
          setViewMode("reading");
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
        isSpaceKernelError(err, "MissingObject") ||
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
            void loadTargetFile(active);
          }
        }, 1000);
      } else {
        setDocState({
          kind: "error",
          message: localizeError(err, locale(), dict().loadFailed),
        });
      }
    }
  }

  async function saveAsNewFile() {
    if (docState().kind !== "ready" || saving()) return;
    setSaving(true);
    setBanner(null);
    try {
      const text = controller ? controller.getText() : "";
      const eol = currentEol();
      const bytes = encodeDocumentText(text, eol, hasBom());
      const suggested = target()?.name || "untitled.md";
      const picked = await spacekernel.portal.pick({
        intent: "save",
        kind: "file",
        suggestedName: suggested,
      });
      const dst = picked[0];
      if (!dst || !dst.path) return;
      await spacekernel.fs.writeBytes(dst.path, bytes);
      const createdTarget: OpenTarget = {
        handleId: dst.handleId,
        path: dst.path,
        displayPath: dst.displayName,
        name: dst.displayName,
        mime: "text/markdown",
        action: "edit",
        writable: dst.writable,
      };
      setTarget(createdTarget);
      setSavedText(text);
      setSavedEol(eol);
      setByteLength(bytes.byteLength);
      setIsDirty(false);
      const st = await spacekernel.fs.stat(createdTarget.path).catch(() => null);
      const nextVer = st?.kind === "File" ? (st.versionHex ?? null) : null;
      setLoadedVersionHex(nextVer);
      startCollabSession(createdTarget.path, nextVer, text, true);
      setBanner(null);
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        setBanner({
          kind: "save-error",
          message: localizeError(err, locale(), dict().saveFailed),
        });
      }
    } finally {
      setSaving(false);
    }
  }

  async function finalizeCommittedText(
    curPath: string,
    text: string,
    eol: EolStyle,
    byteLen: number,
    nextVer: string | null,
    bannerAfter: EditorBanner | null,
  ) {
    setSavedText(text);
    setSavedEol(eol);
    setByteLength(byteLen);
    setIsDirty(false);
    setDocState({ kind: "ready" });
    refreshDerivedMetadata(text);
    if (collabSession && collabSession.path === curPath) {
      collabSession.replaceText(text, "external");
    } else if (controller) {
      controller.loadDocument(text, { preserveScroll: true });
    } else {
      pendingInitialDoc = text;
    }
    let resolvedVer = nextVer;
    if (!resolvedVer) {
      const st = await spacekernel.fs.stat(curPath).catch(() => null);
      if (st?.kind === "File" && st.versionHex) {
        resolvedVer = st.versionHex;
      }
    }
    if (resolvedVer) {
      setLoadedVersionHex(resolvedVer);
    }
    if (collabSession && collabSession.path === curPath) {
      collabSession.notifyCommitted(resolvedVer, text);
    }
    setBanner(bannerAfter);
    if (activeTab() === "history") {
      await loadHistory().catch(() => {});
    }
  }

  async function autoMergeOnSaveConflict(oursTextOverride?: string) {
    const curTarget = target();
    if (!curTarget || !curTarget.path || !canWrite()) return;
    const oursText = oursTextOverride ?? currentEditorText();
    const nextEol = currentEol();
    try {
      const result = await autoMergeLocalConflictCrdt(spacekernel.fs, curTarget.path, {
        baseText: savedText(),
        baseVersionHex: loadedVersionHex(),
        oursText,
        encodeBytes: (t) => encodeDocumentText(t, nextEol, hasBom()),
      });
      const mergedBytes = encodeDocumentText(result.mergedText, nextEol, hasBom());
      await finalizeCommittedText(
        curTarget.path,
        result.mergedText,
        nextEol,
        mergedBytes.byteLength,
        result.versionHex,
        { kind: "auto-merged" },
      );
    } catch (err) {
      if (isSpaceKernelError(err, "Conflict")) {
        setBanner({ kind: "remote-conflict" });
      } else {
        setBanner({
          kind: "save-error",
          message: localizeError(err, locale(), dict().saveFailed),
        });
      }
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
    const nextText = controller ? controller.getText() : "";
    try {
      const nextEol = currentEol();
      const nextBytes = encodeDocumentText(nextText, nextEol, hasBom());
      const nextVer = await spacekernel.fs.versions.writeCas(
        curTarget.path,
        nextBytes,
        loadedVersionHex(),
      );
      setSavedText(nextText);
      setSavedEol(nextEol);
      setByteLength(nextBytes.byteLength);
      setIsDirty(false);
      let resolvedVer = nextVer;
      if (!resolvedVer) {
        const st = await spacekernel.fs.stat(curTarget.path).catch(() => null);
        if (st?.kind === "File" && st.versionHex) {
          resolvedVer = st.versionHex;
        }
      }
      if (resolvedVer) {
        setLoadedVersionHex(resolvedVer);
      }
      if (collabSession && collabSession.path === curTarget.path) {
        collabSession.notifyCommitted(resolvedVer, nextText);
      }
      setBanner(null);
      if (activeTab() === "history") {
        await loadHistory().catch(() => {});
      }
    } catch (err) {
      if (isSpaceKernelError(err, "Conflict")) {
        await autoMergeOnSaveConflict(nextText);
      } else {
        setBanner({
          kind: "save-error",
          message: localizeError(err, locale(), dict().saveFailed),
        });
      }
    } finally {
      setSaving(false);
    }
  }

  async function loadHistoryVersionText(versionHex: string): Promise<string> {
    const curTarget = target();
    if (!curTarget || !curTarget.path) {
      throw new Error(dict().historyLoadFailed);
    }
    return spacekernel.fs.versions.readText(curTarget.path, versionHex);
  }

  async function restoreHistoryVersion(
    _versionHex: string,
    restoredText: string,
  ): Promise<void> {
    const curTarget = target();
    if (!curTarget || !curTarget.path || !canWrite()) return;
    const nextEol = currentEol();
    const nextBytes = encodeDocumentText(restoredText, nextEol, hasBom());
    try {
      const nextVer = await spacekernel.fs.versions.writeCas(
        curTarget.path,
        nextBytes,
        loadedVersionHex(),
      );
      setSavedText(restoredText);
      setSavedEol(nextEol);
      setByteLength(nextBytes.byteLength);
      setIsDirty(false);
      setDocState({ kind: "ready" });
      refreshDerivedMetadata(restoredText);
      if (collabSession && collabSession.path === curTarget.path) {
        collabSession.replaceText(restoredText, "local");
      } else if (controller) {
        controller.loadDocument(restoredText, { resetHistory: true });
      } else {
        pendingInitialDoc = restoredText;
      }
      let resolvedVer = nextVer;
      if (!resolvedVer) {
        const st = await spacekernel.fs.stat(curTarget.path).catch(() => null);
        if (st?.kind === "File" && st.versionHex) {
          resolvedVer = st.versionHex;
        }
      }
      if (resolvedVer) {
        setLoadedVersionHex(resolvedVer);
      }
      if (collabSession && collabSession.path === curTarget.path) {
        collabSession.notifyCommitted(resolvedVer, restoredText);
      }
      setBanner(null);
      await loadHistory().catch(() => {});
      setActiveTab("editor");
    } catch (err) {
      if (isSpaceKernelError(err, "Conflict")) {
        setBanner({ kind: "remote-conflict" });
      }
      throw new Error(localizeError(err, locale(), dict().historyRestoreFailed));
    }
  }

  async function handleRemoteSync() {
    const cur = target();
    if (!cur || !cur.path) return;
    const curKind = docState().kind;
    if (curKind === "syncing" || curKind === "error") {
      clearSyncRetryTimer();
      await loadTargetFile(cur);
      return;
    }
    try {
      const st = await spacekernel.fs.stat(cur.path);
      if (st.kind === "File" && st.versionHex && st.versionHex !== loadedVersionHex()) {
        if (collabSession && collabSession.path === cur.path && docState().kind === "ready") {
          const bytes = await readFileBytesStreamed(
            spacekernel,
            cur.path,
            new AbortController().signal,
          );
          const decoded = decodeDocumentBytes(bytes);
          if (decoded.kind !== "binary") {
            const prevSaved = savedText();
            const reconciled = collabSession.reconcileExternalText(
              st.versionHex,
              decoded.text,
              prevSaved,
            );
            setLoadedVersionHex(st.versionHex);
            setSavedText(decoded.text);
            setSavedEol(decoded.eol);
            setByteLength(
              encodeDocumentText(reconciled.mergedText, currentEol(), hasBom()).byteLength,
            );
            refreshDerivedMetadata(reconciled.mergedText);
            recomputeDirty(reconciled.mergedText.length);
            if (reconciled.hadLocalChanges && reconciled.changed) {
              setBanner({ kind: "auto-merged" });
            }
            if (activeTab() === "history") {
              await loadHistory().catch(() => {});
            }
            return;
          }
        }
        if (isDirty()) {
          setBanner({ kind: "remote-updated" });
        } else {
          await loadTargetFile(cur, { preserveScroll: true });
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isSpaceKernelError(err, "NotFound") || /notFound|not found/i.test(msg)) {
        setBanner({ kind: "remote-removed" });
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
        toggleOutline();
      }
    };
    document.addEventListener("keydown", onKeyDown);

    const offTarget = spacekernel.onOpenTarget((nextTarget) => {
      if (nextTarget && nextTarget.path) {
        if (isDirty() && nextTarget.path !== target()?.path) {
          setPendingOpenTarget(nextTarget);
          return;
        }
        setActiveTab("editor");
        setOverlay("none");
        void loadTargetFile(nextTarget);
      }
    });

    const mqNarrow = window.matchMedia("(max-width: 760px)");
    setNarrowPane(mqNarrow.matches);
    const onNarrowChange = (ev: MediaQueryListEvent) => {
      setNarrowPane(ev.matches);
      setOutlineSessionOverride(null);
    };
    mqNarrow.addEventListener("change", onNarrowChange);

    onCleanup(() => {
      mqNarrow.removeEventListener("change", onNarrowChange);
      clearSyncRetryTimer();
      clearStatsTimer();
      abortPendingLoad();
      disposeCollabSession();
      pubsubConn?.close().catch(() => {});
      pubsubConn = null;
      clearImageBlobCache();
      prefsSaver.dispose();
      document.removeEventListener("keydown", onKeyDown);
      offTarget();
    });

    void spacekernel.ready().then(async (readyMeta) => {
      setSdkReady(true);
      pubsubConn = await (
        spacekernel.connect("kernel.pubsub@1", "1") as unknown as Promise<PubsubServiceConnection>
      ).catch(() => null);
      const prefsPromise = loadMarkdownPrefs()
        .then((loadedPrefs) => {
          setPrefs(loadedPrefs);
          if (canWrite()) {
            setViewMode(loadedPrefs.defaultMode);
          }
        })
        .catch(() => {});
      const initial = readyMeta?.launchTarget;
      if (initial && initial.path) {
        await loadTargetFile(initial);
      } else if (openSeq === 0 && !target()) {
        setDocState({ kind: "ready" });
      }
      await prefsPromise;
    });
  });

  createEffect(() => {
    if (!sdkReady()) return;
    const path = target()?.path;
    if (!path) return;
    const ac = new AbortController();
    void spacekernel.fs
      .watch(
        path,
        () => {
          void handleRemoteSync();
        },
        { signal: ac.signal },
      )
      .catch(() => {});
    onCleanup(() => ac.abort());
  });

  createEffect(() => {
    if (!sdkReady()) return;
    const t = target();
    void spacekernel.window
      .setMeta({
        title: t ? t.name : dict().untitled,
        dirty: isDirty(),
      })
      .catch(() => {});
  });

  createEffect(() => {
    const writable = canWrite();
    collabSession?.setWritable(writable);
  });

  createEffect(() => {
    const userHex = (env().userHex || "").trim();
    collabSession?.setLocalIdentity({ userHex });
  });

  const showStatusCard = () => {
    if (activeTab() !== "editor") return false;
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
      case "multi-tip-conflict":
        return dict().multiTipConflict(b.tipCount);
      case "auto-merged":
        return dict().autoMerged;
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
        b.kind === "multi-tip-conflict" ||
        b.kind === "remote-removed")
    );
  };

  const modeLabelFull = () => {
    const m = viewMode();
    if (m === "source") return dict().modeSourceFull;
    if (m === "reading") return dict().modeReadingFull;
    return dict().modeLiveFull;
  };

  return (
    <div class="relative flex min-h-0 flex-1 flex-col">
      <header class="ns-bar relative justify-between gap-2.5 max-[560px]:h-[44px] max-[560px]:gap-1 max-[560px]:px-2">
        <div
          class={cn(
            "flex shrink-0 items-center gap-1.5",
            canWrite() && "max-[560px]:hidden",
          )}
        >
          <NsIconButton
            size="sm"
            class={cn(
              effectiveOutlineOpen() &&
                "bg-ui-secondary-container text-ui-on-secondary-container",
              "max-[560px]:hidden",
            )}
            title={dict().outlineTitle}
            aria-label={dict().outlineTitle}
            onClick={() => toggleOutline()}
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
          </NsIconButton>

          <Show when={!canWrite()}>
            <span class="ns-pill">{dict().readOnly}</span>
          </Show>

          <CollabPresenceAvatars
            peers={collabPeers()}
            label={dict().collaboratorsOnline}
            class="inline-flex max-[560px]:hidden"
          />
        </div>

        <div class="flex min-w-0 items-center gap-1.5 max-[560px]:flex-1 max-[560px]:justify-between max-[560px]:gap-1">
          <div class="inline-flex shrink-0 max-[420px]:[&_button]:!px-2 max-[420px]:[&_button]:!text-[11px]">
            <SegmentedControl
              id="modeSwitch"
              value={activeTab() === "history" ? null : viewMode()}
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
          </div>

          <div class="inline-flex items-center gap-0.5 max-[420px]:gap-0">
            <NsIconButton
              size="sm"
              class={cn(
                findOpen() &&
                  isEditorVisible() &&
                  "bg-ui-secondary-container text-ui-on-secondary-container",
              )}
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
              <SearchIcon size={15} strokeWidth={2} />
            </NsIconButton>

            <NsIconButton
              size="sm"
              id="tabHistoryBtn"
              class={cn(
                activeTab() === "history" &&
                  "bg-ui-secondary-container text-ui-on-secondary-container",
              )}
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
              <HistoryIcon size={15} strokeWidth={2} />
            </NsIconButton>

            <div class="relative inline-flex">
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
                onOpenChange={(open) => setOverlay(open ? "prefs" : "none")}
              />
            </div>
          </div>

          <NsButton
            id="saveBtn"
            size="sm"
            variant={isDirty() ? "primary" : "tonal"}
            class={
              canWrite()
                ? "shrink-0 max-[560px]:!min-h-[30px] max-[560px]:!px-2.5 max-[560px]:!text-[0.75rem]"
                : "!hidden"
            }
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
          </NsButton>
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
              target() !== null &&
              (banner()?.kind === "auto-merged" ||
                banner()?.kind === "multi-tip-conflict")
            }
          >
            <NsButton
              variant="tonal"
              size="sm"
              data-testid="banner-history-btn"
              class="min-h-7"
              onClick={() => {
                setBanner(null);
                setActiveTab("history");
                void loadHistory();
              }}
            >
              {dict().viewHistory}
            </NsButton>
          </Show>
          <Show
            when={
              banner()?.kind === "auto-merged" ||
              banner()?.kind === "multi-tip-conflict"
            }
          >
            <NsButton
              variant="text"
              size="sm"
              data-testid="banner-dismiss-btn"
              class="min-h-7"
              onClick={() => setBanner(null)}
            >
              {dict().dismiss}
            </NsButton>
          </Show>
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
              if (!cur) return;
              if (
                isDirty() &&
                (banner()?.kind === "remote-conflict" ||
                  banner()?.kind === "remote-updated")
              ) {
                setConfirmReloadOpen(true);
                return;
              }
              void loadTargetFile(cur, { preserveScroll: true });
            }}
          >
            {dict().reload}
          </NsButton>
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
        maxLine={metrics().lineCount}
        currentLine={metrics().line}
        dict={dict()}
        onJump={(line, col) => controller?.gotoLine(line, col)}
        onClose={() => {
          setOverlay("none");
          controller?.focus();
        }}
      />

      <div class="flex min-h-0 flex-1 overflow-hidden">
        <OutlinePanel
          open={effectiveOutlineOpen()}
          items={outline()}
          currentLine={metrics().line}
          dict={dict()}
          onSelectLine={(line) => controller?.gotoLine(line, 1)}
        />

        <div class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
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
            clickToEditDiagramHint={dict().clickToEditDiagram}
            clickToEditImageHint={dict().clickToEditImage}
            openLinkHint={dict().openLinkHint}
            externalImageNotice={dict().externalImageNotice}
            imageUnavailableNotice={dict().imageUnavailableNotice}
            onOpenLink={handleOpenMarkdownLink}
            resolveImageUrl={resolveMarkdownImageUrl}
            visible={isEditorVisible()}
            onControllerReady={(ctrl) => {
              controller = ctrl;
              if (pendingInitialCollab !== null) {
                const binding = pendingInitialCollab;
                pendingInitialCollab = null;
                ctrl.attachCollab(binding);
                refreshDerivedMetadata(binding.ytext.toString());
              } else if (pendingInitialDoc !== null) {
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
            onRequestToggleOutline={() => toggleOutline()}
            onFontSizeChange={(fontSize) => updatePrefs({ fontSize })}
          />

          <div
            class={
              activeTab() === "editor" && docState().kind === "binary"
                ? "ns-empty"
                : "hidden"
            }
            id="binaryView"
          >
            <div class="ns-card flex max-w-[360px] flex-col items-center gap-2.5 text-center">
              <div class="ns-truncate text-[0.9063rem] font-bold text-ui-ink">
                {target()?.name || ""}
              </div>
              <div class="ns-muted">
                {dict().binaryLabel(formatByteSize(byteLength()))}
              </div>
              <div class="text-[0.75rem] text-ui-muted">{dict().binaryHint}</div>
            </div>
          </div>

          <div
            class={showStatusCard() ? "ns-empty" : "hidden"}
            id="fileStatusView"
          >
            <div class="ns-card flex max-w-[360px] flex-col items-center gap-2.5 text-center">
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
                    if (cur) void loadTargetFile(cur);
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
            currentText={
              activeTab() === "history" ? currentEditorText() : savedText()
            }
            canRestore={canWrite() && target() !== null}
            isDirty={isDirty()}
            onLoadVersion={loadHistoryVersionText}
            onRestoreVersion={restoreHistoryVersion}
          />
        </div>
      </div>

      <Show when={isEditorVisible()}>
        <footer
          class="flex h-7 shrink-0 items-center justify-between gap-2 border-t border-ui-border bg-ui-surface-low px-2.5 text-[0.7188rem] text-ui-muted select-none"
          aria-label={dict().statusBarAriaLabel}
        >
          <div class="flex min-w-0 items-center gap-1">
            <span class="px-1.5 font-mono whitespace-nowrap tabular-nums">
              {dict().wordsCount(docStats().words)}
            </span>
            <span class="px-1.5 whitespace-nowrap max-[560px]:hidden">
              {dict().readingTime(docStats().readingMinutes)}
            </span>
            <button
              type="button"
              class="inline-flex h-[22px] cursor-pointer items-center rounded-[6px] border-0 bg-transparent px-[7px] font-mono text-[0.7188rem] font-medium whitespace-nowrap text-ui-muted tabular-nums transition duration-140 hover:bg-ui-surface-high hover:text-ui-ink max-[760px]:hidden"
              title={dict().gotoTitle}
              onClick={() => openGotoBar()}
            >
              {dict().cursorPos(metrics().line, metrics().col)}
            </button>
            <Show when={isLargeFile()}>
              <span
                class="rounded-ui-pill bg-ui-error-container px-[7px] py-px text-[0.6563rem] font-semibold whitespace-nowrap text-ui-on-error-container"
                title={dict().largeFileTooltip}
              >
                {dict().largeFileMode}
              </span>
            </Show>
          </div>

          <div class="flex min-w-0 items-center gap-1">
            <CollabPresenceAvatars
              peers={collabPeers()}
              label={dict().collaboratorsOnline}
              compact
              testId="collab-presence-avatars-compact"
              class="hidden max-[560px]:inline-flex"
            />
            <button
              type="button"
              class="inline-flex h-[22px] cursor-pointer items-center rounded-[6px] border-0 bg-transparent px-[7px] text-[0.7188rem] font-semibold whitespace-nowrap text-ui-primary transition duration-140 hover:bg-ui-surface-high"
              title={dict().toggleModeHint}
              onClick={() => toggleLiveAndSource()}
            >
              {modeLabelFull()}
            </button>
            <button
              type="button"
              class="inline-flex h-[22px] cursor-pointer items-center rounded-[6px] border-0 bg-transparent px-[7px] font-mono text-[0.7188rem] font-medium whitespace-nowrap text-ui-muted tabular-nums transition duration-140 hover:not-disabled:bg-ui-surface-high hover:not-disabled:text-ui-ink disabled:cursor-default disabled:opacity-65 max-[560px]:hidden"
              title={dict().eolLabel}
              disabled={!canWrite()}
              onClick={() => toggleEol()}
            >
              {currentEol()}
            </button>
            <span class="px-1.5 font-mono whitespace-nowrap tabular-nums max-[760px]:hidden">
              {hasBom() ? dict().utf8Bom : dict().utf8}
            </span>
          </div>
        </footer>
      </Show>

      <NsDialog
        open={pendingOpenTarget() !== null}
        onOpenChange={(open) => {
          if (!open) setPendingOpenTarget(null);
        }}
        title={dict().switchConfirmTitle}
        size="sm"
        closeLabel={dict().cancel}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => setPendingOpenTarget(null)}
            >
              {dict().cancel}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              id="confirmSwitchFileBtn"
              onClick={() => {
                const next = pendingOpenTarget();
                setPendingOpenTarget(null);
                if (next) {
                  setActiveTab("editor");
                  setOverlay("none");
                  void loadTargetFile(next);
                }
              }}
            >
              {dict().switchConfirmAction}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {pendingOpenTarget()
            ? dict().switchConfirmBody(
                pendingOpenTarget()!.name || pendingOpenTarget()!.path,
              )
            : ""}
        </p>
      </NsDialog>

      <NsDialog
        open={confirmReloadOpen()}
        onOpenChange={setConfirmReloadOpen}
        title={dict().reloadConfirmTitle}
        size="sm"
        closeLabel={dict().cancel}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => setConfirmReloadOpen(false)}
            >
              {dict().cancel}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              id="confirmReloadFileBtn"
              onClick={() => {
                setConfirmReloadOpen(false);
                const cur = target();
                if (cur) void loadTargetFile(cur, { preserveScroll: true });
              }}
            >
              {dict().reloadConfirmAction}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {dict().reloadConfirmBody}
        </p>
      </NsDialog>
    </div>
  );
}
