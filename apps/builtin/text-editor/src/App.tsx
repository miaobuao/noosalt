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
  detectLanguageId,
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
  type LanguageId,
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
  CodeIcon,
  NsButton,
  NsDialog,
  NsIconButton,
  RefreshCwIcon,
  SearchIcon,
  SegmentedControl,
  UndoIcon,
  cn,
} from "@spacekernel/ui";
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
  const env = useSpaceKernelEnv();
  const dict = createMemo(() => getTextEditorDict(locale()));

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
  const [activeTab, setActiveTab] = createSignal<"content" | "history">(
    "content",
  );
  const [banner, setBanner] = createSignal<EditorBanner | null>(null);
  const [confirmReloadOpen, setConfirmReloadOpen] = createSignal(false);
  const [pendingOpenTarget, setPendingOpenTarget] = createSignal<OpenTarget | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [versions, setVersions] = createSignal<FileVersion[]>([]);
  const [collabPeers, setCollabPeers] = createSignal<CollabPeer[]>([]);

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
  let pendingInitialCollab: CollabEditorBinding | null = null;
  let pubsubConn: PubsubServiceConnection | null = null;
  let collabSession: EditorCollabSession | null = null;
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
    () => activeTab() === "content" && docState().kind === "ready",
  );

  const canSave = createMemo(() => {
    if (
      !sdkReady() ||
      !canWrite() ||
      activeTab() !== "content" ||
      docState().kind !== "ready" ||
      saving()
    ) {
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

  function currentEditorText(): string {
    return controller ? controller.getText() : savedText();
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
      const list = await spacekernel.fs.versions.list(tgt.path);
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
        startCollabSession(
          nextTarget.path,
          effectiveVersionHex,
          effectiveText,
          !!opts?.preserveScroll && !isNewTarget,
        );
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
            void loadTargetFile(active, { keepLanguage: true });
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
      const bom = hasBom();
      const bytes = encodeDocumentText(text, eol, bom);
      const suggested = target()?.name || "untitled.txt";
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
        mime: target()?.mime || "text/plain",
        action: "edit",
        writable: dst.writable,
      };
      setTarget(createdTarget);
      setLanguageId(detectLanguageId(createdTarget.name, createdTarget.mime));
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
      setActiveTab("content");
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
      await loadTargetFile(cur, { keepLanguage: true });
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
          await loadTargetFile(cur, {
            preserveScroll: true,
            keepLanguage: true,
          });
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isSpaceKernelError(err, "NotFound") || /notFound|not found/i.test(msg)) {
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

    const offTarget = spacekernel.onOpenTarget((nextTarget) => {
      if (nextTarget && nextTarget.path) {
        if (isDirty() && nextTarget.path !== target()?.path) {
          setPendingOpenTarget(nextTarget);
          return;
        }
        setActiveTab("content");
        setOverlay("none");
        void loadTargetFile(nextTarget);
      }
    });

    onCleanup(() => {
      clearSyncRetryTimer();
      abortPendingLoad();
      disposeCollabSession();
      pubsubConn?.close().catch(() => {});
      pubsubConn = null;
      prefsSaver.dispose();
      document.removeEventListener("keydown", onKeyDown);
      offTarget();
    });

    void spacekernel.ready().then(async (readyMeta) => {
      setSdkReady(true);
      pubsubConn = await (
        spacekernel.connect("kernel.pubsub@1", "1") as unknown as Promise<PubsubServiceConnection>
      ).catch(() => null);
      const prefsPromise = loadTextEditorPrefs()
        .then((loadedPrefs) => {
          setPrefs(loadedPrefs);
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

  return (
    <div class="relative flex min-h-0 flex-1 flex-col">
      <header class="ns-bar relative justify-between gap-2.5 max-[560px]:h-[38px] max-[560px]:min-h-[38px] max-[560px]:gap-1.5 max-[560px]:px-2">
        <div class="flex min-w-0 items-center gap-2">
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
          <Show when={!canWrite()}>
            <span class="ns-pill">{dict().readOnly}</span>
          </Show>
        </div>

        <div class="flex shrink-0 items-center gap-1.5">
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

          <CollabPresenceAvatars
            peers={collabPeers()}
            label={dict().collaboratorsOnline}
            class="inline-flex max-[560px]:hidden"
          />

          <NsButton
            id="saveBtn"
            size="sm"
            variant={
              isDirty() || (!target() && canWrite()) ? "primary" : "tonal"
            }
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
              void loadTargetFile(cur, {
                preserveScroll: true,
                keepLanguage: true,
              });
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
          if (pendingInitialCollab !== null) {
            const binding = pendingInitialCollab;
            pendingInitialCollab = null;
            ctrl.attachCollab(binding);
          } else if (pendingInitialDoc !== null) {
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
        currentText={
          activeTab() === "history" ? currentEditorText() : savedText()
        }
        canRestore={canWrite() && target() !== null}
        isDirty={isDirty()}
        onLoadVersion={loadHistoryVersionText}
        onRestoreVersion={restoreHistoryVersion}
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
          collabPeers={collabPeers()}
          dict={dict()}
          onOpenGoto={() => openGotoBar()}
          onLanguageChange={(lang) => setLanguageId(lang)}
          onToggleEol={() => toggleEol()}
          onCycleIndent={() => cycleIndent()}
          onToggleWrap={() => updatePrefs({ wordWrap: !prefs().wordWrap })}
        />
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
                  setActiveTab("content");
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
                if (cur) {
                  void loadTargetFile(cur, {
                    preserveScroll: true,
                    keepLanguage: true,
                  });
                }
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
