import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import { noosalt, type VfsDirEntry, type VfsWritePolicy } from "@noosalt/sdk";
import { useLocale, useNoosaltMeta } from "@noosalt/sdk-solid";
import {
  EmptyState,
  FilePlusIcon,
  FolderIcon,
  FolderPlusIcon,
  LayoutGridIcon,
  ListIcon,
  NsButton,
  NsIconButton,
  NsSelect,
  PromptModal,
  SearchIcon,
  UploadIcon,
  cn,
} from "@noosalt/ui";
import { Breadcrumbs } from "./components/Breadcrumbs";
import { ConflictModal } from "./components/ConflictModal";
import { ContextMenu, type ContextMenuTarget } from "./components/ContextMenu";
import { DropOverlay } from "./components/DropOverlay";
import { FileRow } from "./components/FileRow";
import { FileTile } from "./components/FileTile";
import { QuickLookModal, type QuickLookTarget } from "./components/QuickLookModal";
import { UploadProgressCard } from "./components/UploadProgressCard";
import { getFilesDict } from "./locales";
import {
  createFilesPrefsSaver,
  loadFilesPrefs,
  type FilesViewMode,
} from "./storage/localPrefs";
import {
  extractDroppedEntries,
  hasFileDrag,
  isValidVfsSegment,
  snapshotDataTransfer,
} from "./upload/dropExtract";
import {
  runUploadBatch,
  type ConflictResolution,
  type UploadConflictInfo,
  type UploadProgress,
  type UploadSource,
} from "./upload/uploadRunner";

type ModalState =
  | {
      mode: "alert";
      title: string;
      body?: string;
      confirmLabel: string;
      destructive?: boolean;
      resolve: () => void;
    }
  | {
      mode: "confirm";
      title: string;
      body?: string;
      confirmLabel: string;
      cancelLabel: string;
      destructive?: boolean;
      resolve: (confirmed: boolean) => void;
    }
  | {
      mode: "prompt";
      title: string;
      body?: string;
      initialValue?: string;
      placeholder?: string;
      selectStem?: boolean;
      confirmLabel: string;
      cancelLabel: string;
      destructive?: boolean;
      resolve: (value: string | null) => void;
    };

function joinPath(base: string, name: string): string {
  return (base === "/" ? "" : base) + "/" + name;
}

function parentPath(p: string, spaceRoot: string): string {
  if (!p || p === spaceRoot) return spaceRoot;
  const idx = p.lastIndexOf("/");
  return idx <= 0 ? "/" : p.slice(0, idx);
}

export function App() {
  const locale = useLocale();
  const meta = useNoosaltMeta();
  const dict = createMemo(() => getFilesDict(locale()));

  const [spaceRoot, setSpaceRoot] = createSignal("/space");
  const [cwd, setCwd] = createSignal("/space");
  const [entries, setEntries] = createSignal<VfsDirEntry[]>([]);
  const [dragOver, setDragOver] = createSignal(false);
  const [dropTargetFolder, setDropTargetFolder] = createSignal<{
    path: string;
    label: string;
  } | null>(null);
  const [uploadProgress, setUploadProgress] =
    createSignal<UploadProgress | null>(null);
  const [uploadExpanded, setUploadExpanded] = createSignal(false);
  const [uploadConflict, setUploadConflict] = createSignal<{
    info: UploadConflictInfo;
    resolve: (choice: ConflictResolution) => void;
  } | null>(null);
  const [modal, setModal] = createSignal<ModalState | null>(null);
  const [viewMode, setViewMode] = createSignal<FilesViewMode>("grid");
  const prefsSaver = createFilesPrefsSaver();

  let dragDepth = 0;
  let activeUploadAbort: AbortController | null = null;
  let uploadQueue: Promise<void> = Promise.resolve();
  let nextUploadId = 1;
  let dismissTimer: number | undefined;

  function clearDismissTimer() {
    if (dismissTimer !== undefined) {
      window.clearTimeout(dismissTimer);
      dismissTimer = undefined;
    }
  }

  function resetDragState() {
    dragDepth = 0;
    setDragOver(false);
    setDropTargetFolder(null);
  }

  function labelForDir(dirPath: string): string {
    if (dirPath === spaceRoot()) return dict().root;
    const idx = dirPath.lastIndexOf("/");
    return idx >= 0 ? dirPath.slice(idx + 1) || dict().root : dirPath;
  }

  const cwdLabel = createMemo(() => labelForDir(cwd()));

  function selectViewMode(mode: FilesViewMode) {
    setViewMode(mode);
    if (!window.matchMedia("(max-width: 540px)").matches) {
      prefsSaver.schedule({ schemaVersion: 1, desktopViewMode: mode });
    }
  }
  const [filterText, setFilterText] = createSignal("");
  const [selectedPath, setSelectedPath] = createSignal<string | null>(null);
  const [hoveredPath, setHoveredPath] = createSignal<string | null>(null);
  const [quickLook, setQuickLook] = createSignal<QuickLookTarget | null>(null);
  const [contextMenu, setContextMenu] = createSignal<ContextMenuTarget | null>(null);
  const [cwdPolicy, setCwdPolicy] = createSignal<VfsWritePolicy>("domain_editors");
  const [newFolderPolicy, setNewFolderPolicy] =
    createSignal<VfsWritePolicy>("domain_editors");
  const [showFolderPolicy, setShowFolderPolicy] = createSignal(false);
  const [gridContainerWidth, setGridContainerWidth] = createSignal(640);

  let entriesScrollEl: HTMLDivElement | undefined;

  const gridColumnCount = createMemo(() => {
    const inner = Math.max(122, gridContainerWidth() - 28);
    return Math.max(1, Math.floor((inner + 10) / (122 + 10)));
  });

  const isPersonalSpace = createMemo(() => Boolean(meta().env?.isPersonalSpace));

  const canChooseManagersOnly = createMemo(() => {
    const role = meta().env?.spaceRole;
    return role === "Owner" || role === "Manager";
  });

  const canWrite = createMemo(() => {
    const m = meta();
    if (m.env?.canWriteSpace === false) return false;
    const mounts = m.mounts || [];
    const cur = cwd();
    const matching = mounts.filter(
      (mt) => cur === mt.mountPoint || cur.startsWith(mt.mountPoint + "/"),
    );
    if (matching.length === 0) return false;
    matching.sort((a, b) => b.mountPoint.length - a.mountPoint.length);
    return Boolean(matching[0]?.writable);
  });

  const sortedEntries = createMemo(() => {
    const q = filterText().trim().toLowerCase();
    return entries()
      .filter((e) => !q || e.name.toLowerCase().includes(q))
      .slice()
      .sort((a, b) => {
        const ad = a.kind === "Directory" ? 0 : 1;
        const bd = b.kind === "Directory" ? 0 : 1;
        if (ad !== bd) return ad - bd;
        return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      });
  });

  const gridRowCount = createMemo(() => {
    const cols = gridColumnCount();
    const len = sortedEntries().length;
    return len === 0 ? 0 : Math.ceil(len / cols);
  });

  const entriesVirtualizer = createVirtualizer({
    get count() {
      return viewMode() === "grid" ? gridRowCount() : sortedEntries().length;
    },
    getScrollElement: () => entriesScrollEl ?? null,
    estimateSize: () => (viewMode() === "grid" ? 132 : 47),
    overscan: 6,
  });

  createEffect(() => {
    // Re-measure when switching between grid/list or column count changes,
    // then immediately re-measure connected rows so itemSizeCache stays populated.
    viewMode();
    gridColumnCount();
    entriesVirtualizer.measure();
    requestAnimationFrame(() => {
      if (!entriesScrollEl) return;
      for (const node of entriesScrollEl.querySelectorAll<HTMLElement>("[data-index]")) {
        entriesVirtualizer.measureElement(node);
      }
    });
  });

  function showAlert(opts: {
    title: string;
    body?: string;
    confirmLabel?: string;
    destructive?: boolean;
  }): Promise<void> {
    return new Promise((resolve) => {
      setModal({
        mode: "alert",
        title: opts.title,
        body: opts.body,
        confirmLabel: opts.confirmLabel || dict().ok,
        destructive: opts.destructive,
        resolve: () => {
          setModal(null);
          resolve();
        },
      });
    });
  }

  function showConfirm(opts: {
    title: string;
    body?: string;
    confirmLabel?: string;
    cancelLabel?: string;
    destructive?: boolean;
  }): Promise<boolean> {
    return new Promise((resolve) => {
      setModal({
        mode: "confirm",
        title: opts.title,
        body: opts.body,
        confirmLabel: opts.confirmLabel || dict().ok,
        cancelLabel: opts.cancelLabel || dict().cancel,
        destructive: opts.destructive,
        resolve: (confirmed) => {
          setModal(null);
          resolve(confirmed);
        },
      });
    });
  }

  function showPrompt(opts: {
    title: string;
    body?: string;
    initialValue?: string;
    placeholder?: string;
    selectStem?: boolean;
    confirmLabel?: string;
    cancelLabel?: string;
    destructive?: boolean;
  }): Promise<string | null> {
    return new Promise((resolve) => {
      setModal({
        mode: "prompt",
        title: opts.title,
        body: opts.body,
        initialValue: opts.initialValue,
        placeholder: opts.placeholder,
        selectStem: opts.selectStem,
        confirmLabel: opts.confirmLabel || dict().ok,
        cancelLabel: opts.cancelLabel || dict().cancel,
        destructive: opts.destructive,
        resolve: (value) => {
          setModal(null);
          resolve(value);
        },
      });
    });
  }

  async function showError(err: unknown) {
    await showAlert({
      title: dict().opFailed,
      body: err instanceof Error ? err.message : String(err),
      confirmLabel: dict().ok,
    });
  }

  async function confirmOverwriteIfNeeded(name: string): Promise<boolean> {
    const trimmed = name.trim();
    const exists = entries().some(
      (e) => e.name === trimmed && e.kind !== "Directory",
    );
    if (!exists) return true;
    return showConfirm({
      title: dict().overwriteTitle(trimmed),
      body: dict().overwriteBody,
      confirmLabel: dict().replace,
      destructive: true,
    });
  }

  async function refreshDir() {
    try {
      const [list, st] = await Promise.all([
        noosalt.vfs.readdir(cwd()),
        noosalt.vfs.stat(cwd()).catch(() => null),
      ]);
      setEntries(list);
      setCwdPolicy(
        st?.kind === "Directory" ? (st.writePolicy || "domain_editors") : "domain_editors",
      );
    } catch {
      const root = spaceRoot();
      setCwd(root);
      const [list, st] = await Promise.all([
        noosalt.vfs.readdir(root),
        noosalt.vfs.stat(root).catch(() => null),
      ]);
      setEntries(list);
      setCwdPolicy(
        st?.kind === "Directory" ? (st.writePolicy || "domain_editors") : "domain_editors",
      );
    }
  }

  async function navigateToDir(targetPath: string) {
    setCwd(targetPath);
    setFilterText("");
    setSelectedPath(null);
    setHoveredPath(null);
    setContextMenu(null);
    await refreshDir();
  }

  async function openWithSystem(fullPath: string, forceChooser = false) {
    try {
      const res = await noosalt.sys.open(fullPath, {
        action: canWrite() ? "edit" : "view",
        forceChooser: !!forceChooser,
      });
      if (res.status === "no_handler") {
        await showAlert({
          title: dict().noHandlerTitle,
          body: dict().noHandlerBody(res.mime),
          confirmLabel: dict().ok,
        });
      }
    } catch (err) {
      await showError(err);
    }
  }

  async function promptNewFile() {
    const name = await showPrompt({
      title: dict().newFile,
      placeholder: dict().fileNamePlaceholder,
      confirmLabel: dict().create,
    });
    if (!name) return;
    if (!(await confirmOverwriteIfNeeded(name))) return;
    const fullPath = joinPath(cwd(), name);
    try {
      await noosalt.vfs.writeText(fullPath, "");
      await refreshDir();
    } catch (err) {
      await showError(err);
      return;
    }
    await openWithSystem(fullPath, false);
  }

  async function promptNewFolder() {
    const cur = cwdPolicy();
    const initialPolicy: VfsWritePolicy =
      isPersonalSpace() || (cur === "managers_only" && !canChooseManagersOnly())
        ? "domain_editors"
        : cur;
    setNewFolderPolicy(initialPolicy);
    setShowFolderPolicy(!isPersonalSpace());
    let name: string | null = null;
    try {
      name = await showPrompt({
        title: dict().newFolder,
        placeholder: dict().folderNamePlaceholder,
        confirmLabel: dict().create,
      });
    } finally {
      setShowFolderPolicy(false);
    }
    if (!name) return;
    try {
      await noosalt.vfs.mkdir(joinPath(cwd(), name), {
        writePolicy: newFolderPolicy(),
      });
      await refreshDir();
    } catch (err) {
      await showError(err);
    }
  }

  async function promptRename(fullPath: string, currentName: string) {
    const newName = await showPrompt({
      title: dict().rename,
      initialValue: currentName,
      placeholder: dict().fileNamePlaceholder,
      confirmLabel: dict().save,
      selectStem: true,
    });
    if (!newName || newName === currentName) return;
    try {
      await noosalt.vfs.rename(
        fullPath,
        joinPath(parentPath(fullPath, spaceRoot()), newName),
      );
      await refreshDir();
    } catch (err) {
      await showError(err);
    }
  }

  async function confirmDelete(fullPath: string, name: string, isDir: boolean) {
    const ok = await showConfirm({
      title: isDir ? dict().deleteFolderTitle(name) : dict().deleteFileTitle(name),
      body: isDir ? dict().deleteFolderBody : dict().deleteFileBody,
      confirmLabel: dict().delete,
      destructive: true,
    });
    if (!ok) return;
    try {
      await noosalt.vfs.remove(fullPath);
      await refreshDir();
    } catch (err) {
      await showError(err);
    }
  }

  function resolveActiveConflict(choice: ConflictResolution) {
    const current = uploadConflict();
    if (!current) return;
    setUploadConflict(null);
    current.resolve(choice);
  }

  function cancelActiveUpload() {
    activeUploadAbort?.abort();
    resolveActiveConflict("cancel");
  }

  function enqueueUpload(task: () => Promise<void>) {
    uploadQueue = uploadQueue.catch(() => {}).then(task);
  }

  async function executeUploadBatch(
    id: number,
    ac: AbortController,
    targetDir: string,
    _targetLabel: string,
    directories: string[],
    files: UploadSource[],
  ) {
    const initialTargetEntries = targetDir === cwd() ? entries() : undefined;
    try {
      const finalPhase = await runUploadBatch({
        targetDir,
        directories,
        files,
        initialTargetEntries,
        signal: ac.signal,
        messages: {
          dirConflictWithFile: dict().uploadDirConflictWithFile,
          fileConflictWithDir: dict().uploadFileConflictWithDir,
        },
        resolveConflict: (info) =>
          new Promise<ConflictResolution>((resolve) => {
            if (ac.signal.aborted) {
              resolve("cancel");
              return;
            }
            setUploadConflict({ info, resolve });
          }),
        onProgress: (patch) => {
          setUploadProgress((prev) =>
            prev && prev.id === id ? { ...prev, ...patch } : prev,
          );
        },
        onShouldRefresh: () => {
          if (cwd() === targetDir || cwd().startsWith(targetDir + "/")) {
            refreshDir().catch(() => {});
          }
        },
      });

      const finalState = uploadProgress();
      if (
        finalPhase === "done" &&
        !uploadExpanded() &&
        finalState &&
        finalState.id === id &&
        finalState.failedFiles === 0 &&
        finalState.skippedFiles === 0 &&
        finalState.errors.length === 0
      ) {
        clearDismissTimer();
        dismissTimer = window.setTimeout(() => {
          if (uploadExpanded()) return;
          setUploadProgress((prev) => (prev && prev.id === id ? null : prev));
          dismissTimer = undefined;
        }, 3500);
      }
    } finally {
      if (activeUploadAbort === ac) {
        activeUploadAbort = null;
      }
      setUploadConflict((prev) => {
        if (!prev) return null;
        prev.resolve("cancel");
        return null;
      });
      await refreshDir().catch(() => {});
    }
  }

  async function importViaHost() {
    if (!canWrite()) return;
    try {
      const picked = await noosalt.sys.pickFiles();
      if (!Array.isArray(picked) || picked.length === 0) return;
      const targetDir = cwd();
      const targetLabel = labelForDir(targetDir);
      const sources: UploadSource[] = [];
      for (const item of picked) {
        if (!item || !item.name || !isValidVfsSegment(item.name)) continue;
        sources.push({
          kind: "bytes",
          relativePath: item.name,
          bytes: item.bytes,
        });
      }
      if (sources.length === 0) return;

      enqueueUpload(async () => {
        clearDismissTimer();
        setUploadExpanded(false);
        const id = nextUploadId++;
        const ac = new AbortController();
        activeUploadAbort = ac;
        setUploadProgress({
          id,
          phase: "uploading",
          targetDir,
          targetLabel,
          totalFiles: sources.length,
          completedFiles: 0,
          skippedFiles: 0,
          failedFiles: 0,
          totalDirs: 0,
          createdDirs: 0,
          totalBytes: sources.reduce(
            (sum, s) => sum + (s.kind === "bytes" ? s.bytes.byteLength : 0),
            0,
          ),
          uploadedBytes: 0,
          handledBytes: 0,
          currentName: "",
          errors: [],
          tasks: [],
        });
        await executeUploadBatch(id, ac, targetDir, targetLabel, [], sources);
      });
    } catch (err) {
      await showError(err);
    }
  }

  function handleDropOnTarget(
    e: DragEvent,
    targetDir: string,
    targetLabel: string,
  ) {
    resetDragState();
    if (!canWrite() || !e.dataTransfer || !hasFileDrag(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    const snapshot = snapshotDataTransfer(e.dataTransfer);
    if (snapshot.entries.length === 0 && snapshot.fallbackFiles.length === 0) {
      return;
    }

    enqueueUpload(async () => {
      clearDismissTimer();
      setUploadExpanded(false);
      const id = nextUploadId++;
      const ac = new AbortController();
      activeUploadAbort = ac;
      setUploadProgress({
        id,
        phase: "scanning",
        targetDir,
        targetLabel,
        totalFiles: 0,
        completedFiles: 0,
        skippedFiles: 0,
        failedFiles: 0,
        totalDirs: 0,
        createdDirs: 0,
        totalBytes: 0,
        uploadedBytes: 0,
        handledBytes: 0,
        currentName: "",
        errors: [],
        tasks: [],
      });

      let extracted: Awaited<ReturnType<typeof extractDroppedEntries>>;
      try {
        extracted = await extractDroppedEntries(snapshot, {
          signal: ac.signal,
          onScanProgress: ({ files, dirs }) => {
            setUploadProgress((prev) =>
              prev && prev.id === id
                ? { ...prev, totalFiles: files, totalDirs: dirs }
                : prev,
            );
          },
        });
      } catch (err) {
        if (activeUploadAbort === ac) activeUploadAbort = null;
        const cancelled =
          ac.signal.aborted ||
          (err instanceof Error && err.name === "AbortError");
        setUploadProgress((prev) =>
          prev && prev.id === id
            ? {
                ...prev,
                phase: cancelled ? "cancelled" : "error",
                errors: cancelled
                  ? prev.errors
                  : [
                      {
                        path: "",
                        message:
                          err instanceof Error ? err.message : String(err),
                      },
                    ],
              }
            : prev,
        );
        return;
      }

      if (extracted.files.length === 0 && extracted.directories.length === 0) {
        if (activeUploadAbort === ac) activeUploadAbort = null;
        setUploadProgress((prev) =>
          prev && prev.id === id
            ? {
                ...prev,
                phase: "error",
                errors: [{ path: "", message: dict().uploadNoReadableFiles }],
              }
            : prev,
        );
        return;
      }

      const sources: UploadSource[] = extracted.files.map((f) => ({
        kind: "file",
        relativePath: f.relativePath,
        file: f.file,
      }));
      await executeUploadBatch(
        id,
        ac,
        targetDir,
        targetLabel,
        extracted.directories,
        sources,
      );
    });
  }

  function handleTargetDragOver(
    e: DragEvent,
    targetDir: string,
    targetLabel: string,
  ) {
    if (!canWrite() || !hasFileDrag(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = "copy";
    }
    if (!dragOver()) setDragOver(true);
    setDropTargetFolder((prev) =>
      prev && prev.path === targetDir && prev.label === targetLabel
        ? prev
        : { path: targetDir, label: targetLabel },
    );
  }

  function handleTargetDragLeave(e: DragEvent, targetDir: string) {
    if (!hasFileDrag(e.dataTransfer)) return;
    setDropTargetFolder((prev) =>
      prev && prev.path === targetDir ? null : prev,
    );
  }

  function openItemContextMenu(
    e: MouseEvent,
    item: VfsDirEntry,
    fullPath: string,
  ) {
    e.preventDefault();
    e.stopPropagation();
    setSelectedPath(fullPath);
    setContextMenu({
      x: e.clientX,
      y: e.clientY,
      kind: "item",
      item,
      fullPath,
    });
  }

  function openBgContextMenu(e: MouseEvent) {
    setSelectedPath(null);
    if (!canWrite()) return;
    e.preventDefault();
    setContextMenu({
      x: e.clientX,
      y: e.clientY,
      kind: "background",
    });
  }

  onMount(() => {
    const mq = window.matchMedia("(max-width: 540px)");
    if (mq.matches) setViewMode("list");

    const syncGridWidth = () => {
      if (entriesScrollEl && entriesScrollEl.clientWidth > 0) {
        setGridContainerWidth(entriesScrollEl.clientWidth);
      }
    };
    syncGridWidth();
    let resizeObs: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined" && entriesScrollEl) {
      resizeObs = new ResizeObserver(syncGridWidth);
      resizeObs.observe(entriesScrollEl);
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== " ") return;
      if (modal() || quickLook() || contextMenu()) return;
      const activeTag = (document.activeElement as HTMLElement | null)?.tagName;
      if (activeTag === "INPUT" || activeTag === "TEXTAREA") return;
      const targetPath = selectedPath() || hoveredPath();
      if (!targetPath) return;
      const targetItem = entries().find(
        (it) => joinPath(cwd(), it.name) === targetPath && it.kind !== "Directory",
      );
      if (targetItem) {
        e.preventDefault();
        setQuickLook({ item: targetItem, fullPath: targetPath });
      }
    };
    document.addEventListener("keydown", onKeyDown);

    const onWindowDragOver = (e: DragEvent) => {
      if (!hasFileDrag(e.dataTransfer)) return;
      if (e.defaultPrevented) return;
      e.preventDefault();
      if (e.dataTransfer) {
        e.dataTransfer.dropEffect = "none";
      }
    };
    const onWindowDrop = (e: DragEvent) => {
      resetDragState();
      if (!hasFileDrag(e.dataTransfer)) return;
      if (!e.defaultPrevented) {
        e.preventDefault();
      }
    };
    const onVisibilityChange = () => {
      if (document.hidden) resetDragState();
    };
    window.addEventListener("dragover", onWindowDragOver);
    window.addEventListener("drop", onWindowDrop);
    window.addEventListener("dragend", resetDragState);
    window.addEventListener("blur", resetDragState);
    document.addEventListener("visibilitychange", onVisibilityChange);

    const offSpace = noosalt.onSpaceChange(() => {
      refreshDir().catch(() => {});
    });
    onCleanup(() => {
      resizeObs?.disconnect();
      document.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("dragover", onWindowDragOver);
      window.removeEventListener("drop", onWindowDrop);
      window.removeEventListener("dragend", resetDragState);
      window.removeEventListener("blur", resetDragState);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      clearDismissTimer();
      cancelActiveUpload();
      offSpace();
      prefsSaver.dispose();
    });

    noosalt.ready().then(async (readyMeta) => {
      const mounts = (readyMeta && readyMeta.mounts) || [];
      const spaceMounts = mounts.filter((m) =>
        String(m.mountPoint || "").startsWith("/space"),
      );
      if (spaceMounts.length > 0) {
        spaceMounts.sort((a, b) => a.mountPoint.length - b.mountPoint.length);
        const firstMount = spaceMounts[0];
        if (firstMount) {
          const root = firstMount.mountPoint;
          setSpaceRoot(root);
          setCwd(root);
        }
      }
      if (!mq.matches) {
        const prefs = await loadFilesPrefs();
        if (!mq.matches) setViewMode(prefs.desktopViewMode);
      }
      await refreshDir();
    });
  });

  const isInAppsDir = () => cwd() === `${spaceRoot()}/apps`;
  const hasRawEntries = () => entries().length > 0;
  const folderPolicyOptions = createMemo(() => {
    const opts: Array<{ value: VfsWritePolicy; label: string }> = [
      { value: "domain_editors", label: dict().policyEditors },
      { value: "author_only", label: dict().policyAuthor },
    ];
    if (canChooseManagersOnly()) {
      opts.push({ value: "managers_only", label: dict().policyManagers });
    }
    return opts;
  });

  return (
    <>
      <section
        class="relative flex min-h-0 flex-1 flex-col bg-ns-surface"
        id="dirPane"
        onDragEnter={(e) => {
          if (!canWrite() || !hasFileDrag(e.dataTransfer)) return;
          dragDepth++;
          setDragOver(true);
        }}
        onDragOver={(e) => {
          if (!canWrite() || !hasFileDrag(e.dataTransfer)) return;
          e.preventDefault();
          if (e.dataTransfer) {
            e.dataTransfer.dropEffect = "copy";
          }
          if (!dragOver()) setDragOver(true);
        }}
        onDragLeave={(e) => {
          if (!hasFileDrag(e.dataTransfer)) return;
          dragDepth = Math.max(0, dragDepth - 1);
          if (dragDepth === 0) {
            setDragOver(false);
            setDropTargetFolder(null);
          }
        }}
        onDrop={(e) => {
          handleDropOnTarget(e, cwd(), cwdLabel());
        }}
      >
        <div class="ns-bar max-[540px]:h-auto max-[540px]:min-h-0 max-[540px]:flex-wrap max-[540px]:gap-x-2 max-[540px]:gap-y-2 max-[540px]:border-b max-[540px]:border-ns-border/80 max-[540px]:bg-ns-surface max-[540px]:px-3.5 max-[540px]:py-2">
          <Breadcrumbs
            spaceRoot={spaceRoot()}
            cwd={cwd()}
            rootLabel={dict().root}
            ariaLabel={dict().breadcrumbLabel}
            canWrite={canWrite()}
            dropTargetPath={dropTargetFolder()?.path ?? null}
            onNavigate={(p) => {
              navigateToDir(p).catch((err) => {
                void showError(err);
              });
            }}
            onCrumbDragOver={handleTargetDragOver}
            onCrumbDragLeave={handleTargetDragLeave}
            onCrumbDrop={handleDropOnTarget}
          />

          <div class="flex shrink-0 items-center gap-2 max-[540px]:contents">
            <div class="relative flex items-center max-[540px]:order-3 max-[540px]:w-full max-[540px]:flex-[1_1_100%]">
              <SearchIcon
                size={14}
                strokeWidth={2}
                class="pointer-events-none absolute left-2.5 text-ns-muted opacity-75"
              />
              <input
                type="search"
                id="fileSearchInput"
                class="h-8 w-[156px] rounded-[10px] border border-ns-border bg-ns-surface-low pr-3 pl-8 font-[inherit] text-[12.5px] text-ns-ink transition-[width,border-color] duration-140 outline-none placeholder:text-ns-muted focus:w-[200px] focus:border-ns-primary focus:bg-ns-surface max-[540px]:h-9 max-[540px]:w-full max-[540px]:text-[13px] max-[540px]:focus:w-full"
                value={filterText()}
                placeholder={dict().searchPlaceholder}
                onInput={(e) => setFilterText(e.currentTarget.value)}
              />
            </div>

            <div
              class="inline-flex items-center gap-0.5 rounded-[10px] border border-ns-border bg-ns-surface-low p-0.5 max-[540px]:order-2"
              role="group"
              aria-label={dict().viewGrid}
            >
              <button
                type="button"
                id="viewGridBtn"
                class={cn(
                  "inline-flex h-[26px] w-7 cursor-pointer items-center justify-center rounded-[7px] border-0 p-0 transition",
                  viewMode() === "grid"
                    ? "bg-ns-surface text-ns-ink shadow-[0_1px_2px_rgba(15,23,42,0.08)]"
                    : "bg-transparent text-ns-muted hover:text-ns-ink",
                )}
                title={dict().viewGrid}
                aria-label={dict().viewGrid}
                aria-pressed={viewMode() === "grid"}
                onClick={() => selectViewMode("grid")}
              >
                <LayoutGridIcon size={14} strokeWidth={2} />
              </button>
              <button
                type="button"
                id="viewListBtn"
                class={cn(
                  "inline-flex h-[26px] w-7 cursor-pointer items-center justify-center rounded-[7px] border-0 p-0 transition",
                  viewMode() === "list"
                    ? "bg-ns-surface text-ns-ink shadow-[0_1px_2px_rgba(15,23,42,0.08)]"
                    : "bg-transparent text-ns-muted hover:text-ns-ink",
                )}
                title={dict().viewList}
                aria-label={dict().viewList}
                aria-pressed={viewMode() === "list"}
                onClick={() => selectViewMode("list")}
              >
                <ListIcon size={14} strokeWidth={2} />
              </button>
            </div>

            <div
              class={
                canWrite()
                  ? "flex shrink-0 items-center gap-1 max-[540px]:fixed max-[540px]:right-4 max-[540px]:bottom-[calc(18px+env(safe-area-inset-bottom,0px))] max-[540px]:z-20 max-[540px]:gap-1.5 max-[540px]:rounded-full max-[540px]:border max-[540px]:border-ns-border max-[540px]:bg-ns-surface/96 max-[540px]:p-1.5 max-[540px]:shadow-[0_6px_20px_rgba(15,23,42,0.12),0_1px_3px_rgba(15,23,42,0.06)] max-[540px]:backdrop-blur-md"
                  : "hidden"
              }
              id="dirActions"
            >
              <NsIconButton
                size="sm"
                variant="tonal"
                id="newFileBtn"
                class="max-[540px]:h-9 max-[540px]:w-9 max-[540px]:bg-ns-primary max-[540px]:text-ns-on-primary"
                title={dict().newFile}
                aria-label={dict().newFile}
                onClick={() => {
                  void promptNewFile();
                }}
              >
                <FilePlusIcon size={17} strokeWidth={2} />
              </NsIconButton>
              <NsIconButton
                size="sm"
                id="newFolderBtn"
                class="max-[540px]:h-9 max-[540px]:w-9"
                title={dict().newFolder}
                aria-label={dict().newFolder}
                onClick={() => {
                  void promptNewFolder();
                }}
              >
                <FolderPlusIcon size={17} strokeWidth={2} />
              </NsIconButton>
              <NsIconButton
                size="sm"
                id="importBtn"
                class="max-[540px]:h-9 max-[540px]:w-9"
                title={dict().importFile}
                aria-label={dict().importFile}
                onClick={() => {
                  void importViaHost();
                }}
              >
                <UploadIcon size={17} strokeWidth={2} />
              </NsIconButton>
            </div>
          </div>
        </div>

        <div class="relative flex min-h-0 flex-1 flex-col">
          <div
            class="flex min-h-0 flex-1 flex-col overflow-y-auto px-3.5 py-3"
            id="entries"
            ref={entriesScrollEl}
            onClick={(e) => {
              if ((e.target as HTMLElement | null)?.closest(".entry-tile, .entry-row")) {
                return;
              }
              setSelectedPath(null);
              setContextMenu(null);
            }}
            onContextMenu={(e) => {
              if ((e.target as HTMLElement | null)?.closest(".entry-tile, .entry-row")) {
                return;
              }
              openBgContextMenu(e);
            }}
          >
            <Show
              when={sortedEntries().length > 0}
              fallback={
                <EmptyState
                  icon={<FolderIcon size={24} strokeWidth={1.8} />}
                  title={hasRawEntries() ? dict().noMatches : dict().emptyFolder}
                  actions={
                    <Show when={canWrite() && !hasRawEntries()}>
                      <>
                        <NsButton
                          variant="tonal"
                          onClick={() => {
                            void promptNewFile();
                          }}
                        >
                          {dict().newFile}
                        </NsButton>
                        <NsButton
                          variant="outlined"
                          onClick={() => {
                            void promptNewFolder();
                          }}
                        >
                          {dict().newFolder}
                        </NsButton>
                      </>
                    </Show>
                  }
                />
              }
            >
              <div
                class="w-full shrink-0"
                style={{
                  height: `${entriesVirtualizer.getTotalSize()}px`,
                  position: "relative",
                }}
              >
                <For each={entriesVirtualizer.getVirtualItems()}>
                  {(virtualRow) => (
                    <Show
                      when={viewMode() === "grid"}
                      fallback={(() => {
                        const item = () => sortedEntries()[virtualRow.index];
                        return (
                          <Show when={item()}>
                            {(entry) => {
                              const fullPath = () => joinPath(cwd(), entry().name);
                              const isApp = () =>
                                isInAppsDir() && entry().kind === "Directory";
                              return (
                                <div
                                  class="pb-[3px]"
                                  data-index={virtualRow.index}
                                  ref={(el) =>
                                    queueMicrotask(() =>
                                      entriesVirtualizer.measureElement(el),
                                    )
                                  }
                                  style={{
                                    position: "absolute",
                                    top: "0",
                                    left: "0",
                                    width: "100%",
                                    transform: `translateY(${virtualRow.start}px)`,
                                  }}
                                >
                                  <FileRow
                                    item={entry()}
                                    fullPath={fullPath()}
                                    isAppPkg={isApp()}
                                    canWrite={canWrite()}
                                    selected={selectedPath() === fullPath()}
                                    isDropTarget={dropTargetFolder()?.path === fullPath()}
                                    dict={dict()}
                                    onSelect={setSelectedPath}
                                    onHover={setHoveredPath}
                                    onOpenDir={(p) => {
                                      navigateToDir(p).catch((err) => {
                                        void showError(err);
                                      });
                                    }}
                                    onOpenFile={(p, force) => {
                                      void openWithSystem(p, force);
                                    }}
                                    onQuickLook={(it, p) => {
                                      setQuickLook({ item: it, fullPath: p });
                                    }}
                                    onRename={(p, name) => {
                                      void promptRename(p, name);
                                    }}
                                    onDelete={(p, name, isDir) => {
                                      void confirmDelete(p, name, isDir);
                                    }}
                                    onContextMenu={openItemContextMenu}
                                    onFolderDragOver={handleTargetDragOver}
                                    onFolderDragLeave={handleTargetDragLeave}
                                    onFolderDrop={handleDropOnTarget}
                                  />
                                </div>
                              );
                            }}
                          </Show>
                        );
                      })()}
                    >
                      {(() => {
                        const rowItems = () => {
                          const cols = gridColumnCount();
                          const start = virtualRow.index * cols;
                          return sortedEntries().slice(start, start + cols);
                        };
                        return (
                          <div
                            class="grid grid-cols-[repeat(auto-fill,minmax(122px,1fr))] content-start gap-2.5 pb-2.5"
                            data-index={virtualRow.index}
                            ref={(el) =>
                              queueMicrotask(() =>
                                entriesVirtualizer.measureElement(el),
                              )
                            }
                            style={{
                              position: "absolute",
                              top: "0",
                              left: "0",
                              width: "100%",
                              "grid-template-columns": `repeat(${gridColumnCount()}, minmax(0, 1fr))`,
                              transform: `translateY(${virtualRow.start}px)`,
                            }}
                          >
                            <For each={rowItems()}>
                              {(item) => {
                                const fullPath = () => joinPath(cwd(), item.name);
                                const isApp = () =>
                                  isInAppsDir() && item.kind === "Directory";
                                return (
                                  <FileTile
                                    item={item}
                                    fullPath={fullPath()}
                                    isAppPkg={isApp()}
                                    canWrite={canWrite()}
                                    selected={selectedPath() === fullPath()}
                                    isDropTarget={dropTargetFolder()?.path === fullPath()}
                                    dict={dict()}
                                    onSelect={setSelectedPath}
                                    onHover={setHoveredPath}
                                    onOpenDir={(p) => {
                                      navigateToDir(p).catch((err) => {
                                        void showError(err);
                                      });
                                    }}
                                    onOpenFile={(p, force) => {
                                      void openWithSystem(p, force);
                                    }}
                                    onQuickLook={(it, p) => {
                                      setQuickLook({ item: it, fullPath: p });
                                    }}
                                    onContextMenu={openItemContextMenu}
                                    onFolderDragOver={handleTargetDragOver}
                                    onFolderDragLeave={handleTargetDragLeave}
                                    onFolderDrop={handleDropOnTarget}
                                  />
                                );
                              }}
                            </For>
                          </div>
                        );
                      })()}
                    </Show>
                  )}
                </For>
              </div>
            </Show>
          </div>

          <DropOverlay
            visible={dragOver() && dropTargetFolder() === null}
            targetLabel={cwdLabel()}
            dict={dict()}
          />
        </div>

        <UploadProgressCard
          progress={uploadProgress()}
          expanded={uploadExpanded()}
          dict={dict()}
          onToggleExpand={() => {
            clearDismissTimer();
            setUploadExpanded((v) => !v);
          }}
          onCancel={cancelActiveUpload}
          onDismiss={() => {
            clearDismissTimer();
            setUploadExpanded(false);
            setUploadProgress(null);
          }}
        />

        <footer class="flex h-7 shrink-0 items-center justify-between bg-transparent px-3.5 text-[11.5px] text-ns-muted max-[540px]:hidden">
          <span>{dict().itemsCount(sortedEntries().length)}</span>
        </footer>
      </section>

      <ContextMenu
        target={contextMenu()}
        canWrite={canWrite()}
        dict={dict()}
        onDismiss={() => setContextMenu(null)}
        onOpenDir={(p) => {
          navigateToDir(p).catch((err) => {
            void showError(err);
          });
        }}
        onOpenFile={(p, force) => {
          void openWithSystem(p, force);
        }}
        onQuickLook={(it, p) => {
          setQuickLook({ item: it, fullPath: p });
        }}
        onRename={(p, name) => {
          void promptRename(p, name);
        }}
        onDelete={(p, name, isDir) => {
          void confirmDelete(p, name, isDir);
        }}
        onNewFile={() => {
          void promptNewFile();
        }}
        onNewFolder={() => {
          void promptNewFolder();
        }}
        onImport={() => {
          void importViaHost();
        }}
      />

      <QuickLookModal
        target={quickLook()}
        dict={dict()}
        onClose={() => setQuickLook(null)}
        onOpenFile={(p, force) => {
          void openWithSystem(p, force);
        }}
      />

      <ConflictModal
        conflict={uploadConflict()?.info ?? null}
        dict={dict()}
        onResolve={resolveActiveConflict}
      />

      <div id="modalRoot">
        <Show when={modal()} keyed>
          {(m) => {
            const extra = (
              <Show when={showFolderPolicy()}>
                <div class="mt-2.5 flex flex-col gap-1.5">
                  <label
                    class="text-[12px] font-medium text-ns-muted"
                    for="folderWritePolicySelect"
                  >
                    {dict().folderAccessLabel}
                  </label>
                  <NsSelect<VfsWritePolicy>
                    id="folderWritePolicySelect"
                    value={newFolderPolicy()}
                    onChange={setNewFolderPolicy}
                    options={folderPolicyOptions()}
                    class="w-full"
                    triggerClass="bg-ns-surface-low px-3.5 py-2 text-[13.5px]"
                  />
                </div>
              </Show>
            );
            if (m.mode === "alert") {
              return (
                <PromptModal
                  mode="alert"
                  open={true}
                  title={m.title}
                  body={m.body}
                  confirmLabel={m.confirmLabel}
                  destructive={m.destructive}
                  onClose={m.resolve}
                >
                  {extra}
                </PromptModal>
              );
            }
            if (m.mode === "confirm") {
              return (
                <PromptModal
                  mode="confirm"
                  open={true}
                  title={m.title}
                  body={m.body}
                  confirmLabel={m.confirmLabel}
                  cancelLabel={m.cancelLabel}
                  destructive={m.destructive}
                  onResult={m.resolve}
                >
                  {extra}
                </PromptModal>
              );
            }
            return (
              <PromptModal
                mode="prompt"
                open={true}
                title={m.title}
                body={m.body}
                initialValue={m.initialValue}
                placeholder={m.placeholder}
                selectStem={m.selectStem}
                confirmLabel={m.confirmLabel}
                cancelLabel={m.cancelLabel}
                destructive={m.destructive}
                onResult={m.resolve}
              >
                {extra}
              </PromptModal>
            );
          }}
        </Show>
      </div>
    </>
  );
}
