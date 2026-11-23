import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { noosalt, type VfsDirEntry, type VfsWritePolicy } from "@noosalt/sdk";
import { useLocale, useNoosaltMeta } from "@noosalt/sdk-solid";
import { EmptyState, PromptModal } from "@noosalt/ui";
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

interface ModalState {
  title: string;
  body?: string;
  hasInput?: boolean;
  initialValue?: string;
  placeholder?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  singleAction?: boolean;
  selectStem?: boolean;
  resolve: (v: string | boolean | null) => void;
}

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

  function showModal(opts: Omit<ModalState, "resolve">): Promise<string | boolean | null> {
    return new Promise((resolve) => {
      setModal({
        ...opts,
        confirmLabel: opts.confirmLabel || dict().ok,
        cancelLabel: opts.cancelLabel || dict().cancel,
        resolve: (v) => {
          setModal(null);
          resolve(v);
        },
      });
    });
  }

  async function showError(err: unknown) {
    await showModal({
      title: dict().opFailed,
      body: err instanceof Error ? err.message : String(err),
      confirmLabel: dict().ok,
      singleAction: true,
    });
  }

  async function confirmOverwriteIfNeeded(name: string): Promise<boolean> {
    const trimmed = name.trim();
    const exists = entries().some(
      (e) => e.name === trimmed && e.kind !== "Directory",
    );
    if (!exists) return true;
    const ok = await showModal({
      title: dict().overwriteTitle(trimmed),
      body: dict().overwriteBody,
      confirmLabel: dict().replace,
      destructive: true,
    });
    return !!ok;
  }

  async function refreshDir() {
    try {
      const [list, st] = await Promise.all([
        noosalt.vfs.readdir(cwd()),
        noosalt.vfs.stat(cwd()).catch(() => null),
      ]);
      setEntries(list);
      setCwdPolicy(st?.writePolicy || "domain_editors");
    } catch {
      const root = spaceRoot();
      setCwd(root);
      const [list, st] = await Promise.all([
        noosalt.vfs.readdir(root),
        noosalt.vfs.stat(root).catch(() => null),
      ]);
      setEntries(list);
      setCwdPolicy(st?.writePolicy || "domain_editors");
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
      if (res && res.status === "no_handler") {
        await showModal({
          title: dict().noHandlerTitle,
          body: dict().noHandlerBody(res.mime),
          confirmLabel: dict().ok,
          singleAction: true,
        });
      }
    } catch (err) {
      await showError(err);
    }
  }

  async function promptNewFile() {
    const res = await showModal({
      title: dict().newFile,
      hasInput: true,
      placeholder: dict().fileNamePlaceholder,
      confirmLabel: dict().create,
    });
    const name = typeof res === "string" ? res : "";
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
    let res: string | boolean | null = null;
    try {
      res = await showModal({
        title: dict().newFolder,
        hasInput: true,
        placeholder: dict().folderNamePlaceholder,
        confirmLabel: dict().create,
      });
    } finally {
      setShowFolderPolicy(false);
    }
    const name = typeof res === "string" ? res : "";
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
    const res = await showModal({
      title: dict().rename,
      hasInput: true,
      initialValue: currentName,
      placeholder: dict().fileNamePlaceholder,
      confirmLabel: dict().save,
      selectStem: true,
    });
    const newName = typeof res === "string" ? res : "";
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
    const ok = await showModal({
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

  return (
    <>
      <section
        class={`dir-pane${dragOver() && dropTargetFolder() === null ? " drag-over" : ""}`}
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
        <div class="ns-bar">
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

          <div class="bar-controls">
            <input
              type="search"
              id="fileSearchInput"
              class="files-search"
              value={filterText()}
              placeholder={dict().searchPlaceholder}
              onInput={(e) => setFilterText(e.currentTarget.value)}
            />

            <div class="view-switch" role="group" aria-label={dict().viewGrid}>
              <button
                type="button"
                id="viewGridBtn"
                class={`view-btn${viewMode() === "grid" ? " active" : ""}`}
                title={dict().viewGrid}
                aria-label={dict().viewGrid}
                aria-pressed={viewMode() === "grid"}
                onClick={() => selectViewMode("grid")}
              >
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <rect x="3" y="3" width="7" height="7" rx="1.5" />
                  <rect x="14" y="3" width="7" height="7" rx="1.5" />
                  <rect x="3" y="14" width="7" height="7" rx="1.5" />
                  <rect x="14" y="14" width="7" height="7" rx="1.5" />
                </svg>
              </button>
              <button
                type="button"
                id="viewListBtn"
                class={`view-btn${viewMode() === "list" ? " active" : ""}`}
                title={dict().viewList}
                aria-label={dict().viewList}
                aria-pressed={viewMode() === "list"}
                onClick={() => selectViewMode("list")}
              >
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <line x1="8" y1="6" x2="21" y2="6" />
                  <line x1="8" y1="12" x2="21" y2="12" />
                  <line x1="8" y1="18" x2="21" y2="18" />
                  <line x1="3" y1="6" x2="3.01" y2="6" />
                  <line x1="3" y1="12" x2="3.01" y2="12" />
                  <line x1="3" y1="18" x2="3.01" y2="18" />
                </svg>
              </button>
            </div>

            <div class={`bar-actions${canWrite() ? "" : " hidden"}`} id="dirActions">
              <button
                type="button"
                class="ns-icon-btn tonal"
                id="newFileBtn"
                title={dict().newFile}
                aria-label={dict().newFile}
                onClick={() => {
                  void promptNewFile();
                }}
              >
                <svg
                  width="17"
                  height="17"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                  <polyline points="14 2 14 8 20 8" />
                  <line x1="12" y1="18" x2="12" y2="12" />
                  <line x1="9" y1="15" x2="15" y2="15" />
                </svg>
              </button>
              <button
                type="button"
                class="ns-icon-btn"
                id="newFolderBtn"
                title={dict().newFolder}
                aria-label={dict().newFolder}
                onClick={() => {
                  void promptNewFolder();
                }}
              >
                <svg
                  width="17"
                  height="17"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                  <line x1="12" y1="11" x2="12" y2="17" />
                  <line x1="9" y1="14" x2="15" y2="14" />
                </svg>
              </button>
              <button
                type="button"
                class="ns-icon-btn"
                id="importBtn"
                title={dict().importFile}
                aria-label={dict().importFile}
                onClick={() => {
                  void importViaHost();
                }}
              >
                <svg
                  width="17"
                  height="17"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="17 8 12 3 7 8" />
                  <line x1="12" y1="3" x2="12" y2="15" />
                </svg>
              </button>
            </div>
          </div>
        </div>

        <div class="entries-stage">
          <div
            class={`entries-scroll${viewMode() === "grid" ? " view-grid" : " view-list"}`}
            id="entries"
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
                  icon={
                    <svg
                      width="24"
                      height="24"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="1.8"
                      stroke-linecap="round"
                      stroke-linejoin="round"
                    >
                      <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                    </svg>
                  }
                  title={hasRawEntries() ? dict().noMatches : dict().emptyFolder}
                  actions={
                    <Show when={canWrite() && !hasRawEntries()}>
                      <>
                        <button
                          type="button"
                          class="ns-btn ns-btn-tonal"
                          onClick={() => {
                            void promptNewFile();
                          }}
                        >
                          {dict().newFile}
                        </button>
                        <button
                          type="button"
                          class="ns-btn ns-btn-outlined"
                          onClick={() => {
                            void promptNewFolder();
                          }}
                        >
                          {dict().newFolder}
                        </button>
                      </>
                    </Show>
                  }
                />
              }
            >
              <div class={viewMode() === "grid" ? "entries-grid" : "entries-list"}>
                <For each={sortedEntries()}>
                  {(item) => {
                    const fullPath = () => joinPath(cwd(), item.name);
                    const isApp = () => isInAppsDir() && item.kind === "Directory";
                    return (
                      <Show
                        when={viewMode() === "grid"}
                        fallback={
                          <FileRow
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
                        }
                      >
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
                      </Show>
                    );
                  }}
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

        <footer class="files-status-bar">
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
        <PromptModal
          open={modal() !== null}
          title={modal()?.title || ""}
          body={modal()?.body}
          hasInput={modal()?.hasInput}
          initialValue={modal()?.initialValue}
          placeholder={modal()?.placeholder}
          confirmLabel={modal()?.confirmLabel || dict().ok}
          cancelLabel={modal()?.cancelLabel || dict().cancel}
          destructive={modal()?.destructive}
          singleAction={modal()?.singleAction}
          selectStem={modal()?.selectStem}
          onResult={(v) => modal()?.resolve(v)}
        >
          <Show when={showFolderPolicy()}>
            <div class="folder-policy-field">
              <label
                class="folder-policy-label"
                for="folderWritePolicySelect"
              >
                {dict().folderAccessLabel}
              </label>
              <select
                id="folderWritePolicySelect"
                class="ns-input folder-policy-select"
                value={newFolderPolicy()}
                onChange={(e) =>
                  setNewFolderPolicy(e.currentTarget.value as VfsWritePolicy)
                }
              >
                <option value="domain_editors">{dict().policyEditors}</option>
                <option value="author_only">{dict().policyAuthor}</option>
                <Show when={canChooseManagersOnly()}>
                  <option value="managers_only">{dict().policyManagers}</option>
                </Show>
              </select>
            </div>
          </Show>
        </PromptModal>
      </div>
    </>
  );
}
