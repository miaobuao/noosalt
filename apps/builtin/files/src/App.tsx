import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import {
  SLOT_WORKBENCH_BACKDROP,
  isSpaceKernelError,
  localizeError,
  setHostBackdropViaService,
  spacekernel,
  type SpaceStatusSummary,
  type FsDirEntry,
  type FsMountInfo,
  type FsWritePolicy,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelMeta } from "@spacekernel/sdk-solid";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  DownloadIcon,
  EmptyState,
  FilePlusIcon,
  FolderIcon,
  FolderInputIcon,
  FolderPlusIcon,
  LayersIcon,
  LayoutGridIcon,
  ListIcon,
  LockIcon,
  NsButton,
  NsIconButton,
  NsSelect,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PasteIcon,
  PromptModal,
  SearchIcon,
  UploadIcon,
  UserIcon,
  XIcon,
  cn,
  matchFuzzyFields,
} from "@spacekernel/ui";
import { Breadcrumbs } from "./components/Breadcrumbs";
import { ConflictModal } from "./components/ConflictModal";
import {
  ContextMenu,
  type ClipboardEntry,
  type ClipboardState,
  type ContextMenuTarget,
} from "./components/ContextMenu";
import { DropOverlay } from "./components/DropOverlay";
import {
  FileConflictModal,
  type FileConflictTarget,
} from "./components/FileConflictModal";
import {
  FileInspectorModal,
  type FileInspectorTarget,
} from "./components/FileInspectorModal";
import { FileRow } from "./components/FileRow";
import { FileTile } from "./components/FileTile";
import { ListColumnHeader } from "./components/ListColumnHeader";
import {
  PlacesSidebar,
  type SpaceVolumeEntry,
} from "./components/PlacesSidebar";
import { SelectionActionBar } from "./components/SelectionActionBar";
import { UploadProgressCard } from "./components/UploadProgressCard";
import { getFilesDict } from "./locales";
import {
  DEFAULT_FILES_SORT,
  EMPTY_SELECTION,
  INTERNAL_DRAG_MIME,
  RemoveError,
  allocateDuplicateCopyName,
  applySelectionClick,
  baseNameFsPath,
  canDropInternalPathsOntoDir,
  compareDirEntries,
  hasInternalFilesDrag,
  isDeleteSelectionShortcut,
  isProtectedRemovePath,
  joinFsPaths,
  moveSelectionByArrow,
  parentFsPath,
  parseInternalDragPaths,
  primarySelectedPath,
  pruneNestedPaths,
  reconcileSelection,
  removeRecursive,
  searchDirectoryRecursive,
  selectAllPaths,
  selectRangeToPath,
  selectSinglePath,
  serializeInternalDragPaths,
  toggleSelectPath,
  validateInternalDrop,
  type FilesSortDir,
  type FilesSortKey,
  type FilesSortSpec,
  type SearchResultEntry,
  type SelectionClickModifiers,
  type SelectionState,
} from "./ops/fileOps";
import {
  createFilesPrefsSaver,
  loadFilesPrefs,
  type FilesViewMode,
} from "./storage/localPrefs";
import {
  activePinnedPlaces,
  emptyPlacesDocument,
  loadAndReconcilePlaces,
  makePlaceId,
  mutatePlacesDocument,
  placesStorePath,
  removePinnedPlace,
  upsertPinnedPlace,
  type PinnedPlaceEntry,
  type PlacesDocument,
} from "./storage/placesStore";
import {
  TransferError,
  isFilesPartitionPath,
  isWritableFsPath,
  parseSpaceHexFromMount,
  parseSpacePath,
  parseVolumePath,
  shouldWarnTrustBoundary,
  transferCrossSpaceEntry,
  type TransferMode,
} from "./transfer/crossSpaceTransfer";
import {
  extractDroppedEntries,
  hasFileDrag,
  isValidFsSegment,
  snapshotDataTransfer,
} from "./upload/dropExtract";
import {
  collectFsDirectoryEntries,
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

interface DisplayFileItem {
  entry: FsDirEntry;
  fullPath: string;
  relativeDir: string;
}

function isInteractiveShortcutTarget(target: EventTarget | null): boolean {
  const el =
    target instanceof HTMLElement
      ? target
      : document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
  if (!el) return false;
  if (el.isContentEditable) return true;
  const tag = el.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (el.closest('[role="dialog"], [role="menu"], [role="listbox"]')) return true;
  return false;
}

export function App() {
  const locale = useLocale();
  const meta = useSpaceKernelMeta();
  const dict = createMemo(() => getFilesDict(locale()));

  const [mounts, setMounts] = createSignal<FsMountInfo[]>([]);
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [placesDoc, setPlacesDoc] = createSignal<PlacesDocument>(emptyPlacesDocument());
  const [placesOpen, setPlacesOpen] = createSignal(
    typeof window !== "undefined" ? window.innerWidth > 480 : true,
  );
  const [cwd, setCwd] = createSignal("");
  const [cwdReadonly, setCwdReadonly] = createSignal(false);
  const [entries, setEntries] = createSignal<FsDirEntry[]>([]);
  const [refreshTick, setRefreshTick] = createSignal(0);
  const [conflictCounts, setConflictCounts] = createSignal<Map<string, number>>(new Map());
  const [fileConflict, setFileConflict] = createSignal<FileConflictTarget | null>(null);
  const [inspectorTarget, setInspectorTarget] = createSignal<FileInspectorTarget | null>(null);
  const [clipboard, setClipboard] = createSignal<ClipboardState | null>(null);
  const [transferStatus, setTransferStatus] = createSignal<string | null>(null);

  const [dragOver, setDragOver] = createSignal(false);
  const [internalDragActive, setInternalDragActive] = createSignal(false);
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
  const [transferConflict, setTransferConflict] = createSignal<{
    info: UploadConflictInfo;
    resolve: (choice: ConflictResolution) => void;
  } | null>(null);
  const [modal, setModal] = createSignal<ModalState | null>(null);
  const [viewMode, setViewMode] = createSignal<FilesViewMode>("grid");
  const [sortKey, setSortKey] = createSignal<FilesSortKey>(DEFAULT_FILES_SORT.key);
  const [sortDir, setSortDir] = createSignal<FilesSortDir>(DEFAULT_FILES_SORT.dir);
  const prefsSaver = createFilesPrefsSaver();

  const [filterText, setFilterText] = createSignal("");
  const [recursiveSearch, setRecursiveSearch] = createSignal(false);
  const [recursiveResults, setRecursiveResults] = createSignal<SearchResultEntry[]>([]);
  const [recursiveSearching, setRecursiveSearching] = createSignal(false);
  const [recursiveTruncated, setRecursiveTruncated] = createSignal(false);
  const [recursiveScanned, setRecursiveScanned] = createSignal(0);

  const [selection, setSelection] = createSignal<SelectionState>(EMPTY_SELECTION);
  const [contextMenu, setContextMenu] = createSignal<ContextMenuTarget | null>(null);
  const [cwdPolicy, setCwdPolicy] = createSignal<FsWritePolicy>("domain_editors");
  const [newFolderPolicy, setNewFolderPolicy] =
    createSignal<FsWritePolicy>("domain_editors");
  const [showFolderPolicy, setShowFolderPolicy] = createSignal(false);
  const [gridContainerWidth, setGridContainerWidth] = createSignal(640);

  let savedDesktopViewMode: FilesViewMode = "grid";
  let dragDepth = 0;
  let activeInternalDragPaths: string[] | null = null;
  let activeUploadAbort: AbortController | null = null;
  let activeTransferAbort: AbortController | null = null;
  let uploadQueue: Promise<void> = Promise.resolve();
  let nextUploadId = 1;
  let dismissTimer: number | undefined;
  let conflictScanGen = 0;
  let refreshDirGen = 0;
  let entriesScrollEl: HTMLDivElement | undefined;

  function clearDismissTimer() {
    if (dismissTimer !== undefined) {
      window.clearTimeout(dismissTimer);
      dismissTimer = undefined;
    }
  }

  function resetDragState() {
    dragDepth = 0;
    activeInternalDragPaths = null;
    setInternalDragActive(false);
    setDragOver(false);
    setDropTargetFolder(null);
  }

  function persistLocalPrefs(overrides?: {
    desktopViewMode?: FilesViewMode;
    sortKey?: FilesSortKey;
    sortDir?: FilesSortDir;
  }) {
    if (overrides?.desktopViewMode) {
      savedDesktopViewMode = overrides.desktopViewMode;
    }
    prefsSaver.schedule({
      schema_version: 1,
      desktopViewMode: savedDesktopViewMode,
      sortKey: overrides?.sortKey ?? sortKey(),
      sortDir: overrides?.sortDir ?? sortDir(),
    });
  }

  function selectViewMode(mode: FilesViewMode) {
    setViewMode(mode);
    if (!window.matchMedia("(max-width: 540px)").matches) {
      persistLocalPrefs({ desktopViewMode: mode });
    }
  }

  function selectSortKey(nextKey: FilesSortKey) {
    if (sortKey() === nextKey) return;
    setSortKey(nextKey);
    persistLocalPrefs({ sortKey: nextKey });
  }

  function toggleSortDir() {
    const nextDir: FilesSortDir = sortDir() === "asc" ? "desc" : "asc";
    setSortDir(nextDir);
    persistLocalPrefs({ sortDir: nextDir });
  }

  function handleSortColumn(key: FilesSortKey) {
    if (sortKey() === key) {
      toggleSortDir();
    } else {
      setSortKey(key);
      setSortDir("asc");
      persistLocalPrefs({ sortKey: key, sortDir: "asc" });
    }
  }

  const sortSpec = createMemo<FilesSortSpec>(() => ({
    key: sortKey(),
    dir: sortDir(),
  }));

  const volumes = createMemo<SpaceVolumeEntry[]>(() => {
    const spaceByHex = new Map<string, SpaceStatusSummary>();
    for (const s of spaces()) {
      spaceByHex.set(s.spaceHex.toLowerCase(), s);
    }
    const seen = new Set<string>();
    const list: SpaceVolumeEntry[] = [];
    for (const m of mounts()) {
      const spaceHex = parseSpaceHexFromMount(m.mountPoint);
      if (!spaceHex || seen.has(spaceHex)) continue;
      seen.add(spaceHex);
      const summary = spaceByHex.get(spaceHex);
      list.push({
        spaceHex,
        mountPoint: `/spaces/${spaceHex}/data`,
        name: summary?.name || spaceHex.slice(0, 8),
        writable: Boolean(m.writable) && (summary ? summary.canWrite : true),
        isPersonal: Boolean(summary?.isPersonal),
        memberCount: summary?.memberCount ?? 1,
      });
    }
    list.sort((a, b) => {
      if (a.isPersonal !== b.isPersonal) return a.isPersonal ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    return list;
  });

  const hasLocalMount = createMemo(() =>
    mounts().some((m) => m.mountPoint === "/local"),
  );

  const activeVolume = createMemo<SpaceVolumeEntry | null>(() => {
    const sp = parseSpacePath(cwd());
    if (!sp) return null;
    return volumes().find((v) => v.spaceHex === sp.spaceHex) ?? null;
  });

  const activeSpaceSummary = createMemo<SpaceStatusSummary | null>(() => {
    const vol = activeVolume();
    if (!vol) return null;
    return spaces().find((s) => s.spaceHex.toLowerCase() === vol.spaceHex) ?? null;
  });

  const pinnedPlaces = createMemo(() => {
    const liveVols = new Set(volumes().map((v) => v.spaceHex));
    return activePinnedPlaces(placesDoc()).filter((p) => liveVols.has(p.spaceHex));
  });

  const pinnedIdSet = createMemo(() => new Set(pinnedPlaces().map((p) => p.id)));

  function labelForDir(dirPath: string): string {
    if (!dirPath || dirPath === "/") return dict().systemRootLabel;
    const sp = parseSpacePath(dirPath);
    if (sp && sp.partition === null) {
      return activeVolume()?.name || sp.spaceHex.slice(0, 8);
    }
    const idx = dirPath.lastIndexOf("/");
    return idx >= 0 ? dirPath.slice(idx + 1) || dict().systemRootLabel : dirPath;
  }

  function sublabelForEntry(item: FsDirEntry, parentDir: string): string | null {
    if (item.kind !== "Directory") return null;
    if (parentDir === "/spaces" && /^[0-9a-fA-F]{64}$/.test(item.name)) {
      const s = spaces().find((x) => x.spaceHex.toLowerCase() === item.name.toLowerCase());
      if (s) {
        return s.isPersonal ? `${s.name} · ${dict().personalBadge}` : s.name;
      }
      return null;
    }
    const sp = parseSpacePath(parentDir);
    if (sp && sp.partition === null) {
      return dict().partitionHint(item.name);
    }
    if (parentDir === "/") {
      if (item.name === "local") return dict().localDeviceLabel;
      if (item.name === "spaces") return dict().allSpacesLabel;
    }
    return null;
  }

  const cwdLabel = createMemo(() => labelForDir(cwd()));

  const gridColumnCount = createMemo(() => {
    const cappedWidth = Math.min(gridContainerWidth(), 1440);
    const inner = Math.max(122, cappedWidth - 32);
    const tileMin = cappedWidth >= 1024 ? 148 : 122;
    return Math.max(1, Math.min(9, Math.floor((inner + 10) / (tileMin + 10))));
  });

  const isPersonalVolume = createMemo(() => {
    const vol = activeVolume();
    if (vol) return vol.isPersonal;
    return Boolean(meta().env?.isPersonalSpace);
  });

  const canChooseManagersOnly = createMemo(() => {
    const role = activeSpaceSummary()?.role ?? meta().env?.spaceRole;
    return role === "Owner" || role === "Manager";
  });

  function liveMountsList() {
    return mounts().length > 0 ? mounts() : meta().mounts || [];
  }

  function canDropToPath(path: string): boolean {
    return isWritableFsPath(path, liveMountsList(), spaces());
  }

  const canWrite = createMemo(() =>
    isWritableFsPath(cwd(), liveMountsList(), spaces(), cwdReadonly()),
  );

  const isRecursiveQueryActive = createMemo(
    () => recursiveSearch() && filterText().trim().length > 0,
  );

  createEffect(() => {
    const recursive = recursiveSearch();
    const q = filterText().trim();
    const rootDir = cwd();
    refreshTick();

    if (!recursive || !q || !rootDir) {
      setRecursiveResults([]);
      setRecursiveSearching(false);
      setRecursiveTruncated(false);
      setRecursiveScanned(0);
      return;
    }

    const ac = new AbortController();
    setRecursiveSearching(true);
    setRecursiveTruncated(false);
    setRecursiveScanned(0);

    const timer = window.setTimeout(() => {
      void searchDirectoryRecursive({
        fs: spacekernel.fs,
        rootDir,
        query: q,
        signal: ac.signal,
        maxEntries: 2000,
        maxDepth: 16,
        maxResults: 500,
        matchQuery: (query, name, relativePath) => {
          const m = matchFuzzyFields(query, [
            { text: name, weight: 20 },
            { text: relativePath, weight: 8 },
          ]);
          return m ? m.score : null;
        },
        onBatch: (batch, info) => {
          if (ac.signal.aborted) return;
          setRecursiveResults(batch);
          setRecursiveScanned(info.scanned);
          setRecursiveTruncated(info.truncated);
        },
      })
        .then((outcome) => {
          if (ac.signal.aborted) return;
          setRecursiveResults(outcome.results);
          setRecursiveScanned(outcome.scanned);
          setRecursiveTruncated(outcome.truncated);
          setRecursiveSearching(false);
        })
        .catch(() => {
          if (ac.signal.aborted) return;
          setRecursiveSearching(false);
        });
    }, 110);

    onCleanup(() => {
      window.clearTimeout(timer);
      ac.abort();
    });
  });

  const displayItems = createMemo<DisplayFileItem[]>(() => {
    const spec = sortSpec();
    const useRelevance = spec.key === "name" && spec.dir === "asc";

    if (isRecursiveQueryActive()) {
      const scored = recursiveResults().slice();
      scored.sort((a, b) => {
        if (useRelevance) {
          const ad = a.entry.kind === "Directory" ? 0 : 1;
          const bd = b.entry.kind === "Directory" ? 0 : 1;
          if (ad !== bd) return ad - bd;
          if (b.score !== a.score) return b.score - a.score;
        }
        return compareDirEntries(a.entry, b.entry, spec);
      });
      return scored.map((r) => ({
        entry: r.entry,
        fullPath: r.fullPath,
        relativeDir: r.relativeDir,
      }));
    }

    const dir = cwd();
    const q = filterText().trim();
    if (!q) {
      return entries()
        .slice()
        .sort((a, b) => compareDirEntries(a, b, spec))
        .map((entry) => ({
          entry,
          fullPath: joinFsPaths(dir, entry.name),
          relativeDir: "",
        }));
    }

    const scored: Array<{ entry: FsDirEntry; score: number }> = [];
    for (const entry of entries()) {
      const m = matchFuzzyFields(q, [{ text: entry.name, weight: 20 }]);
      if (m) scored.push({ entry, score: m.score });
    }
    scored.sort((a, b) => {
      if (useRelevance) {
        const ad = a.entry.kind === "Directory" ? 0 : 1;
        const bd = b.entry.kind === "Directory" ? 0 : 1;
        if (ad !== bd) return ad - bd;
        if (b.score !== a.score) return b.score - a.score;
      }
      return compareDirEntries(a.entry, b.entry, spec);
    });
    return scored.map((s) => ({
      entry: s.entry,
      fullPath: joinFsPaths(dir, s.entry.name),
      relativeDir: "",
    }));
  });

  const orderedDisplayPaths = createMemo(() =>
    displayItems().map((it) => it.fullPath),
  );

  const displayItemByPath = createMemo(() => {
    const map = new Map<string, DisplayFileItem>();
    for (const it of displayItems()) {
      map.set(it.fullPath, it);
    }
    return map;
  });

  createEffect(() => {
    const valid = new Set(orderedDisplayPaths());
    setSelection((prev) => reconcileSelection(prev, valid));
  });

  const selectedPaths = () => selection().selected;
  const selectionCount = () => selection().selected.size;
  const selectionActive = () => selection().selected.size > 0;

  const selectedDisplayItems = createMemo<DisplayFileItem[]>(() => {
    const sel = selectedPaths();
    if (sel.size === 0) return [];
    const items: DisplayFileItem[] = [];
    for (const it of displayItems()) {
      if (sel.has(it.fullPath)) items.push(it);
    }
    return items;
  });

  const transferableSelectedItems = createMemo(() =>
    selectedDisplayItems().filter(
      (it) => it.entry.kind !== "AppendLog" && isFilesPartitionPath(it.fullPath),
    ),
  );

  const deletableSelectedItems = createMemo(() =>
    selectedDisplayItems().filter((it) => !isProtectedRemovePath(it.fullPath)),
  );

  const gridRowCount = createMemo(() => {
    const cols = gridColumnCount();
    const len = displayItems().length;
    return len === 0 ? 0 : Math.ceil(len / cols);
  });

  const entriesVirtualizer = createVirtualizer({
    get count() {
      return viewMode() === "grid" ? gridRowCount() : displayItems().length;
    },
    getScrollElement: () => entriesScrollEl ?? null,
    estimateSize: () => (viewMode() === "grid" ? 132 : 47),
    overscan: 6,
  });

  createEffect(() => {
    viewMode();
    gridColumnCount();
    displayItems().length;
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

  function formatFilesError(err: unknown, fallback?: string): string {
    const d = dict();
    if (err instanceof RemoveError) {
      switch (err.code) {
        case "invalid_path":
          return d.transferInvalidPath;
        case "protected_root":
          return d.removeProtectedRoot;
        case "depth_limit":
          return d.removeDepthLimit;
        case "entry_limit":
          return d.removeEntryLimit;
      }
    }
    if (err instanceof TransferError) {
      switch (err.code) {
        case "invalid_path":
          return d.transferInvalidPath;
        case "volume_root":
          return d.transferVolumeRoot;
        case "invalid_name":
          return d.transferInvalidName;
        case "into_self":
          return d.transferIntoSelf;
        case "already_exists":
          return d.transferAlreadyExists(err.targetName ?? "");
        case "unresolved_conflict":
          return d.transferUnresolvedConflict;
        case "partial_move":
          return d.transferPartialMove(
            formatFilesError(err.causeError ?? err.message),
          );
      }
    }
    return localizeError(err, locale(), fallback ?? d.opFailed);
  }

  async function showError(err: unknown) {
    await showAlert({
      title: dict().opFailed,
      body: formatFilesError(err),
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

  function scanDirConflicts(dirPath: string, list: FsDirEntry[]) {
    const gen = ++conflictScanGen;
    const files = list
      .filter((e) => e.kind === "File")
      .slice()
      .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
    if (files.length === 0) {
      setConflictCounts(new Map());
      return;
    }
    void (async () => {
      const next = new Map<string, number>();
      const batchSize = 6;
      for (let i = 0; i < files.length; i += batchSize) {
        if (gen !== conflictScanGen) return;
        const chunk = files.slice(i, i + batchSize);
        let batchChanged = false;
        await Promise.all(
          chunk.map(async (item) => {
            const full = joinFsPaths(dirPath, item.name);
            try {
              const tips = await spacekernel.fs.versions.tips(full);
              if (tips.length > 1) {
                next.set(full, tips.length);
                batchChanged = true;
              }
            } catch {
              // Ignore unreadable or removed files during background tip scan.
            }
          }),
        );
        if (gen === conflictScanGen && batchChanged) {
          setConflictCounts(new Map(next));
        }
      }
      if (gen === conflictScanGen) {
        setConflictCounts(next);
      }
    })();
  }

  async function refreshDir() {
    const gen = ++refreshDirGen;
    const target = cwd();
    if (!target) {
      setEntries([]);
      setConflictCounts(new Map());
      return;
    }
    try {
      const [list, st] = await Promise.all([
        spacekernel.fs.readdir(target),
        spacekernel.fs.stat(target).catch(() => null),
      ]);
      if (gen !== refreshDirGen) return;
      setEntries(list);
      setCwdReadonly(Boolean(st?.readonly));
      setCwdPolicy(
        st?.kind === "Directory" ? (st.writePolicy || "domain_editors") : "domain_editors",
      );
      setRefreshTick((t) => t + 1);
      scanDirConflicts(target, list);
    } catch {
      if (gen !== refreshDirGen) return;
      const fallback = volumes()[0]?.mountPoint ?? "/";
      if (!fallback || target === fallback) {
        setEntries([]);
        setCwdReadonly(true);
        setConflictCounts(new Map());
        return;
      }
      setCwd(fallback);
      try {
        const [list, st] = await Promise.all([
          spacekernel.fs.readdir(fallback),
          spacekernel.fs.stat(fallback).catch(() => null),
        ]);
        if (gen !== refreshDirGen) return;
        setEntries(list);
        setCwdReadonly(Boolean(st?.readonly));
        setCwdPolicy(
          st?.kind === "Directory" ? (st.writePolicy || "domain_editors") : "domain_editors",
        );
        setRefreshTick((t) => t + 1);
        scanDirConflicts(fallback, list);
      } catch {
        if (gen !== refreshDirGen) return;
        setEntries([]);
        setCwdReadonly(true);
        setConflictCounts(new Map());
      }
    }
  }

  const personalSpaceHex = createMemo(
    () =>
      String(meta().env?.personalSpaceHex || "").trim().toLowerCase() ||
      spaces().find((s) => s.isPersonal)?.spaceHex.trim().toLowerCase() ||
      "",
  );

  async function refreshVolumesAndPlaces() {
    const [liveMounts, liveSpaces] = await Promise.all([
      spacekernel.fs.mounts().catch(() => (mounts().length > 0 ? mounts() : meta().mounts || [])),
      spacekernel.spaces.list().catch(() => spaces()),
    ]);
    const pHex =
      String(meta().env?.personalSpaceHex || "").trim().toLowerCase() ||
      liveSpaces.find((s) => s.isPersonal)?.spaceHex.trim().toLowerCase() ||
      "";
    const reconciledPlaces = pHex
      ? await loadAndReconcilePlaces(spacekernel.fs, placesStorePath(pHex)).catch(() =>
          placesDoc(),
        )
      : placesDoc();
    setMounts(liveMounts);
    setSpaces(liveSpaces);
    setPlacesDoc(reconciledPlaces);

    const mountedHexes: string[] = [];
    for (const m of liveMounts) {
      const hex = parseSpaceHexFromMount(m.mountPoint);
      if (hex && !mountedHexes.includes(hex)) {
        mountedHexes.push(hex);
      }
    }

    const cur = cwd();
    const curSp = cur ? parseSpacePath(cur) : null;
    const curValid =
      cur === "/" ||
      cur === "/spaces" ||
      (cur.startsWith("/local") && liveMounts.some((m) => m.mountPoint === "/local")) ||
      (curSp !== null && mountedHexes.includes(curSp.spaceHex));

    if (!curValid) {
      if (mountedHexes.length > 0) {
        const envSpaceHex = meta().env?.spaceHex?.toLowerCase();
        const personalHex = liveSpaces.find((s) => s.isPersonal)?.spaceHex.toLowerCase();
        const preferredHex =
          (envSpaceHex && mountedHexes.includes(envSpaceHex) ? envSpaceHex : undefined) ??
          (personalHex && mountedHexes.includes(personalHex) ? personalHex : undefined) ??
          mountedHexes[0]!;
        setCwd(`/spaces/${preferredHex}/data`);
      } else {
        const legacySpace = liveMounts.find((m) => m.mountPoint.startsWith("/space"));
        setCwd(legacySpace ? legacySpace.mountPoint : "/");
      }
    }
  }

  async function navigateToDir(targetPath: string) {
    setCwd(targetPath);
    setFilterText("");
    setSelection(EMPTY_SELECTION);
    setContextMenu(null);
    await refreshDir();
  }

  async function selectVolume(vol: SpaceVolumeEntry) {
    await navigateToDir(vol.mountPoint);
  }

  async function selectPinnedPlace(pin: PinnedPlaceEntry) {
    const root = `/spaces/${pin.spaceHex}/data`;
    const full = pin.relativePath === "/" ? root : `${root}${pin.relativePath}`;
    await navigateToDir(full);
  }

  function isPinnedFolder(fullPath: string): boolean {
    const parsed = parseVolumePath(fullPath);
    if (!parsed) return false;
    return pinnedIdSet().has(makePlaceId(parsed.spaceHex, parsed.relativePath));
  }

  async function togglePinFolder(fullPath: string, name: string) {
    const parsed = parseVolumePath(fullPath);
    const pHex = personalSpaceHex();
    if (!parsed || !pHex) return;
    try {
      const pinned = isPinnedFolder(fullPath);
      const updated = await mutatePlacesDocument(
        spacekernel.fs,
        (cur) =>
          pinned
            ? removePinnedPlace(cur, parsed.spaceHex, parsed.relativePath)
            : upsertPinnedPlace(cur, {
                spaceHex: parsed.spaceHex,
                relativePath: parsed.relativePath,
                label: name,
              }),
        placesStorePath(pHex),
      );
      setPlacesDoc(updated);
    } catch (err) {
      await showError(err);
    }
  }

  async function unpinPlace(pin: PinnedPlaceEntry) {
    const pHex = personalSpaceHex();
    if (!pHex) return;
    try {
      const updated = await mutatePlacesDocument(
        spacekernel.fs,
        (cur) => removePinnedPlace(cur, pin.spaceHex, pin.relativePath),
        placesStorePath(pHex),
      );
      setPlacesDoc(updated);
    } catch (err) {
      await showError(err);
    }
  }

  function handleSelectClick(fullPath: string, mods: SelectionClickModifiers) {
    setSelection((prev) =>
      applySelectionClick(prev, orderedDisplayPaths(), fullPath, mods),
    );
  }

  function handleToggleSelect(fullPath: string, shiftKey: boolean) {
    setSelection((prev) =>
      shiftKey
        ? selectRangeToPath(prev, orderedDisplayPaths(), fullPath, true)
        : toggleSelectPath(prev, fullPath),
    );
  }

  function handleToggleSelectAll() {
    const paths = orderedDisplayPaths();
    if (paths.length === 0) return;
    if (selectionCount() >= paths.length) {
      setSelection(EMPTY_SELECTION);
    } else {
      setSelection(selectAllPaths(paths));
    }
  }

  function setClipboardFromDisplayItems(mode: TransferMode, items: readonly DisplayFileItem[]) {
    const eligible = items.filter(
      (it) =>
        it.entry.kind !== "AppendLog" &&
        isFilesPartitionPath(it.fullPath) &&
        !isProtectedRemovePath(it.fullPath),
    );
    if (eligible.length === 0) return;
    const prunedSet = new Set(pruneNestedPaths(eligible.map((it) => it.fullPath)));
    const entriesToStore: ClipboardEntry[] = eligible
      .filter((it) => prunedSet.has(it.fullPath))
      .map((it) => ({
        sourcePath: it.fullPath,
        name: it.entry.name,
        kind: it.entry.kind,
      }));
    if (entriesToStore.length === 0) return;
    setClipboard({ mode, items: entriesToStore });
  }

  function copySelectedItems() {
    setClipboardFromDisplayItems("copy", selectedDisplayItems());
  }

  function cutSelectedItems() {
    if (!canWrite()) return;
    setClipboardFromDisplayItems("move", selectedDisplayItems());
  }

  function resolveTransferConflict(choice: ConflictResolution) {
    const current = transferConflict();
    if (!current) return;
    setTransferConflict(null);
    current.resolve(choice);
  }

  async function runTransferBatch(opts: {
    mode: TransferMode;
    items: readonly { sourcePath: string; name: string }[];
    targetDir: string;
    statusOverride?: string;
    onItemMoved?: (sourcePath: string) => void;
  }): Promise<void> {
    const { mode, items, targetDir, statusOverride, onItemMoved } = opts;
    if (items.length === 0 || !targetDir || transferStatus() !== null) return;
    if (!canDropToPath(targetDir)) return;

    const dstVol = parseVolumePath(targetDir);
    let liveSpaces = spaces();
    let dstSummary = dstVol
      ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === dstVol.spaceHex) ?? null
      : null;

    let trustWarningSource: SpaceStatusSummary | null = null;
    let trustWarningSrcVolHex: string | null = null;
    let needsTrustWarning = false;

    for (const item of items) {
      const srcVol = parseVolumePath(item.sourcePath);
      const sameVolume = Boolean(srcVol && dstVol && srcVol.spaceHex === dstVol.spaceHex);
      if (sameVolume) continue;

      let srcSummary = srcVol
        ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === srcVol.spaceHex) ?? null
        : null;
      if (!srcSummary || !dstSummary) {
        liveSpaces = await spacekernel.spaces.list().catch(() => liveSpaces);
        setSpaces(liveSpaces);
        srcSummary = srcVol
          ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === srcVol.spaceHex) ?? null
          : null;
        dstSummary = dstVol
          ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === dstVol.spaceHex) ?? null
          : null;
      }
      if (shouldWarnTrustBoundary(srcSummary, dstSummary, false)) {
        needsTrustWarning = true;
        trustWarningSource = srcSummary;
        trustWarningSrcVolHex = srcVol?.spaceHex ?? null;
        break;
      }
    }

    if (needsTrustWarning) {
      const sourceLabel =
        trustWarningSource?.name ??
        trustWarningSrcVolHex?.slice(0, 8) ??
        dict().personalBadge;
      const targetLabel =
        dstSummary?.name ?? dstVol?.spaceHex.slice(0, 8) ?? dict().root;
      const memberCount = dstSummary?.memberCount ?? 1;
      const ok = await showConfirm({
        title: dict().trustBoundaryTitle,
        body:
          items.length === 1
            ? dict().trustBoundaryBody(
                items[0]!.name,
                sourceLabel,
                targetLabel,
                memberCount,
                mode,
              )
            : dict().trustBoundaryBatchBody(
                items.length,
                sourceLabel,
                targetLabel,
                memberCount,
                mode,
              ),
        confirmLabel: dict().trustBoundaryConfirm(mode),
        destructive: true,
      });
      if (!ok) return;
    }

    const ac = new AbortController();
    activeTransferAbort = ac;
    let conflictPolicy: "ask" | "replace_all" | "skip_all" = "ask";
    let firstError: unknown = null;

    try {
      for (let i = 0; i < items.length; i++) {
        if (ac.signal.aborted) break;
        const item = items[i]!;
        let targetName: string | undefined;
        let destPath = joinFsPaths(targetDir, item.name);

        if (mode === "copy" && destPath === item.sourcePath) {
          const existingEntries = await spacekernel.fs
            .readdir(targetDir, { signal: ac.signal })
            .catch(() => [] as FsDirEntry[]);
          const existingNames = new Set(existingEntries.map((e) => e.name));
          targetName = allocateDuplicateCopyName(item.name, existingNames);
          destPath = joinFsPaths(targetDir, targetName);
        }

        let destExists = false;
        try {
          await spacekernel.fs.stat(destPath, { signal: ac.signal });
          destExists = true;
        } catch {
          destExists = false;
        }

        let overwrite = false;
        if (destExists) {
          if (conflictPolicy === "skip_all") {
            continue;
          }
          if (conflictPolicy === "replace_all") {
            overwrite = true;
          } else if (items.length === 1) {
            const ok = await showConfirm({
              title: dict().overwriteTitle(targetName ?? item.name),
              body: dict().overwriteBody,
              confirmLabel: dict().replace,
              destructive: true,
            });
            if (!ok) return;
            overwrite = true;
          } else {
            const choice = await new Promise<ConflictResolution>((resolve) => {
              if (ac.signal.aborted) {
                resolve("cancel");
                return;
              }
              setTransferConflict({
                info: {
                  fileName: targetName ?? item.name,
                  relativePath: targetName ?? item.name,
                  remainingCount: items.length - i,
                },
                resolve,
              });
            });
            if (ac.signal.aborted || choice === "cancel") break;
            if (choice === "skip") continue;
            if (choice === "skip_all") {
              conflictPolicy = "skip_all";
              continue;
            }
            if (choice === "replace_all") {
              conflictPolicy = "replace_all";
            }
            overwrite = true;
          }
        }

        setTransferStatus(
          items.length === 1
            ? (statusOverride ?? dict().transferringTitle(targetName ?? item.name))
            : dict().transferringBatchTitle(i + 1, items.length, targetName ?? item.name),
        );

        try {
          await transferCrossSpaceEntry({
            fs: spacekernel.fs,
            mode,
            sourcePath: item.sourcePath,
            targetDir,
            ...(targetName ? { targetName } : {}),
            overwrite,
            signal: ac.signal,
          });
          onItemMoved?.(item.sourcePath);
        } catch (err) {
          if (ac.signal.aborted) break;
          if (firstError === null) firstError = err;
        }
      }

      await refreshDir().catch(() => {});
      if (firstError !== null && !ac.signal.aborted) {
        await showError(firstError);
      }
    } finally {
      if (activeTransferAbort === ac) {
        activeTransferAbort = null;
      }
      setTransferConflict((prev) => {
        if (!prev) return null;
        prev.resolve("cancel");
        return null;
      });
      setTransferStatus(null);
    }
  }

  async function handlePasteClipboard() {
    const clip = clipboard();
    const targetDir = cwd();
    if (!clip || clip.items.length === 0 || !targetDir || !canWrite()) return;
    if (transferStatus() !== null) return;

    const movedPaths = new Set<string>();
    await runTransferBatch({
      mode: clip.mode,
      items: clip.items,
      targetDir,
      onItemMoved: (srcPath) => {
        if (clip.mode === "move") {
          movedPaths.add(srcPath);
        }
      },
    });

    if (clip.mode === "move" && movedPaths.size > 0) {
      setClipboard((cur) => {
        if (!cur || cur.mode !== "move") return cur;
        const remaining = cur.items.filter((it) => !movedPaths.has(it.sourcePath));
        return remaining.length > 0 ? { ...cur, items: remaining } : null;
      });
    }
  }

  async function handleInternalMoveToDir(
    rawPaths: readonly string[],
    targetDir: string,
  ) {
    if (transferStatus() !== null) return;
    if (!canDropToPath(targetDir)) return;

    const check = validateInternalDrop(rawPaths, targetDir);
    if (!check.valid) {
      if (check.blockedReason === "into_self") {
        await showAlert({
          title: dict().opFailed,
          body: dict().transferIntoSelf,
          confirmLabel: dict().ok,
        });
      }
      return;
    }

    const moveItems = check.movablePaths.map((p) => ({
      sourcePath: p,
      name: baseNameFsPath(p),
    }));
    const movedPaths = new Set<string>();

    await runTransferBatch({
      mode: "move",
      items: moveItems,
      targetDir,
      statusOverride: dict().movingTitle(moveItems.length),
      onItemMoved: (srcPath) => {
        movedPaths.add(srcPath);
      },
    });

    if (movedPaths.size > 0) {
      setSelection((prev) => {
        const remaining = new Set(prev.selected);
        for (const p of movedPaths) remaining.delete(p);
        return remaining.size === 0
          ? EMPTY_SELECTION
          : { ...prev, selected: remaining };
      });
      setClipboard((cur) => {
        if (!cur) return null;
        const remaining = cur.items.filter((it) => !movedPaths.has(it.sourcePath));
        return remaining.length > 0 ? { ...cur, items: remaining } : null;
      });
    }
  }

  async function openFileEntry(
    fullPath: string,
    forceChooser: boolean,
    item?: Pick<FsDirEntry, "name" | "kind" | "size">,
  ) {
    if (item?.kind === "AppendLog" || !isFilesPartitionPath(fullPath)) {
      setInspectorTarget({
        fullPath,
        name: item?.name ?? labelForDir(fullPath),
        kind: item?.kind ?? "File",
        size: item?.size,
      });
      return;
    }
    await openWithSystem(fullPath, forceChooser);
  }

  async function openWithSystem(fullPath: string, forceChooser = false) {
    try {
      const res = await spacekernel.sys.open(fullPath, {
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

  async function setFileAsWallpaper(fullPath: string) {
    try {
      const res = await setHostBackdropViaService(
        spacekernel,
        fullPath,
        SLOT_WORKBENCH_BACKDROP,
      );
      if (res.status === "applied") {
        setTransferStatus(dict().wallpaperUpdated);
        window.setTimeout(() => {
          setTransferStatus((cur) => (cur === dict().wallpaperUpdated ? null : cur));
        }, 2500);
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
    const fullPath = joinFsPaths(cwd(), name);
    try {
      await spacekernel.fs.writeText(fullPath, "");
      await refreshDir();
    } catch (err) {
      await showError(err);
      return;
    }
    await openWithSystem(fullPath, false);
  }

  async function promptNewFolder() {
    const cur = cwdPolicy();
    const initialPolicy: FsWritePolicy =
      isPersonalVolume() || (cur === "managers_only" && !canChooseManagersOnly())
        ? "domain_editors"
        : cur;
    setNewFolderPolicy(initialPolicy);
    setShowFolderPolicy(!isPersonalVolume());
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
      await spacekernel.fs.mkdir(joinFsPaths(cwd(), name), {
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
      const nextPath = joinFsPaths(parentFsPath(fullPath), newName);
      await spacekernel.fs.rename(fullPath, nextPath);
      setSelection(selectSinglePath(nextPath));
      await refreshDir();
    } catch (err) {
      await showError(err);
    }
  }

  async function confirmDeleteItems(
    rawItems: readonly { fullPath: string; name: string; isDir: boolean }[],
  ) {
    if (rawItems.length === 0 || transferStatus() !== null) return;
    if (rawItems.some((it) => isProtectedRemovePath(it.fullPath))) {
      await showAlert({
        title: dict().opFailed,
        body: dict().removeProtectedRoot,
        confirmLabel: dict().ok,
      });
      return;
    }

    const prunedSet = new Set(pruneNestedPaths(rawItems.map((it) => it.fullPath)));
    const targets = rawItems.filter((it) => prunedSet.has(it.fullPath));
    if (targets.length === 0) return;

    const single = targets.length === 1 ? targets[0]! : null;
    const hasAnyDir = targets.some((it) => it.isDir);
    const ok = await showConfirm({
      title: single
        ? single.isDir
          ? dict().deleteFolderTitle(single.name)
          : dict().deleteFileTitle(single.name)
        : dict().deleteBatchTitle(targets.length),
      body: single
        ? single.isDir
          ? dict().deleteFolderBody
          : dict().deleteFileBody
        : dict().deleteBatchBody(hasAnyDir),
      confirmLabel: dict().delete,
      destructive: true,
    });
    if (!ok) return;

    const ac = new AbortController();
    activeTransferAbort = ac;
    setTransferStatus(dict().deletingProgress(0));
    let totalRemoved = 0;
    let firstError: unknown = null;
    const deletedPaths = new Set<string>();

    try {
      for (const item of targets) {
        if (ac.signal.aborted) break;
        const baseRemoved = totalRemoved;
        try {
          const res = await removeRecursive(spacekernel.fs, item.fullPath, {
            signal: ac.signal,
            onProgress: (count) => {
              setTransferStatus(dict().deletingProgress(baseRemoved + count));
            },
          });
          totalRemoved = baseRemoved + res.removedCount;
          deletedPaths.add(item.fullPath);
        } catch (err) {
          if (ac.signal.aborted) break;
          if (firstError === null) firstError = err;
        }
      }

      if (deletedPaths.size > 0) {
        setSelection((prev) => {
          const next = new Set(prev.selected);
          for (const p of deletedPaths) next.delete(p);
          return next.size === 0 ? EMPTY_SELECTION : { ...prev, selected: next };
        });
        setClipboard((cur) => {
          if (!cur) return null;
          const remaining = cur.items.filter((it) => !deletedPaths.has(it.sourcePath));
          return remaining.length > 0 ? { ...cur, items: remaining } : null;
        });
      }

      await refreshDir().catch(() => {});
      if (firstError !== null && !ac.signal.aborted) {
        await showError(firstError);
      }
    } finally {
      if (activeTransferAbort === ac) {
        activeTransferAbort = null;
      }
      setTransferStatus(null);
    }
  }

  async function confirmDelete(fullPath: string, name: string, isDir: boolean) {
    await confirmDeleteItems([{ fullPath, name, isDir }]);
  }

  async function confirmDeleteSelection() {
    const targets = deletableSelectedItems().map((it) => ({
      fullPath: it.fullPath,
      name: it.entry.name,
      isDir: it.entry.kind === "Directory",
    }));
    await confirmDeleteItems(targets);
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
  ): Promise<boolean> {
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
        formatError: (err) => formatFilesError(err),
      });

      const finalState = uploadProgress();
      const cleanSuccess = Boolean(
        finalPhase === "done" &&
          finalState &&
          finalState.id === id &&
          finalState.failedFiles === 0 &&
          finalState.skippedFiles === 0 &&
          finalState.errors.length === 0,
      );
      if (cleanSuccess && !uploadExpanded()) {
        clearDismissTimer();
        dismissTimer = window.setTimeout(() => {
          if (uploadExpanded()) return;
          setUploadProgress((prev) => (prev && prev.id === id ? null : prev));
          dismissTimer = undefined;
        }, 3500);
      }
      return cleanSuccess;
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

  async function revokePickedHandles(handleIds: string[]) {
    for (const handleId of handleIds) {
      await spacekernel.permissions
        .revoke({ kind: "handle", handleId })
        .catch(() => {});
    }
  }

  async function importViaHost() {
    if (!canWrite()) return;
    try {
      const picked = await spacekernel.portal.pick({
        intent: "open",
        kind: "file",
        source: "device",
        multiple: true,
      });
      if (!Array.isArray(picked) || picked.length === 0) return;
      const targetDir = cwd();
      const targetLabel = labelForDir(targetDir);
      const handleIds = picked.map((p) => p.handleId).filter(Boolean);
      const sources: UploadSource[] = [];
      for (const item of picked) {
        if (!item || !item.displayName || !isValidFsSegment(item.displayName)) continue;
        let size = typeof item.size === "number" && item.size >= 0 ? item.size : 0;
        if (size === 0) {
          const st = await spacekernel.fs.stat(item.path).catch(() => null);
          if (st?.kind === "File" && typeof st.size === "number" && st.size >= 0) {
            size = st.size;
          }
        }
        sources.push({
          kind: "fs",
          relativePath: item.displayName,
          sourcePath: item.path,
          size,
        });
      }
      if (sources.length === 0) {
        await revokePickedHandles(handleIds);
        return;
      }

      enqueueUpload(async () => {
        try {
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
              (sum, s) => sum + (s.kind === "fs" ? s.size : 0),
              0,
            ),
            uploadedBytes: 0,
            handledBytes: 0,
            currentName: "",
            errors: [],
            tasks: [],
          });
          await executeUploadBatch(id, ac, targetDir, targetLabel, [], sources);
        } finally {
          await revokePickedHandles(handleIds);
        }
      });
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        await showError(err);
      }
    }
  }

  async function importFolderViaHost() {
    if (!canWrite()) return;
    try {
      const picked = await spacekernel.portal.pick({
        intent: "open",
        kind: "directory",
        source: "device",
      });
      const rootHandle = picked[0];
      if (!rootHandle || !rootHandle.path) return;
      const targetDir = cwd();
      const targetLabel = labelForDir(targetDir);
      const folderName =
        rootHandle.displayName && isValidFsSegment(rootHandle.displayName)
          ? rootHandle.displayName
          : "";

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
          currentName: folderName || rootHandle.displayName,
          errors: [],
          tasks: [],
        });
        try {
          const collected = await collectFsDirectoryEntries(
            spacekernel.fs,
            rootHandle.path,
            folderName,
            ac.signal,
            (fileCount, dirCount) => {
              setUploadProgress((cur) =>
                cur && cur.id === id
                  ? { ...cur, totalFiles: fileCount, totalDirs: dirCount }
                  : cur,
              );
            },
          );
          if (ac.signal.aborted) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled" } : cur,
            );
            return;
          }
          if (collected.files.length === 0 && collected.directories.length === 0) {
            setUploadProgress((cur) =>
              cur && cur.id === id
                ? {
                    ...cur,
                    phase: "error",
                    errors: [{ path: "", message: dict().uploadNoReadableFiles }],
                  }
                : cur,
            );
            return;
          }
          await executeUploadBatch(
            id,
            ac,
            targetDir,
            targetLabel,
            collected.directories,
            collected.files,
          );
        } catch (err) {
          if (ac.signal.aborted || isSpaceKernelError(err, "Cancelled")) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled" } : cur,
            );
          } else {
            setUploadProgress((cur) =>
              cur && cur.id === id
                ? {
                    ...cur,
                    phase: "error",
                    errors: [
                      { path: "", message: localizeError(err, locale(), dict().opFailed) },
                    ],
                  }
                : cur,
            );
          }
        } finally {
          if (activeUploadAbort === ac) {
            activeUploadAbort = null;
          }
          await revokePickedHandles([rootHandle.handleId]);
        }
      });
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        await showError(err);
      }
    }
  }

  async function exportFileToDevice(fullPath: string, name: string, size: number) {
    try {
      const picked = await spacekernel.portal.pick({
        intent: "save",
        kind: "file",
        source: "device",
        suggestedName: name,
      });
      const dst = picked[0];
      if (!dst || !dst.path) return;

      enqueueUpload(async () => {
        clearDismissTimer();
        setUploadExpanded(false);
        const id = nextUploadId++;
        const ac = new AbortController();
        activeUploadAbort = ac;
        const totalSize = Math.max(0, Number(size || 0));
        setUploadProgress({
          id,
          direction: "export",
          phase: "uploading",
          targetDir: dst.path,
          targetLabel: dst.displayName || name,
          totalFiles: 1,
          completedFiles: 0,
          skippedFiles: 0,
          failedFiles: 0,
          totalDirs: 0,
          createdDirs: 0,
          totalBytes: totalSize,
          uploadedBytes: 0,
          handledBytes: 0,
          currentName: name,
          errors: [],
          tasks: [
            {
              id: `export:${name}`,
              kind: "file",
              relativePath: name,
              name,
              totalBytes: totalSize,
              uploadedBytes: 0,
              status: "uploading",
              percent: 5,
            },
          ],
        });
        try {
          const res = await spacekernel.fs.copyStream(fullPath, dst.path, {
            totalSize,
            signal: ac.signal,
            onProgress: (done, total) => {
              const effTotal = total ?? totalSize;
              const pct =
                effTotal > 0 ? Math.min(98, Math.max(5, Math.round((done / effTotal) * 95))) : 50;
              setUploadProgress((cur) =>
                cur && cur.id === id
                  ? {
                      ...cur,
                      totalBytes: effTotal,
                      uploadedBytes: done,
                      handledBytes: done,
                      tasks: cur.tasks.map((t) =>
                        t.kind === "file"
                          ? { ...t, totalBytes: effTotal, uploadedBytes: done, status: "uploading", percent: pct }
                          : t,
                      ),
                    }
                  : cur,
              );
            },
          });
          setUploadProgress((cur) =>
            cur && cur.id === id
              ? {
                  ...cur,
                  phase: "done",
                  completedFiles: 1,
                  totalBytes: res.bytesCopied,
                  uploadedBytes: res.bytesCopied,
                  handledBytes: res.bytesCopied,
                  currentName: "",
                  tasks: cur.tasks.map((t) =>
                    t.kind === "file"
                      ? { ...t, totalBytes: res.bytesCopied, uploadedBytes: res.bytesCopied, status: "done", percent: 100 }
                      : t,
                  ),
                }
              : cur,
          );
          setTransferStatus(dict().exportDone(name));
          window.setTimeout(() => {
            setTransferStatus((cur) => (cur === dict().exportDone(name) ? null : cur));
          }, 3000);
          clearDismissTimer();
          dismissTimer = window.setTimeout(() => {
            if (uploadExpanded()) return;
            setUploadProgress((prev) => (prev && prev.id === id ? null : prev));
            dismissTimer = undefined;
          }, 3500);
        } catch (err) {
          if (ac.signal.aborted || isSpaceKernelError(err, "Cancelled")) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled", currentName: "" } : cur,
            );
          } else {
            const message = localizeError(err, locale(), dict().opFailed);
            setUploadProgress((cur) =>
              cur && cur.id === id
                ? {
                    ...cur,
                    phase: "error",
                    failedFiles: 1,
                    currentName: "",
                    errors: [{ path: name, message }],
                  }
                : cur,
            );
          }
        } finally {
          if (activeUploadAbort === ac) {
            activeUploadAbort = null;
          }
          await revokePickedHandles([dst.handleId]);
        }
      });
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        await showError(err);
      }
    }
  }

  async function exportFolderToDevice(fullPath: string, folderName: string) {
    try {
      const picked = await spacekernel.portal.pick({
        intent: "save",
        kind: "directory",
        source: "device",
        suggestedName: folderName,
      });
      const dst = picked[0];
      if (!dst || !dst.path) return;
      const safePrefix = folderName && isValidFsSegment(folderName) ? folderName : "";

      enqueueUpload(async () => {
        clearDismissTimer();
        setUploadExpanded(false);
        const id = nextUploadId++;
        const ac = new AbortController();
        activeUploadAbort = ac;
        setUploadProgress({
          id,
          direction: "export",
          phase: "scanning",
          targetDir: dst.path,
          targetLabel: dst.displayName || folderName,
          totalFiles: 0,
          completedFiles: 0,
          skippedFiles: 0,
          failedFiles: 0,
          totalDirs: 0,
          createdDirs: 0,
          totalBytes: 0,
          uploadedBytes: 0,
          handledBytes: 0,
          currentName: folderName,
          errors: [],
          tasks: [],
        });
        try {
          const collected = await collectFsDirectoryEntries(
            spacekernel.fs,
            fullPath,
            safePrefix,
            ac.signal,
            (fileCount, dirCount) => {
              setUploadProgress((cur) =>
                cur && cur.id === id
                  ? { ...cur, totalFiles: fileCount, totalDirs: dirCount }
                  : cur,
              );
            },
          );
          if (ac.signal.aborted) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled" } : cur,
            );
            return;
          }
          await executeUploadBatch(
            id,
            ac,
            dst.path,
            dst.displayName || folderName,
            collected.directories,
            collected.files,
          );
        } catch (err) {
          if (ac.signal.aborted || isSpaceKernelError(err, "Cancelled")) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled" } : cur,
            );
          } else {
            setUploadProgress((cur) =>
              cur && cur.id === id
                ? {
                    ...cur,
                    phase: "error",
                    errors: [
                      { path: folderName, message: localizeError(err, locale(), dict().opFailed) },
                    ],
                  }
                : cur,
            );
          }
        } finally {
          if (activeUploadAbort === ac) {
            activeUploadAbort = null;
          }
          await revokePickedHandles([dst.handleId]);
        }
      });
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        await showError(err);
      }
    }
  }

  async function exportItemToDevice(item: FsDirEntry, fullPath: string) {
    if (item.kind === "Directory") {
      await exportFolderToDevice(fullPath, item.name);
      return;
    }
    await exportFileToDevice(fullPath, item.name, item.size ?? 0);
  }

  async function exportSelectionToDevice() {
    const eligible = transferableSelectedItems();
    if (eligible.length === 0) return;
    const prunedSet = new Set(pruneNestedPaths(eligible.map((it) => it.fullPath)));
    const items = eligible.filter((it) => prunedSet.has(it.fullPath));
    if (items.length === 0) return;

    if (items.length === 1) {
      await exportItemToDevice(items[0]!.entry, items[0]!.fullPath);
      return;
    }

    try {
      const picked = await spacekernel.portal.pick({
        intent: "open",
        kind: "directory",
        source: "device",
        writable: true,
      });
      const dst = picked[0];
      if (!dst || !dst.path) return;

      const nameCounts = new Map<string, number>();
      for (const it of items) {
        nameCounts.set(it.entry.name, (nameCounts.get(it.entry.name) ?? 0) + 1);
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
          targetDir: dst.path,
          targetLabel: dst.displayName || dict().exportToDevice,
          totalFiles: 0,
          completedFiles: 0,
          skippedFiles: 0,
          failedFiles: 0,
          totalDirs: 0,
          createdDirs: 0,
          totalBytes: 0,
          uploadedBytes: 0,
          handledBytes: 0,
          currentName: items[0]!.entry.name,
          errors: [],
          tasks: [],
        });

        try {
          const allDirs: string[] = [];
          const allFiles: UploadSource[] = [];

          for (const it of items) {
            if (ac.signal.aborted) break;
            if (!isValidFsSegment(it.entry.name)) continue;
            const hasCollision = (nameCounts.get(it.entry.name) ?? 0) > 1;
            const relBase =
              hasCollision && it.relativeDir
                ? `${it.relativeDir}/${it.entry.name}`
                : it.entry.name;

            if (it.entry.kind === "Directory") {
              const baseFiles = allFiles.length;
              const baseDirs = allDirs.length;
              const collected = await collectFsDirectoryEntries(
                spacekernel.fs,
                it.fullPath,
                relBase,
                ac.signal,
                (fCount, dCount) => {
                  setUploadProgress((cur) =>
                    cur && cur.id === id
                      ? {
                          ...cur,
                          totalFiles: baseFiles + fCount,
                          totalDirs: baseDirs + dCount,
                        }
                      : cur,
                  );
                },
              );
              allDirs.push(...collected.directories);
              allFiles.push(...collected.files);
            } else {
              const slashIdx = relBase.lastIndexOf("/");
              if (slashIdx > 0) {
                allDirs.push(relBase.slice(0, slashIdx));
              }
              allFiles.push({
                kind: "fs",
                relativePath: relBase,
                sourcePath: it.fullPath,
                size: Math.max(0, Number(it.entry.size ?? 0)),
              });
              setUploadProgress((cur) =>
                cur && cur.id === id
                  ? { ...cur, totalFiles: allFiles.length, totalDirs: allDirs.length }
                  : cur,
              );
            }
          }

          if (ac.signal.aborted) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled" } : cur,
            );
            return;
          }

          if (allFiles.length === 0 && allDirs.length === 0) {
            setUploadProgress((cur) =>
              cur && cur.id === id
                ? {
                    ...cur,
                    phase: "error",
                    errors: [{ path: "", message: dict().uploadNoReadableFiles }],
                  }
                : cur,
            );
            return;
          }

          const ok = await executeUploadBatch(
            id,
            ac,
            dst.path,
            dst.displayName || dict().exportToDevice,
            allDirs,
            allFiles,
          );
          if (ok) {
            const doneMsg = dict().exportBatchDone(items.length);
            setTransferStatus(doneMsg);
            window.setTimeout(() => {
              setTransferStatus((cur) => (cur === doneMsg ? null : cur));
            }, 3000);
          }
        } catch (err) {
          if (ac.signal.aborted || isSpaceKernelError(err, "Cancelled")) {
            setUploadProgress((cur) =>
              cur && cur.id === id ? { ...cur, phase: "cancelled" } : cur,
            );
          } else {
            setUploadProgress((cur) =>
              cur && cur.id === id
                ? {
                    ...cur,
                    phase: "error",
                    errors: [
                      {
                        path: "",
                        message: localizeError(err, locale(), dict().opFailed),
                      },
                    ],
                  }
                : cur,
            );
          }
        } finally {
          if (activeUploadAbort === ac) {
            activeUploadAbort = null;
          }
          await revokePickedHandles([dst.handleId]);
        }
      });
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        await showError(err);
      }
    }
  }

  async function exportCurrentFolderToDevice() {
    if (!isFilesPartitionPath(cwd())) return;
    await exportFolderToDevice(cwd(), cwdLabel());
  }

  function handleItemDragStart(e: DragEvent, fullPath: string) {
    if (!canWrite() || isProtectedRemovePath(fullPath) || !e.dataTransfer) {
      e.preventDefault();
      return;
    }
    const sel = selectedPaths();
    const rawPaths = sel.has(fullPath)
      ? Array.from(sel).filter((p) => !isProtectedRemovePath(p))
      : [fullPath];
    const dragPaths = pruneNestedPaths(rawPaths);
    if (dragPaths.length === 0) {
      e.preventDefault();
      return;
    }
    activeInternalDragPaths = dragPaths;
    setInternalDragActive(true);
    e.dataTransfer.setData(
      INTERNAL_DRAG_MIME,
      serializeInternalDragPaths(dragPaths),
    );
    e.dataTransfer.effectAllowed = "move";
  }

  function handleItemDragEnd() {
    resetDragState();
  }

  function handleDropOnTarget(
    e: DragEvent,
    targetDir: string,
    targetLabel: string,
  ) {
    const dt = e.dataTransfer;
    if (hasInternalFilesDrag(dt)) {
      const rawData = dt?.getData(INTERNAL_DRAG_MIME) ?? "";
      const parsed =
        rawData.length > 0
          ? parseInternalDragPaths(rawData)
          : activeInternalDragPaths ?? [];
      resetDragState();
      e.preventDefault();
      e.stopPropagation();
      if (parsed.length > 0) {
        void handleInternalMoveToDir(parsed, targetDir);
      }
      return;
    }

    resetDragState();
    if (!canDropToPath(targetDir) || !dt || !hasFileDrag(dt)) return;
    e.preventDefault();
    e.stopPropagation();
    const snapshot = snapshotDataTransfer(dt);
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
                        message: formatFilesError(err),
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
    if (hasInternalFilesDrag(e.dataTransfer)) {
      const canDrop =
        canDropToPath(targetDir) &&
        canDropInternalPathsOntoDir(activeInternalDragPaths ?? [], targetDir);
      if (!canDrop) {
        setDropTargetFolder((prev) =>
          prev && prev.path === targetDir ? null : prev,
        );
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      if (e.dataTransfer) {
        e.dataTransfer.dropEffect = "move";
      }
      setDropTargetFolder((prev) =>
        prev && prev.path === targetDir && prev.label === targetLabel
          ? prev
          : { path: targetDir, label: targetLabel },
      );
      return;
    }

    if (!canDropToPath(targetDir) || !hasFileDrag(e.dataTransfer)) return;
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
    if (!hasFileDrag(e.dataTransfer) && !hasInternalFilesDrag(e.dataTransfer)) return;
    setDropTargetFolder((prev) =>
      prev && prev.path === targetDir ? null : prev,
    );
  }

  function openItemContextMenu(
    e: MouseEvent,
    item: FsDirEntry,
    fullPath: string,
  ) {
    e.preventDefault();
    e.stopPropagation();
    if (!selectedPaths().has(fullPath)) {
      setSelection(selectSinglePath(fullPath));
    }
    setContextMenu({
      x: e.clientX,
      y: e.clientY,
      kind: "item",
      item,
      fullPath,
    });
  }

  function openBgContextMenu(e: MouseEvent) {
    setSelection(EMPTY_SELECTION);
    if (!canWrite() && !isFilesPartitionPath(cwd())) return;
    e.preventDefault();
    setContextMenu({
      x: e.clientX,
      y: e.clientY,
      kind: "background",
    });
  }

  function scrollSelectedIndexIntoView(nextSelection: SelectionState) {
    const focusPath = nextSelection.focused;
    if (!focusPath) return;
    const itemIdx = orderedDisplayPaths().indexOf(focusPath);
    if (itemIdx < 0) return;
    const virtualIdx =
      viewMode() === "grid"
        ? Math.floor(itemIdx / gridColumnCount())
        : itemIdx;
    entriesVirtualizer.scrollToIndex(virtualIdx, { align: "auto" });
  }

  onMount(() => {
    const mq = window.matchMedia("(max-width: 540px)");
    if (mq.matches) setViewMode("list");

    const mqPlaces = window.matchMedia("(max-width: 480px)");
    if (mqPlaces.matches) setPlacesOpen(false);
    const onPlacesMqChange = (ev: MediaQueryListEvent) => {
      setPlacesOpen(!ev.matches);
    };
    mqPlaces.addEventListener("change", onPlacesMqChange);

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

    const onWindowDragOver = (e: DragEvent) => {
      if (!hasFileDrag(e.dataTransfer) && !hasInternalFilesDrag(e.dataTransfer)) return;
      if (e.defaultPrevented) return;
      e.preventDefault();
      if (e.dataTransfer) {
        e.dataTransfer.dropEffect = "none";
      }
    };
    const onWindowDrop = (e: DragEvent) => {
      resetDragState();
      if (!hasFileDrag(e.dataTransfer) && !hasInternalFilesDrag(e.dataTransfer)) return;
      if (!e.defaultPrevented) {
        e.preventDefault();
      }
    };
    const onVisibilityChange = () => {
      if (document.hidden) resetDragState();
    };

    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (
        modal() !== null ||
        fileConflict() !== null ||
        inspectorTarget() !== null ||
        uploadConflict() !== null ||
        transferConflict() !== null
      ) {
        return;
      }

      if (e.key === "Escape" && contextMenu() !== null) {
        e.preventDefault();
        setContextMenu(null);
        return;
      }

      if (isInteractiveShortcutTarget(e.target)) return;

      const mod = e.metaKey || e.ctrlKey;
      const lower = e.key.toLowerCase();

      if (e.key === "Escape") {
        if (selectionCount() > 0) {
          e.preventDefault();
          setSelection(EMPTY_SELECTION);
        }
        return;
      }

      if (mod && !e.altKey) {
        if (lower === "a") {
          e.preventDefault();
          setSelection(selectAllPaths(orderedDisplayPaths()));
          return;
        }
        if (lower === "c" && selectionCount() > 0) {
          e.preventDefault();
          copySelectedItems();
          return;
        }
        if (lower === "x" && selectionCount() > 0 && canWrite()) {
          e.preventDefault();
          cutSelectedItems();
          return;
        }
        if (lower === "v" && clipboard() !== null && canWrite()) {
          e.preventDefault();
          void handlePasteClipboard();
          return;
        }
        return;
      }

      if (e.altKey) return;

      if (e.key === "F2" && selectionCount() === 1 && canWrite()) {
        const primary = primarySelectedPath(selection(), orderedDisplayPaths());
        const target = primary ? displayItemByPath().get(primary) : null;
        if (target && !isProtectedRemovePath(target.fullPath)) {
          e.preventDefault();
          void promptRename(target.fullPath, target.entry.name);
        }
        return;
      }

      if (
        isDeleteSelectionShortcut(e) &&
        selectionCount() > 0 &&
        canWrite()
      ) {
        if (deletableSelectedItems().length > 0) {
          e.preventDefault();
          void confirmDeleteSelection();
        }
        return;
      }

      if (e.key === "Enter" && selectionCount() > 0) {
        const activeEl =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const focusedButton = activeEl?.closest("button, a, [role='button']");
        if (focusedButton) {
          const insideEntries = Boolean(focusedButton.closest("#entries"));
          const isAuxEntryButton = Boolean(
            focusedButton.matches(
              '[data-testid^="select-checkbox-"], [data-open-with], [data-testid^="conflict-badge-"]',
            ) || !focusedButton.closest(".entry-row, .entry-tile"),
          );
          if (!insideEntries || isAuxEntryButton) {
            return;
          }
        }
        const primary = primarySelectedPath(selection(), orderedDisplayPaths());
        const target = primary ? displayItemByPath().get(primary) : null;
        if (target) {
          e.preventDefault();
          if (target.entry.kind === "Directory") {
            void navigateToDir(target.fullPath);
          } else {
            void openFileEntry(target.fullPath, false, target.entry);
          }
        }
        return;
      }

      if (
        e.key === "ArrowUp" ||
        e.key === "ArrowDown" ||
        e.key === "ArrowLeft" ||
        e.key === "ArrowRight"
      ) {
        let delta = 0;
        if (viewMode() === "grid") {
          const cols = gridColumnCount();
          if (e.key === "ArrowLeft") delta = -1;
          else if (e.key === "ArrowRight") delta = 1;
          else if (e.key === "ArrowUp") delta = -cols;
          else if (e.key === "ArrowDown") delta = cols;
        } else {
          if (e.key === "ArrowUp") delta = -1;
          else if (e.key === "ArrowDown") delta = 1;
          else return;
        }
        if (delta === 0 || orderedDisplayPaths().length === 0) return;
        e.preventDefault();
        const next = moveSelectionByArrow(
          selection(),
          orderedDisplayPaths(),
          delta,
          e.shiftKey,
        );
        setSelection(next);
        scrollSelectedIndexIntoView(next);
      }
    };

    window.addEventListener("dragover", onWindowDragOver);
    window.addEventListener("drop", onWindowDrop);
    window.addEventListener("dragend", resetDragState);
    window.addEventListener("blur", resetDragState);
    window.addEventListener("keydown", onWindowKeyDown);
    document.addEventListener("visibilitychange", onVisibilityChange);

    const offSpacesList = spacekernel.spaces.subscribe((nextSpaces) => {
      setSpaces(nextSpaces);
      void refreshVolumesAndPlaces().then(() => refreshDir());
    });
    const offHost = spacekernel.onHostUpdate((nextMeta) => {
      if (mounts().length === 0 && Array.isArray(nextMeta.mounts) && nextMeta.mounts.length > 0) {
        setMounts(nextMeta.mounts);
      }
    });

    onCleanup(() => {
      mqPlaces.removeEventListener("change", onPlacesMqChange);
      resizeObs?.disconnect();
      window.removeEventListener("dragover", onWindowDragOver);
      window.removeEventListener("drop", onWindowDrop);
      window.removeEventListener("dragend", resetDragState);
      window.removeEventListener("blur", resetDragState);
      window.removeEventListener("keydown", onWindowKeyDown);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      clearDismissTimer();
      cancelActiveUpload();
      activeTransferAbort?.abort();
      offSpacesList();
      offHost();
      prefsSaver.dispose();
    });

    spacekernel.ready().then(async (readyMeta) => {
      if (Array.isArray(readyMeta?.mounts)) {
        setMounts(readyMeta.mounts);
      }
      const prefs = await loadFilesPrefs();
      savedDesktopViewMode = prefs.desktopViewMode;
      setSortKey(prefs.sortKey);
      setSortDir(prefs.sortDir);
      if (!mq.matches) {
        setViewMode(prefs.desktopViewMode);
      }
      await refreshVolumesAndPlaces();
      await refreshDir();
    });
  });

  const activeHotSpaceHex = createMemo(() =>
    (activeVolume()?.spaceHex ?? parseSpacePath(cwd())?.spaceHex ?? "").trim().toLowerCase(),
  );
  let lastTouchedHotSpaceHex = "";
  createEffect(() => {
    const spHex = activeHotSpaceHex();
    if (!spHex) {
      lastTouchedHotSpaceHex = "";
      return;
    }
    if (spHex === lastTouchedHotSpaceHex) return;
    lastTouchedHotSpaceHex = spHex;
    const ac = new AbortController();
    onCleanup(() => ac.abort());
    void spacekernel
      .ready()
      .then(() => {
        if (ac.signal.aborted) return;
        return spacekernel.spaces.touchHot(spHex, { signal: ac.signal });
      })
      .catch(() => {});
  });

  createEffect(() => {
    const dir = cwd();
    if (!dir || (!dir.startsWith("/spaces/") && !dir.startsWith("/open/"))) return;
    const ac = new AbortController();
    void spacekernel.fs
      .watch(
        dir,
        () => {
          void refreshDir();
        },
        { recursive: false, signal: ac.signal },
      )
      .catch(() => {});
    onCleanup(() => ac.abort());
  });

  const hasRawEntries = () => entries().length > 0 || isRecursiveQueryActive();

  const sortOptions = createMemo(() => [
    { value: "name" as FilesSortKey, label: dict().sortName },
    { value: "size" as FilesSortKey, label: dict().sortSize },
    { value: "kind" as FilesSortKey, label: dict().sortKind },
  ]);

  const folderPolicyOptions = createMemo(() => {
    const opts: Array<{ value: FsWritePolicy; label: string }> = [
      { value: "domain_editors", label: dict().policyEditors },
      { value: "author_only", label: dict().policyAuthor },
    ];
    if (canChooseManagersOnly()) {
      opts.push({ value: "managers_only", label: dict().policyManagers });
    }
    return opts;
  });

  const footerStatusText = createMemo(() => {
    const t = transferStatus();
    if (t) return t;
    if (recursiveSearching()) {
      return dict().searchingSubfolders(recursiveScanned());
    }
    if (isRecursiveQueryActive() && recursiveTruncated()) {
      return dict().searchTruncatedHint(recursiveScanned());
    }
    return null;
  });

  return (
    <>
      <div class="relative flex min-h-0 flex-1 overflow-hidden bg-ui-surface">
        <PlacesSidebar
          volumes={volumes()}
          pinnedPlaces={pinnedPlaces()}
          activeSpaceHex={activeVolume()?.spaceHex ?? null}
          cwd={cwd()}
          open={placesOpen()}
          dict={dict()}
          hasLocalMount={hasLocalMount()}
          onSelectVolume={(vol) => {
            void selectVolume(vol);
          }}
          onSelectPinned={(pin) => {
            void selectPinnedPlace(pin);
          }}
          onSelectSystemPath={(p) => {
            void navigateToDir(p);
          }}
          onUnpinPlace={(pin) => {
            void unpinPlace(pin);
          }}
          onCreateSpace={() => {
            void spacekernel.host.openSecurityAction("create_space").catch(() => {});
          }}
          onJoinSpace={() => {
            void spacekernel.host.openSecurityAction("join_space").catch(() => {});
          }}
          onRemoveSpace={(vol) => {
            void spacekernel.host
              .openSecurityAction("remove_space", { spaceHex: vol.spaceHex })
              .catch(() => {});
          }}
          onCloseMobile={() => {
            if (window.matchMedia("(max-width: 480px)").matches) {
              setPlacesOpen(false);
            }
          }}
        />

        <section
          class="@container relative flex min-h-0 min-w-0 flex-1 flex-col bg-ui-surface"
          id="dirPane"
          onDragEnter={(e) => {
            if (hasInternalFilesDrag(e.dataTransfer)) return;
            if (!canWrite() || !hasFileDrag(e.dataTransfer)) return;
            dragDepth++;
            setDragOver(true);
          }}
          onDragOver={(e) => {
            if (hasInternalFilesDrag(e.dataTransfer)) return;
            if (!canWrite() || !hasFileDrag(e.dataTransfer)) return;
            e.preventDefault();
            if (e.dataTransfer) {
              e.dataTransfer.dropEffect = "copy";
            }
            if (!dragOver()) setDragOver(true);
          }}
          onDragLeave={(e) => {
            if (hasInternalFilesDrag(e.dataTransfer)) return;
            if (!hasFileDrag(e.dataTransfer)) return;
            dragDepth = Math.max(0, dragDepth - 1);
            if (dragDepth === 0) {
              setDragOver(false);
              setDropTargetFolder(null);
            }
          }}
          onDrop={(e) => {
            if (hasInternalFilesDrag(e.dataTransfer)) {
              resetDragState();
              return;
            }
            handleDropOnTarget(e, cwd(), cwdLabel());
          }}
        >
          <div class="ns-bar @max-[720px]:h-auto @max-[720px]:min-h-0 @max-[720px]:flex-wrap @max-[720px]:gap-x-2 @max-[720px]:gap-y-1.5 @max-[720px]:px-3 @max-[720px]:py-2">
            <div class="flex min-w-0 flex-1 items-center gap-1.5 @max-[720px]:basis-full">
              <NsIconButton
                size="sm"
                data-testid="toggle-places-btn"
                title={dict().togglePlaces}
                aria-label={dict().togglePlaces}
                onClick={() => setPlacesOpen((v) => !v)}
              >
                <Show when={placesOpen()} fallback={<PanelLeftOpenIcon size={16} />}>
                  <PanelLeftCloseIcon size={16} />
                </Show>
              </NsIconButton>
              <Breadcrumbs
                cwd={cwd()}
                spaces={spaces()}
                systemRootLabel={dict().systemRootLabel}
                ariaLabel={dict().breadcrumbLabel}
                canDropToPath={canDropToPath}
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
              <Show
                when={(() => {
                  const vol = activeVolume();
                  if (vol && vol.isPersonal) {
                    return { personal: true as const };
                  }
                  if (!canWrite() && cwd()) {
                    return { personal: false as const };
                  }
                  return null;
                })()}
              >
                {(badge) => (
                  <span
                    data-testid="active-volume-trust-pill"
                    class={cn(
                      "inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-[0.6563rem] font-medium whitespace-nowrap",
                      badge().personal
                        ? "bg-ui-primary-container/70 text-ui-on-primary-container"
                        : "bg-ui-warning-container text-ui-on-warning-container",
                    )}
                  >
                    <Show when={badge().personal} fallback={<LockIcon size={10} />}>
                      <UserIcon size={10} />
                    </Show>
                    <span>
                      {badge().personal
                        ? dict().personalBadge
                        : dict().readOnlyBadge}
                    </span>
                  </span>
                )}
              </Show>
            </div>

            <div class="flex shrink-0 flex-wrap items-center gap-1.5 @max-[720px]:w-full">
              <Show when={canWrite() ? clipboard() : null}>
                {(clip) => (
                  <div class="ns-anim-pop inline-flex shrink-0 items-center gap-1 rounded-[10px] border border-ui-primary/40 bg-ui-primary-container/50 px-2 py-1 text-[0.75rem] text-ui-on-primary-container">
                    <button
                      type="button"
                      data-testid="paste-clipboard-btn"
                      disabled={transferStatus() !== null}
                      class="inline-flex cursor-pointer items-center gap-1 font-medium disabled:opacity-50"
                      onClick={() => {
                        void handlePasteClipboard();
                      }}
                    >
                      <PasteIcon size={13} />
                      <span class="max-w-[140px] ns-truncate">
                        {dict().pasteShort}:{" "}
                        {clip().items.length === 1
                          ? clip().items[0]!.name
                          : dict().pasteCountShort(clip().items.length)}
                      </span>
                    </button>
                    <button
                      type="button"
                      class="ml-0.5 inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded hover:bg-ui-surface-high"
                      title={dict().clearClipboard}
                      aria-label={dict().clearClipboard}
                      onClick={() => setClipboard(null)}
                    >
                      <XIcon size={11} />
                    </button>
                  </div>
                )}
              </Show>

              <div class="relative flex min-w-0 items-center @max-[720px]:min-w-[140px] @max-[720px]:flex-1">
                <SearchIcon
                  size={14}
                  strokeWidth={2}
                  class="pointer-events-none absolute left-2.5 text-ui-muted opacity-75"
                />
                <input
                  type="text"
                  role="searchbox"
                  id="fileSearchInput"
                  class={cn(
                    "h-8 w-[174px] rounded-[10px] border border-ui-border bg-ui-surface-low pl-8 font-[inherit] text-[0.7813rem] text-ui-ink transition-[width,border-color] duration-140 outline-none placeholder:text-ui-muted focus:w-[216px] focus:border-ui-primary focus:bg-ui-surface @max-[720px]:w-full @max-[720px]:focus:w-full",
                    filterText().length > 0 ? "pr-[52px]" : "pr-8",
                  )}
                  value={filterText()}
                  placeholder={
                    recursiveSearch()
                      ? dict().searchRecursivePlaceholder
                      : dict().searchPlaceholder
                  }
                  onInput={(e) => setFilterText(e.currentTarget.value)}
                />
                <div class="absolute right-1 flex items-center gap-0.5">
                  <Show when={filterText().length > 0}>
                    <button
                      type="button"
                      data-testid="search-clear-btn"
                      title={dict().searchClear}
                      aria-label={dict().searchClear}
                      class="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-[7px] text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink"
                      onClick={() => setFilterText("")}
                    >
                      <XIcon size={12} strokeWidth={2.2} />
                    </button>
                  </Show>
                  <button
                    type="button"
                    data-testid="recursive-search-toggle"
                    aria-pressed={recursiveSearch()}
                    title={
                      recursiveSearch()
                        ? `${dict().searchRecursiveToggle} (${dict().searchScopeRecursive})`
                        : `${dict().searchRecursiveToggle} (${dict().searchScopeCurrent})`
                    }
                    aria-label={dict().searchRecursiveToggle}
                    class={cn(
                      "inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-[7px] border-0 transition",
                      recursiveSearch()
                        ? "bg-ui-primary-container text-ui-on-primary-container"
                        : "bg-transparent text-ui-muted hover:bg-ui-surface-high hover:text-ui-ink",
                    )}
                    onClick={() => setRecursiveSearch((v) => !v)}
                  >
                    <LayersIcon size={13} strokeWidth={2} />
                  </button>
                </div>
              </div>

              <div
                class="inline-flex h-8 shrink-0 items-center rounded-ui-control border border-ui-border bg-ui-surface-low p-0.5"
                role="group"
                aria-label={dict().sortByLabel}
              >
                <NsSelect<FilesSortKey>
                  data-testid="sort-key-select"
                  aria-label={dict().sortByLabel}
                  value={sortKey()}
                  onChange={selectSortKey}
                  options={sortOptions()}
                  class="min-w-[82px]"
                  triggerClass="h-7 min-h-0 gap-1 rounded-[calc(var(--ui-control-radius)-2px)] border-0 bg-transparent px-2 py-0 text-[0.75rem] font-medium whitespace-nowrap text-ui-ink hover:bg-ui-surface-high"
                />
                <span class="mx-0.5 h-4 w-px bg-ui-border/80" aria-hidden="true" />
                <button
                  type="button"
                  data-testid="sort-dir-btn"
                  title={sortDir() === "asc" ? dict().sortAsc : dict().sortDesc}
                  aria-label={sortDir() === "asc" ? dict().sortAsc : dict().sortDesc}
                  class="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[calc(var(--ui-control-radius)-2px)] border-0 bg-transparent p-0 text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink"
                  onClick={toggleSortDir}
                >
                  <Show
                    when={sortDir() === "asc"}
                    fallback={<ArrowDownIcon size={14} strokeWidth={2} />}
                  >
                    <ArrowUpIcon size={14} strokeWidth={2} />
                  </Show>
                </button>
              </div>

              <div
                class="inline-flex h-8 shrink-0 items-center gap-0.5 rounded-ui-control border border-ui-border bg-ui-surface-low p-0.5"
                role="group"
                aria-label={dict().viewGrid}
              >
                <button
                  type="button"
                  id="viewGridBtn"
                  class={cn(
                    "inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[calc(var(--ui-control-radius)-2px)] border-0 p-0 transition",
                    viewMode() === "grid"
                      ? "bg-ui-surface-elevated text-ui-ink shadow-[var(--ui-shadow-xs)]"
                      : "bg-transparent text-ui-muted hover:text-ui-ink",
                  )}
                  title={dict().viewGrid}
                  aria-label={dict().viewGrid}
                  aria-pressed={viewMode() === "grid"}
                  onClick={() => selectViewMode("grid")}
                >
                  <LayoutGridIcon size={15} strokeWidth={2} />
                </button>
                <button
                  type="button"
                  id="viewListBtn"
                  class={cn(
                    "inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[calc(var(--ui-control-radius)-2px)] border-0 p-0 transition",
                    viewMode() === "list"
                      ? "bg-ui-surface-elevated text-ui-ink shadow-[var(--ui-shadow-xs)]"
                      : "bg-transparent text-ui-muted hover:text-ui-ink",
                  )}
                  title={dict().viewList}
                  aria-label={dict().viewList}
                  aria-pressed={viewMode() === "list"}
                  onClick={() => selectViewMode("list")}
                >
                  <ListIcon size={15} strokeWidth={2} />
                </button>
              </div>

              <div
                class={
                  canWrite()
                    ? "flex shrink-0 items-center gap-1"
                    : "hidden"
                }
                id="dirActions"
              >
                <NsIconButton
                  size="sm"
                  variant="tonal"
                  id="newFileBtn"
                  title={dict().newFile}
                  aria-label={dict().newFile}
                  onClick={() => {
                    void promptNewFile();
                  }}
                >
                  <FilePlusIcon size={16} strokeWidth={2} />
                </NsIconButton>
                <NsIconButton
                  size="sm"
                  id="newFolderBtn"
                  title={dict().newFolder}
                  aria-label={dict().newFolder}
                  onClick={() => {
                    void promptNewFolder();
                  }}
                >
                  <FolderPlusIcon size={16} strokeWidth={2} />
                </NsIconButton>
                <NsIconButton
                  size="sm"
                  id="importBtn"
                  title={dict().importFile}
                  aria-label={dict().importFile}
                  onClick={() => {
                    void importViaHost();
                  }}
                >
                  <UploadIcon size={16} strokeWidth={2} />
                </NsIconButton>
                <NsIconButton
                  size="sm"
                  id="importFolderBtn"
                  title={dict().importFolder}
                  aria-label={dict().importFolder}
                  onClick={() => {
                    void importFolderViaHost();
                  }}
                >
                  <FolderInputIcon size={16} strokeWidth={2} />
                </NsIconButton>
              </div>
              <Show when={isFilesPartitionPath(cwd())}>
                <NsIconButton
                  size="sm"
                  id="exportFolderBtn"
                  title={dict().exportCurrentFolder}
                  aria-label={dict().exportCurrentFolder}
                  onClick={() => {
                    void exportCurrentFolderToDevice();
                  }}
                >
                  <DownloadIcon size={16} strokeWidth={2} />
                </NsIconButton>
              </Show>
            </div>
          </div>

          <div class="relative flex min-h-0 flex-1 flex-col">
            <div
              class="flex min-h-0 flex-1 flex-col overflow-y-auto px-3.5 py-3"
              id="entries"
              ref={entriesScrollEl}
              onClick={(e) => {
                if (
                  (e.target as HTMLElement | null)?.closest(
                    ".entry-tile, .entry-row, [data-testid='list-column-header']",
                  )
                ) {
                  return;
                }
                setSelection(EMPTY_SELECTION);
                setContextMenu(null);
              }}
              onContextMenu={(e) => {
                if (
                  (e.target as HTMLElement | null)?.closest(
                    ".entry-tile, .entry-row, [data-testid='list-column-header']",
                  )
                ) {
                  return;
                }
                openBgContextMenu(e);
              }}
            >
              <Show
                when={displayItems().length > 0}
                fallback={
                  <EmptyState
                    icon={<FolderIcon size={24} strokeWidth={1.8} />}
                    title={
                      recursiveSearching()
                        ? dict().searchingSubfolders(recursiveScanned())
                        : hasRawEntries()
                          ? dict().noMatches
                          : dict().emptyFolder
                    }
                    actions={
                      <Show when={canWrite() && !hasRawEntries() && !recursiveSearching()}>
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
                <Show when={viewMode() === "list"}>
                  <ListColumnHeader
                    sortSpec={sortSpec()}
                    allSelected={
                      displayItems().length > 0 &&
                      selectionCount() >= displayItems().length
                    }
                    someSelected={selectionCount() > 0}
                    dict={dict()}
                    onToggleSelectAll={handleToggleSelectAll}
                    onSortColumn={handleSortColumn}
                  />
                </Show>

                <div
                  class={cn(
                    "mx-auto w-full shrink-0",
                    viewMode() === "grid" ? "max-w-[90rem]" : "max-w-[80rem]",
                  )}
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
                          const displayItem = () => displayItems()[virtualRow.index];
                          return (
                            <Show when={displayItem()}>
                              {(dItem) => {
                                const entry = () => dItem().entry;
                                const fullPath = () => dItem().fullPath;
                                const itemParentDir = () => parentFsPath(fullPath());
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
                                      relativeDir={dItem().relativeDir}
                                      isAppPkg={false}
                                      canWrite={canWrite()}
                                      canDrag={
                                        canWrite() && !isProtectedRemovePath(fullPath())
                                      }
                                      canExternalOpen={isFilesPartitionPath(fullPath())}
                                      sublabelOverride={sublabelForEntry(
                                        entry(),
                                        itemParentDir(),
                                      )}
                                      selected={selectedPaths().has(fullPath())}
                                      selectionActive={selectionActive()}
                                      conflictCount={conflictCounts().get(fullPath())}
                                      isDropTarget={dropTargetFolder()?.path === fullPath()}
                                      dict={dict()}
                                      onSelectClick={handleSelectClick}
                                      onToggleSelect={handleToggleSelect}
                                      onOpenDir={(p) => {
                                        navigateToDir(p).catch((err) => {
                                          void showError(err);
                                        });
                                      }}
                                      onOpenFile={(p, force, it) => {
                                        void openFileEntry(p, force, it);
                                      }}
                                      onResolveConflict={(it, p) => {
                                        setFileConflict({ fullPath: p, name: it.name });
                                      }}
                                      onRename={(p, name) => {
                                        void promptRename(p, name);
                                      }}
                                      onDelete={(p, name, isDir) => {
                                        void confirmDelete(p, name, isDir);
                                      }}
                                      onContextMenu={openItemContextMenu}
                                      onItemDragStart={handleItemDragStart}
                                      onItemDragEnd={handleItemDragEnd}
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
                            return displayItems().slice(start, start + cols);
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
                                {(dItem) => {
                                  const fullPath = () => dItem.fullPath;
                                  const itemParentDir = () => parentFsPath(fullPath());
                                  return (
                                    <FileTile
                                      item={dItem.entry}
                                      fullPath={fullPath()}
                                      relativeDir={dItem.relativeDir}
                                      isAppPkg={false}
                                      canWrite={canWrite()}
                                      canDrag={
                                        canWrite() && !isProtectedRemovePath(fullPath())
                                      }
                                      canExternalOpen={isFilesPartitionPath(fullPath())}
                                      sublabelOverride={sublabelForEntry(
                                        dItem.entry,
                                        itemParentDir(),
                                      )}
                                      selected={selectedPaths().has(fullPath())}
                                      selectionActive={selectionActive()}
                                      conflictCount={conflictCounts().get(fullPath())}
                                      isDropTarget={dropTargetFolder()?.path === fullPath()}
                                      dict={dict()}
                                      onSelectClick={handleSelectClick}
                                      onToggleSelect={handleToggleSelect}
                                      onOpenDir={(p) => {
                                        navigateToDir(p).catch((err) => {
                                          void showError(err);
                                        });
                                      }}
                                      onOpenFile={(p, force, it) => {
                                        void openFileEntry(p, force, it);
                                      }}
                                      onResolveConflict={(it, p) => {
                                        setFileConflict({ fullPath: p, name: it.name });
                                      }}
                                      onContextMenu={openItemContextMenu}
                                      onItemDragStart={handleItemDragStart}
                                      onItemDragEnd={handleItemDragEnd}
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
              visible={
                dragOver() && !internalDragActive() && dropTargetFolder() === null
              }
              targetLabel={cwdLabel()}
              dict={dict()}
            />
          </div>

          <SelectionActionBar
            selectedCount={selectionCount()}
            totalCount={displayItems().length}
            canWrite={canWrite()}
            canTransfer={transferableSelectedItems().length > 0}
            canExport={
              isFilesPartitionPath(cwd()) && transferableSelectedItems().length > 0
            }
            canDelete={deletableSelectedItems().length > 0}
            busy={transferStatus() !== null}
            dict={dict()}
            onSelectAll={() => setSelection(selectAllPaths(orderedDisplayPaths()))}
            onCopy={copySelectedItems}
            onCut={cutSelectedItems}
            onExport={() => {
              void exportSelectionToDevice();
            }}
            onDelete={() => {
              void confirmDeleteSelection();
            }}
            onClear={() => setSelection(EMPTY_SELECTION)}
          />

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

          <footer
            class={cn(
              "flex h-7 shrink-0 items-center justify-between gap-2 border-t border-ui-border/60 bg-transparent px-3.5 text-[0.7188rem] text-ui-muted",
              !footerStatusText() && "max-[540px]:hidden",
            )}
          >
            <span class="max-[540px]:hidden">
              {dict().itemsCount(displayItems().length)}
            </span>
            <Show when={footerStatusText()}>
              {(msg) => (
                <span class="ns-truncate font-medium text-ui-primary">{msg()}</span>
              )}
            </Show>
          </footer>
        </section>
      </div>

      <ContextMenu
        target={contextMenu()}
        canWrite={canWrite()}
        canExportCurrentFolder={isFilesPartitionPath(cwd())}
        selectedCount={selectionCount()}
        canExportSelected={
          isFilesPartitionPath(cwd()) && transferableSelectedItems().length > 0
        }
        canTransferSelected={transferableSelectedItems().length > 0}
        clipboard={clipboard()}
        isPinnedFolder={isPinnedFolder}
        conflictCountFor={(p) => conflictCounts().get(p) ?? 0}
        dict={dict()}
        onDismiss={() => setContextMenu(null)}
        onOpenDir={(p) => {
          navigateToDir(p).catch((err) => {
            void showError(err);
          });
        }}
        onOpenFile={(p, force, it) => {
          void openFileEntry(p, force, it);
        }}
        onExportItem={(item, fullPath) => {
          void exportItemToDevice(item, fullPath);
        }}
        onExportSelection={() => {
          void exportSelectionToDevice();
        }}
        onExportCurrentFolder={() => {
          void exportCurrentFolderToDevice();
        }}
        onSetWallpaper={(p) => {
          void setFileAsWallpaper(p);
        }}
        onResolveConflict={(it, p) => {
          setFileConflict({ fullPath: p, name: it.name });
        }}
        onTogglePinFolder={(p, name) => {
          void togglePinFolder(p, name);
        }}
        onCopy={(item, fullPath) => {
          setClipboard({
            mode: "copy",
            items: [{ sourcePath: fullPath, name: item.name, kind: item.kind }],
          });
        }}
        onCut={(item, fullPath) => {
          setClipboard({
            mode: "move",
            items: [{ sourcePath: fullPath, name: item.name, kind: item.kind }],
          });
        }}
        onCopySelection={copySelectedItems}
        onCutSelection={cutSelectedItems}
        onPaste={() => {
          void handlePasteClipboard();
        }}
        onRename={(p, name) => {
          void promptRename(p, name);
        }}
        onDelete={(p, name, isDir) => {
          void confirmDelete(p, name, isDir);
        }}
        onDeleteSelection={() => {
          void confirmDeleteSelection();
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
        onImportFolder={() => {
          void importFolderViaHost();
        }}
      />

      <FileConflictModal
        target={fileConflict()}
        canWrite={canWrite()}
        dict={dict()}
        onClose={() => setFileConflict(null)}
        onResolved={() => {
          void refreshDir();
        }}
      />

      <FileInspectorModal
        target={inspectorTarget()}
        dict={dict()}
        onClose={() => setInspectorTarget(null)}
      />

      <ConflictModal
        conflict={uploadConflict()?.info ?? transferConflict()?.info ?? null}
        dict={dict()}
        onResolve={(choice) => {
          if (uploadConflict()) {
            resolveActiveConflict(choice);
          } else {
            resolveTransferConflict(choice);
          }
        }}
      />

      <div id="modalRoot">
        <Show when={modal()} keyed>
          {(m) => {
            const extra = (
              <Show when={showFolderPolicy()}>
                <div class="mt-2.5 flex flex-col gap-1.5">
                  <label
                    class="text-[0.75rem] font-medium text-ui-muted"
                    for="folderWritePolicySelect"
                  >
                    {dict().folderAccessLabel}
                  </label>
                  <NsSelect<FsWritePolicy>
                    id="folderWritePolicySelect"
                    value={newFolderPolicy()}
                    onChange={setNewFolderPolicy}
                    options={folderPolicyOptions()}
                    class="w-full"
                    triggerClass="bg-ui-surface-low px-3.5 py-2 text-[0.8438rem]"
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
