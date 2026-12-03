import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import {
  SLOT_WORKBENCH_BACKDROP,
  isSpaceKernelError,
  localizeError,
  setHostBackdropViaService,
  spacekernel,
  type SpaceStatusSummary,
  type VfsDirEntry,
  type VfsMountInfo,
  type VfsWritePolicy,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelMeta } from "@spacekernel/sdk-solid";
import {
  DownloadIcon,
  EmptyState,
  FilePlusIcon,
  FolderIcon,
  FolderInputIcon,
  FolderPlusIcon,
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
  type ClipboardItem,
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
import {
  PlacesSidebar,
  type SpaceVolumeEntry,
} from "./components/PlacesSidebar";
import { UploadProgressCard } from "./components/UploadProgressCard";
import { getFilesDict } from "./locales";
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
  isWritableVfsPath,
  parseSpaceHexFromMount,
  parseSpacePath,
  parseVolumePath,
  shouldWarnTrustBoundary,
  transferCrossSpaceEntry,
} from "./transfer/crossSpaceTransfer";
import {
  extractDroppedEntries,
  hasFileDrag,
  isValidVfsSegment,
  snapshotDataTransfer,
} from "./upload/dropExtract";
import {
  collectVfsDirectoryEntries,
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

function parentPath(p: string): string {
  if (!p || p === "/") return "/";
  const idx = p.lastIndexOf("/");
  return idx <= 0 ? "/" : p.slice(0, idx);
}

export function App() {
  const locale = useLocale();
  const meta = useSpaceKernelMeta();
  const dict = createMemo(() => getFilesDict(locale()));

  const [mounts, setMounts] = createSignal<VfsMountInfo[]>([]);
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [placesDoc, setPlacesDoc] = createSignal<PlacesDocument>(emptyPlacesDocument());
  const [placesOpen, setPlacesOpen] = createSignal(
    typeof window !== "undefined" ? window.innerWidth > 480 : true,
  );
  const [cwd, setCwd] = createSignal("");
  const [cwdReadonly, setCwdReadonly] = createSignal(false);
  const [entries, setEntries] = createSignal<VfsDirEntry[]>([]);
  const [conflictCounts, setConflictCounts] = createSignal<Map<string, number>>(new Map());
  const [fileConflict, setFileConflict] = createSignal<FileConflictTarget | null>(null);
  const [inspectorTarget, setInspectorTarget] = createSignal<FileInspectorTarget | null>(null);
  const [clipboard, setClipboard] = createSignal<ClipboardItem | null>(null);
  const [transferStatus, setTransferStatus] = createSignal<string | null>(null);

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
  let activeTransferAbort: AbortController | null = null;
  let uploadQueue: Promise<void> = Promise.resolve();
  let nextUploadId = 1;
  let dismissTimer: number | undefined;
  let conflictScanGen = 0;
  let refreshDirGen = 0;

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

  function sublabelForEntry(item: VfsDirEntry): string | null {
    if (item.kind !== "Directory") return null;
    const cur = cwd();
    if (cur === "/spaces" && /^[0-9a-fA-F]{64}$/.test(item.name)) {
      const s = spaces().find((x) => x.spaceHex.toLowerCase() === item.name.toLowerCase());
      if (s) {
        return s.isPersonal ? `${s.name} · ${dict().personalBadge}` : s.name;
      }
      return null;
    }
    const sp = parseSpacePath(cur);
    if (sp && sp.partition === null) {
      return dict().partitionHint(item.name);
    }
    if (cur === "/") {
      if (item.name === "local") return dict().localDeviceLabel;
      if (item.name === "spaces") return dict().allSpacesLabel;
    }
    return null;
  }

  const cwdLabel = createMemo(() => labelForDir(cwd()));

  function selectViewMode(mode: FilesViewMode) {
    setViewMode(mode);
    if (!window.matchMedia("(max-width: 540px)").matches) {
      prefsSaver.schedule({ schema_version: 1, desktopViewMode: mode });
    }
  }

  const [filterText, setFilterText] = createSignal("");
  const [selectedPath, setSelectedPath] = createSignal<string | null>(null);
  const [contextMenu, setContextMenu] = createSignal<ContextMenuTarget | null>(null);
  const [cwdPolicy, setCwdPolicy] = createSignal<VfsWritePolicy>("domain_editors");
  const [newFolderPolicy, setNewFolderPolicy] =
    createSignal<VfsWritePolicy>("domain_editors");
  const [showFolderPolicy, setShowFolderPolicy] = createSignal(false);
  const [gridContainerWidth, setGridContainerWidth] = createSignal(640);

  let entriesScrollEl: HTMLDivElement | undefined;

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
    return isWritableVfsPath(path, liveMountsList(), spaces());
  }

  const canWrite = createMemo(() =>
    isWritableVfsPath(cwd(), liveMountsList(), spaces(), cwdReadonly()),
  );

  const sortedEntries = createMemo(() => {
    const q = filterText().trim();
    if (!q) {
      return entries()
        .slice()
        .sort((a, b) => {
          const ad = a.kind === "Directory" ? 0 : 1;
          const bd = b.kind === "Directory" ? 0 : 1;
          if (ad !== bd) return ad - bd;
          return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
        });
    }
    const scored: Array<{ entry: VfsDirEntry; score: number }> = [];
    for (const entry of entries()) {
      const m = matchFuzzyFields(q, [{ text: entry.name, weight: 20 }]);
      if (m) scored.push({ entry, score: m.score });
    }
    scored.sort((a, b) => {
      const ad = a.entry.kind === "Directory" ? 0 : 1;
      const bd = b.entry.kind === "Directory" ? 0 : 1;
      if (ad !== bd) return ad - bd;
      if (b.score !== a.score) return b.score - a.score;
      return a.entry.name.toLowerCase().localeCompare(b.entry.name.toLowerCase());
    });
    return scored.map((s) => s.entry);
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

  function formatFilesError(err: unknown, fallback?: string): string {
    const d = dict();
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

  function scanDirConflicts(dirPath: string, list: VfsDirEntry[]) {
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
            const full = joinPath(dirPath, item.name);
            try {
              const tips = await spacekernel.vfs.readTips(full);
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
        spacekernel.vfs.readdir(target),
        spacekernel.vfs.stat(target).catch(() => null),
      ]);
      if (gen !== refreshDirGen) return;
      setEntries(list);
      setCwdReadonly(Boolean(st?.readonly));
      setCwdPolicy(
        st?.kind === "Directory" ? (st.writePolicy || "domain_editors") : "domain_editors",
      );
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
          spacekernel.vfs.readdir(fallback),
          spacekernel.vfs.stat(fallback).catch(() => null),
        ]);
        if (gen !== refreshDirGen) return;
        setEntries(list);
        setCwdReadonly(Boolean(st?.readonly));
        setCwdPolicy(
          st?.kind === "Directory" ? (st.writePolicy || "domain_editors") : "domain_editors",
        );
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
      spacekernel.vfs.mounts().catch(() => (mounts().length > 0 ? mounts() : meta().mounts || [])),
      spacekernel.spaces.list().catch(() => spaces()),
    ]);
    const pHex =
      String(meta().env?.personalSpaceHex || "").trim().toLowerCase() ||
      liveSpaces.find((s) => s.isPersonal)?.spaceHex.trim().toLowerCase() ||
      "";
    const reconciledPlaces = pHex
      ? await loadAndReconcilePlaces(spacekernel.vfs, placesStorePath(pHex)).catch(() =>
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
    setSelectedPath(null);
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
        spacekernel.vfs,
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
        spacekernel.vfs,
        (cur) => removePinnedPlace(cur, pin.spaceHex, pin.relativePath),
        placesStorePath(pHex),
      );
      setPlacesDoc(updated);
    } catch (err) {
      await showError(err);
    }
  }

  async function handlePasteClipboard() {
    const clip = clipboard();
    const targetDir = cwd();
    if (!clip || !targetDir || !canWrite() || transferStatus() !== null) return;

    const srcVol = parseVolumePath(clip.sourcePath);
    const dstVol = parseVolumePath(targetDir);
    const sameVolume = Boolean(srcVol && dstVol && srcVol.spaceHex === dstVol.spaceHex);

    let liveSpaces = spaces();
    let srcSummary = srcVol
      ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === srcVol.spaceHex) ?? null
      : null;
    let dstSummary = dstVol
      ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === dstVol.spaceHex) ?? null
      : null;
    if (!sameVolume && (!srcSummary || !dstSummary)) {
      liveSpaces = await spacekernel.spaces.list().catch(() => liveSpaces);
      setSpaces(liveSpaces);
      srcSummary = srcVol
        ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === srcVol.spaceHex) ?? null
        : null;
      dstSummary = dstVol
        ? liveSpaces.find((s) => s.spaceHex.toLowerCase() === dstVol.spaceHex) ?? null
        : null;
    }

    if (shouldWarnTrustBoundary(srcSummary, dstSummary, sameVolume)) {
      const ok = await showConfirm({
        title: dict().trustBoundaryTitle,
        body: dict().trustBoundaryBody(
          clip.name,
          srcSummary?.name ?? srcVol?.spaceHex.slice(0, 8) ?? dict().personalBadge,
          dstSummary?.name ?? dstVol?.spaceHex.slice(0, 8) ?? dict().root,
          dstSummary?.memberCount ?? 1,
          clip.mode,
        ),
        confirmLabel: dict().trustBoundaryConfirm(clip.mode),
        destructive: true,
      });
      if (!ok) return;
    }

    const destPath = joinPath(targetDir, clip.name);
    let overwrite = false;
    try {
      await spacekernel.vfs.stat(destPath);
      const ok = await showConfirm({
        title: dict().overwriteTitle(clip.name),
        body: dict().overwriteBody,
        confirmLabel: dict().replace,
        destructive: true,
      });
      if (!ok) return;
      overwrite = true;
    } catch {
      overwrite = false;
    }

    const ac = new AbortController();
    activeTransferAbort = ac;
    setTransferStatus(dict().transferringTitle(clip.name));
    try {
      await transferCrossSpaceEntry({
        vfs: spacekernel.vfs,
        mode: clip.mode,
        sourcePath: clip.sourcePath,
        targetDir,
        overwrite,
        signal: ac.signal,
      });
      if (clip.mode === "move") {
        setClipboard(null);
      }
      await refreshDir();
    } catch (err) {
      if (clip.mode === "move") {
        setClipboard(null);
      }
      await refreshDir().catch(() => {});
      if (!ac.signal.aborted) {
        await showError(err);
      }
    } finally {
      if (activeTransferAbort === ac) {
        activeTransferAbort = null;
      }
      setTransferStatus(null);
    }
  }

  async function openFileEntry(
    fullPath: string,
    forceChooser: boolean,
    item?: Pick<VfsDirEntry, "name" | "kind" | "size">,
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
    const fullPath = joinPath(cwd(), name);
    try {
      await spacekernel.vfs.writeText(fullPath, "");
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
      await spacekernel.vfs.mkdir(joinPath(cwd(), name), {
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
      await spacekernel.vfs.rename(
        fullPath,
        joinPath(parentPath(fullPath), newName),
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
      await spacekernel.vfs.remove(fullPath);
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
        formatError: (err) => formatFilesError(err),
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
        if (!item || !item.displayName || !isValidVfsSegment(item.displayName)) continue;
        let size = typeof item.size === "number" && item.size >= 0 ? item.size : 0;
        if (size === 0) {
          const st = await spacekernel.vfs.stat(item.path).catch(() => null);
          if (st?.kind === "File" && typeof st.size === "number" && st.size >= 0) {
            size = st.size;
          }
        }
        sources.push({
          kind: "vfs",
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
              (sum, s) => sum + (s.kind === "vfs" ? s.size : 0),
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
        rootHandle.displayName && isValidVfsSegment(rootHandle.displayName)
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
          const collected = await collectVfsDirectoryEntries(
            spacekernel.vfs,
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
          const res = await spacekernel.vfs.copyStream(fullPath, dst.path, {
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
      const safePrefix = folderName && isValidVfsSegment(folderName) ? folderName : "";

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
          const collected = await collectVfsDirectoryEntries(
            spacekernel.vfs,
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

  async function exportItemToDevice(item: VfsDirEntry, fullPath: string) {
    if (item.kind === "Directory") {
      await exportFolderToDevice(fullPath, item.name);
      return;
    }
    await exportFileToDevice(fullPath, item.name, item.size ?? 0);
  }

  async function exportCurrentFolderToDevice() {
    if (!isFilesPartitionPath(cwd())) return;
    await exportFolderToDevice(cwd(), cwdLabel());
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
      if (!mq.matches) {
        const prefs = await loadFilesPrefs();
        if (!mq.matches) setViewMode(prefs.desktopViewMode);
      }
      await refreshVolumesAndPlaces();
      await refreshDir();
    });
  });

  createEffect(() => {
    const dir = cwd();
    if (!dir || (!dir.startsWith("/spaces/") && !dir.startsWith("/open/"))) return;
    const ac = new AbortController();
    void spacekernel.vfs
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
          <div class="ns-bar @max-[600px]:h-auto @max-[600px]:min-h-0 @max-[600px]:flex-wrap @max-[600px]:gap-x-2 @max-[600px]:gap-y-1.5 @max-[600px]:px-3 @max-[600px]:py-2">
            <div class="flex min-w-0 flex-1 items-center gap-1.5 @max-[600px]:basis-full">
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
                        : "bg-amber-500/15 text-amber-700 dark:text-amber-300",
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

            <div class="flex shrink-0 items-center gap-2 @max-[600px]:w-full @max-[600px]:gap-1.5">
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
                      <span>
                        {dict().pasteShort}: {clip().name}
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

              <div class="relative flex items-center @max-[600px]:min-w-0 @max-[600px]:flex-1">
                <SearchIcon
                  size={14}
                  strokeWidth={2}
                  class="pointer-events-none absolute left-2.5 text-ui-muted opacity-75"
                />
                <input
                  type="search"
                  id="fileSearchInput"
                  class="h-8 w-[156px] rounded-[10px] border border-ui-border bg-ui-surface-low pr-3 pl-8 font-[inherit] text-[0.7813rem] text-ui-ink transition-[width,border-color] duration-140 outline-none placeholder:text-ui-muted focus:w-[200px] focus:border-ui-primary focus:bg-ui-surface @max-[600px]:w-full @max-[600px]:focus:w-full"
                  value={filterText()}
                  placeholder={dict().searchPlaceholder}
                  onInput={(e) => setFilterText(e.currentTarget.value)}
                />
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
                          const item = () => sortedEntries()[virtualRow.index];
                          return (
                            <Show when={item()}>
                              {(entry) => {
                                const fullPath = () => joinPath(cwd(), entry().name);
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
                                      isAppPkg={false}
                                      canWrite={canWrite()}
                                      canExternalOpen={isFilesPartitionPath(fullPath())}
                                      sublabelOverride={sublabelForEntry(entry())}
                                      selected={selectedPath() === fullPath()}
                                      conflictCount={conflictCounts().get(fullPath())}
                                      isDropTarget={dropTargetFolder()?.path === fullPath()}
                                      dict={dict()}
                                      onSelect={setSelectedPath}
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
                                  return (
                                    <FileTile
                                      item={item}
                                      fullPath={fullPath()}
                                      isAppPkg={false}
                                      canWrite={canWrite()}
                                      canExternalOpen={isFilesPartitionPath(fullPath())}
                                      sublabelOverride={sublabelForEntry(item)}
                                      selected={selectedPath() === fullPath()}
                                      conflictCount={conflictCounts().get(fullPath())}
                                      isDropTarget={dropTargetFolder()?.path === fullPath()}
                                      dict={dict()}
                                      onSelect={setSelectedPath}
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

          <footer
            class={cn(
              "flex h-7 shrink-0 items-center justify-between border-t border-ui-border/60 bg-transparent px-3.5 text-[0.7188rem] text-ui-muted",
              !transferStatus() && "max-[540px]:hidden",
            )}
          >
            <span class="max-[540px]:hidden">{dict().itemsCount(sortedEntries().length)}</span>
            <Show when={transferStatus()}>
              {(msg) => <span class="ns-truncate font-medium text-ui-primary">{msg()}</span>}
            </Show>
          </footer>
        </section>
      </div>

      <ContextMenu
        target={contextMenu()}
        canWrite={canWrite()}
        canExportCurrentFolder={isFilesPartitionPath(cwd())}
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
          setClipboard({ mode: "copy", sourcePath: fullPath, name: item.name });
        }}
        onCut={(item, fullPath) => {
          setClipboard({ mode: "move", sourcePath: fullPath, name: item.name });
        }}
        onPaste={() => {
          void handlePasteClipboard();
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
                    class="text-[0.75rem] font-medium text-ui-muted"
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
