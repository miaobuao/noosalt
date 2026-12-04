import {
  isSpaceKernelError,
  spacekernel,
  type CallOptions,
  type FsBeginWriteOptions,
  type FsDirEntry,
  type FsReadChunk,
  type FsStat,
  type FsWriteChunkAck,
  type FsWriteSession,
} from "@spacekernel/sdk";

export type UploadPhase =
  | "scanning"
  | "uploading"
  | "done"
  | "cancelled"
  | "error";

export type ConflictResolution =
  | "replace"
  | "replace_all"
  | "skip"
  | "skip_all"
  | "cancel";

export type UploadTaskStatus =
  | "queued"
  | "uploading"
  | "done"
  | "skipped"
  | "failed"
  | "cancelled";

type UploadTaskIdentity =
  | {
      id: string;
      kind: "file";
      relativePath: string;
      name: string;
      totalBytes: number;
      uploadedBytes: number;
    }
  | {
      id: string;
      kind: "dir";
      relativePath: string;
      name: string;
      totalBytes: 0;
      uploadedBytes: 0;
    };

type UploadTaskState =
  | { status: "queued"; percent: 0 }
  | { status: "uploading"; percent: number }
  | { status: "done"; percent: 100 }
  | { status: "skipped"; percent: 0 }
  | { status: "cancelled"; percent: number }
  | { status: "failed"; percent: 100; error: string };

export type UploadTaskItem = UploadTaskIdentity & UploadTaskState;

export type FailedUploadTaskItem = Extract<UploadTaskItem, { status: "failed" }>;

export interface UploadErrorItem {
  path: string;
  message: string;
}

export type TransferDirection = "upload" | "export";

export interface UploadProgress {
  id: number;
  direction?: TransferDirection;
  phase: UploadPhase;
  targetDir: string;
  targetLabel: string;
  totalFiles: number;
  completedFiles: number;
  skippedFiles: number;
  failedFiles: number;
  totalDirs: number;
  createdDirs: number;
  totalBytes: number;
  uploadedBytes: number;
  handledBytes: number;
  currentName: string;
  errors: UploadErrorItem[];
  tasks: UploadTaskItem[];
}

export type UploadBatchPatch = Omit<UploadProgress, "id" | "targetDir" | "targetLabel">;

export interface UploadConflictInfo {
  fileName: string;
  relativePath: string;
  remainingCount: number;
}

export type UploadSource =
  | { kind: "file"; relativePath: string; file: File }
  | { kind: "bytes"; relativePath: string; bytes: Uint8Array }
  | { kind: "fs"; relativePath: string; sourcePath: string; size: number };

export interface UploadRunnerMessages {
  dirConflictWithFile: string;
  fileConflictWithDir: string;
}

export interface UploadFsAdapter {
  mkdir(path: string, opts?: CallOptions): Promise<void>;
  stat(path: string, opts?: CallOptions): Promise<Pick<FsStat, "kind"> & { size?: number }>;
  readdir(path: string, opts?: CallOptions): Promise<FsDirEntry[]>;
  open?(path: string, opts?: { writable?: boolean; signal?: AbortSignal }): Promise<number>;
  readRange?(
    handleId: number,
    offset: number,
    len: number,
    opts?: CallOptions,
  ): Promise<FsReadChunk>;
  close?(handleId: number, opts?: CallOptions): Promise<void>;
  beginWrite(path: string, opts?: FsBeginWriteOptions): Promise<FsWriteSession>;
  writeChunk(
    sessionId: string,
    offset: number,
    data: Uint8Array,
    opts?: CallOptions,
  ): Promise<FsWriteChunkAck>;
  commitWrite(sessionId: string, opts?: CallOptions): Promise<string | null>;
  abortWrite(sessionId: string, opts?: CallOptions): Promise<void>;
}

const MAX_WALK_DEPTH = 32;
const MAX_WALK_ENTRIES = 20_000;

export async function collectFsDirectoryEntries(
  fs: Pick<UploadFsAdapter, "readdir">,
  sourceRootPath: string,
  rootPrefix: string,
  signal: AbortSignal,
  onScanProgress?: (files: number, dirs: number) => void,
): Promise<{
  directories: string[];
  files: Array<{ kind: "fs"; relativePath: string; sourcePath: string; size: number }>;
}> {
  const directories: string[] = [];
  const files: Array<{ kind: "fs"; relativePath: string; sourcePath: string; size: number }> = [];
  const cleanPrefix = rootPrefix.replace(/^\/+|\/+$/g, "");
  if (cleanPrefix) {
    directories.push(cleanPrefix);
  }
  const queue: Array<{ fsPath: string; relDir: string; depth: number }> = [
    { fsPath: sourceRootPath, relDir: cleanPrefix, depth: 0 },
  ];

  while (queue.length > 0) {
    if (signal.aborted) {
      throw createAbortError();
    }
    const cur = queue.shift()!;
    if (cur.depth > MAX_WALK_DEPTH) continue;
    const entries = await fs.readdir(cur.fsPath, { signal });
    for (const entry of entries) {
      if (signal.aborted) {
        throw createAbortError();
      }
      if (!entry.name || entry.name === "." || entry.name === ".." || entry.name.includes("/")) {
        continue;
      }
      if (entry.kind === "AppendLog") continue;
      if (files.length + directories.length >= MAX_WALK_ENTRIES) {
        break;
      }
      const nextFsPath = joinFsPath(cur.fsPath, entry.name);
      const nextRel = cur.relDir ? `${cur.relDir}/${entry.name}` : entry.name;
      if (entry.kind === "Directory") {
        directories.push(nextRel);
        queue.push({ fsPath: nextFsPath, relDir: nextRel, depth: cur.depth + 1 });
      } else {
        files.push({
          kind: "fs",
          relativePath: nextRel,
          sourcePath: nextFsPath,
          size: Math.max(0, Number(entry.size ?? 0)),
        });
      }
    }
    onScanProgress?.(files.length, directories.length);
  }

  return { directories, files };
}

export interface RunUploadBatchParams {
  targetDir: string;
  directories: string[];
  files: UploadSource[];
  initialTargetEntries?: FsDirEntry[];
  signal: AbortSignal;
  messages: UploadRunnerMessages;
  resolveConflict: (info: UploadConflictInfo) => Promise<ConflictResolution>;
  onProgress: (patch: UploadBatchPatch) => void;
  onShouldRefresh?: () => void;
  formatError?: (err: unknown) => string;
  fs?: UploadFsAdapter;
}

export function joinFsPath(base: string, rel: string): string {
  const cleanBase = base === "/" ? "" : base.replace(/\/+$/, "");
  const cleanRel = rel.replace(/^\/+/, "");
  if (!cleanRel) return cleanBase || "/";
  return `${cleanBase}/${cleanRel}`;
}

function baseName(relOrPath: string): string {
  const idx = relOrPath.lastIndexOf("/");
  return idx < 0 ? relOrPath : relOrPath.slice(idx + 1);
}

function createAbortError(): Error {
  const err = new Error("Aborted");
  err.name = "AbortError";
  return err;
}

function isCancelledError(err: unknown, signal: AbortSignal): boolean {
  if (signal.aborted) return true;
  if (isSpaceKernelError(err, "Cancelled")) return true;
  return err instanceof Error && err.name === "AbortError";
}

function collectOrderedDirectories(
  explicitDirs: string[],
  files: UploadSource[],
): string[] {
  const set = new Set<string>();
  const addWithAncestors = (relDir: string) => {
    const trimmed = relDir.replace(/^\/+|\/+$/g, "");
    if (!trimmed) return;
    const segs = trimmed.split("/");
    for (let i = 1; i <= segs.length; i++) {
      set.add(segs.slice(0, i).join("/"));
    }
  };

  for (const d of explicitDirs) {
    addWithAncestors(d);
  }
  for (const f of files) {
    const idx = f.relativePath.lastIndexOf("/");
    if (idx > 0) {
      addWithAncestors(f.relativePath.slice(0, idx));
    }
  }

  const out = Array.from(set);
  out.sort((a, b) => {
    const depthA = a.split("/").length;
    const depthB = b.split("/").length;
    if (depthA !== depthB) return depthA - depthB;
    return a.localeCompare(b);
  });
  return out;
}

function findEmptyDirectories(
  orderedDirs: string[],
  files: UploadSource[],
): string[] {
  const nonEmpty = new Set<string>();
  for (const d of orderedDirs) {
    const segs = d.split("/");
    for (let i = 1; i < segs.length; i++) {
      nonEmpty.add(segs.slice(0, i).join("/"));
    }
  }
  for (const f of files) {
    const segs = f.relativePath.split("/");
    for (let i = 1; i < segs.length; i++) {
      nonEmpty.add(segs.slice(0, i).join("/"));
    }
  }
  return orderedDirs.filter((d) => !nonEmpty.has(d));
}

const DEFAULT_UPLOAD_CHUNK_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_UPLOAD_CHUNK_BYTES = 4 * 1024 * 1024;

function resolveUploadChunkSize(hint: number, max: number): number {
  const safeMax =
    Number.isFinite(max) && max >= 1 ? Math.floor(max) : DEFAULT_MAX_UPLOAD_CHUNK_BYTES;
  const safeHint =
    Number.isFinite(hint) && hint >= 1 ? Math.floor(hint) : DEFAULT_UPLOAD_CHUNK_BYTES;
  return Math.max(1, Math.min(safeHint, safeMax));
}

function uploadSourceSize(item: UploadSource): number {
  if (item.kind === "file") return item.file.size;
  if (item.kind === "bytes") return item.bytes.byteLength;
  return Math.max(0, Number(item.size ?? 0));
}

async function streamUploadItem(
  fs: UploadFsAdapter,
  destPath: string,
  item: UploadSource,
  signal: AbortSignal,
  onChunkProgress: (uploadedBytes: number, totalBytes: number) => void,
): Promise<number> {
  if (signal.aborted) {
    throw createAbortError();
  }
  if (item.kind === "fs") {
    if (!fs.open || !fs.readRange || !fs.close) {
      throw new Error("streaming FS read adapter is required for FS source copy");
    }
    let expectedSize = uploadSourceSize(item);
    const readHandle = await fs.open(item.sourcePath, { writable: false, signal });
    let sessionId: string | null = null;
    let committed = false;
    try {
      const session = await fs.beginWrite(destPath, {
        totalSize: expectedSize,
        signal,
      });
      sessionId = session.sessionId;
      const chunkSize = resolveUploadChunkSize(
        session.chunkBytesHint,
        session.maxChunkBytes,
      );
      let offset = 0;
      while (true) {
        if (signal.aborted) {
          throw createAbortError();
        }
        const chunk = await fs.readRange(readHandle, offset, chunkSize, { signal });
        if (typeof chunk.totalSize === "number" && chunk.totalSize > expectedSize) {
          expectedSize = chunk.totalSize;
        }
        if (chunk.data.byteLength > 0) {
          if (signal.aborted) {
            throw createAbortError();
          }
          await fs.writeChunk(session.sessionId, offset, chunk.data, { signal });
          offset += chunk.data.byteLength;
          onChunkProgress(offset, Math.max(expectedSize, offset));
        }
        if (chunk.eof || chunk.data.byteLength === 0) {
          break;
        }
      }
      if (signal.aborted) {
        throw createAbortError();
      }
      await fs.commitWrite(session.sessionId, { signal });
      committed = true;
      return offset;
    } catch (err) {
      if (sessionId !== null && !committed) {
        await fs.abortWrite(sessionId).catch(() => {});
      }
      throw err;
    } finally {
      await fs.close(readHandle).catch(() => {});
    }
  }

  const totalSize = uploadSourceSize(item);
  const session = await fs.beginWrite(destPath, { totalSize, signal });
  const chunkSize = resolveUploadChunkSize(
    session.chunkBytesHint,
    session.maxChunkBytes,
  );
  let committed = false;
  try {
    let offset = 0;
    while (offset < totalSize) {
      if (signal.aborted) {
        throw createAbortError();
      }
      const end = Math.min(totalSize, offset + chunkSize);
      const chunk =
        item.kind === "file"
          ? new Uint8Array(await item.file.slice(offset, end).arrayBuffer())
          : item.bytes.slice(offset, end);
      if (signal.aborted) {
        throw createAbortError();
      }
      await fs.writeChunk(session.sessionId, offset, chunk, { signal });
      offset = end;
      onChunkProgress(offset, totalSize);
    }
    if (signal.aborted) {
      throw createAbortError();
    }
    await fs.commitWrite(session.sessionId, { signal });
    committed = true;
    return totalSize;
  } catch (err) {
    if (!committed) {
      await fs.abortWrite(session.sessionId).catch(() => {});
    }
    throw err;
  }
}

function transitionTask(
  task: UploadTaskItem,
  state: UploadTaskState,
  uploadedBytes?: number,
): UploadTaskItem {
  if (task.kind === "file") {
    return {
      id: task.id,
      kind: "file",
      relativePath: task.relativePath,
      name: task.name,
      totalBytes: task.totalBytes,
      uploadedBytes: uploadedBytes ?? task.uploadedBytes,
      ...state,
    };
  }
  return {
    id: task.id,
    kind: "dir",
    relativePath: task.relativePath,
    name: task.name,
    totalBytes: 0,
    uploadedBytes: 0,
    ...state,
  };
}

export async function runUploadBatch(
  params: RunUploadBatchParams,
): Promise<UploadPhase> {
  const {
    targetDir,
    files,
    initialTargetEntries,
    signal,
    messages,
    resolveConflict,
    onProgress,
    onShouldRefresh,
    formatError,
  } = params;
  const toErrorMessage = (err: unknown): string =>
    formatError ? formatError(err) : err instanceof Error ? err.message : String(err);
  const fs: UploadFsAdapter = params.fs ?? spacekernel.fs;

  const orderedDirs = collectOrderedDirectories(params.directories, files);
  const emptyDirs = findEmptyDirectories(orderedDirs, files);
  const totalBytes = files.reduce((sum, item) => sum + uploadSourceSize(item), 0);

  const tasks: UploadTaskItem[] = [];
  const fileTaskIdByIndex: string[] = [];
  const dirTaskIdByRel = new Map<string, string>();

  for (let i = 0; i < files.length; i++) {
    const item = files[i];
    if (!item) continue;
    const size = uploadSourceSize(item);
    const id = `file:${i}:${item.relativePath}`;
    tasks.push({
      id,
      kind: "file",
      relativePath: item.relativePath,
      name: baseName(item.relativePath),
      totalBytes: size,
      uploadedBytes: 0,
      percent: 0,
      status: "queued",
    });
    fileTaskIdByIndex[i] = id;
  }

  for (const relDir of emptyDirs) {
    const id = `dir:${relDir}`;
    tasks.push({
      id,
      kind: "dir",
      relativePath: relDir,
      name: baseName(relDir),
      totalBytes: 0,
      uploadedBytes: 0,
      percent: 0,
      status: "queued",
    });
    dirTaskIdByRel.set(relDir, id);
  }

  const updateTaskById = (
    taskId: string,
    state: UploadTaskState,
    uploadedBytes?: number,
  ) => {
    const idx = tasks.findIndex((t) => t.id === taskId);
    if (idx < 0) return;
    const cur = tasks[idx];
    if (!cur) return;
    tasks[idx] = transitionTask(cur, state, uploadedBytes);
  };

  let phase: UploadPhase = "uploading";
  let completedFiles = 0;
  let skippedFiles = 0;
  let failedFiles = 0;
  let createdDirs = 0;
  let committedBytes = 0;
  let committedHandledBytes = 0;
  let currentName = "";
  const errors: UploadErrorItem[] = [];

  const emitProgress = (overrides?: {
    phase?: UploadPhase;
    currentName?: string;
    uploadedBytes?: number;
    handledBytes?: number;
  }) => {
    if (overrides?.phase !== undefined) phase = overrides.phase;
    if (overrides?.currentName !== undefined) currentName = overrides.currentName;
    onProgress({
      phase,
      totalFiles: files.length,
      completedFiles,
      skippedFiles,
      failedFiles,
      totalDirs: orderedDirs.length,
      createdDirs,
      totalBytes,
      uploadedBytes: overrides?.uploadedBytes ?? committedBytes,
      handledBytes: overrides?.handledBytes ?? committedHandledBytes,
      currentName,
      errors: [...errors],
      tasks: tasks.map((t) => ({ ...t })),
    });
  };

  emitProgress({ phase: "uploading", currentName: "" });

  const knownDirs = new Set<string>([targetDir]);
  const blockedRelPrefixes: string[] = [];
  const dirEntryCache = new Map<string, Map<string, FsDirEntry>>();

  if (initialTargetEntries) {
    const targetMap = new Map<string, FsDirEntry>();
    for (const entry of initialTargetEntries) {
      targetMap.set(entry.name, entry);
    }
    dirEntryCache.set(targetDir, targetMap);
  }

  let lastRefreshAt = 0;
  let refreshPending = false;
  const triggerRefresh = (force = false) => {
    if (!onShouldRefresh || !refreshPending) return;
    const now = Date.now();
    if (force || now - lastRefreshAt >= 800) {
      lastRefreshAt = now;
      refreshPending = false;
      onShouldRefresh();
    }
  };

  const isRelBlocked = (relPath: string): boolean =>
    blockedRelPrefixes.some(
      (prefix) => relPath === prefix || relPath.startsWith(prefix + "/"),
    );

  const removeDescendantTasksForBlockedDir = (relDir: string) => {
    const prefix = relDir + "/";
    for (let i = tasks.length - 1; i >= 0; i--) {
      const t = tasks[i];
      if (!t) continue;
      if (t.relativePath.startsWith(prefix)) {
        tasks.splice(i, 1);
      }
    }
  };

  const failDirTask = (relDir: string, message: string) => {
    errors.push({ path: relDir, message });
    blockedRelPrefixes.push(relDir);
    failedFiles++;
    const existingId = dirTaskIdByRel.get(relDir);
    if (existingId) {
      updateTaskById(existingId, { status: "failed", percent: 100, error: message });
    } else {
      const id = `dir:${relDir}`;
      const dirTask: UploadTaskItem = {
        id,
        kind: "dir",
        relativePath: relDir,
        name: baseName(relDir),
        totalBytes: 0,
        uploadedBytes: 0,
        percent: 100,
        status: "failed",
        error: message,
      };
      dirTaskIdByRel.set(relDir, id);
      tasks.unshift(dirTask);
    }
    removeDescendantTasksForBlockedDir(relDir);
  };

  const markRemainingCancelled = () => {
    for (let i = 0; i < tasks.length; i++) {
      const t = tasks[i];
      if (t && (t.status === "queued" || t.status === "uploading")) {
        tasks[i] = transitionTask(t, { status: "cancelled", percent: t.percent });
      }
    }
    emitProgress({ phase: "cancelled", currentName: "" });
  };

  const ensureDir = async (relDir: string): Promise<boolean> => {
    if (!relDir) return true;
    const fullDir = joinFsPath(targetDir, relDir);
    if (knownDirs.has(fullDir)) return true;
    if (isRelBlocked(relDir)) return false;

    const trackedDirTaskId = dirTaskIdByRel.get(relDir);
    if (trackedDirTaskId) {
      updateTaskById(trackedDirTaskId, { status: "uploading", percent: 50 });
      emitProgress();
    }

    try {
      await fs.mkdir(fullDir, { signal });
      knownDirs.add(fullDir);
      dirEntryCache.set(fullDir, new Map());
      refreshPending = true;
      if (trackedDirTaskId) {
        updateTaskById(trackedDirTaskId, { status: "done", percent: 100 });
      }
      return true;
    } catch (err) {
      if (isCancelledError(err, signal)) throw err;
      if (isSpaceKernelError(err, "AlreadyExists")) {
        try {
          const st = await fs.stat(fullDir, { signal });
          if (st.kind === "Directory") {
            knownDirs.add(fullDir);
            if (trackedDirTaskId) {
              updateTaskById(trackedDirTaskId, { status: "done", percent: 100 });
            }
            return true;
          }
          failDirTask(relDir, messages.dirConflictWithFile);
          return false;
        } catch (statErr) {
          if (isCancelledError(statErr, signal)) throw statErr;
          failDirTask(relDir, toErrorMessage(statErr));
          return false;
        }
      }
      failDirTask(relDir, toErrorMessage(err));
      return false;
    }
  };

  const getParentEntries = async (
    fullParentDir: string,
  ): Promise<Map<string, FsDirEntry>> => {
    const cached = dirEntryCache.get(fullParentDir);
    if (cached) return cached;
    const map = new Map<string, FsDirEntry>();
    try {
      const list = await fs.readdir(fullParentDir, { signal });
      for (const entry of list) {
        map.set(entry.name, entry);
      }
    } catch (err) {
      if (isCancelledError(err, signal)) throw err;
    }
    dirEntryCache.set(fullParentDir, map);
    return map;
  };

  try {
    for (const relDir of orderedDirs) {
      if (signal.aborted) {
        markRemainingCancelled();
        return "cancelled";
      }
      if (isRelBlocked(relDir)) continue;
      emitProgress({ currentName: relDir });
      const ok = await ensureDir(relDir);
      if (ok) {
        createdDirs++;
      }
      emitProgress();
      triggerRefresh();
    }

    let conflictPolicy: "ask" | "replace_all" | "skip_all" = "ask";

    for (let idx = 0; idx < files.length; idx++) {
      if (signal.aborted) {
        markRemainingCancelled();
        return "cancelled";
      }
      const item = files[idx];
      const taskId = fileTaskIdByIndex[idx];
      if (!item || !taskId) continue;

      const itemSize = uploadSourceSize(item);
      const slashIdx = item.relativePath.lastIndexOf("/");
      const relParent =
        slashIdx > 0 ? item.relativePath.slice(0, slashIdx) : "";
      const fileName = baseName(item.relativePath);
      const destPath = joinFsPath(targetDir, item.relativePath);
      const fullParentDir = relParent
        ? joinFsPath(targetDir, relParent)
        : targetDir;

      if (relParent && isRelBlocked(relParent)) {
        committedHandledBytes += itemSize;
        emitProgress();
        continue;
      }

      if (relParent && !(await ensureDir(relParent))) {
        committedHandledBytes += itemSize;
        emitProgress();
        continue;
      }

      const parentEntries = await getParentEntries(fullParentDir);
      const existing = parentEntries.get(fileName);

      if (existing) {
        if (existing.kind === "Directory") {
          failedFiles++;
          committedHandledBytes += itemSize;
          updateTaskById(taskId, {
            status: "failed",
            percent: 100,
            error: messages.fileConflictWithDir,
          });
          errors.push({
            path: item.relativePath,
            message: messages.fileConflictWithDir,
          });
          emitProgress();
          continue;
        }

        if (conflictPolicy === "skip_all") {
          skippedFiles++;
          committedHandledBytes += itemSize;
          updateTaskById(taskId, { status: "skipped", percent: 0 });
          emitProgress();
          continue;
        }

        if (conflictPolicy === "ask") {
          const choice = await resolveConflict({
            fileName,
            relativePath: item.relativePath,
            remainingCount: files.length - idx,
          });
          if (signal.aborted || choice === "cancel") {
            markRemainingCancelled();
            return "cancelled";
          }
          if (choice === "skip") {
            skippedFiles++;
            committedHandledBytes += itemSize;
            updateTaskById(taskId, { status: "skipped", percent: 0 });
            emitProgress();
            continue;
          }
          if (choice === "skip_all") {
            conflictPolicy = "skip_all";
            skippedFiles++;
            committedHandledBytes += itemSize;
            updateTaskById(taskId, { status: "skipped", percent: 0 });
            emitProgress();
            continue;
          }
          if (choice === "replace_all") {
            conflictPolicy = "replace_all";
          }
        }
      }

      updateTaskById(taskId, { status: "uploading", percent: 5 });
      emitProgress({ currentName: item.relativePath });

      try {
        const uploadedSize = await streamUploadItem(
          fs,
          destPath,
          item,
          signal,
          (loaded, total) => {
            const pct =
              total > 0
                ? Math.min(98, Math.max(5, Math.round((loaded / total) * 95)))
                : 50;
            updateTaskById(taskId, { status: "uploading", percent: pct }, loaded);
            emitProgress({
              currentName: item.relativePath,
              uploadedBytes: committedBytes + loaded,
              handledBytes: committedHandledBytes + loaded,
            });
          },
        );
        parentEntries.set(fileName, {
          name: fileName,
          kind: "File",
          size: uploadedSize,
          readonly: false,
        });
        completedFiles++;
        committedBytes += uploadedSize;
        committedHandledBytes += itemSize;
        updateTaskById(taskId, { status: "done", percent: 100 }, uploadedSize);
        refreshPending = true;
        emitProgress();
        triggerRefresh();
      } catch (err) {
        if (isCancelledError(err, signal)) {
          markRemainingCancelled();
          return "cancelled";
        }
        const message = toErrorMessage(err);
        failedFiles++;
        committedHandledBytes += itemSize;
        updateTaskById(taskId, { status: "failed", percent: 100, error: message });
        errors.push({ path: item.relativePath, message });
        emitProgress();
      }
    }

    triggerRefresh(true);
    emitProgress({ phase: "done", currentName: "" });
    return "done";
  } catch (err) {
    if (isCancelledError(err, signal)) {
      triggerRefresh(true);
      markRemainingCancelled();
      return "cancelled";
    }
    errors.push({
      path: "",
      message: toErrorMessage(err),
    });
    triggerRefresh(true);
    emitProgress({ phase: "error", currentName: "" });
    return "error";
  }
}
