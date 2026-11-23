import { isNoosaltError, noosalt, type VfsDirEntry } from "@noosalt/sdk";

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

export type UploadTaskKind = "file" | "dir";

export type UploadTaskStatus =
  | "queued"
  | "uploading"
  | "done"
  | "skipped"
  | "failed"
  | "cancelled";

export interface UploadTaskItem {
  id: string;
  kind: UploadTaskKind;
  relativePath: string;
  name: string;
  totalBytes: number;
  uploadedBytes: number;
  percent: number;
  status: UploadTaskStatus;
  error?: string;
}

export interface UploadErrorItem {
  path: string;
  message: string;
}

export interface UploadProgress {
  id: number;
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

export interface UploadConflictInfo {
  fileName: string;
  relativePath: string;
  remainingCount: number;
}

export type UploadSource =
  | { kind: "file"; relativePath: string; file: File }
  | { kind: "bytes"; relativePath: string; bytes: Uint8Array };

export interface UploadRunnerMessages {
  dirConflictWithFile: string;
  fileConflictWithDir: string;
}

export interface RunUploadBatchParams {
  targetDir: string;
  directories: string[];
  files: UploadSource[];
  initialTargetEntries?: VfsDirEntry[];
  signal: AbortSignal;
  messages: UploadRunnerMessages;
  resolveConflict: (info: UploadConflictInfo) => Promise<ConflictResolution>;
  onProgress: (patch: Partial<UploadProgress>) => void;
  onShouldRefresh?: () => void;
}

export function joinVfsPath(base: string, rel: string): string {
  const cleanBase = base === "/" ? "" : base.replace(/\/+$/, "");
  const cleanRel = rel.replace(/^\/+/, "");
  if (!cleanRel) return cleanBase || "/";
  return `${cleanBase}/${cleanRel}`;
}

export function parentVfsDir(fullPath: string): string {
  const idx = fullPath.lastIndexOf("/");
  return idx <= 0 ? "/" : fullPath.slice(0, idx);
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
  if (isNoosaltError(err, "Cancelled")) return true;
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

async function readFileBytesWithProgress(
  file: File,
  signal: AbortSignal,
  onReadProgress: (loadedBytes: number) => void,
): Promise<Uint8Array> {
  if (file.size < 65536 || typeof file.stream !== "function") {
    return new Uint8Array(await file.arrayBuffer());
  }
  const reader = file.stream().getReader();
  const chunks: Uint8Array[] = [];
  let loaded = 0;
  let lastEmit = 0;
  try {
    while (true) {
      if (signal.aborted) {
        throw createAbortError();
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        loaded += value.byteLength;
        const now = Date.now();
        if (now - lastEmit >= 40) {
          lastEmit = now;
          onReadProgress(loaded);
        }
      }
    }
    onReadProgress(loaded);
  } finally {
    if (signal.aborted) {
      reader.cancel().catch(() => {});
    }
  }
  const out = new Uint8Array(loaded);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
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
  } = params;

  const orderedDirs = collectOrderedDirectories(params.directories, files);
  const emptyDirs = findEmptyDirectories(orderedDirs, files);
  const totalBytes = files.reduce(
    (sum, item) =>
      sum + (item.kind === "file" ? item.file.size : item.bytes.byteLength),
    0,
  );

  const tasks: UploadTaskItem[] = [];
  const fileTaskByIndex: UploadTaskItem[] = [];
  const dirTaskByRel = new Map<string, UploadTaskItem>();

  for (let i = 0; i < files.length; i++) {
    const item = files[i];
    if (!item) continue;
    const size = item.kind === "file" ? item.file.size : item.bytes.byteLength;
    const task: UploadTaskItem = {
      id: `file:${i}:${item.relativePath}`,
      kind: "file",
      relativePath: item.relativePath,
      name: baseName(item.relativePath),
      totalBytes: size,
      uploadedBytes: 0,
      percent: 0,
      status: "queued",
    };
    tasks.push(task);
    fileTaskByIndex[i] = task;
  }

  for (const relDir of emptyDirs) {
    const task: UploadTaskItem = {
      id: `dir:${relDir}`,
      kind: "dir",
      relativePath: relDir,
      name: baseName(relDir),
      totalBytes: 0,
      uploadedBytes: 0,
      percent: 0,
      status: "queued",
    };
    tasks.push(task);
    dirTaskByRel.set(relDir, task);
  }

  let completedFiles = 0;
  let skippedFiles = 0;
  let failedFiles = 0;
  let createdDirs = 0;
  let committedBytes = 0;
  let committedHandledBytes = 0;
  const errors: UploadErrorItem[] = [];

  const snapshotTasks = () => tasks.map((t) => ({ ...t }));

  const emitProgress = (extra: Partial<UploadProgress> = {}) => {
    onProgress({
      completedFiles,
      skippedFiles,
      failedFiles,
      createdDirs,
      uploadedBytes: committedBytes,
      handledBytes: committedHandledBytes,
      errors: [...errors],
      tasks: snapshotTasks(),
      ...extra,
    });
  };

  onProgress({
    phase: "uploading",
    totalFiles: files.length,
    totalDirs: orderedDirs.length,
    totalBytes,
    completedFiles: 0,
    skippedFiles: 0,
    failedFiles: 0,
    createdDirs: 0,
    uploadedBytes: 0,
    handledBytes: 0,
    currentName: "",
    errors: [],
    tasks: snapshotTasks(),
  });

  const knownDirs = new Set<string>([targetDir]);
  const blockedRelPrefixes: string[] = [];
  const dirEntryCache = new Map<string, Map<string, VfsDirEntry>>();

  if (initialTargetEntries) {
    const targetMap = new Map<string, VfsDirEntry>();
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
    const existing = dirTaskByRel.get(relDir);
    if (existing) {
      existing.status = "failed";
      existing.percent = 100;
      existing.error = message;
    } else {
      const dirTask: UploadTaskItem = {
        id: `dir:${relDir}`,
        kind: "dir",
        relativePath: relDir,
        name: baseName(relDir),
        totalBytes: 0,
        uploadedBytes: 0,
        percent: 100,
        status: "failed",
        error: message,
      };
      dirTaskByRel.set(relDir, dirTask);
      tasks.unshift(dirTask);
    }
    removeDescendantTasksForBlockedDir(relDir);
  };

  const markRemainingCancelled = () => {
    for (const t of tasks) {
      if (t.status === "queued" || t.status === "uploading") {
        t.status = "cancelled";
      }
    }
    emitProgress({ phase: "cancelled", currentName: "" });
  };

  const ensureDir = async (relDir: string): Promise<boolean> => {
    if (!relDir) return true;
    const fullDir = joinVfsPath(targetDir, relDir);
    if (knownDirs.has(fullDir)) return true;
    if (isRelBlocked(relDir)) return false;

    const trackedDirTask = dirTaskByRel.get(relDir);
    if (trackedDirTask) {
      trackedDirTask.status = "uploading";
      trackedDirTask.percent = 50;
      emitProgress();
    }

    try {
      await noosalt.vfs.mkdir(fullDir, { signal });
      knownDirs.add(fullDir);
      dirEntryCache.set(fullDir, new Map());
      refreshPending = true;
      if (trackedDirTask) {
        trackedDirTask.status = "done";
        trackedDirTask.percent = 100;
      }
      return true;
    } catch (err) {
      if (isCancelledError(err, signal)) throw err;
      if (isNoosaltError(err, "AlreadyExists")) {
        try {
          const st = await noosalt.vfs.stat(fullDir, { signal });
          if (st.kind === "Directory") {
            knownDirs.add(fullDir);
            if (trackedDirTask) {
              trackedDirTask.status = "done";
              trackedDirTask.percent = 100;
            }
            return true;
          }
          failDirTask(relDir, messages.dirConflictWithFile);
          return false;
        } catch (statErr) {
          if (isCancelledError(statErr, signal)) throw statErr;
          const msg =
            statErr instanceof Error ? statErr.message : String(statErr);
          failDirTask(relDir, msg);
          return false;
        }
      }
      const msg = err instanceof Error ? err.message : String(err);
      failDirTask(relDir, msg);
      return false;
    }
  };

  const getParentEntries = async (
    fullParentDir: string,
  ): Promise<Map<string, VfsDirEntry>> => {
    const cached = dirEntryCache.get(fullParentDir);
    if (cached) return cached;
    const map = new Map<string, VfsDirEntry>();
    try {
      const list = await noosalt.vfs.readdir(fullParentDir, { signal });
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
      onProgress({ currentName: relDir });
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
      const task = fileTaskByIndex[idx];
      if (!item || !task) continue;

      const itemSize =
        item.kind === "file" ? item.file.size : item.bytes.byteLength;
      const slashIdx = item.relativePath.lastIndexOf("/");
      const relParent =
        slashIdx > 0 ? item.relativePath.slice(0, slashIdx) : "";
      const fileName = baseName(item.relativePath);
      const destPath = joinVfsPath(targetDir, item.relativePath);
      const fullParentDir = relParent
        ? joinVfsPath(targetDir, relParent)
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
          task.status = "failed";
          task.percent = 100;
          task.error = messages.fileConflictWithDir;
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
          task.status = "skipped";
          task.percent = 0;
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
            task.status = "skipped";
            task.percent = 0;
            emitProgress();
            continue;
          }
          if (choice === "skip_all") {
            conflictPolicy = "skip_all";
            skippedFiles++;
            committedHandledBytes += itemSize;
            task.status = "skipped";
            task.percent = 0;
            emitProgress();
            continue;
          }
          if (choice === "replace_all") {
            conflictPolicy = "replace_all";
          }
        }
      }

      task.status = "uploading";
      task.percent = 5;
      emitProgress({ currentName: item.relativePath });

      try {
        const bytes =
          item.kind === "file"
            ? await readFileBytesWithProgress(item.file, signal, (loaded) => {
                const readPct =
                  itemSize > 0
                    ? Math.min(55, Math.max(5, Math.round((loaded / itemSize) * 55)))
                    : 30;
                task.uploadedBytes = loaded;
                task.percent = readPct;
                emitProgress({
                  currentName: item.relativePath,
                  uploadedBytes: committedBytes + loaded,
                  handledBytes: committedHandledBytes + loaded,
                });
              })
            : item.bytes;

        if (signal.aborted) {
          markRemainingCancelled();
          return "cancelled";
        }

        task.percent = Math.max(task.percent, item.kind === "file" ? 60 : 45);
        task.uploadedBytes = bytes.byteLength;
        emitProgress({
          currentName: item.relativePath,
          uploadedBytes: committedBytes + bytes.byteLength,
          handledBytes: committedHandledBytes + bytes.byteLength,
        });

        await noosalt.vfs.writeBytes(destPath, bytes, { signal });
        parentEntries.set(fileName, {
          name: fileName,
          kind: "File",
          size: bytes.byteLength,
          readonly: false,
        });
        completedFiles++;
        committedBytes += bytes.byteLength;
        committedHandledBytes += itemSize;
        task.status = "done";
        task.percent = 100;
        task.uploadedBytes = bytes.byteLength;
        refreshPending = true;
        emitProgress();
        triggerRefresh();
      } catch (err) {
        if (isCancelledError(err, signal)) {
          markRemainingCancelled();
          return "cancelled";
        }
        const message = err instanceof Error ? err.message : String(err);
        failedFiles++;
        committedHandledBytes += itemSize;
        task.status = "failed";
        task.percent = 100;
        task.error = message;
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
      message: err instanceof Error ? err.message : String(err),
    });
    triggerRefresh(true);
    emitProgress({ phase: "error", currentName: "" });
    return "error";
  }
}
