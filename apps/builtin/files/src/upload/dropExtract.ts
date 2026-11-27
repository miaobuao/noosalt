interface DropFileSystemEntryBase {
  readonly name: string;
  readonly fullPath: string;
}

export interface DropFileSystemFileEntry extends DropFileSystemEntryBase {
  readonly isFile: true;
  readonly isDirectory: false;
  file(
    successCallback: (file: File) => void,
    errorCallback?: (error: DOMException) => void,
  ): void;
}

export interface DropFileSystemDirectoryReader {
  readEntries(
    successCallback: (entries: DropFileSystemEntry[]) => void,
    errorCallback?: (error: DOMException) => void,
  ): void;
}

export interface DropFileSystemDirectoryEntry extends DropFileSystemEntryBase {
  readonly isFile: false;
  readonly isDirectory: true;
  createReader(): DropFileSystemDirectoryReader;
}

export type DropFileSystemEntry =
  | DropFileSystemFileEntry
  | DropFileSystemDirectoryEntry;

export interface UploadFileEntry {
  relativePath: string;
  file: File;
}

export interface ExtractedDrop {
  directories: string[];
  files: UploadFileEntry[];
  skippedCount: number;
}

export interface DropSnapshot {
  entries: DropFileSystemEntry[];
  fallbackFiles: File[];
}

export interface ExtractDropOptions {
  signal?: AbortSignal;
  onScanProgress?: (counts: { files: number; dirs: number }) => void;
}

function createAbortError(): Error {
  const err = new Error("Aborted");
  err.name = "AbortError";
  return err;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError();
  }
}

export function isValidVfsSegment(segment: string): boolean {
  if (!segment || segment === "." || segment === "..") return false;
  for (let i = 0; i < segment.length; i++) {
    const code = segment.charCodeAt(i);
    if (code === 0x2f || code === 0x5c || code <= 0x1f || code === 0x7f) {
      return false;
    }
  }
  return true;
}

export function hasFileDrag(dt: DataTransfer | null | undefined): boolean {
  if (!dt || !dt.types) return false;
  return Array.from(dt.types).includes("Files");
}

function asDropFileSystemEntry(
  raw: FileSystemEntry | null | undefined,
): DropFileSystemEntry | null {
  if (!raw || typeof raw !== "object") return null;
  if (
    raw.isFile &&
    !raw.isDirectory &&
    typeof (raw as { file?: unknown }).file === "function"
  ) {
    return raw as unknown as DropFileSystemFileEntry;
  }
  if (
    raw.isDirectory &&
    !raw.isFile &&
    typeof (raw as { createReader?: unknown }).createReader === "function"
  ) {
    return raw as unknown as DropFileSystemDirectoryEntry;
  }
  return null;
}

/**
 * Captures dropped FileSystemEntry / File references synchronously during the
 * `drop` event handler, before the browser clears `DataTransfer`.
 */
export function snapshotDataTransfer(dt: DataTransfer): DropSnapshot {
  const entries: DropFileSystemEntry[] = [];
  const fallbackFiles: File[] = [];
  const seenFiles = new Set<File>();

  if (dt.items && dt.items.length > 0) {
    for (const item of Array.from(dt.items)) {
      if (item.kind !== "file") continue;
      const rawEntry =
        typeof item.webkitGetAsEntry === "function"
          ? item.webkitGetAsEntry()
          : null;
      const entry = asDropFileSystemEntry(rawEntry);
      if (entry) {
        entries.push(entry);
      } else {
        const file = item.getAsFile();
        if (file && !seenFiles.has(file)) {
          seenFiles.add(file);
          fallbackFiles.push(file);
        }
      }
    }
  }

  if (entries.length === 0 && fallbackFiles.length === 0 && dt.files) {
    for (const file of Array.from(dt.files)) {
      if (!seenFiles.has(file)) {
        seenFiles.add(file);
        fallbackFiles.push(file);
      }
    }
  }

  return { entries, fallbackFiles };
}

function readEntriesBatch(
  reader: DropFileSystemDirectoryReader,
): Promise<DropFileSystemEntry[]> {
  return new Promise((resolve, reject) => {
    reader.readEntries(resolve, (err) => reject(err));
  });
}

async function readAllDirectoryEntries(
  reader: DropFileSystemDirectoryReader,
  signal?: AbortSignal,
): Promise<DropFileSystemEntry[]> {
  const all: DropFileSystemEntry[] = [];
  while (true) {
    throwIfAborted(signal);
    const batch = await readEntriesBatch(reader);
    if (batch.length === 0) break;
    for (const child of batch) {
      all.push(child);
    }
  }
  return all;
}

function readEntryFile(entry: DropFileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => {
    entry.file(resolve, (err) => reject(err));
  });
}

function sortDirectoriesParentFirst(dirs: Iterable<string>): string[] {
  const unique = Array.from(new Set(dirs));
  unique.sort((a, b) => {
    const depthA = a.split("/").length;
    const depthB = b.split("/").length;
    if (depthA !== depthB) return depthA - depthB;
    return a.localeCompare(b);
  });
  return unique;
}

export async function extractDroppedEntries(
  snapshot: DropSnapshot,
  opts?: ExtractDropOptions,
): Promise<ExtractedDrop> {
  const signal = opts?.signal;
  const dirSet = new Set<string>();
  const files: UploadFileEntry[] = [];
  let skippedCount = 0;
  let lastProgressAt = 0;

  const notifyProgress = (force = false) => {
    if (!opts?.onScanProgress) return;
    const now = Date.now();
    if (force || now - lastProgressAt >= 50) {
      lastProgressAt = now;
      opts.onScanProgress({ files: files.length, dirs: dirSet.size });
    }
  };

  async function walkEntry(
    entry: DropFileSystemEntry,
    parentRel: string,
  ): Promise<void> {
    throwIfAborted(signal);
    if (!isValidVfsSegment(entry.name)) {
      skippedCount++;
      return;
    }
    const relPath = parentRel ? `${parentRel}/${entry.name}` : entry.name;

    if (entry.isDirectory) {
      dirSet.add(relPath);
      notifyProgress();
      let children: DropFileSystemEntry[];
      try {
        children = await readAllDirectoryEntries(entry.createReader(), signal);
      } catch (err) {
        if (isAbortError(err)) throw err;
        skippedCount++;
        return;
      }
      for (const child of children) {
        await walkEntry(child, relPath);
      }
      return;
    }

    if (entry.isFile) {
      try {
        const file = await readEntryFile(entry);
        files.push({ relativePath: relPath, file });
        notifyProgress();
      } catch (err) {
        if (isAbortError(err)) throw err;
        skippedCount++;
      }
      return;
    }
  }

  for (const entry of snapshot.entries) {
    await walkEntry(entry, "");
  }

  for (const file of snapshot.fallbackFiles) {
    throwIfAborted(signal);
    const relRaw = (file as File & { webkitRelativePath?: string })
      .webkitRelativePath;
    if (typeof relRaw === "string" && relRaw.length > 0) {
      const trimmed = relRaw.replace(/^\/+|\/+$/g, "");
      const segs = trimmed.split("/");
      if (segs.length > 0 && segs.every((s) => isValidVfsSegment(s))) {
        for (let i = 1; i < segs.length; i++) {
          dirSet.add(segs.slice(0, i).join("/"));
        }
        files.push({ relativePath: segs.join("/"), file });
        notifyProgress();
      } else {
        skippedCount++;
      }
    } else if (isValidVfsSegment(file.name)) {
      files.push({ relativePath: file.name, file });
      notifyProgress();
    } else {
      skippedCount++;
    }
  }

  notifyProgress(true);
  return {
    directories: sortDirectoriesParentFirst(dirSet),
    files,
    skippedCount,
  };
}
