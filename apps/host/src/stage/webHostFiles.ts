import { HostClientError, type PickedHandleInfo, type VfsMountInfo } from "../transport/types.ts";

export interface FsaWritableStream {
  write(data: Uint8Array | { type: "write"; position?: number; data: Uint8Array }): Promise<void>;
  close(): Promise<void>;
  abort?(reason?: unknown): Promise<void>;
}

export interface FsaFileHandle {
  readonly kind: "file";
  readonly name: string;
  getFile(): Promise<File>;
  createWritable(opts?: { keepExistingData?: boolean }): Promise<FsaWritableStream>;
}

export interface FsaDirectoryHandle {
  readonly kind: "directory";
  readonly name: string;
  values(): AsyncIterable<FsaFileHandle | FsaDirectoryHandle>;
  getFileHandle(name: string, opts?: { create?: boolean }): Promise<FsaFileHandle>;
  getDirectoryHandle(name: string, opts?: { create?: boolean }): Promise<FsaDirectoryHandle>;
}

interface WindowWithFsa {
  showOpenFilePicker?: (opts?: { multiple?: boolean }) => Promise<FsaFileHandle[]>;
  showSaveFilePicker?: (opts?: { suggestedName?: string }) => Promise<FsaFileHandle>;
  showDirectoryPicker?: (opts?: { mode?: "read" | "readwrite" }) => Promise<FsaDirectoryHandle>;
}

export type WebPickedTarget =
  | { kind: "roFile"; file: File; name: string }
  | { kind: "fsaFile"; handle: FsaFileHandle; name: string; writable: boolean }
  | {
      kind: "roDir";
      name: string;
      files: Map<string, File>;
      dirs: Set<string>;
    }
  | { kind: "fsaDir"; handle: FsaDirectoryHandle; name: string; writable: boolean }
  | { kind: "downloadFile"; name: string };

export const WEB_HANDLE_PREFIX = "web_h";
export const WEB_READ_HANDLE_BASE = 0x4000_0000;
export const WEB_WRITE_SESSION_PREFIX = "web_ws_";
const MAX_DIRECT_READ_BYTES = 16 * 1024 * 1024;
const MAX_CHUNK_BYTES = 4 * 1024 * 1024;
const CHUNK_BYTES_HINT = 1024 * 1024;
const MAX_DOWNLOAD_FALLBACK_BYTES = 256 * 1024 * 1024;

export function sanitizeSuggestedFileName(raw?: string | null): string {
  const source = raw ?? "";
  let cleaned = "";
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i]!;
    const code = source.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) continue;
    cleaned += ch === "/" || ch === "\\" ? "_" : ch;
  }
  cleaned = cleaned.trim();
  if (!cleaned || cleaned === "." || cleaned === "..") {
    return "untitled.txt";
  }
  return cleaned.slice(0, 180);
}

function mintRandomWebHandleId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return `${WEB_HANDLE_PREFIX}${hex}`;
}

function isAbortError(err: unknown): boolean {
  return (
    err !== null &&
    typeof err === "object" &&
    "name" in err &&
    (err as { name?: unknown }).name === "AbortError"
  );
}

async function pickInputFiles(opts: {
  multiple: boolean;
  directory: boolean;
}): Promise<File[] | null> {
  return new Promise((resolve) => {
    const input = document.createElement("input");
    input.type = "file";
    input.multiple = opts.multiple || opts.directory;
    if (opts.directory) {
      input.setAttribute("webkitdirectory", "");
      input.setAttribute("directory", "");
    }
    input.style.position = "fixed";
    input.style.opacity = "0";
    input.style.pointerEvents = "none";
    let settled = false;
    const finish = (files: File[] | null) => {
      if (settled) return;
      settled = true;
      input.remove();
      resolve(files);
    };
    input.addEventListener("change", () => {
      const files = Array.from(input.files ?? []);
      finish(files.length > 0 ? files : null);
    });
    input.addEventListener("cancel", () => finish(null));
    document.body.appendChild(input);
    input.click();
  });
}

function buildReadOnlyDirTarget(files: File[]): WebPickedTarget | null {
  if (files.length === 0) return null;
  let rootName = "folder";
  const fileMap = new Map<string, File>();
  const dirSet = new Set<string>([""]);

  for (const f of files) {
    const rawRel = (f.webkitRelativePath || f.name || "").replaceAll("\\", "/");
    const segs = rawRel
      .split("/")
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && s !== "." && s !== "..");
    if (segs.length === 0) continue;
    let relSegs: string[];
    if (segs.length > 1) {
      if (rootName === "folder") {
        rootName = segs[0]!;
      }
      relSegs = segs.slice(1);
    } else {
      relSegs = segs;
    }
    const relPath = relSegs.join("/");
    fileMap.set(relPath, f);
    for (let i = 1; i < relSegs.length; i += 1) {
      dirSet.add(relSegs.slice(0, i).join("/"));
    }
  }
  return {
    kind: "roDir",
    name: sanitizeSuggestedFileName(rootName),
    files: fileMap,
    dirs: dirSet,
  };
}

export async function pickBrowserTargets(opts: {
  intent: "open" | "save";
  kind: "file" | "directory";
  multiple: boolean;
  writable: boolean;
  suggestedName?: string | null;
}): Promise<WebPickedTarget[] | null> {
  const win = window as unknown as WindowWithFsa;

  if (opts.intent === "open" && opts.kind === "file") {
    if (opts.writable && typeof win.showOpenFilePicker === "function") {
      try {
        const handles = await win.showOpenFilePicker({ multiple: opts.multiple });
        if (!handles || handles.length === 0) return null;
        return handles.map((h) => ({
          kind: "fsaFile",
          handle: h,
          name: sanitizeSuggestedFileName(h.name),
          writable: true,
        }));
      } catch (err) {
        if (isAbortError(err)) return null;
      }
    }
    const files = await pickInputFiles({ multiple: opts.multiple, directory: false });
    if (!files || files.length === 0) return null;
    return files.map((file) => ({
      kind: "roFile",
      file,
      name: sanitizeSuggestedFileName(file.name),
    }));
  }

  if (opts.intent === "open" && opts.kind === "directory") {
    if (typeof win.showDirectoryPicker === "function") {
      try {
        const handle = await win.showDirectoryPicker({
          mode: opts.writable ? "readwrite" : "read",
        });
        return [
          {
            kind: "fsaDir",
            handle,
            name: sanitizeSuggestedFileName(handle.name),
            writable: opts.writable,
          },
        ];
      } catch (err) {
        if (isAbortError(err)) return null;
        if (opts.writable) {
          throw new HostClientError(
            "Unsupported",
            "Writable local folder access was blocked or is unsupported in this browser.",
          );
        }
      }
    } else if (opts.writable) {
      throw new HostClientError(
        "Unsupported",
        "Writing directly to a local folder is not supported in this browser.",
      );
    }
    const files = await pickInputFiles({ multiple: true, directory: true });
    if (!files || files.length === 0) return null;
    const dirTarget = buildReadOnlyDirTarget(files);
    return dirTarget ? [dirTarget] : null;
  }

  if (opts.intent === "save" && opts.kind === "file") {
    const suggestedName = sanitizeSuggestedFileName(opts.suggestedName);
    if (typeof win.showSaveFilePicker === "function") {
      try {
        const handle = await win.showSaveFilePicker({ suggestedName });
        return [
          {
            kind: "fsaFile",
            handle,
            name: sanitizeSuggestedFileName(handle.name || suggestedName),
            writable: true,
          },
        ];
      } catch (err) {
        if (isAbortError(err)) return null;
      }
    }
    return [{ kind: "downloadFile", name: suggestedName }];
  }

  // intent === "save" && kind === "directory"
  if (typeof win.showDirectoryPicker === "function") {
    try {
      const handle = await win.showDirectoryPicker({ mode: "readwrite" });
      return [
        {
          kind: "fsaDir",
          handle,
          name: sanitizeSuggestedFileName(handle.name),
          writable: true,
        },
      ];
    } catch (err) {
      if (isAbortError(err)) return null;
      throw new HostClientError(
        "Unsupported",
        "Exporting directly to a local folder was blocked or is unsupported in this browser.",
      );
    }
  }
  throw new HostClientError(
    "Unsupported",
    "Exporting a folder directly to disk requires a browser with File System Access support.",
  );
}

interface StoredWebHandle {
  handleId: string;
  pid: number;
  target: WebPickedTarget;
  writable: boolean;
  revoked: boolean;
}

interface OpenWebReadHandle {
  pid: number;
  handleId: string;
  file: File;
}

type ActiveWebWriteSession =
  | {
      kind: "fsa";
      pid: number;
      handleId: string;
      writable: FsaWritableStream;
      receivedBytes: number;
    }
  | {
      kind: "download";
      pid: number;
      handleId: string;
      fileName: string;
      chunks: Uint8Array<ArrayBuffer>[];
      receivedBytes: number;
    };

function parseWebOpenPath(rawPath: string): { handleId: string; relSegments: string[] } | null {
  if (!rawPath || rawPath.includes("\0") || rawPath.includes("\\")) {
    return null;
  }
  const parts = rawPath.split("/").filter((s) => s.length > 0);
  if (parts.length < 2 || parts[0] !== "open") return null;
  const handleId = parts[1]!;
  if (!handleId.startsWith(WEB_HANDLE_PREFIX)) return null;
  const rel = parts.slice(2);
  for (const seg of rel) {
    if (seg === "." || seg === "..") {
      throw new HostClientError("InvalidInput", `invalid path segment '${seg}'`);
    }
  }
  return { handleId, relSegments: rel };
}

function triggerBrowserDownload(fileName: string, chunks: Uint8Array<ArrayBuffer>[]): void {
  const blob = new Blob(chunks, { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = sanitizeSuggestedFileName(fileName);
  anchor.rel = "noopener";
  anchor.style.position = "fixed";
  anchor.style.opacity = "0";
  anchor.style.pointerEvents = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 60_000);
}

export class WebPickedFileStore {
  private handles = new Map<string, StoredWebHandle>();
  private readHandles = new Map<number, OpenWebReadHandle>();
  private writeSessions = new Map<string, ActiveWebWriteSession>();
  private nextReadHandleId = WEB_READ_HANDLE_BASE;
  private nextWriteSessionSeq = 1;

  isWebPath(path: string): boolean {
    if (!path || path.includes("\0") || path.includes("\\")) return false;
    const parts = path.split("/").filter((s) => s.length > 0);
    return parts.length >= 2 && parts[0] === "open" && parts[1]!.startsWith(WEB_HANDLE_PREFIX);
  }

  isWebReadHandle(handleId: number): boolean {
    return Number.isInteger(handleId) && handleId >= WEB_READ_HANDLE_BASE;
  }

  isWebWriteSession(sessionId: string): boolean {
    return sessionId.startsWith(WEB_WRITE_SESSION_PREFIX);
  }

  isWebHandleId(handleId: string): boolean {
    return handleId.startsWith(WEB_HANDLE_PREFIX);
  }

  grantTargets(pid: number, targets: WebPickedTarget[]): PickedHandleInfo[] {
    const out: PickedHandleInfo[] = [];
    for (const target of targets) {
      const handleId = mintRandomWebHandleId();
      const isDir = target.kind === "roDir" || target.kind === "fsaDir";
      const writable =
        target.kind === "downloadFile"
          ? true
          : target.kind === "fsaFile" || target.kind === "fsaDir"
            ? target.writable
            : false;
      this.handles.set(handleId, {
        handleId,
        pid,
        target,
        writable,
        revoked: false,
      });
      out.push({
        handleId,
        kind: isDir ? "directory" : "file",
        path: `/open/${handleId}`,
        displayName: target.name,
        writable,
        persistent: false,
        spaceHex: null,
        size: target.kind === "roFile" ? target.file.size : null,
      });
    }
    return out;
  }

  listMountsForPid(pid: number): VfsMountInfo[] {
    const out: VfsMountInfo[] = [];
    for (const entry of this.handles.values()) {
      if (entry.pid === pid && !entry.revoked) {
        out.push({
          mountPoint: `/open/${entry.handleId}`,
          readonly: !entry.writable,
          source: "device-web",
        });
      }
    }
    return out;
  }

  revokeHandle(pid: number, handleId: string): boolean {
    const entry = this.handles.get(handleId);
    if (!entry || entry.pid !== pid) return false;
    entry.revoked = true;
    this.handles.delete(handleId);
    this.cleanupHandleResources(handleId);
    return true;
  }

  revokeAllForPid(pid: number): void {
    for (const [handleId, entry] of this.handles.entries()) {
      if (entry.pid === pid) {
        entry.revoked = true;
        this.handles.delete(handleId);
        this.cleanupHandleResources(handleId);
      }
    }
  }

  disposeAll(): void {
    for (const [handleId, entry] of this.handles.entries()) {
      entry.revoked = true;
      this.cleanupHandleResources(handleId);
    }
    this.handles.clear();
  }

  private cleanupHandleResources(handleId: string): void {
    for (const [rhId, rh] of this.readHandles.entries()) {
      if (rh.handleId === handleId) {
        this.readHandles.delete(rhId);
      }
    }
    for (const [sid, sess] of this.writeSessions.entries()) {
      if (sess.handleId === handleId) {
        this.writeSessions.delete(sid);
        if (sess.kind === "fsa") {
          void sess.writable.abort?.().catch(() => {});
        }
      }
    }
  }

  private resolveOwned(
    pid: number,
    rawPath: string,
  ): { entry: StoredWebHandle; relSegments: string[]; normalizedPath: string } {
    const parsed = parseWebOpenPath(rawPath);
    if (!parsed) {
      throw new HostClientError("NotFound", `path '${rawPath}' not found`);
    }
    const entry = this.handles.get(parsed.handleId);
    if (!entry || entry.revoked || entry.pid !== pid) {
      throw new HostClientError("PermissionDenied", "picked device handle was revoked or not owned");
    }
    const normalizedPath =
      parsed.relSegments.length === 0
        ? `/open/${parsed.handleId}`
        : `/open/${parsed.handleId}/${parsed.relSegments.join("/")}`;
    return { entry, relSegments: parsed.relSegments, normalizedPath };
  }

  private async resolveFsaNode(
    root: FsaDirectoryHandle,
    relSegments: string[],
  ): Promise<FsaFileHandle | FsaDirectoryHandle> {
    if (relSegments.length === 0) return root;
    let dir = root;
    for (let i = 0; i < relSegments.length - 1; i += 1) {
      try {
        dir = await dir.getDirectoryHandle(relSegments[i]!, { create: false });
      } catch {
        throw new HostClientError("NotFound", `directory '${relSegments[i]}' not found`);
      }
    }
    const leaf = relSegments[relSegments.length - 1]!;
    try {
      return await dir.getFileHandle(leaf, { create: false });
    } catch {
      try {
        return await dir.getDirectoryHandle(leaf, { create: false });
      } catch {
        throw new HostClientError("NotFound", `entry '${leaf}' not found`);
      }
    }
  }

  private async resolveReadableFile(entry: StoredWebHandle, relSegments: string[]): Promise<File> {
    const { target } = entry;
    if (target.kind === "roFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single file handle has no subpaths");
      }
      return target.file;
    }
    if (target.kind === "fsaFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single file handle has no subpaths");
      }
      return target.handle.getFile();
    }
    if (target.kind === "downloadFile") {
      throw new HostClientError("NotFound", "download save handle is write-only");
    }
    if (target.kind === "roDir") {
      const rel = relSegments.join("/");
      const file = target.files.get(rel);
      if (!file) {
        if (target.dirs.has(rel)) {
          throw new HostClientError("IsADirectory", `path '${rel}' is a directory`);
        }
        throw new HostClientError("NotFound", `file '${rel}' not found`);
      }
      return file;
    }
    // fsaDir
    if (relSegments.length === 0) {
      throw new HostClientError("IsADirectory", "cannot open directory as file");
    }
    const node = await this.resolveFsaNode(target.handle, relSegments);
    if (node.kind !== "file") {
      throw new HostClientError("IsADirectory", "cannot open directory as file");
    }
    return node.getFile();
  }

  async stat(pid: number, rawPath: string): Promise<Record<string, unknown>> {
    const { entry, relSegments, normalizedPath } = this.resolveOwned(pid, rawPath);
    const { target } = entry;
    if (target.kind === "roFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single file handle has no subpaths");
      }
      return { path: normalizedPath, kind: "File", size: target.file.size, readonly: true };
    }
    if (target.kind === "fsaFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single file handle has no subpaths");
      }
      const file = await target.handle.getFile().catch(() => null);
      return {
        path: normalizedPath,
        kind: "File",
        size: file ? file.size : 0,
        readonly: !entry.writable,
      };
    }
    if (target.kind === "downloadFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single file handle has no subpaths");
      }
      return { path: normalizedPath, kind: "File", size: 0, readonly: false };
    }
    if (target.kind === "roDir") {
      const rel = relSegments.join("/");
      if (target.dirs.has(rel)) {
        return { path: normalizedPath, kind: "Directory", size: 0, readonly: true };
      }
      const file = target.files.get(rel);
      if (file) {
        return { path: normalizedPath, kind: "File", size: file.size, readonly: true };
      }
      throw new HostClientError("NotFound", `path '${normalizedPath}' not found`);
    }
    // fsaDir
    const node = await this.resolveFsaNode(target.handle, relSegments);
    if (node.kind === "directory") {
      return { path: normalizedPath, kind: "Directory", size: 0, readonly: !entry.writable };
    }
    const file = await node.getFile();
    return { path: normalizedPath, kind: "File", size: file.size, readonly: !entry.writable };
  }

  async readdir(pid: number, rawPath: string): Promise<Array<Record<string, unknown>>> {
    const { entry, relSegments } = this.resolveOwned(pid, rawPath);
    const { target } = entry;
    if (target.kind === "roFile" || target.kind === "fsaFile" || target.kind === "downloadFile") {
      throw new HostClientError("NotADirectory", "cannot list a single file handle");
    }
    if (target.kind === "roDir") {
      const prefix = relSegments.join("/");
      if (!target.dirs.has(prefix)) {
        throw new HostClientError("NotFound", `directory '${rawPath}' not found`);
      }
      const seen = new Map<string, Record<string, unknown>>();
      const prefixWithSlash = prefix ? `${prefix}/` : "";
      for (const d of target.dirs) {
        if (!d || d === prefix) continue;
        if (prefixWithSlash && !d.startsWith(prefixWithSlash)) continue;
        const rest = prefixWithSlash ? d.slice(prefixWithSlash.length) : d;
        const firstSeg = rest.split("/")[0]!;
        if (!seen.has(firstSeg)) {
          seen.set(firstSeg, { name: firstSeg, kind: "Directory", size: 0, readonly: true });
        }
      }
      for (const [fPath, file] of target.files.entries()) {
        if (prefixWithSlash && !fPath.startsWith(prefixWithSlash)) continue;
        const rest = prefixWithSlash ? fPath.slice(prefixWithSlash.length) : fPath;
        if (rest.includes("/")) continue;
        seen.set(rest, { name: rest, kind: "File", size: file.size, readonly: true });
      }
      return Array.from(seen.values()).sort((a, b) =>
        String(a.name).localeCompare(String(b.name)),
      );
    }
    // fsaDir
    const node = await this.resolveFsaNode(target.handle, relSegments);
    if (node.kind !== "directory") {
      throw new HostClientError("NotADirectory", "path is not a directory");
    }
    const out: Array<Record<string, unknown>> = [];
    for await (const child of node.values()) {
      if (child.kind === "directory") {
        out.push({
          name: child.name,
          kind: "Directory",
          size: 0,
          readonly: !entry.writable,
        });
      } else {
        const f = await child.getFile().catch(() => null);
        out.push({
          name: child.name,
          kind: "File",
          size: f ? f.size : 0,
          readonly: !entry.writable,
        });
      }
    }
    out.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    return out;
  }

  async read(pid: number, rawPath: string): Promise<Uint8Array> {
    const { entry, relSegments } = this.resolveOwned(pid, rawPath);
    const file = await this.resolveReadableFile(entry, relSegments);
    if (file.size > MAX_DIRECT_READ_BYTES) {
      throw new HostClientError(
        "ResourceExhausted",
        `file size ${file.size} exceeds single-read cap ${MAX_DIRECT_READ_BYTES}; use streaming open/readRange`,
      );
    }
    return new Uint8Array(await file.arrayBuffer());
  }

  async open(pid: number, rawPath: string, writable: boolean): Promise<number> {
    const { entry, relSegments } = this.resolveOwned(pid, rawPath);
    if (writable && !entry.writable) {
      throw new HostClientError("ReadOnly", "picked device handle is read-only");
    }
    const file = await this.resolveReadableFile(entry, relSegments);
    const rhId = this.nextReadHandleId++;
    this.readHandles.set(rhId, { pid, handleId: entry.handleId, file });
    return rhId;
  }

  async readRange(
    pid: number,
    readHandleId: number,
    offset: number,
    len: number,
  ): Promise<{ data: Uint8Array; totalSize: number; eof: boolean }> {
    const rh = this.readHandles.get(readHandleId);
    if (!rh || rh.pid !== pid) {
      throw new HostClientError("NotFound", `open handle ${readHandleId} not found`);
    }
    const owner = this.handles.get(rh.handleId);
    if (!owner || owner.revoked || owner.pid !== pid) {
      this.readHandles.delete(readHandleId);
      throw new HostClientError("PermissionDenied", "picked device handle was revoked");
    }
    const totalSize = rh.file.size;
    const start = Math.max(0, Math.min(Math.floor(offset), totalSize));
    const clampedLen = Math.max(0, Math.min(Math.floor(len), MAX_CHUNK_BYTES));
    const end = Math.min(totalSize, start + clampedLen);
    const data =
      end > start
        ? new Uint8Array(await rh.file.slice(start, end).arrayBuffer())
        : new Uint8Array(0);
    return {
      data,
      totalSize,
      eof: end >= totalSize,
    };
  }

  close(pid: number, readHandleId: number): void {
    const rh = this.readHandles.get(readHandleId);
    if (rh && rh.pid === pid) {
      this.readHandles.delete(readHandleId);
    }
  }

  async write(pid: number, rawPath: string, data: Uint8Array): Promise<void> {
    const sess = await this.beginWrite(pid, rawPath, data.byteLength);
    try {
      let offset = 0;
      while (offset < data.byteLength) {
        const slice = data.subarray(offset, Math.min(data.byteLength, offset + CHUNK_BYTES_HINT));
        await this.writeChunk(pid, sess.sessionId, offset, slice);
        offset += slice.byteLength;
      }
      await this.commitWrite(pid, sess.sessionId);
    } catch (err) {
      await this.abortWrite(pid, sess.sessionId).catch(() => {});
      throw err;
    }
  }

  async beginWrite(
    pid: number,
    rawPath: string,
    totalSize: number | null,
  ): Promise<{ sessionId: string; maxChunkBytes: number; chunkBytesHint: number }> {
    const { entry, relSegments } = this.resolveOwned(pid, rawPath);
    if (!entry.writable) {
      throw new HostClientError("ReadOnly", "picked device handle is read-only");
    }
    const sessionId = `${WEB_WRITE_SESSION_PREFIX}${this.nextWriteSessionSeq++}`;
    const { target } = entry;

    if (target.kind === "downloadFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single save file handle has no subpaths");
      }
      if (totalSize !== null && totalSize > MAX_DOWNLOAD_FALLBACK_BYTES) {
        throw new HostClientError(
          "ResourceExhausted",
          `browser download fallback exceeds ${MAX_DOWNLOAD_FALLBACK_BYTES} bytes cap; use a browser with direct disk streaming or desktop app`,
        );
      }
      this.writeSessions.set(sessionId, {
        kind: "download",
        pid,
        handleId: entry.handleId,
        fileName: target.name,
        chunks: [],
        receivedBytes: 0,
      });
      return { sessionId, maxChunkBytes: MAX_CHUNK_BYTES, chunkBytesHint: CHUNK_BYTES_HINT };
    }

    if (target.kind === "fsaFile") {
      if (relSegments.length > 0) {
        throw new HostClientError("NotADirectory", "single save file handle has no subpaths");
      }
      const writable = await target.handle.createWritable({ keepExistingData: false });
      this.writeSessions.set(sessionId, {
        kind: "fsa",
        pid,
        handleId: entry.handleId,
        writable,
        receivedBytes: 0,
      });
      return { sessionId, maxChunkBytes: MAX_CHUNK_BYTES, chunkBytesHint: CHUNK_BYTES_HINT };
    }

    if (target.kind === "fsaDir") {
      if (relSegments.length === 0) {
        throw new HostClientError("IsADirectory", "cannot write file bytes directly to directory root");
      }
      let dir = target.handle;
      for (let i = 0; i < relSegments.length - 1; i += 1) {
        dir = await dir.getDirectoryHandle(relSegments[i]!, { create: true });
      }
      const fileName = relSegments[relSegments.length - 1]!;
      const fileHandle = await dir.getFileHandle(fileName, { create: true });
      const writable = await fileHandle.createWritable({ keepExistingData: false });
      this.writeSessions.set(sessionId, {
        kind: "fsa",
        pid,
        handleId: entry.handleId,
        writable,
        receivedBytes: 0,
      });
      return { sessionId, maxChunkBytes: MAX_CHUNK_BYTES, chunkBytesHint: CHUNK_BYTES_HINT };
    }

    throw new HostClientError("ReadOnly", "picked device handle is read-only");
  }

  async writeChunk(
    pid: number,
    sessionId: string,
    offset: number,
    data: Uint8Array,
  ): Promise<{ sessionId: string; receivedBytes: number }> {
    const sess = this.writeSessions.get(sessionId);
    if (!sess || sess.pid !== pid) {
      throw new HostClientError("NotFound", `write session '${sessionId}' not found`);
    }
    const owner = this.handles.get(sess.handleId);
    if (!owner || owner.revoked || owner.pid !== pid) {
      await this.abortWrite(pid, sessionId).catch(() => {});
      throw new HostClientError("PermissionDenied", "picked device handle was revoked");
    }
    if (data.byteLength > MAX_CHUNK_BYTES) {
      throw new HostClientError("InvalidInput", `chunk exceeds ${MAX_CHUNK_BYTES} byte limit`);
    }
    if (offset !== sess.receivedBytes) {
      throw new HostClientError(
        "InvalidInput",
        `non-sequential chunk offset ${offset} (expected ${sess.receivedBytes})`,
      );
    }
    if (sess.kind === "fsa") {
      if (data.byteLength > 0) {
        await sess.writable.write({ type: "write", position: offset, data });
        sess.receivedBytes += data.byteLength;
      }
      return { sessionId, receivedBytes: sess.receivedBytes };
    }
    if (sess.receivedBytes + data.byteLength > MAX_DOWNLOAD_FALLBACK_BYTES) {
      await this.abortWrite(pid, sessionId).catch(() => {});
      throw new HostClientError(
        "ResourceExhausted",
        `browser download fallback exceeds ${MAX_DOWNLOAD_FALLBACK_BYTES} byte cap`,
      );
    }
    if (data.byteLength > 0) {
      const copy = new Uint8Array(new ArrayBuffer(data.byteLength));
      copy.set(data);
      sess.chunks.push(copy);
      sess.receivedBytes += copy.byteLength;
    }
    return { sessionId, receivedBytes: sess.receivedBytes };
  }

  async commitWrite(pid: number, sessionId: string): Promise<string | null> {
    const sess = this.writeSessions.get(sessionId);
    if (!sess || sess.pid !== pid) {
      throw new HostClientError("NotFound", `write session '${sessionId}' not found`);
    }
    const owner = this.handles.get(sess.handleId);
    if (!owner || owner.revoked || owner.pid !== pid) {
      await this.abortWrite(pid, sessionId).catch(() => {});
      throw new HostClientError("PermissionDenied", "picked device handle was revoked");
    }
    this.writeSessions.delete(sessionId);
    if (sess.kind === "fsa") {
      await sess.writable.close();
      return null;
    }
    triggerBrowserDownload(sess.fileName, sess.chunks);
    return null;
  }

  async abortWrite(pid: number, sessionId: string): Promise<void> {
    const sess = this.writeSessions.get(sessionId);
    if (!sess || sess.pid !== pid) return;
    this.writeSessions.delete(sessionId);
    if (sess.kind === "fsa") {
      await sess.writable.abort?.().catch(() => {});
    }
  }

  async mkdir(pid: number, rawPath: string): Promise<void> {
    const { entry, relSegments } = this.resolveOwned(pid, rawPath);
    if (!entry.writable || entry.target.kind !== "fsaDir") {
      throw new HostClientError("ReadOnly", "directory creation is not allowed on this handle");
    }
    let dir = entry.target.handle;
    for (const seg of relSegments) {
      dir = await dir.getDirectoryHandle(seg, { create: true });
    }
  }
}
