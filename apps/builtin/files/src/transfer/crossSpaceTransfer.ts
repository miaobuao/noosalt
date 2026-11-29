import {
  isSpaceKernelError,
  type CallOptions,
  type SpaceStatusSummary,
  type VfsBeginWriteOptions,
  type VfsDirEntry,
  type VfsFileTip,
  type VfsMountInfo,
  type VfsReadChunk,
  type VfsStat,
  type VfsWriteChunkAck,
  type VfsWriteSession,
} from "@spacekernel/sdk";

export type TransferMode = "copy" | "move";

export type TransferErrorCode =
  | "invalid_path"
  | "volume_root"
  | "invalid_name"
  | "into_self"
  | "already_exists"
  | "unresolved_conflict"
  | "partial_move";

export class TransferError extends Error {
  readonly code: TransferErrorCode;
  readonly targetName?: string;
  readonly causeError?: unknown;

  constructor(
    code: TransferErrorCode,
    message: string,
    opts?: { targetName?: string; causeError?: unknown },
  ) {
    super(message);
    this.name = "TransferError";
    this.code = code;
    this.targetName = opts?.targetName;
    this.causeError = opts?.causeError;
  }
}

export interface ParsedVolumePath {
  spaceHex: string;
  mountRoot: string;
  relativePath: string;
  canonicalPath: string;
}

export type SpacePartitionName = "files" | "data" | "apps" | "etc" | "share";

export interface ParsedSpacePath {
  spaceHex: string;
  partition: SpacePartitionName | null;
  relativePath: string;
  canonicalPath: string;
}

export interface TransferVfsAdapter {
  stat(path: string, opts?: CallOptions): Promise<Pick<VfsStat, "kind" | "size">>;
  readdir(path: string, opts?: CallOptions): Promise<VfsDirEntry[]>;
  mkdir(path: string, opts?: CallOptions): Promise<void>;
  open(
    path: string,
    opts?: { writable?: boolean; signal?: AbortSignal },
  ): Promise<number>;
  readRange(
    handleId: number,
    offset: number,
    len: number,
    opts?: CallOptions,
  ): Promise<VfsReadChunk>;
  close(handleId: number, opts?: CallOptions): Promise<void>;
  beginWrite(path: string, opts?: VfsBeginWriteOptions): Promise<VfsWriteSession>;
  writeChunk(
    sessionId: string,
    offset: number,
    data: Uint8Array,
    opts?: CallOptions,
  ): Promise<VfsWriteChunkAck>;
  commitWrite(sessionId: string, opts?: CallOptions): Promise<string | null>;
  abortWrite(sessionId: string, opts?: CallOptions): Promise<void>;
  rename(from: string, to: string, opts?: CallOptions): Promise<void>;
  remove(path: string, opts?: CallOptions): Promise<void>;
  readTips?(path: string, opts?: CallOptions): Promise<VfsFileTip[]>;
}

export interface TransferProgress {
  completedFiles: number;
  currentPath: string;
  transferredBytes: number;
}

export interface TransferParams {
  vfs: TransferVfsAdapter;
  mode: TransferMode;
  sourcePath: string;
  targetDir: string;
  targetName?: string;
  overwrite?: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: TransferProgress) => void;
}

const DEFAULT_CHUNK_BYTES = 1024 * 1024;
const VOLUME_PATH_RE = /^\/spaces\/([0-9a-fA-F]{64})\/files(?:(\/.*))?$/;
const SPACE_ROOT_PATH_RE = /^\/spaces\/([0-9a-fA-F]{64})(?:\/(files|data|apps|etc|share)(?:(\/.*))?)?$/;
const SPACE_MOUNT_HEX_RE = /^\/spaces\/([0-9a-fA-F]{64})(?:\/files)?$/;

export function parseSpaceHexFromMount(mountPoint: string): string | null {
  const canonical = canonicalizeVfsPath(mountPoint);
  if (!canonical) return null;
  const m = SPACE_MOUNT_HEX_RE.exec(canonical);
  return m ? m[1]!.toLowerCase() : null;
}

export function parseSpacePath(fullPath: string): ParsedSpacePath | null {
  const canonical = canonicalizeVfsPath(fullPath);
  if (!canonical) return null;
  const m = SPACE_ROOT_PATH_RE.exec(canonical);
  if (!m) return null;
  const spaceHex = m[1]!.toLowerCase();
  const partition = (m[2] as SpacePartitionName | undefined) ?? null;
  const rel = m[3] && m[3].length > 0 ? m[3] : "/";
  return {
    spaceHex,
    partition,
    relativePath: rel,
    canonicalPath: canonical,
  };
}

export function isFilesPartitionPath(fullPath: string): boolean {
  const canonical = canonicalizeVfsPath(fullPath);
  if (!canonical) return false;
  const sp = parseSpacePath(canonical);
  if (sp) {
    return sp.partition === "files";
  }
  return (
    canonical === "/space" ||
    canonical.startsWith("/space/") ||
    canonical.startsWith("/domains/") ||
    canonical.startsWith("/open/")
  );
}

export function isWritableVfsPath(
  fullPath: string,
  mounts: readonly Pick<VfsMountInfo, "mountPoint" | "writable">[],
  spaces: readonly Pick<SpaceStatusSummary, "spaceHex" | "canWrite">[],
  cwdStatReadonly?: boolean | null,
): boolean {
  const canonical = canonicalizeVfsPath(fullPath);
  if (!canonical) return false;
  if (
    canonical === "/" ||
    canonical === "/spaces" ||
    canonical === "/local" ||
    canonical.startsWith("/local/") ||
    canonical === "/sys" ||
    canonical.startsWith("/sys/") ||
    canonical === "/app" ||
    canonical.startsWith("/app/") ||
    canonical === "/dev" ||
    canonical.startsWith("/dev/")
  ) {
    return false;
  }
  const sp = parseSpacePath(canonical);
  if (sp && sp.partition === null) {
    return false;
  }
  if (cwdStatReadonly === true) {
    return false;
  }
  const matching = mounts.filter(
    (mt) =>
      mt.mountPoint === "/" ||
      canonical === mt.mountPoint ||
      canonical.startsWith(`${mt.mountPoint}/`),
  );
  if (matching.length === 0) return false;
  matching.sort((a, b) => b.mountPoint.length - a.mountPoint.length);
  if (!matching[0]?.writable) return false;
  if (sp) {
    const summary = spaces.find((s) => s.spaceHex.toLowerCase() === sp.spaceHex);
    if (summary && !summary.canWrite) return false;
  }
  return true;
}

export function isSafeSegment(name: string): boolean {
  if (!name || name === "." || name === "..") return false;
  if (name.includes("/") || name.includes("\\") || name.includes("\0")) return false;
  return true;
}

export function canonicalizeVfsPath(raw: string): string | null {
  if (!raw || raw.includes("\0") || raw.includes("\\")) return null;
  const collapsed = raw.trim().replace(/\/+/g, "/");
  if (!collapsed.startsWith("/")) return null;
  const trimmed = collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : "/";
  const parts = trimmed === "/" ? [] : trimmed.slice(1).split("/");
  for (const part of parts) {
    if (!part || part === "." || part === "..") return null;
  }
  if (parts.length >= 2 && parts[0] === "spaces" && /^[0-9a-fA-F]{64}$/.test(parts[1]!)) {
    parts[1] = parts[1]!.toLowerCase();
  }
  return parts.length === 0 ? "/" : `/${parts.join("/")}`;
}

export function parseVolumePath(fullPath: string): ParsedVolumePath | null {
  const canonical = canonicalizeVfsPath(fullPath);
  if (!canonical) return null;
  const m = VOLUME_PATH_RE.exec(canonical);
  if (!m) return null;
  const spaceHex = m[1]!.toLowerCase();
  const rel = m[2] && m[2].length > 0 ? m[2] : "/";
  const mountRoot = `/spaces/${spaceHex}/files`;
  return {
    spaceHex,
    mountRoot,
    relativePath: rel,
    canonicalPath: rel === "/" ? mountRoot : `${mountRoot}${rel}`,
  };
}

/**
 * Fail-closed trust-boundary check: warns whenever transferring from a Personal
 * volume to a shared Space, OR across distinct Spaces when trust classification
 * metadata is unavailable.
 */
export function shouldWarnTrustBoundary(
  sourceSpace: Pick<SpaceStatusSummary, "isPersonal"> | null | undefined,
  targetSpace: Pick<SpaceStatusSummary, "isPersonal"> | null | undefined,
  sameVolume = false,
): boolean {
  if (sameVolume) return false;
  if (!sourceSpace || !targetSpace) return true;
  return Boolean(sourceSpace.isPersonal) && !targetSpace.isPersonal;
}

function joinPath(base: string, name: string): string {
  const cleanBase = base === "/" ? "" : base.replace(/\/+$/, "");
  const cleanName = name.replace(/^\/+/, "");
  return `${cleanBase}/${cleanName}`;
}

function baseName(fullPath: string): string {
  const trimmed = fullPath.replace(/\/+$/, "");
  const idx = trimmed.lastIndexOf("/");
  return idx < 0 ? trimmed : trimmed.slice(idx + 1);
}

function resolveChunkSize(hint: number, max: number): number {
  const safeMax = Number.isFinite(max) && max >= 1 ? Math.floor(max) : DEFAULT_CHUNK_BYTES;
  const safeHint = Number.isFinite(hint) && hint >= 1 ? Math.floor(hint) : DEFAULT_CHUNK_BYTES;
  return Math.max(1, Math.min(safeHint, safeMax));
}

function checkAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const err = new Error("Transfer cancelled");
    err.name = "AbortError";
    throw err;
  }
}

export async function streamCopyFile(
  vfs: TransferVfsAdapter,
  sourcePath: string,
  destPath: string,
  signal?: AbortSignal,
  onBytes?: (copied: number) => void,
): Promise<number> {
  checkAborted(signal);
  const st = await vfs.stat(sourcePath, { signal });
  const totalSize = typeof st.size === "number" ? st.size : 0;
  const handleId = await vfs.open(sourcePath, { writable: false, signal });
  let sessionId: string | null = null;
  let committed = false;

  try {
    checkAborted(signal);
    const session = await vfs.beginWrite(destPath, { totalSize, signal });
    sessionId = session.sessionId;
    const chunkSize = resolveChunkSize(session.chunkBytesHint, session.maxChunkBytes);

    let offset = 0;
    while (true) {
      checkAborted(signal);
      const chunk = await vfs.readRange(handleId, offset, chunkSize, { signal });
      if (chunk.data.byteLength > 0) {
        await vfs.writeChunk(session.sessionId, offset, chunk.data, { signal });
        offset += chunk.data.byteLength;
        onBytes?.(offset);
      }
      if (chunk.eof || chunk.data.byteLength === 0) {
        break;
      }
    }

    checkAborted(signal);
    await vfs.commitWrite(session.sessionId, { signal });
    committed = true;
    return offset;
  } catch (err) {
    if (sessionId && !committed) {
      await vfs.abortWrite(sessionId).catch(() => {});
    }
    throw err;
  } finally {
    await vfs.close(handleId).catch(() => {});
  }
}

export async function transferCrossSpaceEntry(
  params: TransferParams,
): Promise<{ destinationPath: string; copiedFiles: number; transferredBytes: number }> {
  const { vfs, mode, signal, onProgress } = params;
  const canonicalSource = canonicalizeVfsPath(params.sourcePath);
  const canonicalTargetDir = canonicalizeVfsPath(params.targetDir);
  if (!canonicalSource || !canonicalTargetDir) {
    throw new TransferError(
      "invalid_path",
      "Invalid source or destination path.",
    );
  }

  const srcVol = parseVolumePath(canonicalSource);
  const srcSpace = parseSpacePath(canonicalSource);
  if (
    canonicalSource === "/spaces" ||
    canonicalSource === "/local" ||
    (srcSpace && srcSpace.relativePath === "/")
  ) {
    throw new TransferError(
      "volume_root",
      "Cannot copy or move a Space partition or volume root.",
    );
  }

  const name = params.targetName !== undefined ? params.targetName.trim() : baseName(canonicalSource);
  if (!isSafeSegment(name)) {
    throw new TransferError("invalid_name", "Invalid destination name.");
  }

  const destinationPath = joinPath(canonicalTargetDir, name);
  if (
    destinationPath === canonicalSource ||
    destinationPath.startsWith(`${canonicalSource}/`)
  ) {
    throw new TransferError(
      "into_self",
      "Cannot copy or move an item into itself.",
    );
  }

  if (!params.overwrite) {
    let destExists = false;
    try {
      await vfs.stat(destinationPath, { signal });
      destExists = true;
    } catch {
      destExists = false;
    }
    if (destExists) {
      throw new TransferError(
        "already_exists",
        `Destination already exists: ${name}`,
        { targetName: name },
      );
    }
  }

  const dstVol = parseVolumePath(destinationPath);
  if (mode === "move" && srcVol && dstVol && srcVol.spaceHex === dstVol.spaceHex) {
    await vfs.rename(canonicalSource, destinationPath, { signal });
    return { destinationPath, copiedFiles: 1, transferredBytes: 0 };
  }

  if (mode === "move" && vfs.readTips) {
    const srcStat = await vfs.stat(canonicalSource, { signal });
    if (srcStat.kind === "File") {
      const tips = await vfs.readTips(canonicalSource, { signal }).catch(() => []);
      if (tips.length > 1) {
        throw new TransferError(
          "unresolved_conflict",
          "Resolve file conflicts before moving this file across Spaces so sibling versions are not lost.",
        );
      }
    }
  }

  let copiedFiles = 0;
  let transferredBytes = 0;

  async function copyRecursive(src: string, dst: string): Promise<void> {
    checkAborted(signal);
    const st = await vfs.stat(src, { signal });
    if (st.kind === "Directory") {
      try {
        await vfs.mkdir(dst, { signal });
      } catch (err) {
        if (!isSpaceKernelError(err, "AlreadyExists")) throw err;
      }
      const children = await vfs.readdir(src, { signal });
      for (const child of children) {
        await copyRecursive(joinPath(src, child.name), joinPath(dst, child.name));
      }
      return;
    }

    const baseTransferred = transferredBytes;
    const written = await streamCopyFile(vfs, src, dst, signal, (partial) => {
      onProgress?.({
        completedFiles: copiedFiles,
        currentPath: dst,
        transferredBytes: baseTransferred + partial,
      });
    });
    copiedFiles += 1;
    transferredBytes = baseTransferred + written;
    onProgress?.({
      completedFiles: copiedFiles,
      currentPath: dst,
      transferredBytes,
    });
  }

  async function removeRecursive(target: string): Promise<void> {
    const st = await vfs.stat(target, { signal });
    if (st.kind === "Directory") {
      const children = await vfs.readdir(target, { signal });
      for (const child of children) {
        await removeRecursive(joinPath(target, child.name));
      }
    }
    await vfs.remove(target, { signal });
  }

  await copyRecursive(canonicalSource, destinationPath);

  if (mode === "move") {
    try {
      await removeRecursive(canonicalSource);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new TransferError(
        "partial_move",
        `Copied to destination, but could not remove all source items (${detail}).`,
        { causeError: err },
      );
    }
  }

  return { destinationPath, copiedFiles, transferredBytes };
}
