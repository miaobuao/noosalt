import {
  isSpaceKernelError,
  type CallOptions,
  type SpaceStatusSummary,
  type FsBeginWriteOptions,
  type FsDirEntry,
  type FsFileTip,
  type FsMountInfo,
  type FsReadChunk,
  type FsStat,
  type FsWriteChunkAck,
  type FsWriteSession,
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

export type SpacePartitionName = "data" | ".meta";

export interface ParsedSpacePath {
  spaceHex: string;
  partition: SpacePartitionName | null;
  relativePath: string;
  canonicalPath: string;
}

export interface TransferFsAdapter {
  stat(path: string, opts?: CallOptions): Promise<Pick<FsStat, "kind" | "size">>;
  readdir(path: string, opts?: CallOptions): Promise<FsDirEntry[]>;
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
  ): Promise<FsReadChunk>;
  close(handleId: number, opts?: CallOptions): Promise<void>;
  beginWrite(path: string, opts?: FsBeginWriteOptions): Promise<FsWriteSession>;
  writeChunk(
    sessionId: string,
    offset: number,
    data: Uint8Array,
    opts?: CallOptions,
  ): Promise<FsWriteChunkAck>;
  commitWrite(sessionId: string, opts?: CallOptions): Promise<string | null>;
  abortWrite(sessionId: string, opts?: CallOptions): Promise<void>;
  rename(from: string, to: string, opts?: CallOptions): Promise<void>;
  remove(path: string, opts?: CallOptions): Promise<void>;
  versions?: {
    tips?(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
  };
}

export interface TransferProgress {
  completedFiles: number;
  currentPath: string;
  transferredBytes: number;
}

export interface TransferParams {
  fs: TransferFsAdapter;
  mode: TransferMode;
  sourcePath: string;
  targetDir: string;
  targetName?: string;
  overwrite?: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: TransferProgress) => void;
}

const DEFAULT_CHUNK_BYTES = 1024 * 1024;
const VOLUME_PATH_RE = /^\/spaces\/([0-9a-fA-F]{64})\/data(?:(\/.*))?$/;
const SPACE_ROOT_PATH_RE = /^\/spaces\/([0-9a-fA-F]{64})(?:\/(data|\.meta)(?:(\/.*))?)?$/;
const SPACE_MOUNT_HEX_RE = /^\/spaces\/([0-9a-fA-F]{64})(?:\/data)?$/;

export function parseSpaceHexFromMount(mountPoint: string): string | null {
  const canonical = canonicalizeFsPath(mountPoint);
  if (!canonical) return null;
  const m = SPACE_MOUNT_HEX_RE.exec(canonical);
  return m ? m[1]!.toLowerCase() : null;
}

export function parseSpacePath(fullPath: string): ParsedSpacePath | null {
  const canonical = canonicalizeFsPath(fullPath);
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
  const canonical = canonicalizeFsPath(fullPath);
  if (!canonical) return false;
  const sp = parseSpacePath(canonical);
  if (sp) {
    return sp.partition === "data";
  }
  return (
    canonical.startsWith("/domains/") ||
    canonical.startsWith("/open/")
  );
}

export function isWritableFsPath(
  fullPath: string,
  mounts: readonly Pick<FsMountInfo, "mountPoint" | "writable">[],
  spaces: readonly Pick<SpaceStatusSummary, "spaceHex" | "canWrite">[],
  cwdStatReadonly?: boolean | null,
): boolean {
  const canonical = canonicalizeFsPath(fullPath);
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

export function canonicalizeFsPath(raw: string): string | null {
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
  const canonical = canonicalizeFsPath(fullPath);
  if (!canonical) return null;
  const m = VOLUME_PATH_RE.exec(canonical);
  if (!m) return null;
  const spaceHex = m[1]!.toLowerCase();
  const rel = m[2] && m[2].length > 0 ? m[2] : "/";
  const mountRoot = `/spaces/${spaceHex}/data`;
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
  fs: TransferFsAdapter,
  sourcePath: string,
  destPath: string,
  signal?: AbortSignal,
  onBytes?: (copied: number) => void,
): Promise<number> {
  checkAborted(signal);
  const st = await fs.stat(sourcePath, { signal });
  const totalSize = typeof st.size === "number" ? st.size : 0;
  const handleId = await fs.open(sourcePath, { writable: false, signal });
  let sessionId: string | null = null;
  let committed = false;

  try {
    checkAborted(signal);
    const session = await fs.beginWrite(destPath, { totalSize, signal });
    sessionId = session.sessionId;
    const chunkSize = resolveChunkSize(session.chunkBytesHint, session.maxChunkBytes);

    let offset = 0;
    while (true) {
      checkAborted(signal);
      const chunk = await fs.readRange(handleId, offset, chunkSize, { signal });
      if (chunk.data.byteLength > 0) {
        await fs.writeChunk(session.sessionId, offset, chunk.data, { signal });
        offset += chunk.data.byteLength;
        onBytes?.(offset);
      }
      if (chunk.eof || chunk.data.byteLength === 0) {
        break;
      }
    }

    checkAborted(signal);
    await fs.commitWrite(session.sessionId, { signal });
    committed = true;
    return offset;
  } catch (err) {
    if (sessionId && !committed) {
      await fs.abortWrite(sessionId).catch(() => {});
    }
    throw err;
  } finally {
    await fs.close(handleId).catch(() => {});
  }
}

export async function transferCrossSpaceEntry(
  params: TransferParams,
): Promise<{ destinationPath: string; copiedFiles: number; transferredBytes: number }> {
  const { fs, mode, signal, onProgress } = params;
  const canonicalSource = canonicalizeFsPath(params.sourcePath);
  const canonicalTargetDir = canonicalizeFsPath(params.targetDir);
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
      await fs.stat(destinationPath, { signal });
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
    await fs.rename(canonicalSource, destinationPath, { signal });
    return { destinationPath, copiedFiles: 1, transferredBytes: 0 };
  }

  if (mode === "move" && fs.versions?.tips) {
    const srcStat = await fs.stat(canonicalSource, { signal });
    if (srcStat.kind === "File") {
      const tips = await fs.versions.tips(canonicalSource, { signal }).catch(() => []);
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
    const st = await fs.stat(src, { signal });
    if (st.kind === "Directory") {
      try {
        await fs.mkdir(dst, { signal });
      } catch (err) {
        if (!isSpaceKernelError(err, "AlreadyExists")) throw err;
      }
      const children = await fs.readdir(src, { signal });
      for (const child of children) {
        await copyRecursive(joinPath(src, child.name), joinPath(dst, child.name));
      }
      return;
    }

    const baseTransferred = transferredBytes;
    const written = await streamCopyFile(fs, src, dst, signal, (partial) => {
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
    const st = await fs.stat(target, { signal });
    if (st.kind === "Directory") {
      const children = await fs.readdir(target, { signal });
      for (const child of children) {
        await removeRecursive(joinPath(target, child.name));
      }
    }
    await fs.remove(target, { signal });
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
