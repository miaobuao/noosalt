import { SpaceKernelError } from "./errors.ts";
import type {
  CallOptions,
  FsBeginWriteOptions,
  FsCopyStreamOptions,
  FsCopyStreamResult,
  FsReadChunk,
  FsStat,
  FsWriteChunkAck,
  FsWriteSession,
  SpaceKernelApi,
} from "./types.ts";

/**
 * Formats a long hex identifier (e.g., Space ID, user ID, version hash) into
 * a compact `head…tail` representation while leaving short strings untouched.
 */
export function shortHex(hex: string, head = 6, tail = 4): string {
  const clean = String(hex ?? "").trim();
  const h = Math.max(0, Math.floor(head));
  const t = Math.max(0, Math.floor(tail));
  if (!clean || clean.length <= h + t + 1) return clean;
  if (t === 0) return `${clean.slice(0, h)}…`;
  return `${clean.slice(0, h)}…${clean.slice(-t)}`;
}

/**
 * Copies text to the system clipboard with a sandbox-safe hidden textarea fallback
 * for opaque iframes where `navigator.clipboard.writeText` may be blocked.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;

  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Blocked or restricted inside sandboxed iframe — fall back below.
    }
  }

  if (typeof document === "undefined" || !document.body) {
    return false;
  }

  const prevActive =
    typeof HTMLElement !== "undefined" &&
    document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;

  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  ta.style.pointerEvents = "none";

  let ok = false;
  document.body.appendChild(ta);
  try {
    ta.focus({ preventScroll: true });
    ta.select();
    ta.setSelectionRange(0, text.length);
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    ta.remove();
    if (prevActive && prevActive.isConnected) {
      try {
        prevActive.focus({ preventScroll: true });
      } catch {
        // Ignore focus restoration failures.
      }
    }
  }
  return ok;
}

const DEFAULT_READ_CHUNK_BYTES = 2 * 1024 * 1024;
const DEFAULT_COPY_CHUNK_BYTES = 512 * 1024;
const DEFAULT_MAX_COPY_CHUNK_BYTES = 1024 * 1024;

export interface ReadBytesBoundedOptions extends CallOptions {
  chunkBytes?: number;
}

/**
 * Streams a file from FS via `open` / `readRange` / `close` into memory while
 * strictly enforcing an upper byte ceiling (`maxBytes`) and abort signals.
 */
export async function readBytesBounded(
  fs: Pick<SpaceKernelApi["fs"], "open" | "readRange" | "close">,
  path: string,
  maxBytes: number,
  opts?: ReadBytesBoundedOptions,
): Promise<Uint8Array> {
  const signal = opts?.signal;
  if (signal?.aborted) {
    throw new SpaceKernelError("Cancelled", "operation cancelled");
  }
  const limit = Math.max(1, Math.floor(maxBytes));
  const chunkSize = Math.max(
    1,
    Math.floor(opts?.chunkBytes ?? DEFAULT_READ_CHUNK_BYTES),
  );
  const callOpts: CallOptions | undefined = signal ? { signal } : undefined;
  const handleId = await fs.open(path, {
    writable: false,
    ...(signal ? { signal } : {}),
  });
  try {
    const chunks: Uint8Array[] = [];
    let offset = 0;
    while (true) {
      if (signal?.aborted) {
        throw new SpaceKernelError("Cancelled", "operation cancelled");
      }
      const chunk = await fs.readRange(handleId, offset, chunkSize, callOpts);
      if (chunk.data.byteLength > 0) {
        if (offset + chunk.data.byteLength > limit) {
          throw new SpaceKernelError(
            "InvalidInput",
            "file exceeds bounded read size limit",
          );
        }
        chunks.push(new Uint8Array(chunk.data));
        offset += chunk.data.byteLength;
      }
      if (chunk.eof) {
        break;
      }
      if (chunk.data.byteLength === 0) {
        throw new SpaceKernelError(
          "Internal",
          "range read returned empty non-EOF chunk",
        );
      }
    }
    const merged = new Uint8Array(offset);
    let pos = 0;
    for (const part of chunks) {
      merged.set(part, pos);
      pos += part.byteLength;
    }
    return merged;
  } finally {
    await fs.close(handleId).catch(() => {});
  }
}

export interface FsCopyStreamAdapter {
  stat?(path: string, opts?: CallOptions): Promise<Pick<FsStat, "size">>;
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
  commitWrite(sessionId: string, opts?: CallOptions): Promise<unknown>;
  abortWrite(sessionId: string, opts?: CallOptions): Promise<void>;
  copyStream?(
    srcPath: string,
    dstPath: string,
    opts?: FsCopyStreamOptions,
  ): Promise<FsCopyStreamResult>;
}

/**
 * Canonical streaming file copy over `open`/`readRange` + `beginWrite`/`writeChunk`/`commitWrite`.
 * Enforces `signal` cancellation, optional `maxBytes` ceiling, progress reporting, and
 * guaranteed cleanup (`abortWrite` + `close`) on failure.
 */
export async function executeFsCopyStream(
  fs: Omit<FsCopyStreamAdapter, "copyStream">,
  srcPath: string,
  dstPath: string,
  opts?: FsCopyStreamOptions,
): Promise<FsCopyStreamResult> {
  const signal = opts?.signal;
  if (signal?.aborted) {
    throw new SpaceKernelError("Cancelled", "operation cancelled");
  }
  const callOpts: CallOptions | undefined = signal ? { signal } : undefined;
  const maxBytes =
    typeof opts?.maxBytes === "number" &&
    Number.isFinite(opts.maxBytes) &&
    opts.maxBytes >= 0
      ? Math.floor(opts.maxBytes)
      : null;

  let expectedTotal =
    typeof opts?.totalSize === "number" &&
    Number.isFinite(opts.totalSize) &&
    opts.totalSize >= 0
      ? opts.totalSize
      : null;
  if (expectedTotal === null && typeof fs.stat === "function") {
    try {
      const st = await fs.stat(srcPath, callOpts);
      if (typeof st.size === "number" && Number.isFinite(st.size) && st.size >= 0) {
        expectedTotal = st.size;
      }
    } catch {
      // Optional size hint; readRange reports totalSize on first chunk.
    }
  }
  if (maxBytes !== null && expectedTotal !== null && expectedTotal > maxBytes) {
    throw new SpaceKernelError(
      "QuotaExceeded",
      "stream copy exceeds maximum byte limit",
    );
  }

  const readHandle = await fs.open(srcPath, { writable: false, signal });
  let sessionId: string | null = null;
  let committed = false;
  try {
    if (signal?.aborted) {
      throw new SpaceKernelError("Cancelled", "operation cancelled");
    }
    const beginOpts: FsBeginWriteOptions = {
      ...(opts?.expectedVersionHex !== undefined
        ? { expectedVersionHex: opts.expectedVersionHex }
        : {}),
      ...(expectedTotal !== null ? { totalSize: expectedTotal } : {}),
      ...(signal ? { signal } : {}),
    };
    const session = await fs.beginWrite(dstPath, beginOpts);
    sessionId = session.sessionId;
    const rawHint =
      typeof opts?.chunkBytes === "number" && opts.chunkBytes > 0
        ? opts.chunkBytes
        : session.chunkBytesHint > 0
          ? session.chunkBytesHint
          : DEFAULT_COPY_CHUNK_BYTES;
    const rawMax =
      session.maxChunkBytes > 0 ? session.maxChunkBytes : DEFAULT_MAX_COPY_CHUNK_BYTES;
    const chunkSize = Math.max(1, Math.min(Math.floor(rawHint), Math.floor(rawMax)));

    let offset = 0;
    let knownTotal = expectedTotal;
    opts?.onProgress?.(0, knownTotal);

    while (true) {
      if (signal?.aborted) {
        throw new SpaceKernelError("Cancelled", "operation cancelled");
      }
      const chunk = await fs.readRange(readHandle, offset, chunkSize, callOpts);
      if (
        typeof chunk.totalSize === "number" &&
        Number.isFinite(chunk.totalSize) &&
        (knownTotal === null || chunk.totalSize > knownTotal)
      ) {
        knownTotal = chunk.totalSize;
      }
      if (chunk.data.byteLength > 0) {
        if (maxBytes !== null && offset + chunk.data.byteLength > maxBytes) {
          throw new SpaceKernelError(
            "QuotaExceeded",
            "stream copy exceeds maximum byte limit",
          );
        }
        if (signal?.aborted) {
          throw new SpaceKernelError("Cancelled", "operation cancelled");
        }
        await fs.writeChunk(session.sessionId, offset, chunk.data, callOpts);
        offset += chunk.data.byteLength;
        opts?.onProgress?.(
          offset,
          knownTotal === null ? null : Math.max(knownTotal, offset),
        );
      }
      if (chunk.eof) {
        break;
      }
      if (chunk.data.byteLength === 0) {
        if (opts?.rejectEmptyNonEof) {
          throw new SpaceKernelError(
            "Internal",
            "range read returned empty non-EOF chunk",
          );
        }
        break;
      }
    }

    if (signal?.aborted) {
      throw new SpaceKernelError("Cancelled", "operation cancelled");
    }
    const rawVersion = await fs.commitWrite(session.sessionId, callOpts);
    committed = true;
    return {
      bytesCopied: offset,
      versionHex: typeof rawVersion === "string" ? rawVersion : null,
    };
  } finally {
    if (sessionId !== null && !committed) {
      await fs.abortWrite(sessionId).catch(() => {});
    }
    await fs.close(readHandle).catch(() => {});
  }
}

/**
 * Delegates to `fs.copyStream` when present on the adapter (such as `spacekernel.fs`),
 * falling back to `executeFsCopyStream` for minimal mock FS adapters.
 */
export function copyFsStream(
  fs: FsCopyStreamAdapter,
  srcPath: string,
  dstPath: string,
  opts?: FsCopyStreamOptions,
): Promise<FsCopyStreamResult> {
  if (typeof fs.copyStream === "function") {
    return fs.copyStream(srcPath, dstPath, opts);
  }
  return executeFsCopyStream(fs, srcPath, dstPath, opts);
}
