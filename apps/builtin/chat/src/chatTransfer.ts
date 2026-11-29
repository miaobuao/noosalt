import {
  SpaceKernelError,
  type CallOptions,
  type SpaceKernelApi,
  type OpenTarget,
} from "@spacekernel/sdk";
import type { ChatAttachmentFile } from "./draftStore.ts";
import {
  getImageMimeType,
  isImageFileName,
  isMotionPhotoBytes,
  parseImageDimensionsFromBytes,
  sanitizeImageMeta,
  type ImageMeta,
} from "@spacekernel/media-viewer";
import {
  parseWavMeta,
  sanitizeAudioMeta,
  type ConversationAudioMeta,
} from "./audioCodec.ts";
import type { ConversationAttachmentRef } from "./chatModel.ts";
import { isSafeConversationAttachmentPath } from "./chatStore.ts";

const DEFAULT_CHUNK_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_CHUNK_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_PLAYBACK_BYTES = 32 * 1024 * 1024;

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new SpaceKernelError("Cancelled", "operation cancelled");
  }
}

function resolveChunkSize(hint: number, max: number): number {
  const safeMax =
    Number.isFinite(max) && max >= 1 ? Math.floor(max) : DEFAULT_MAX_CHUNK_BYTES;
  const safeHint =
    Number.isFinite(hint) && hint >= 1 ? Math.floor(hint) : DEFAULT_CHUNK_BYTES;
  return Math.max(1, Math.min(safeHint, safeMax));
}

function sanitizeAttachmentFileName(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? "attachment.bin";
  const cleaned = base.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 96);
  return cleaned || "attachment.bin";
}

export type AttachmentUploadVfs = Pick<
  SpaceKernelApi["vfs"],
  "mkdir" | "beginWrite" | "writeChunk" | "commitWrite" | "abortWrite"
>;

export type AttachmentDownloadVfs = Pick<
  SpaceKernelApi["vfs"],
  "open" | "readRange" | "close"
>;

/**
 * Streams an attachment directly into the conversation's VFS `attachments/` folder
 * using generic `api.vfs` streaming write primitives (`beginWrite`/`writeChunk`/`commitWrite`).
 */
export async function streamUploadAttachment(
  vfs: AttachmentUploadVfs,
  conversationRootPath: string,
  clientMessageId: string,
  attachment: ChatAttachmentFile,
  opts?: CallOptions & {
    audioMeta?: ConversationAudioMeta;
    imageMeta?: ImageMeta;
  },
): Promise<ConversationAttachmentRef> {
  throwIfAborted(opts?.signal);
  const root = conversationRootPath.replace(/\/+$/, "");
  const attachmentsDir = `${root}/attachments`;
  try {
    await vfs.mkdir(attachmentsDir, opts);
  } catch {
    // Directory may already exist.
  }
  const safeName = sanitizeAttachmentFileName(attachment.name);
  const destPath = `${attachmentsDir}/${clientMessageId}_${safeName}`;
  const totalSize = attachment.bytes.byteLength;
  const resolvedAudioMeta =
    sanitizeAudioMeta(opts?.audioMeta) ??
    (() => {
      if (!attachment.name.toLowerCase().endsWith(".wav")) return undefined;
      const parsed = parseWavMeta(attachment.bytes);
      return parsed
        ? { durationMs: parsed.durationMs, peaks: parsed.peaks }
        : undefined;
    })();
  const resolvedImageMeta =
    sanitizeImageMeta(opts?.imageMeta) ??
    (() => {
      if (!isImageFileName(attachment.name)) return undefined;
      const parsed = parseImageDimensionsFromBytes(attachment.bytes);
      if (!parsed) return undefined;
      const mime = getImageMimeType(attachment.name) ?? undefined;
      const motionPhoto = isMotionPhotoBytes(attachment.bytes);
      return sanitizeImageMeta({
        ...parsed,
        mime,
        ...(motionPhoto ? { motionPhoto: true } : {}),
      });
    })();
  const session = await vfs.beginWrite(destPath, {
    totalSize,
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  const chunkSize = resolveChunkSize(
    session.chunkBytesHint,
    session.maxChunkBytes,
  );
  let committed = false;
  try {
    let offset = 0;
    while (offset < totalSize) {
      throwIfAborted(opts?.signal);
      const end = Math.min(totalSize, offset + chunkSize);
      const chunk = attachment.bytes.slice(offset, end);
      await vfs.writeChunk(session.sessionId, offset, chunk, opts);
      offset = end;
    }
    throwIfAborted(opts?.signal);
    await vfs.commitWrite(session.sessionId, opts);
    committed = true;
    return {
      name: attachment.name,
      path: destPath,
      size: totalSize,
      ...(resolvedAudioMeta ? { audioMeta: resolvedAudioMeta } : {}),
      ...(resolvedImageMeta ? { imageMeta: resolvedImageMeta } : {}),
    };
  } catch (err) {
    if (!committed) {
      await vfs.abortWrite(session.sessionId).catch(() => {});
    }
    throw err;
  }
}

export interface StreamSaveAttachmentParams {
  path: string;
  fileName: string;
  expectedSize?: number;
  conversationRootPath?: string;
}

function validateAttachmentReadPath(path: string, conversationRootPath?: string): void {
  if (conversationRootPath) {
    if (!isSafeConversationAttachmentPath(path, conversationRootPath)) {
      throw new SpaceKernelError(
        "PermissionDenied",
        "attachment path escapes conversation attachments directory",
      );
    }
    return;
  }
  if (
    !path.startsWith("/") ||
    path.includes("\\") ||
    path.includes("\0") ||
    path.includes("//") ||
    path.split("/").some((seg) => seg === "." || seg === "..") ||
    !path.includes("/attachments/")
  ) {
    throw new SpaceKernelError("PermissionDenied", "unsafe attachment path");
  }
}

/**
 * Streams an attachment from VFS (`open`/`readRange`/`close`) into the host Save-As stream.
 */
export async function streamSaveAttachment(
  vfs: AttachmentDownloadVfs,
  sys: Pick<
    SpaceKernelApi["sys"],
    "beginSaveAs" | "writeSaveAsChunk" | "commitSaveAsStream" | "abortSaveAs"
  >,
  params: StreamSaveAttachmentParams,
  opts?: CallOptions,
): Promise<OpenTarget | null> {
  throwIfAborted(opts?.signal);
  validateAttachmentReadPath(params.path, params.conversationRootPath);
  const session = await sys.beginSaveAs(params.fileName, {
    ...(params.expectedSize !== undefined
      ? { totalSize: params.expectedSize }
      : {}),
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  if (!session) {
    return null;
  }
  const chunkSize = resolveChunkSize(
    session.chunkBytesHint,
    session.maxChunkBytes,
  );
  const handleId = await vfs.open(params.path, {
    writable: false,
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  let committed = false;
  try {
    let offset = 0;
    while (true) {
      throwIfAborted(opts?.signal);
      const chunk = await vfs.readRange(handleId, offset, chunkSize, opts);
      if (chunk.data.byteLength > 0) {
        throwIfAborted(opts?.signal);
        await sys.writeSaveAsChunk(session.sessionId, offset, chunk.data, opts);
        offset += chunk.data.byteLength;
      }
      if (chunk.eof) {
        break;
      }
      if (chunk.data.byteLength === 0) {
        throw new SpaceKernelError(
          "Internal",
          "attachment range read returned empty non-EOF chunk",
        );
      }
    }
    throwIfAborted(opts?.signal);
    const target = await sys.commitSaveAsStream(session.sessionId, opts);
    committed = true;
    return target;
  } catch (err) {
    if (!committed) {
      await sys.abortSaveAs(session.sessionId).catch(() => {});
    }
    throw err;
  } finally {
    await vfs.close(handleId).catch(() => {});
  }
}

/**
 * Streams an attachment from VFS (`open`/`readRange`/`close`) into memory for
 * inline media playback (e.g. Universal Audio Card), strictly enforcing safe
 * conversation attachment paths and a bounded byte limit.
 */
export async function streamReadAttachmentBytes(
  vfs: AttachmentDownloadVfs,
  params: {
    path: string;
    conversationRootPath?: string;
    maxBytes?: number;
  },
  opts?: CallOptions,
): Promise<Uint8Array> {
  throwIfAborted(opts?.signal);
  validateAttachmentReadPath(params.path, params.conversationRootPath);
  const maxBytes = Math.max(
    1,
    Math.floor(params.maxBytes ?? DEFAULT_MAX_PLAYBACK_BYTES),
  );
  const handleId = await vfs.open(params.path, {
    writable: false,
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  try {
    const chunks: Uint8Array[] = [];
    let offset = 0;
    while (true) {
      throwIfAborted(opts?.signal);
      const chunk = await vfs.readRange(
        handleId,
        offset,
        DEFAULT_CHUNK_BYTES,
        opts,
      );
      if (chunk.data.byteLength > 0) {
        if (offset + chunk.data.byteLength > maxBytes) {
          throw new SpaceKernelError(
            "InvalidInput",
            "attachment exceeds inline preview size limit",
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
          "attachment range read returned empty non-EOF chunk",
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
    await vfs.close(handleId).catch(() => {});
  }
}
