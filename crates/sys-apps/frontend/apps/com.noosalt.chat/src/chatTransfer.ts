import {
  NoosaltError,
  readAttachmentRange,
  uploadAttachmentAbort,
  uploadAttachmentBegin,
  uploadAttachmentChunk,
  uploadAttachmentCommit,
  type CallOptions,
  type ConversationAttachmentRef,
  type NoosaltApi,
  type NoosaltServiceConnection,
  type OpenTarget,
  type PickedFilePayload,
} from "@noosalt/sdk";

const DEFAULT_CHUNK_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_CHUNK_BYTES = 4 * 1024 * 1024;

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new NoosaltError("Cancelled", "operation cancelled");
  }
}

function resolveChunkSize(hint: number, max: number): number {
  const safeMax =
    Number.isFinite(max) && max >= 1 ? Math.floor(max) : DEFAULT_MAX_CHUNK_BYTES;
  const safeHint =
    Number.isFinite(hint) && hint >= 1 ? Math.floor(hint) : DEFAULT_CHUNK_BYTES;
  return Math.max(1, Math.min(safeHint, safeMax));
}

export async function streamUploadAttachment(
  conn: NoosaltServiceConnection,
  conversationId: string,
  attachment: PickedFilePayload,
  opts?: CallOptions,
): Promise<ConversationAttachmentRef> {
  throwIfAborted(opts?.signal);
  const totalSize = attachment.bytes.byteLength;
  const session = await uploadAttachmentBegin(
    conn,
    { conversationId, name: attachment.name, totalSize },
    opts,
  );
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
      await uploadAttachmentChunk(
        conn,
        { uploadId: session.uploadId, offset, bytes: chunk },
        opts,
      );
      offset = end;
    }
    throwIfAborted(opts?.signal);
    const ref = await uploadAttachmentCommit(conn, session.uploadId, opts);
    committed = true;
    return ref;
  } catch (err) {
    if (!committed) {
      // Do not pass the caller's aborted signal so host cleanup still executes.
      await uploadAttachmentAbort(conn, session.uploadId).catch(() => {});
    }
    throw err;
  }
}

export interface StreamSaveAttachmentParams {
  conversationId: string;
  resourceHex: string;
  fileName: string;
  expectedSize?: number;
}

export async function streamSaveAttachment(
  conn: NoosaltServiceConnection,
  sys: Pick<
    NoosaltApi["sys"],
    "beginSaveAs" | "writeSaveAsChunk" | "commitSaveAsStream" | "abortSaveAs"
  >,
  params: StreamSaveAttachmentParams,
  opts?: CallOptions,
): Promise<OpenTarget | null> {
  throwIfAborted(opts?.signal);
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
  let committed = false;
  try {
    let offset = 0;
    while (true) {
      throwIfAborted(opts?.signal);
      const chunk = await readAttachmentRange(
        conn,
        {
          conversationId: params.conversationId,
          resourceHex: params.resourceHex,
          offset,
          len: chunkSize,
        },
        opts,
      );
      if (chunk.data.byteLength > 0) {
        throwIfAborted(opts?.signal);
        await sys.writeSaveAsChunk(session.sessionId, offset, chunk.data, opts);
        offset += chunk.data.byteLength;
      }
      if (chunk.eof) {
        break;
      }
      if (chunk.data.byteLength === 0) {
        throw new NoosaltError(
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
  }
}
