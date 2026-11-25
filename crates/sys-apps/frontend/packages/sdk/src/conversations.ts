import type {
  CallOptions,
  ConversationAttachmentRangeChunk,
  ConversationAttachmentRangeParams,
  ConversationAttachmentRef,
  ConversationAttachmentUploadBeginParams,
  ConversationAttachmentUploadChunkAck,
  ConversationAttachmentUploadChunkParams,
  ConversationAttachmentUploadSession,
  NoosaltServiceConnection,
} from "./types.ts";

function coerceBytes(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
  if (ArrayBuffer.isView(raw)) {
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  if (Array.isArray(raw)) return Uint8Array.from(raw as number[]);
  return new Uint8Array(0);
}

export async function uploadAttachmentBegin(
  conn: NoosaltServiceConnection,
  params: ConversationAttachmentUploadBeginParams,
  opts?: CallOptions,
): Promise<ConversationAttachmentUploadSession> {
  const rpcParams: Record<string, unknown> = {
    conversationId: params.conversationId,
  };
  if (params.name !== undefined && params.name !== null) {
    rpcParams.name = params.name;
  }
  if (params.totalSize !== undefined && params.totalSize !== null) {
    rpcParams.totalSize = params.totalSize;
  }
  const res = await conn.call<ConversationAttachmentUploadSession>(
    "uploadAttachmentBegin",
    rpcParams,
    opts,
  );
  return {
    uploadId: String(res.uploadId),
    maxChunkBytes: Number(res.maxChunkBytes),
    chunkBytesHint: Number(res.chunkBytesHint),
  };
}

export async function uploadAttachmentChunk(
  conn: NoosaltServiceConnection,
  params: ConversationAttachmentUploadChunkParams,
  opts?: CallOptions,
): Promise<ConversationAttachmentUploadChunkAck> {
  // Copy into an independent ArrayBuffer so Web MessagePort Transferable
  // collection never detaches the caller's live attachment buffer.
  const chunk = coerceBytes(params.bytes).slice();
  const res = await conn.call<ConversationAttachmentUploadChunkAck>(
    "uploadAttachmentChunk",
    {
      uploadId: params.uploadId,
      offset: params.offset,
      bytes: chunk,
    },
    opts,
  );
  return {
    uploadId: String(res.uploadId),
    receivedBytes: Number(res.receivedBytes ?? 0),
  };
}

export async function uploadAttachmentCommit(
  conn: NoosaltServiceConnection,
  uploadId: string,
  opts?: CallOptions,
): Promise<ConversationAttachmentRef> {
  const res = await conn.call<ConversationAttachmentRef>(
    "uploadAttachmentCommit",
    { uploadId },
    opts,
  );
  return {
    name: String(res.name),
    resourceHex: String(res.resourceHex),
    size: Number(res.size ?? 0),
  };
}

export async function uploadAttachmentAbort(
  conn: NoosaltServiceConnection,
  uploadId: string,
  opts?: CallOptions,
): Promise<void> {
  await conn.call<void>("uploadAttachmentAbort", { uploadId }, opts);
}

export async function readAttachmentRange(
  conn: NoosaltServiceConnection,
  params: ConversationAttachmentRangeParams,
  opts?: CallOptions,
): Promise<ConversationAttachmentRangeChunk> {
  const res = await conn.call<ConversationAttachmentRangeChunk>(
    "readAttachmentRange",
    {
      conversationId: params.conversationId,
      resourceHex: params.resourceHex,
      offset: params.offset,
      len: params.len,
    },
    opts,
  );
  return {
    offset: Number(res.offset ?? params.offset),
    totalSize: Number(res.totalSize ?? 0),
    eof: Boolean(res.eof),
    data: coerceBytes(res.data),
  };
}
