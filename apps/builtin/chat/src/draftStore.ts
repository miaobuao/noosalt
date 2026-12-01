import {
  compareCodeUnits,
  isNotFoundVfsError,
  isVersionTooNewError,
  parseVersionedJson,
  serializeVersionedJson,
} from "@spacekernel/sdk";

export interface ChatAttachmentFile {
  name: string;
  bytes: Uint8Array;
}

export const DRAFTS_DIR = "/var/drafts";
export const DRAFT_SCHEMA_VERSION = 1;
export const DEFAULT_DRAFT_CHUNK_BYTES = 2 * 1024 * 1024;

const COMPOSER_DRAFT_KNOWN_KEYS = new Set([
  "schema_version",
  "conversationId",
  "text",
  "attachment",
  "draftNonce",
  "updatedAtMs",
]);

const FAILED_DRAFT_KNOWN_KEYS = new Set([
  "schema_version",
  "conversationId",
  "clientMessageId",
  "body",
  "errorMessage",
  "attachment",
  "supersedesComposerNonce",
  "updatedAtMs",
]);

export interface DraftVfsAdapter {
  mkdir(path: string): Promise<void>;
  readdir(path: string): Promise<Array<{ name: string; kind: string }>>;
  readText(path: string): Promise<string>;
  readBytes(path: string): Promise<Uint8Array>;
  writeText(path: string, text: string): Promise<void>;
  writeBytes(path: string, bytes: Uint8Array): Promise<void>;
  remove(path: string): Promise<void>;
}

export type DraftAttachment =
  | { kind: "none" }
  | { kind: "ready"; file: ChatAttachmentFile }
  | { kind: "corrupt"; name: string };

export const NO_DRAFT_ATTACHMENT: DraftAttachment = { kind: "none" };

export interface ConversationDraft {
  text: string;
  attachment: DraftAttachment;
}

export interface FailedOutgoingDraft {
  conversationId: string;
  clientMessageId: string;
  body: string;
  attachment: DraftAttachment;
  errorMessage: string;
}

export interface PersistedDraftsState {
  composerByConv: Record<string, ConversationDraft>;
  failedDrafts: FailedOutgoingDraft[];
}

interface AttachmentMetaV1 {
  name: string;
  size: number;
  chunkCount: number;
  generation: string;
}

interface ComposerDraftRecordV1 {
  schema_version: 1;
  conversationId: string;
  text: string;
  attachment: AttachmentMetaV1 | null;
  draftNonce?: string;
  updatedAtMs: number;
}

interface FailedDraftRecordV1 {
  schema_version: 1;
  conversationId: string;
  clientMessageId: string;
  body: string;
  errorMessage: string;
  attachment: AttachmentMetaV1 | null;
  supersedesComposerNonce?: string;
  updatedAtMs: number;
}

const textEncoder = new TextEncoder();
let generationSeq = 0;

export const EMPTY_CONVERSATION_DRAFT: ConversationDraft = {
  text: "",
  attachment: NO_DRAFT_ATTACHMENT,
};

export function hasDraftContent(draft: ConversationDraft | undefined): boolean {
  if (!draft) return false;
  return draft.text.trim().length > 0 || draft.attachment.kind !== "none";
}

export function encodeDraftKey(raw: string): string {
  const bytes = textEncoder.encode(raw);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out || "empty";
}

function nextAttachmentGeneration(): string {
  generationSeq += 1;
  let randHex = "";
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const buf = new Uint8Array(6);
    globalThis.crypto.getRandomValues(buf);
    randHex = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  } else {
    randHex = Math.floor(Math.random() * 0xffffffff)
      .toString(16)
      .padStart(8, "0");
  }
  return `${Date.now().toString(36)}_${generationSeq.toString(36)}_${randHex}`;
}

function composerBasePrefix(conversationId: string): string {
  return `d_${encodeDraftKey(conversationId)}`;
}

function failedBasePrefix(clientMessageId: string): string {
  return `f_${encodeDraftKey(clientMessageId)}`;
}

function metaPath(prefix: string): string {
  return `${DRAFTS_DIR}/${prefix}.json`;
}

function chunkPath(prefix: string, generation: string, index: number): string {
  return `${DRAFTS_DIR}/${prefix}.g_${generation}.part.${index}`;
}

async function ensureDraftsDir(vfs: DraftVfsAdapter): Promise<void> {
  try {
    await vfs.mkdir(DRAFTS_DIR);
  } catch {
    // Directory already exists or will be verified by subsequent operations.
  }
}

async function removeQuietly(vfs: DraftVfsAdapter, path: string): Promise<void> {
  try {
    await vfs.remove(path);
  } catch {
    // Ignore NotFound when pruning absent draft/part files.
  }
}

async function cleanupSupersededParts(
  vfs: DraftVfsAdapter,
  prefix: string,
  activeGeneration: string | null,
  activeCount: number,
): Promise<void> {
  let entries: Array<{ name: string; kind: string }> = [];
  try {
    entries = await vfs.readdir(DRAFTS_DIR);
  } catch {
    return;
  }
  const genPrefix = `${prefix}.g_`;
  const legacyPrefix = `${prefix}.part.`;
  const activePrefix =
    activeGeneration !== null ? `${prefix}.g_${activeGeneration}.part.` : null;

  for (const entry of entries) {
    if (entry.name.startsWith(legacyPrefix)) {
      await removeQuietly(vfs, `${DRAFTS_DIR}/${entry.name}`);
      continue;
    }
    if (!entry.name.startsWith(genPrefix)) continue;
    if (activePrefix !== null && entry.name.startsWith(activePrefix)) {
      const idxStr = entry.name.slice(activePrefix.length);
      const idx = Number.parseInt(idxStr, 10);
      if (Number.isInteger(idx) && idx >= 0 && idx < activeCount) {
        continue;
      }
    }
    await removeQuietly(vfs, `${DRAFTS_DIR}/${entry.name}`);
  }
}

async function cleanupGenerationParts(
  vfs: DraftVfsAdapter,
  prefix: string,
  meta: AttachmentMetaV1 | null,
): Promise<void> {
  if (!meta) return;
  for (let i = 0; i < meta.chunkCount; i += 1) {
    await removeQuietly(vfs, chunkPath(prefix, meta.generation, i));
  }
}

async function writeImmutableAttachmentChunks(
  vfs: DraftVfsAdapter,
  prefix: string,
  attachment: ChatAttachmentFile | null,
  chunkBytes: number,
): Promise<AttachmentMetaV1 | null> {
  if (!attachment) {
    return null;
  }
  const generation = nextAttachmentGeneration();
  const safeChunkSize = Math.max(1, Math.floor(chunkBytes));
  const total = attachment.bytes.byteLength;
  const chunkCount = total === 0 ? 0 : Math.ceil(total / safeChunkSize);
  try {
    for (let i = 0; i < chunkCount; i += 1) {
      const start = i * safeChunkSize;
      const end = Math.min(total, start + safeChunkSize);
      // Always slice into an independent copy so MessagePort/postMessage
      // Transferable collection never detaches the caller's live Uint8Array.
      await vfs.writeBytes(
        chunkPath(prefix, generation, i),
        attachment.bytes.slice(start, end),
      );
    }
  } catch (err) {
    for (let i = 0; i < chunkCount; i += 1) {
      await removeQuietly(vfs, chunkPath(prefix, generation, i));
    }
    throw err;
  }
  return {
    name: attachment.name,
    size: total,
    chunkCount,
    generation,
  };
}

async function readAttachmentChunks(
  vfs: DraftVfsAdapter,
  prefix: string,
  meta: AttachmentMetaV1 | null,
): Promise<DraftAttachment> {
  if (!meta) {
    return NO_DRAFT_ATTACHMENT;
  }
  const fallbackName =
    typeof meta.name === "string" && meta.name.length > 0
      ? meta.name
      : "attachment";
  if (
    typeof meta.name !== "string" ||
    typeof meta.generation !== "string" ||
    meta.generation.length === 0 ||
    meta.generation.includes("/") ||
    meta.generation.includes("..")
  ) {
    return { kind: "corrupt", name: fallbackName };
  }
  const expectedSize = Number(meta.size);
  const chunkCount = Number(meta.chunkCount);
  if (
    !Number.isInteger(expectedSize) ||
    expectedSize < 0 ||
    !Number.isInteger(chunkCount) ||
    chunkCount < 0
  ) {
    return { kind: "corrupt", name: fallbackName };
  }
  if (expectedSize === 0 && chunkCount === 0) {
    return { kind: "ready", file: { name: meta.name, bytes: new Uint8Array(0) } };
  }
  const parts: Uint8Array[] = [];
  let actualSize = 0;
  for (let i = 0; i < chunkCount; i += 1) {
    let chunk: Uint8Array;
    try {
      chunk = await vfs.readBytes(chunkPath(prefix, meta.generation, i));
    } catch {
      return { kind: "corrupt", name: fallbackName };
    }
    parts.push(chunk);
    actualSize += chunk.byteLength;
  }
  if (actualSize !== expectedSize) {
    return { kind: "corrupt", name: fallbackName };
  }
  const combined = new Uint8Array(actualSize);
  let offset = 0;
  for (const part of parts) {
    combined.set(part, offset);
    offset += part.byteLength;
  }
  return { kind: "ready", file: { name: meta.name, bytes: combined } };
}

async function readExistingDraftUnknownFields(
  vfs: DraftVfsAdapter,
  path: string,
  knownKeys: ReadonlySet<string>,
  documentName: string,
): Promise<{ unknownFields: Record<string, unknown>; attachment: AttachmentMetaV1 | null }> {
  let raw: string;
  try {
    raw = await vfs.readText(path);
  } catch (err) {
    if (isNotFoundVfsError(err)) {
      return { unknownFields: {}, attachment: null };
    }
    throw err;
  }
  if (!raw.trim()) {
    return { unknownFields: {}, attachment: null };
  }
  try {
    const env = parseVersionedJson(raw, {
      documentName,
      knownKeys,
      validate: (obj) =>
        obj.attachment && typeof obj.attachment === "object"
          ? (obj.attachment as AttachmentMetaV1)
          : null,
    });
    return { unknownFields: env.unknownFields, attachment: env.data };
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return { unknownFields: {}, attachment: null };
  }
}

async function readComposerDraftNonce(
  vfs: DraftVfsAdapter,
  conversationId: string,
): Promise<string | undefined> {
  const cleanId = conversationId.trim();
  if (!cleanId) return undefined;
  const prefix = composerBasePrefix(cleanId);
  try {
    const raw = await vfs.readText(metaPath(prefix));
    const env = parseVersionedJson(raw, {
      documentName: "composer draft",
      knownKeys: COMPOSER_DRAFT_KNOWN_KEYS,
      validate: (obj) =>
        typeof obj.draftNonce === "string" && obj.draftNonce.length > 0
          ? obj.draftNonce
          : undefined,
    });
    return env.data;
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    // No persisted composer draft (or unreadable); supersession nonce not needed.
  }
  return undefined;
}

export async function saveComposerDraft(
  vfs: DraftVfsAdapter,
  conversationId: string,
  draft: ConversationDraft,
  chunkBytes = DEFAULT_DRAFT_CHUNK_BYTES,
): Promise<void> {
  const cleanId = conversationId.trim();
  if (!cleanId) return;
  const prefix = composerBasePrefix(cleanId);
  if (draft.text.length === 0 && draft.attachment.kind === "none") {
    await deleteComposerDraft(vfs, cleanId);
    return;
  }
  await ensureDraftsDir(vfs);
  const existing = await readExistingDraftUnknownFields(
    vfs,
    metaPath(prefix),
    COMPOSER_DRAFT_KNOWN_KEYS,
    "composer draft",
  );
  const preserveCorruptAttachment = draft.attachment.kind === "corrupt";
  let attMeta: AttachmentMetaV1 | null;
  if (draft.attachment.kind === "corrupt") {
    attMeta = existing.attachment ?? {
      name: draft.attachment.name.length > 0 ? draft.attachment.name : "attachment",
      size: -1,
      chunkCount: 1,
      generation: "corrupt",
    };
  } else {
    attMeta = await writeImmutableAttachmentChunks(
      vfs,
      prefix,
      draft.attachment.kind === "ready" ? draft.attachment.file : null,
      chunkBytes,
    );
  }
  const record: ComposerDraftRecordV1 = {
    schema_version: DRAFT_SCHEMA_VERSION,
    conversationId: cleanId,
    text: draft.text,
    attachment: attMeta,
    draftNonce: nextAttachmentGeneration(),
    updatedAtMs: Date.now(),
  };
  try {
    await vfs.writeText(
      metaPath(prefix),
      serializeVersionedJson(
        record as unknown as Record<string, unknown>,
        existing.unknownFields,
      ),
    );
  } catch (err) {
    if (!preserveCorruptAttachment) {
      await cleanupGenerationParts(vfs, prefix, attMeta);
    }
    throw err;
  }
  if (!preserveCorruptAttachment) {
    await cleanupSupersededParts(
      vfs,
      prefix,
      attMeta?.generation ?? null,
      attMeta?.chunkCount ?? 0,
    );
  }
}

export async function deleteComposerDraft(
  vfs: DraftVfsAdapter,
  conversationId: string,
): Promise<void> {
  const cleanId = conversationId.trim();
  if (!cleanId) return;
  const prefix = composerBasePrefix(cleanId);
  await removeQuietly(vfs, metaPath(prefix));
  await cleanupSupersededParts(vfs, prefix, null, 0);
}

export async function saveFailedDraft(
  vfs: DraftVfsAdapter,
  draft: FailedOutgoingDraft,
  chunkBytes = DEFAULT_DRAFT_CHUNK_BYTES,
  supersedesComposerNonce?: string,
): Promise<void> {
  const cleanMsgId = draft.clientMessageId.trim();
  if (!cleanMsgId) return;
  const prefix = failedBasePrefix(cleanMsgId);
  await ensureDraftsDir(vfs);
  const existing = await readExistingDraftUnknownFields(
    vfs,
    metaPath(prefix),
    FAILED_DRAFT_KNOWN_KEYS,
    "failed draft",
  );
  const attMeta = await writeImmutableAttachmentChunks(
    vfs,
    prefix,
    draft.attachment.kind === "ready" ? draft.attachment.file : null,
    chunkBytes,
  );
  const record: FailedDraftRecordV1 = {
    schema_version: DRAFT_SCHEMA_VERSION,
    conversationId: draft.conversationId,
    clientMessageId: cleanMsgId,
    body: draft.body,
    errorMessage: draft.errorMessage,
    attachment: attMeta,
    ...(supersedesComposerNonce ? { supersedesComposerNonce } : {}),
    updatedAtMs: Date.now(),
  };
  try {
    await vfs.writeText(
      metaPath(prefix),
      serializeVersionedJson(
        record as unknown as Record<string, unknown>,
        existing.unknownFields,
      ),
    );
  } catch (err) {
    await cleanupGenerationParts(vfs, prefix, attMeta);
    throw err;
  }
  await cleanupSupersededParts(
    vfs,
    prefix,
    attMeta?.generation ?? null,
    attMeta?.chunkCount ?? 0,
  );
}

export async function deleteFailedDraft(
  vfs: DraftVfsAdapter,
  clientMessageId: string,
): Promise<void> {
  const cleanMsgId = clientMessageId.trim();
  if (!cleanMsgId) return;
  const prefix = failedBasePrefix(cleanMsgId);
  await removeQuietly(vfs, metaPath(prefix));
  await cleanupSupersededParts(vfs, prefix, null, 0);
}

/**
 * Durably transition a composer draft into a persistent outgoing send intent BEFORE
 * removing the composer draft or invoking the network RPC, guaranteeing a crash or
 * tab close mid-send never loses the message or its idempotent `clientMessageId`,
 * and any interrupted cleanup between intent write and composer delete is reconciled
 * on reload via `supersedesComposerNonce`.
 */
export async function commitOutgoingSendIntent(
  vfs: DraftVfsAdapter,
  intent: FailedOutgoingDraft,
  chunkBytes = DEFAULT_DRAFT_CHUNK_BYTES,
): Promise<void> {
  const existingNonce = await readComposerDraftNonce(vfs, intent.conversationId);
  await saveFailedDraft(vfs, intent, chunkBytes, existingNonce);
  await deleteComposerDraft(vfs, intent.conversationId);
}

export async function loadAllPersistedDrafts(
  vfs: DraftVfsAdapter,
): Promise<PersistedDraftsState> {
  let entries: Array<{ name: string; kind: string }> = [];
  try {
    entries = await vfs.readdir(DRAFTS_DIR);
  } catch {
    return { composerByConv: {}, failedDrafts: [] };
  }

  const composerEntries: Array<{
    convId: string;
    draftNonce?: string;
    draft: ConversationDraft;
  }> = [];
  const supersededNoncesByConv = new Map<string, Set<string>>();
  const failedWithTs: Array<{ updatedAtMs: number; draft: FailedOutgoingDraft }> = [];

  for (const entry of entries) {
    if (!entry.name.endsWith(".json")) continue;
    const prefix = entry.name.slice(0, -".json".length);
    let rawText: string;
    try {
      rawText = await vfs.readText(`${DRAFTS_DIR}/${entry.name}`);
    } catch {
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== "object") continue;
    const obj = parsed as Record<string, unknown>;
    if (obj.schema_version !== DRAFT_SCHEMA_VERSION) continue;

    if (prefix.startsWith("d_")) {
      const convId = typeof obj.conversationId === "string" ? obj.conversationId : "";
      const text = typeof obj.text === "string" ? obj.text : "";
      if (!convId) continue;
      const attMeta =
        obj.attachment && typeof obj.attachment === "object"
          ? (obj.attachment as AttachmentMetaV1)
          : null;
      const attachment = await readAttachmentChunks(vfs, prefix, attMeta);
      const draftNonce =
        typeof obj.draftNonce === "string" && obj.draftNonce.length > 0
          ? obj.draftNonce
          : undefined;
      if (attachment.kind !== "none" || text.length > 0) {
        composerEntries.push({
          convId,
          draftNonce,
          draft: { text, attachment },
        });
      }
      continue;
    }

    if (prefix.startsWith("f_")) {
      const convId = typeof obj.conversationId === "string" ? obj.conversationId : "";
      const clientMessageId =
        typeof obj.clientMessageId === "string" ? obj.clientMessageId : "";
      const body = typeof obj.body === "string" ? obj.body : "";
      const errorMessage =
        typeof obj.errorMessage === "string" ? obj.errorMessage : "";
      if (!convId || !clientMessageId) continue;
      if (
        typeof obj.supersedesComposerNonce === "string" &&
        obj.supersedesComposerNonce.length > 0
      ) {
        let set = supersededNoncesByConv.get(convId);
        if (!set) {
          set = new Set<string>();
          supersededNoncesByConv.set(convId, set);
        }
        set.add(obj.supersedesComposerNonce);
      }
      const attMeta =
        obj.attachment && typeof obj.attachment === "object"
          ? (obj.attachment as AttachmentMetaV1)
          : null;
      const attachment = await readAttachmentChunks(vfs, prefix, attMeta);
      if (attachment.kind === "none" && body.length === 0) continue;
      const updatedAtMs =
        typeof obj.updatedAtMs === "number" && Number.isFinite(obj.updatedAtMs)
          ? obj.updatedAtMs
          : 0;
      failedWithTs.push({
        updatedAtMs,
        draft: {
          conversationId: convId,
          clientMessageId,
          body,
          attachment,
          errorMessage,
        },
      });
    }
  }

  const composerByConv: Record<string, ConversationDraft> = {};
  for (const item of composerEntries) {
    const superseded = supersededNoncesByConv.get(item.convId);
    if (item.draftNonce && superseded?.has(item.draftNonce)) {
      await deleteComposerDraft(vfs, item.convId);
      continue;
    }
    composerByConv[item.convId] = item.draft;
  }

  failedWithTs.sort(
    (a, b) =>
      a.updatedAtMs - b.updatedAtMs ||
      compareCodeUnits(a.draft.clientMessageId, b.draft.clientMessageId),
  );

  return {
    composerByConv,
    failedDrafts: failedWithTs.map((item) => item.draft),
  };
}
