import {
  compareCodeUnits,
  isNotFoundFsError,
  isVersionTooNewError,
  parseVersionedJson,
  serializeVersionedJson,
} from "@spacekernel/sdk";
import { sanitizeMessageReplyRef, type MessageReplyRef } from "./chatModel.ts";

export interface ChatAttachmentFile {
  name: string;
  bytes: Uint8Array;
}

export const DRAFTS_DIR = "/var/drafts";
export const DRAFT_SCHEMA_VERSION = 1;
export const DEFAULT_DRAFT_CHUNK_BYTES = 2 * 1024 * 1024;
export const MAX_PENDING_ATTACHMENTS = 10;

const COMPOSER_DRAFT_KNOWN_KEYS = new Set([
  "schema_version",
  "conversationId",
  "text",
  "attachment",
  "attachments",
  "replyTo",
  "draftNonce",
  "updatedAtMs",
]);

const FAILED_DRAFT_KNOWN_KEYS = new Set([
  "schema_version",
  "domainHex",
  "conversationId",
  "clientMessageId",
  "body",
  "errorMessage",
  "attachment",
  "attachments",
  "replyTo",
  "supersedesComposerNonce",
  "updatedAtMs",
]);

export interface DraftFsAdapter {
  mkdir(path: string): Promise<void>;
  readdir(path: string): Promise<Array<{ name: string; kind: string }>>;
  readText(path: string): Promise<string>;
  readBytes(path: string): Promise<Uint8Array>;
  writeText(path: string, text: string): Promise<void>;
  writeBytes(path: string, bytes: Uint8Array): Promise<void>;
  remove(path: string): Promise<void>;
}

/**
 * Lightweight descriptor for a persisted draft attachment whose chunk bytes
 * remain on disk under `/var/drafts` until lazily read for preview or upload.
 */
export interface PersistedDraftAttachmentRef {
  readonly prefix: string;
  readonly name: string;
  readonly size: number;
  readonly chunkCount: number;
  readonly generation: string;
  readonly blobId?: string;
}

export type DraftAttachment =
  | { kind: "none" }
  | { kind: "ready"; file: ChatAttachmentFile }
  | { kind: "persisted"; ref: PersistedDraftAttachmentRef }
  | { kind: "corrupt"; name: string };

export const NO_DRAFT_ATTACHMENT: DraftAttachment = { kind: "none" };

export interface ConversationDraft {
  text: string;
  attachment: DraftAttachment;
  attachments?: DraftAttachment[];
  replyTo?: MessageReplyRef | null;
}

export interface FailedOutgoingDraft {
  domainHex?: string;
  conversationId: string;
  clientMessageId: string;
  body: string;
  attachment: DraftAttachment;
  attachments?: DraftAttachment[];
  replyTo?: MessageReplyRef | null;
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
  blobId?: string;
}

interface ComposerDraftRecordV1 {
  schema_version: 1;
  conversationId: string;
  text: string;
  attachment: AttachmentMetaV1 | null;
  attachments?: AttachmentMetaV1[];
  replyTo?: MessageReplyRef | null;
  draftNonce?: string;
  updatedAtMs: number;
}

interface FailedDraftRecordV1 {
  schema_version: 1;
  domainHex?: string;
  conversationId: string;
  clientMessageId: string;
  body: string;
  errorMessage: string;
  attachment: AttachmentMetaV1 | null;
  attachments?: AttachmentMetaV1[];
  replyTo?: MessageReplyRef | null;
  supersedesComposerNonce?: string;
  updatedAtMs: number;
}

const textEncoder = new TextEncoder();
let generationSeq = 0;

/**
 * Tracks immutable shared attachment blobs already written for an in-memory
 * `Uint8Array` payload so repeated composer debounced saves, `commitOutgoingSendIntent`,
 * and failed-draft updates reuse the existing on-disk chunks instead of rewriting
 * multi-megabyte attachments multiple times.
 */
const persistedMetaByBytes = new WeakMap<Uint8Array, AttachmentMetaV1>();

export const EMPTY_CONVERSATION_DRAFT: ConversationDraft = {
  text: "",
  attachment: NO_DRAFT_ATTACHMENT,
};

export function draftAttachmentName(att: DraftAttachment): string {
  if (att.kind === "ready") return att.file.name;
  if (att.kind === "persisted") return att.ref.name;
  if (att.kind === "corrupt") return att.name;
  return "";
}

export function draftAttachmentSize(att: DraftAttachment): number {
  if (att.kind === "ready") return att.file.bytes.byteLength;
  if (att.kind === "persisted") return att.ref.size;
  return 0;
}

export function normalizeDraftAttachments(
  draft: Pick<ConversationDraft, "attachment" | "attachments"> | undefined,
): DraftAttachment[] {
  if (!draft) return [];
  if (Array.isArray(draft.attachments) && draft.attachments.length > 0) {
    return draft.attachments.filter((a) => a && a.kind !== "none");
  }
  if (draft.attachment && draft.attachment.kind !== "none") {
    return [draft.attachment];
  }
  return [];
}

export function withDraftAttachments(
  draft: ConversationDraft,
  nextAttachments: readonly DraftAttachment[],
): ConversationDraft {
  const cleaned = nextAttachments
    .filter((a) => a && a.kind !== "none")
    .slice(0, MAX_PENDING_ATTACHMENTS);
  return {
    ...draft,
    attachment: cleaned[0] ?? NO_DRAFT_ATTACHMENT,
    attachments: cleaned.length > 0 ? cleaned : undefined,
  };
}

export function hasDraftContent(draft: ConversationDraft | undefined): boolean {
  if (!draft) return false;
  return (
    draft.text.trim().length > 0 ||
    normalizeDraftAttachments(draft).length > 0 ||
    Boolean(draft.replyTo)
  );
}

export interface DraftScopeTarget {
  domainHex?: string | null;
  parentSpaceHex?: string | null;
  conversationId: string;
}

function resolveDraftScopeDomain(target: DraftScopeTarget): string {
  return (target.domainHex ?? target.parentSpaceHex ?? "").trim().toLowerCase();
}

export function conversationDraftKey(target: DraftScopeTarget): string {
  const cleanConv = target.conversationId.trim();
  if (!cleanConv) return "";
  const cleanDomain = resolveDraftScopeDomain(target);
  return cleanDomain ? `${cleanDomain}:${cleanConv}` : cleanConv;
}

export function failedDraftMatchesConversation(
  draft: Pick<FailedOutgoingDraft, "domainHex" | "conversationId">,
  target: DraftScopeTarget,
): boolean {
  if (draft.conversationId !== target.conversationId) return false;
  const draftDomain = (draft.domainHex ?? "").trim().toLowerCase();
  const targetDomain = resolveDraftScopeDomain(target);
  if (draftDomain && targetDomain) {
    return draftDomain === targetDomain;
  }
  if (!draftDomain && targetDomain && draft.conversationId.startsWith("channel:")) {
    return false;
  }
  return true;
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

function sharedChunkFileName(blobId: string, index: number): string {
  return `a_${blobId}.part.${index}`;
}

function legacyChunkFileName(prefix: string, generation: string, index: number): string {
  return `${prefix}.g_${generation}.part.${index}`;
}

function attachmentChunkFileName(
  prefix: string,
  meta: Pick<AttachmentMetaV1, "generation" | "blobId">,
  index: number,
): string {
  if (meta.blobId) {
    return sharedChunkFileName(meta.blobId, index);
  }
  return legacyChunkFileName(prefix, meta.generation, index);
}

function attachmentChunkPath(
  prefix: string,
  meta: Pick<AttachmentMetaV1, "generation" | "blobId">,
  index: number,
): string {
  return `${DRAFTS_DIR}/${attachmentChunkFileName(prefix, meta, index)}`;
}

function isSafeToken(raw: unknown): raw is string {
  return (
    typeof raw === "string" &&
    raw.length > 0 &&
    !raw.includes("/") &&
    !raw.includes("\\") &&
    !raw.includes("..")
  );
}

function isValidAttachmentMeta(meta: AttachmentMetaV1 | null | undefined): meta is AttachmentMetaV1 {
  if (!meta || typeof meta !== "object") return false;
  if (typeof meta.name !== "string") return false;
  if (!isSafeToken(meta.generation)) return false;
  if (meta.blobId !== undefined && !isSafeToken(meta.blobId)) return false;
  const size = Number(meta.size);
  const chunkCount = Number(meta.chunkCount);
  if (!Number.isInteger(size) || size < 0 || !Number.isInteger(chunkCount) || chunkCount < 0) {
    return false;
  }
  if (size > 0 && chunkCount === 0) return false;
  return true;
}

function allExpectedChunksExist(
  prefix: string,
  meta: Pick<AttachmentMetaV1, "generation" | "blobId" | "chunkCount">,
  existingEntryNames: ReadonlySet<string>,
): boolean {
  for (let i = 0; i < meta.chunkCount; i += 1) {
    if (!existingEntryNames.has(attachmentChunkFileName(prefix, meta, i))) {
      return false;
    }
  }
  return true;
}

async function ensureDraftsDir(fs: DraftFsAdapter): Promise<void> {
  try {
    await fs.mkdir(DRAFTS_DIR);
  } catch {
    // Directory already exists or will be verified by subsequent operations.
  }
}

async function listDraftEntryNames(fs: DraftFsAdapter): Promise<Set<string>> {
  try {
    const entries = await fs.readdir(DRAFTS_DIR);
    return new Set(entries.map((e) => e.name));
  } catch {
    return new Set();
  }
}

async function removeQuietly(fs: DraftFsAdapter, path: string): Promise<void> {
  try {
    await fs.remove(path);
  } catch {
    // Ignore NotFound when pruning absent draft/part files.
  }
}

function extractRecordMetas(obj: Record<string, unknown>): AttachmentMetaV1[] {
  if (Array.isArray(obj.attachments) && obj.attachments.length > 0) {
    return obj.attachments.filter(
      (a): a is AttachmentMetaV1 => Boolean(a && typeof a === "object"),
    );
  }
  if (obj.attachment && typeof obj.attachment === "object") {
    return [obj.attachment as AttachmentMetaV1];
  }
  return [];
}

/**
 * Reference-counted garbage collector for draft attachment chunk files.
 * Keeps every chunk referenced by any live composer (`d_*.json`) or outgoing/failed
 * (`f_*.json`) metadata record so transitioning a draft across states never deletes
 * shared attachment chunks prematurely.
 */
async function cleanupUnreferencedParts(
  fs: DraftFsAdapter,
  touchedPrefix: string,
): Promise<void> {
  let entries: Array<{ name: string; kind: string }> = [];
  try {
    entries = await fs.readdir(DRAFTS_DIR);
  } catch {
    return;
  }

  const hasPartFiles = entries.some((e) => e.name.includes(".part."));
  if (!hasPartFiles) {
    return;
  }

  const referencedParts = new Set<string>();
  let sawFutureSchemaVersion = false;

  for (const entry of entries) {
    if (!entry.name.endsWith(".json")) continue;
    const recPrefix = entry.name.slice(0, -".json".length);
    if (!recPrefix.startsWith("d_") && !recPrefix.startsWith("f_")) continue;
    let raw: string;
    try {
      raw = await fs.readText(`${DRAFTS_DIR}/${entry.name}`);
    } catch {
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== "object") continue;
    const obj = parsed as Record<string, unknown>;
    if (
      typeof obj.schema_version === "number" &&
      obj.schema_version > DRAFT_SCHEMA_VERSION
    ) {
      sawFutureSchemaVersion = true;
      continue;
    }
    if (obj.schema_version !== DRAFT_SCHEMA_VERSION) continue;
    for (const meta of extractRecordMetas(obj)) {
      if (!isValidAttachmentMeta(meta)) continue;
      for (let i = 0; i < meta.chunkCount; i += 1) {
        referencedParts.add(attachmentChunkFileName(recPrefix, meta, i));
      }
    }
  }

  const legacyGenPrefix = `${touchedPrefix}.g_`;
  const legacyFlatPrefix = `${touchedPrefix}.part.`;

  for (const entry of entries) {
    const name = entry.name;
    if (!name.includes(".part.")) continue;
    if (referencedParts.has(name)) continue;

    if (name.startsWith(legacyFlatPrefix) || name.startsWith(legacyGenPrefix)) {
      await removeQuietly(fs, `${DRAFTS_DIR}/${name}`);
      continue;
    }
    if (!sawFutureSchemaVersion && name.startsWith("a_")) {
      await removeQuietly(fs, `${DRAFTS_DIR}/${name}`);
    }
  }
}

async function cleanupNewlyWrittenMetas(
  fs: DraftFsAdapter,
  prefix: string,
  metas: readonly AttachmentMetaV1[],
): Promise<void> {
  for (const meta of metas) {
    for (let i = 0; i < meta.chunkCount; i += 1) {
      await removeQuietly(fs, attachmentChunkPath(prefix, meta, i));
    }
  }
}

async function writeOrReuseAttachmentChunks(
  fs: DraftFsAdapter,
  targetPrefix: string,
  att: DraftAttachment,
  chunkBytes: number,
  existingEntryNames: Set<string>,
): Promise<{ meta: AttachmentMetaV1; newlyWritten: boolean } | null> {
  if (att.kind === "persisted") {
    const ref = att.ref;
    const refMeta: AttachmentMetaV1 = {
      name: ref.name,
      size: ref.size,
      chunkCount: ref.chunkCount,
      generation: ref.generation,
      ...(ref.blobId ? { blobId: ref.blobId } : {}),
    };
    if (ref.blobId && allExpectedChunksExist(ref.prefix, refMeta, existingEntryNames)) {
      return { meta: refMeta, newlyWritten: false };
    }
    if (
      !ref.blobId &&
      ref.prefix === targetPrefix &&
      allExpectedChunksExist(ref.prefix, refMeta, existingEntryNames)
    ) {
      return { meta: refMeta, newlyWritten: false };
    }
    // Migrate legacy prefix-scoped chunks into a shared immutable blob if moved across prefixes.
    const blobId = nextAttachmentGeneration();
    const migratedMeta: AttachmentMetaV1 = {
      name: ref.name,
      size: ref.size,
      chunkCount: ref.chunkCount,
      generation: blobId,
      blobId,
    };
    try {
      for (let i = 0; i < ref.chunkCount; i += 1) {
        const bytes = await fs.readBytes(attachmentChunkPath(ref.prefix, refMeta, i));
        const destFile = sharedChunkFileName(blobId, i);
        await fs.writeBytes(`${DRAFTS_DIR}/${destFile}`, bytes.slice());
        existingEntryNames.add(destFile);
      }
    } catch (err) {
      await cleanupNewlyWrittenMetas(fs, targetPrefix, [migratedMeta]);
      throw err;
    }
    return { meta: migratedMeta, newlyWritten: true };
  }

  if (att.kind !== "ready") {
    return null;
  }

  const file = att.file;
  const total = file.bytes.byteLength;
  const cached = persistedMetaByBytes.get(file.bytes);
  if (
    cached &&
    cached.blobId &&
    cached.name === file.name &&
    cached.size === total &&
    allExpectedChunksExist(targetPrefix, cached, existingEntryNames)
  ) {
    return { meta: cached, newlyWritten: false };
  }

  const blobId = nextAttachmentGeneration();
  const safeChunkSize = Math.max(1, Math.floor(chunkBytes));
  const chunkCount = total === 0 ? 0 : Math.ceil(total / safeChunkSize);
  const writtenMeta: AttachmentMetaV1 = {
    name: file.name,
    size: total,
    chunkCount,
    generation: blobId,
    blobId,
  };
  try {
    for (let i = 0; i < chunkCount; i += 1) {
      const start = i * safeChunkSize;
      const end = Math.min(total, start + safeChunkSize);
      const destFile = sharedChunkFileName(blobId, i);
      // Always slice into an independent copy so MessagePort/postMessage
      // Transferable collection never detaches the caller's live Uint8Array.
      await fs.writeBytes(`${DRAFTS_DIR}/${destFile}`, file.bytes.slice(start, end));
      existingEntryNames.add(destFile);
    }
  } catch (err) {
    await cleanupNewlyWrittenMetas(fs, targetPrefix, [writtenMeta]);
    throw err;
  }
  persistedMetaByBytes.set(file.bytes, writtenMeta);
  return { meta: writtenMeta, newlyWritten: true };
}

/**
 * Streams chunks for a persisted draft attachment directly from FS without
 * concatenating the entire attachment into JS heap memory.
 */
export async function streamPersistedDraftAttachmentChunks(
  fs: Pick<DraftFsAdapter, "readBytes">,
  ref: PersistedDraftAttachmentRef,
  onChunk: (chunk: Uint8Array, offset: number) => Promise<void> | void,
): Promise<{ totalBytes: number }> {
  const meta: AttachmentMetaV1 = {
    name: ref.name,
    size: ref.size,
    chunkCount: ref.chunkCount,
    generation: ref.generation,
    ...(ref.blobId ? { blobId: ref.blobId } : {}),
  };
  if (!isValidAttachmentMeta(meta)) {
    throw new Error(`Corrupt draft attachment metadata for "${ref.name}"`);
  }
  if (ref.size === 0 && ref.chunkCount === 0) {
    return { totalBytes: 0 };
  }
  let offset = 0;
  for (let i = 0; i < ref.chunkCount; i += 1) {
    const chunk = await fs.readBytes(attachmentChunkPath(ref.prefix, meta, i));
    await onChunk(chunk, offset);
    offset += chunk.byteLength;
  }
  if (offset !== ref.size) {
    throw new Error(
      `Draft attachment "${ref.name}" size mismatch: expected ${ref.size} bytes, read ${offset}`,
    );
  }
  return { totalBytes: offset };
}

/**
 * Lazily reads all chunk bytes for a persisted draft attachment into a single
 * `Uint8Array` (used on demand for inline image/audio preview or fallback upload).
 */
export async function readPersistedDraftAttachmentBytes(
  fs: Pick<DraftFsAdapter, "readBytes">,
  ref: PersistedDraftAttachmentRef,
): Promise<Uint8Array> {
  if (ref.size === 0 && ref.chunkCount === 0) {
    return new Uint8Array(0);
  }
  const parts: Uint8Array[] = [];
  const { totalBytes } = await streamPersistedDraftAttachmentChunks(
    fs,
    ref,
    (chunk) => {
      parts.push(chunk);
    },
  );
  if (parts.length === 1) {
    return parts[0]!;
  }
  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const part of parts) {
    combined.set(part, offset);
    offset += part.byteLength;
  }
  return combined;
}

/**
 * Materializes a lazy `{ kind: "persisted" }` draft attachment into `{ kind: "ready" }`
 * on demand, returning `{ kind: "corrupt" }` if any backing chunk is missing or truncated.
 */
export async function readPersistedDraftAttachment(
  fs: Pick<DraftFsAdapter, "readBytes">,
  att: DraftAttachment,
): Promise<DraftAttachment> {
  if (att.kind !== "persisted") {
    return att;
  }
  try {
    const bytes = await readPersistedDraftAttachmentBytes(fs, att.ref);
    persistedMetaByBytes.set(bytes, {
      name: att.ref.name,
      size: att.ref.size,
      chunkCount: att.ref.chunkCount,
      generation: att.ref.generation,
      ...(att.ref.blobId ? { blobId: att.ref.blobId } : {}),
    });
    return {
      kind: "ready",
      file: {
        name: att.ref.name,
        bytes,
      },
    };
  } catch {
    return {
      kind: "corrupt",
      name: att.ref.name || "attachment",
    };
  }
}

function inspectAttachmentMetasLazy(
  prefix: string,
  obj: Record<string, unknown>,
  existingEntryNames: ReadonlySet<string>,
): { primary: DraftAttachment; all: DraftAttachment[] } {
  const rawMetas = extractRecordMetas(obj);
  const loaded: DraftAttachment[] = [];
  for (const meta of rawMetas) {
    const fallbackName =
      typeof meta.name === "string" && meta.name.length > 0
        ? meta.name
        : "attachment";
    if (!isValidAttachmentMeta(meta)) {
      loaded.push({ kind: "corrupt", name: fallbackName });
      continue;
    }
    if (!allExpectedChunksExist(prefix, meta, existingEntryNames)) {
      loaded.push({ kind: "corrupt", name: fallbackName });
      continue;
    }
    loaded.push({
      kind: "persisted",
      ref: {
        prefix,
        name: meta.name,
        size: meta.size,
        chunkCount: meta.chunkCount,
        generation: meta.generation,
        ...(meta.blobId ? { blobId: meta.blobId } : {}),
      },
    });
  }
  return {
    primary: loaded[0] ?? NO_DRAFT_ATTACHMENT,
    all: loaded,
  };
}

async function readExistingDraftUnknownFields(
  fs: DraftFsAdapter,
  path: string,
  knownKeys: ReadonlySet<string>,
  documentName: string,
): Promise<{
  unknownFields: Record<string, unknown>;
  attachments: AttachmentMetaV1[];
}> {
  let raw: string;
  try {
    raw = await fs.readText(path);
  } catch (err) {
    if (isNotFoundFsError(err)) {
      return { unknownFields: {}, attachments: [] };
    }
    throw err;
  }
  if (!raw.trim()) {
    return { unknownFields: {}, attachments: [] };
  }
  try {
    const env = parseVersionedJson(raw, {
      documentName,
      knownKeys,
      validate: (obj) => extractRecordMetas(obj),
    });
    return { unknownFields: env.unknownFields, attachments: env.data };
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return { unknownFields: {}, attachments: [] };
  }
}

async function readComposerDraftNonce(
  fs: DraftFsAdapter,
  conversationId: string,
): Promise<string | undefined> {
  const cleanId = conversationId.trim();
  if (!cleanId) return undefined;
  const prefix = composerBasePrefix(cleanId);
  try {
    const raw = await fs.readText(metaPath(prefix));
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
  fs: DraftFsAdapter,
  conversationId: string,
  draft: ConversationDraft,
  chunkBytes = DEFAULT_DRAFT_CHUNK_BYTES,
): Promise<void> {
  const cleanId = conversationId.trim();
  if (!cleanId) return;
  const prefix = composerBasePrefix(cleanId);
  const normalizedAtts = normalizeDraftAttachments(draft);
  const cleanReplyTo = sanitizeMessageReplyRef(draft.replyTo) ?? null;
  if (draft.text.length === 0 && normalizedAtts.length === 0 && !cleanReplyTo) {
    await deleteComposerDraft(fs, cleanId);
    return;
  }
  await ensureDraftsDir(fs);
  const [existing, existingEntryNames] = await Promise.all([
    readExistingDraftUnknownFields(
      fs,
      metaPath(prefix),
      COMPOSER_DRAFT_KNOWN_KEYS,
      "composer draft",
    ),
    listDraftEntryNames(fs),
  ]);

  const writtenMetas: AttachmentMetaV1[] = [];
  const newlyWrittenMetas: AttachmentMetaV1[] = [];
  let hasPreservedCorrupt = false;

  try {
    for (let i = 0; i < normalizedAtts.length; i += 1) {
      const att = normalizedAtts[i]!;
      if (att.kind === "corrupt") {
        hasPreservedCorrupt = true;
        writtenMetas.push(
          existing.attachments[i] ?? {
            name: att.name.length > 0 ? att.name : "attachment",
            size: -1,
            chunkCount: 1,
            generation: `corrupt_${i}`,
          },
        );
      } else {
        const res = await writeOrReuseAttachmentChunks(
          fs,
          prefix,
          att,
          chunkBytes,
          existingEntryNames,
        );
        if (res) {
          writtenMetas.push(res.meta);
          if (res.newlyWritten) {
            newlyWrittenMetas.push(res.meta);
          }
        }
      }
    }
  } catch (err) {
    await cleanupNewlyWrittenMetas(fs, prefix, newlyWrittenMetas);
    throw err;
  }

  const record: ComposerDraftRecordV1 = {
    schema_version: DRAFT_SCHEMA_VERSION,
    conversationId: cleanId,
    text: draft.text,
    attachment: writtenMetas[0] ?? null,
    ...(writtenMetas.length > 1 ? { attachments: writtenMetas } : {}),
    ...(cleanReplyTo ? { replyTo: cleanReplyTo } : {}),
    draftNonce: nextAttachmentGeneration(),
    updatedAtMs: Date.now(),
  };
  try {
    await fs.writeText(
      metaPath(prefix),
      serializeVersionedJson(
        record as unknown as Record<string, unknown>,
        existing.unknownFields,
      ),
    );
  } catch (err) {
    await cleanupNewlyWrittenMetas(fs, prefix, newlyWrittenMetas);
    throw err;
  }
  if (!hasPreservedCorrupt) {
    await cleanupUnreferencedParts(fs, prefix);
  }
}

export async function deleteComposerDraft(
  fs: DraftFsAdapter,
  conversationId: string,
): Promise<void> {
  const cleanId = conversationId.trim();
  if (!cleanId) return;
  const prefix = composerBasePrefix(cleanId);
  await removeQuietly(fs, metaPath(prefix));
  await cleanupUnreferencedParts(fs, prefix);
}

export async function saveFailedDraft(
  fs: DraftFsAdapter,
  draft: FailedOutgoingDraft,
  chunkBytes = DEFAULT_DRAFT_CHUNK_BYTES,
  supersedesComposerNonce?: string,
): Promise<void> {
  const cleanMsgId = draft.clientMessageId.trim();
  if (!cleanMsgId) return;
  const prefix = failedBasePrefix(cleanMsgId);
  await ensureDraftsDir(fs);
  const [existing, existingEntryNames] = await Promise.all([
    readExistingDraftUnknownFields(
      fs,
      metaPath(prefix),
      FAILED_DRAFT_KNOWN_KEYS,
      "failed draft",
    ),
    listDraftEntryNames(fs),
  ]);
  const normalizedAtts = normalizeDraftAttachments(draft);
  const writtenMetas: AttachmentMetaV1[] = [];
  const newlyWrittenMetas: AttachmentMetaV1[] = [];
  try {
    for (const att of normalizedAtts) {
      if (att.kind !== "ready" && att.kind !== "persisted") continue;
      const res = await writeOrReuseAttachmentChunks(
        fs,
        prefix,
        att,
        chunkBytes,
        existingEntryNames,
      );
      if (res) {
        writtenMetas.push(res.meta);
        if (res.newlyWritten) {
          newlyWrittenMetas.push(res.meta);
        }
      }
    }
  } catch (err) {
    await cleanupNewlyWrittenMetas(fs, prefix, newlyWrittenMetas);
    throw err;
  }

  const cleanReplyTo = sanitizeMessageReplyRef(draft.replyTo) ?? null;
  const cleanDomain = (draft.domainHex ?? "").trim().toLowerCase();
  const record: FailedDraftRecordV1 = {
    schema_version: DRAFT_SCHEMA_VERSION,
    ...(cleanDomain ? { domainHex: cleanDomain } : {}),
    conversationId: draft.conversationId,
    clientMessageId: cleanMsgId,
    body: draft.body,
    errorMessage: draft.errorMessage,
    attachment: writtenMetas[0] ?? null,
    ...(writtenMetas.length > 1 ? { attachments: writtenMetas } : {}),
    ...(cleanReplyTo ? { replyTo: cleanReplyTo } : {}),
    ...(supersedesComposerNonce ? { supersedesComposerNonce } : {}),
    updatedAtMs: Date.now(),
  };
  try {
    await fs.writeText(
      metaPath(prefix),
      serializeVersionedJson(
        record as unknown as Record<string, unknown>,
        existing.unknownFields,
      ),
    );
  } catch (err) {
    await cleanupNewlyWrittenMetas(fs, prefix, newlyWrittenMetas);
    throw err;
  }
  await cleanupUnreferencedParts(fs, prefix);
}

export async function deleteFailedDraft(
  fs: DraftFsAdapter,
  clientMessageId: string,
): Promise<void> {
  const cleanMsgId = clientMessageId.trim();
  if (!cleanMsgId) return;
  const prefix = failedBasePrefix(cleanMsgId);
  await removeQuietly(fs, metaPath(prefix));
  await cleanupUnreferencedParts(fs, prefix);
}

/**
 * Durably transition a composer draft into a persistent outgoing send intent BEFORE
 * removing the composer draft or invoking the network RPC, guaranteeing a crash or
 * tab close mid-send never loses the message or its idempotent `clientMessageId`,
 * and reusing any already-persisted attachment chunks without rewriting them.
 */
export async function commitOutgoingSendIntent(
  fs: DraftFsAdapter,
  intent: FailedOutgoingDraft,
  chunkBytes = DEFAULT_DRAFT_CHUNK_BYTES,
): Promise<void> {
  const composerKey = conversationDraftKey(intent);
  const existingNonce = await readComposerDraftNonce(fs, composerKey);
  await saveFailedDraft(fs, intent, chunkBytes, existingNonce);
  await deleteComposerDraft(fs, composerKey);
}

/**
 * Loads all persisted composer and failed outgoing drafts on boot without reading
 * attachment chunk bytes into JS RAM. Each valid attachment is returned as a lazy
 * `{ kind: "persisted", ref }` descriptor whose backing chunks have been verified
 * against the `/var/drafts` directory listing.
 */
export async function loadAllPersistedDrafts(
  fs: DraftFsAdapter,
): Promise<PersistedDraftsState> {
  let entries: Array<{ name: string; kind: string }> = [];
  try {
    entries = await fs.readdir(DRAFTS_DIR);
  } catch {
    return { composerByConv: {}, failedDrafts: [] };
  }

  const existingEntryNames = new Set(entries.map((e) => e.name));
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
      rawText = await fs.readText(`${DRAFTS_DIR}/${entry.name}`);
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
      const { primary, all } = inspectAttachmentMetasLazy(
        prefix,
        obj,
        existingEntryNames,
      );
      const replyTo = sanitizeMessageReplyRef(obj.replyTo) ?? undefined;
      const draftNonce =
        typeof obj.draftNonce === "string" && obj.draftNonce.length > 0
          ? obj.draftNonce
          : undefined;
      if (all.length > 0 || text.length > 0 || replyTo) {
        composerEntries.push({
          convId,
          draftNonce,
          draft: {
            text,
            attachment: primary,
            ...(all.length > 0 ? { attachments: all } : {}),
            ...(replyTo ? { replyTo } : {}),
          },
        });
      }
      continue;
    }

    if (prefix.startsWith("f_")) {
      const domainHex =
        typeof obj.domainHex === "string" && obj.domainHex.trim().length > 0
          ? obj.domainHex.trim().toLowerCase()
          : undefined;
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
        const composerKey = conversationDraftKey({ domainHex, conversationId: convId });
        let set = supersededNoncesByConv.get(composerKey);
        if (!set) {
          set = new Set<string>();
          supersededNoncesByConv.set(composerKey, set);
        }
        set.add(obj.supersedesComposerNonce);
      }
      const { primary, all } = inspectAttachmentMetasLazy(
        prefix,
        obj,
        existingEntryNames,
      );
      const replyTo = sanitizeMessageReplyRef(obj.replyTo) ?? undefined;
      if (all.length === 0 && body.length === 0) continue;
      const updatedAtMs =
        typeof obj.updatedAtMs === "number" && Number.isFinite(obj.updatedAtMs)
          ? obj.updatedAtMs
          : 0;
      failedWithTs.push({
        updatedAtMs,
        draft: {
          ...(domainHex ? { domainHex } : {}),
          conversationId: convId,
          clientMessageId,
          body,
          attachment: primary,
          ...(all.length > 0 ? { attachments: all } : {}),
          ...(replyTo ? { replyTo } : {}),
          errorMessage,
        },
      });
    }
  }

  const composerByConv: Record<string, ConversationDraft> = {};
  for (const item of composerEntries) {
    const superseded = supersededNoncesByConv.get(item.convId);
    if (item.draftNonce && superseded?.has(item.draftNonce)) {
      await deleteComposerDraft(fs, item.convId);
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
