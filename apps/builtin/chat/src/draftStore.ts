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

export type DraftAttachment =
  | { kind: "none" }
  | { kind: "ready"; file: ChatAttachmentFile }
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

export const EMPTY_CONVERSATION_DRAFT: ConversationDraft = {
  text: "",
  attachment: NO_DRAFT_ATTACHMENT,
};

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

function chunkPath(prefix: string, generation: string, index: number): string {
  return `${DRAFTS_DIR}/${prefix}.g_${generation}.part.${index}`;
}

async function ensureDraftsDir(fs: DraftFsAdapter): Promise<void> {
  try {
    await fs.mkdir(DRAFTS_DIR);
  } catch {
    // Directory already exists or will be verified by subsequent operations.
  }
}

async function removeQuietly(fs: DraftFsAdapter, path: string): Promise<void> {
  try {
    await fs.remove(path);
  } catch {
    // Ignore NotFound when pruning absent draft/part files.
  }
}

async function cleanupSupersededParts(
  fs: DraftFsAdapter,
  prefix: string,
  activeGenerations: ReadonlyMap<string, number>,
): Promise<void> {
  let entries: Array<{ name: string; kind: string }> = [];
  try {
    entries = await fs.readdir(DRAFTS_DIR);
  } catch {
    return;
  }
  const genPrefix = `${prefix}.g_`;
  const legacyPrefix = `${prefix}.part.`;

  for (const entry of entries) {
    if (entry.name.startsWith(legacyPrefix)) {
      await removeQuietly(fs, `${DRAFTS_DIR}/${entry.name}`);
      continue;
    }
    if (!entry.name.startsWith(genPrefix)) continue;
    const afterGen = entry.name.slice(genPrefix.length);
    const partMarker = afterGen.indexOf(".part.");
    if (partMarker > 0) {
      const gen = afterGen.slice(0, partMarker);
      const expectedCount = activeGenerations.get(gen);
      if (expectedCount !== undefined) {
        const idxStr = afterGen.slice(partMarker + ".part.".length);
        const idx = Number.parseInt(idxStr, 10);
        if (Number.isInteger(idx) && idx >= 0 && idx < expectedCount) {
          continue;
        }
      }
    }
    await removeQuietly(fs, `${DRAFTS_DIR}/${entry.name}`);
  }
}

async function cleanupGenerationParts(
  fs: DraftFsAdapter,
  prefix: string,
  metas: readonly AttachmentMetaV1[],
): Promise<void> {
  for (const meta of metas) {
    for (let i = 0; i < meta.chunkCount; i += 1) {
      await removeQuietly(fs, chunkPath(prefix, meta.generation, i));
    }
  }
}

async function writeImmutableAttachmentChunks(
  fs: DraftFsAdapter,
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
      await fs.writeBytes(
        chunkPath(prefix, generation, i),
        attachment.bytes.slice(start, end),
      );
    }
  } catch (err) {
    for (let i = 0; i < chunkCount; i += 1) {
      await removeQuietly(fs, chunkPath(prefix, generation, i));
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
  fs: DraftFsAdapter,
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
      chunk = await fs.readBytes(chunkPath(prefix, meta.generation, i));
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
      validate: (obj) => {
        if (Array.isArray(obj.attachments) && obj.attachments.length > 0) {
          return obj.attachments.filter(
            (a): a is AttachmentMetaV1 => Boolean(a && typeof a === "object"),
          );
        }
        return obj.attachment && typeof obj.attachment === "object"
          ? [obj.attachment as AttachmentMetaV1]
          : [];
      },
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
  const existing = await readExistingDraftUnknownFields(
    fs,
    metaPath(prefix),
    COMPOSER_DRAFT_KNOWN_KEYS,
    "composer draft",
  );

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
      } else if (att.kind === "ready") {
        const meta = await writeImmutableAttachmentChunks(
          fs,
          prefix,
          att.file,
          chunkBytes,
        );
        if (meta) {
          writtenMetas.push(meta);
          newlyWrittenMetas.push(meta);
        }
      }
    }
  } catch (err) {
    await cleanupGenerationParts(fs, prefix, newlyWrittenMetas);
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
    await cleanupGenerationParts(fs, prefix, newlyWrittenMetas);
    throw err;
  }
  if (!hasPreservedCorrupt) {
    const activeGens = new Map<string, number>();
    for (const m of writtenMetas) {
      activeGens.set(m.generation, m.chunkCount);
    }
    await cleanupSupersededParts(fs, prefix, activeGens);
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
  await cleanupSupersededParts(fs, prefix, new Map());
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
  const existing = await readExistingDraftUnknownFields(
    fs,
    metaPath(prefix),
    FAILED_DRAFT_KNOWN_KEYS,
    "failed draft",
  );
  const normalizedAtts = normalizeDraftAttachments(draft);
  const writtenMetas: AttachmentMetaV1[] = [];
  try {
    for (const att of normalizedAtts) {
      if (att.kind !== "ready") continue;
      const meta = await writeImmutableAttachmentChunks(
        fs,
        prefix,
        att.file,
        chunkBytes,
      );
      if (meta) writtenMetas.push(meta);
    }
  } catch (err) {
    await cleanupGenerationParts(fs, prefix, writtenMetas);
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
    await cleanupGenerationParts(fs, prefix, writtenMetas);
    throw err;
  }
  const activeGens = new Map<string, number>();
  for (const m of writtenMetas) {
    activeGens.set(m.generation, m.chunkCount);
  }
  await cleanupSupersededParts(fs, prefix, activeGens);
}

export async function deleteFailedDraft(
  fs: DraftFsAdapter,
  clientMessageId: string,
): Promise<void> {
  const cleanMsgId = clientMessageId.trim();
  if (!cleanMsgId) return;
  const prefix = failedBasePrefix(cleanMsgId);
  await removeQuietly(fs, metaPath(prefix));
  await cleanupSupersededParts(fs, prefix, new Map());
}

/**
 * Durably transition a composer draft into a persistent outgoing send intent BEFORE
 * removing the composer draft or invoking the network RPC, guaranteeing a crash or
 * tab close mid-send never loses the message or its idempotent `clientMessageId`,
 * and any interrupted cleanup between intent write and composer delete is reconciled
 * on reload via `supersedesComposerNonce`.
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

async function readAttachmentMetas(
  fs: DraftFsAdapter,
  prefix: string,
  obj: Record<string, unknown>,
): Promise<{ primary: DraftAttachment; all: DraftAttachment[] }> {
  const rawMetas: AttachmentMetaV1[] =
    Array.isArray(obj.attachments) && obj.attachments.length > 0
      ? obj.attachments.filter(
          (a): a is AttachmentMetaV1 => Boolean(a && typeof a === "object"),
        )
      : obj.attachment && typeof obj.attachment === "object"
        ? [obj.attachment as AttachmentMetaV1]
        : [];
  const loaded: DraftAttachment[] = [];
  for (const meta of rawMetas) {
    const att = await readAttachmentChunks(fs, prefix, meta);
    if (att.kind !== "none") {
      loaded.push(att);
    }
  }
  return {
    primary: loaded[0] ?? NO_DRAFT_ATTACHMENT,
    all: loaded,
  };
}

export async function loadAllPersistedDrafts(
  fs: DraftFsAdapter,
): Promise<PersistedDraftsState> {
  let entries: Array<{ name: string; kind: string }> = [];
  try {
    entries = await fs.readdir(DRAFTS_DIR);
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
      const { primary, all } = await readAttachmentMetas(fs, prefix, obj);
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
      const { primary, all } = await readAttachmentMetas(fs, prefix, obj);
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
