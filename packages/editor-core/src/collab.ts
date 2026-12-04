import { type Extension } from "@codemirror/state";
import { EditorView, keymap } from "@codemirror/view";
import {
  compareCodeUnits,
  type PubsubServiceConnection,
  type PubsubServiceEvent,
} from "@spacekernel/sdk";
import { diffArrays } from "diff";
import { yCollab, yUndoManagerKeymap } from "y-codemirror.next";
import * as awarenessProtocol from "y-protocols/awareness";
import * as Y from "yjs";

const SEED_CLIENT_ID = 1;
const MIN_LIVE_CLIENT_ID = 1_000;
const MAX_LIVE_CLIENT_ID = 0x7fff_fffe;

const SEED_ORIGIN = "spacekernel:seed";
const REMOTE_ORIGIN = "spacekernel:remote";
const EXTERNAL_SYNC_ORIGIN = "spacekernel:external-sync";

export const EDITOR_CRDT_CHANNEL = "editor.crdt.v1";
export const EDITOR_AWARENESS_CHANNEL = "editor.awareness.v1";

const WIRE_VERSION = 1;
const MSG_SYNC_STEP1 = 1;
const MSG_SYNC_STEP2 = 2;
const MSG_UPDATE = 3;
const MSG_COMMITTED = 4;

// Kernel ephemeral frame limit is 16 KiB; keep chunk payload <= 11 KiB for generous header headroom.
const MAX_COLLAB_CHUNK_BYTES = 11 * 1024;
export const MAX_REASSEMBLY_CHUNKS = 256;
export const MAX_REASSEMBLY_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_INFLIGHT_REASSEMBLY_BYTES = 8 * 1024 * 1024;
const MAX_INFLIGHT_TRANSFERS = 16;
const TRANSFER_TTL_MS = 10_000;

const UPDATE_BATCH_MS = 60;
const AWARENESS_THROTTLE_MS = 150;
const AWARENESS_KEEPALIVE_MS = 15_000;
const INITIAL_HANDSHAKE_DELAYS_MS = [400, 1_200, 2_800] as const;
const SYNC_REPLY_MIN_JITTER_MS = 20;
const SYNC_REPLY_JITTER_SPAN_MS = 60;
const MAX_TRACKED_COMMITTED_VERSIONS = 32;

const MAX_TOKEN_DIFF_CHARS = 24_000;
const MAX_UTF8_HEADER_FIELD_BYTES = 128;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface CollabPeer {
  clientId: number;
  userHex: string;
  name: string;
  color: string;
  colorLight: string;
}

export interface CollabEditorBinding {
  readonly doc: Y.Doc;
  readonly ytext: Y.Text;
  readonly awareness: awarenessProtocol.Awareness;
  readonly undoManager: Y.UndoManager;
  readonly extension: Extension;
}

export interface CollabUserIdentity {
  userHex: string;
  displayName?: string;
}

export interface EditorCollabSessionOptions {
  path: string;
  baseVersionHex: string | null;
  baseText: string;
  writable: boolean;
  identity: CollabUserIdentity;
  pubsub?: PubsubServiceConnection | null;
  onPeersChange?: (peers: CollabPeer[]) => void;
  onRemoteCommitted?: (newVersionHex: string) => void;
  onEpochAdopted?: (binding: CollabEditorBinding) => void;
}

export interface EditorCollabSession {
  readonly path: string;
  getEpoch(): string;
  getPersistedVersionHex(): string | null;
  getBinding(): CollabEditorBinding;
  getText(): string;
  getPeers(): CollabPeer[];
  setWritable(writable: boolean): void;
  setLocalIdentity(identity: CollabUserIdentity): void;
  notifyCommitted(nextVersionHex: string | null, committedText: string): void;
  /**
   * Reconciles a newer external disk version (e.g. written by Terminal/Agent or offline sync)
   * into the live CRDT text via minimal token/character edits, preserving local unsaved edits
   * and cursor positions.
   */
  reconcileExternalText(
    remoteVersionHex: string | null,
    remoteText: string,
    previousSavedText: string,
  ): { mergedText: string; hadLocalChanges: boolean; changed: boolean };
  /**
   * Replaces the live document text via minimal diff (e.g. restoring a historical version).
   */
  replaceText(nextText: string, origin?: "local" | "external"): void;
  dispose(): void;
}

const PEER_PALETTE: ReadonlyArray<{ color: string; colorLight: string }> = [
  { color: "#2563eb", colorLight: "rgba(37, 99, 235, 0.20)" },
  { color: "#059669", colorLight: "rgba(5, 150, 105, 0.20)" },
  { color: "#d97706", colorLight: "rgba(217, 119, 6, 0.22)" },
  { color: "#db2777", colorLight: "rgba(219, 39, 119, 0.20)" },
  { color: "#7c3aed", colorLight: "rgba(124, 58, 237, 0.20)" },
  { color: "#0891b2", colorLight: "rgba(8, 145, 178, 0.20)" },
  { color: "#dc2626", colorLight: "rgba(220, 38, 38, 0.20)" },
  { color: "#4f46e5", colorLight: "rgba(79, 70, 229, 0.20)" },
];

function hashString32(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function pickCollaboratorColor(seed: string): {
  color: string;
  colorLight: string;
} {
  const idx = hashString32(seed || "peer") % PEER_PALETTE.length;
  return PEER_PALETTE[idx]!;
}

function generateLiveClientId(): number {
  let raw = 0;
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    raw = buf[0]! & 0x7fff_ffff;
  } else {
    raw = Math.floor(Math.random() * MAX_LIVE_CLIENT_ID);
  }
  const span = MAX_LIVE_CLIENT_ID - MIN_LIVE_CLIENT_ID;
  return MIN_LIVE_CLIENT_ID + (raw % span);
}

function normalizeEpoch(versionHex: string | null): string {
  const trimmed = (versionHex ?? "").trim();
  return trimmed.length > 0 ? trimmed : "genesis";
}

function tokenizeForCrdt(text: string): string[] {
  if (text.length === 0) return [];
  return text.match(/[A-Za-z0-9_]+|\s+|./gu) ?? [];
}

/**
 * Applies minimal token/CJK-aware character edits transforming `fromText` into `toText`
 * directly onto `ytext` inside one Yjs transaction. Preserves whole Latin identifiers while
 * operating at single-character granularity for CJK and punctuation.
 */
export function applyStringDiffToYText(
  ytext: Y.Text,
  fromText: string,
  toText: string,
  origin: unknown = EXTERNAL_SYNC_ORIGIN,
): boolean {
  if (fromText === toText) return false;
  const doc = ytext.doc;
  if (!doc) return false;

  const minLen = Math.min(fromText.length, toText.length);
  let prefix = 0;
  while (prefix < minLen && fromText.charCodeAt(prefix) === toText.charCodeAt(prefix)) {
    prefix++;
  }
  // Avoid splitting a surrogate pair across the prefix boundary.
  if (
    prefix > 0 &&
    prefix < fromText.length &&
    fromText.charCodeAt(prefix - 1) >= 0xd800 &&
    fromText.charCodeAt(prefix - 1) <= 0xdbff
  ) {
    prefix--;
  }

  let suffix = 0;
  const maxSuffix = minLen - prefix;
  while (
    suffix < maxSuffix &&
    fromText.charCodeAt(fromText.length - 1 - suffix) ===
      toText.charCodeAt(toText.length - 1 - suffix)
  ) {
    suffix++;
  }
  if (
    suffix > 0 &&
    fromText.length - suffix > prefix &&
    fromText.charCodeAt(fromText.length - suffix) >= 0xdc00 &&
    fromText.charCodeAt(fromText.length - suffix) <= 0xdfff
  ) {
    suffix--;
  }

  const fromMid = fromText.slice(prefix, fromText.length - suffix);
  const toMid = toText.slice(prefix, toText.length - suffix);

  doc.transact(() => {
    if (fromMid.length === 0) {
      if (toMid.length > 0) {
        ytext.insert(prefix, toMid);
      }
      return;
    }
    if (toMid.length === 0) {
      ytext.delete(prefix, fromMid.length);
      return;
    }

    if (fromMid.length + toMid.length <= MAX_TOKEN_DIFF_CHARS) {
      const fromTokens = tokenizeForCrdt(fromMid);
      const toTokens = tokenizeForCrdt(toMid);
      const parts = diffArrays(fromTokens, toTokens);
      let cursor = prefix;
      for (const part of parts) {
        const chunk = part.value.join("");
        if (part.added) {
          if (chunk.length > 0) {
            ytext.insert(cursor, chunk);
            cursor += chunk.length;
          }
        } else if (part.removed) {
          if (chunk.length > 0) {
            ytext.delete(cursor, chunk.length);
          }
        } else {
          cursor += chunk.length;
        }
      }
      return;
    }

    // Fallback for huge edits (> 24 KiB changed middle): line-level diff for bounded speed.
    const fromLines = fromMid.split("\n");
    const toLines = toMid.split("\n");
    const lineParts = diffArrays(fromLines, toLines);
    let cursor = prefix;
    let remainingOldLines = fromLines.length;
    let remainingNewLines = toLines.length;
    for (const part of lineParts) {
      const count = part.value.length;
      if (part.added) {
        const hasMoreNew = remainingNewLines > count;
        const text = part.value.join("\n") + (hasMoreNew ? "\n" : "");
        if (text.length > 0) {
          ytext.insert(cursor, text);
          cursor += text.length;
        }
        remainingNewLines -= count;
      } else if (part.removed) {
        const hasMoreOld = remainingOldLines > count;
        const len = part.value.join("\n").length + (hasMoreOld ? 1 : 0);
        if (len > 0) {
          ytext.delete(cursor, len);
        }
        remainingOldLines -= count;
      } else {
        const hasMoreOld = remainingOldLines > count;
        const len = part.value.join("\n").length + (hasMoreOld ? 1 : 0);
        cursor += len;
        remainingOldLines -= count;
        remainingNewLines -= count;
      }
    }
  }, origin);

  return true;
}

/**
 * Creates a deterministically seeded Y.Doc so every peer opening the same `(baseVersionHex, baseText)`
 * starts with bit-identical CRDT item IDs (`clientID = 1`), guaranteeing zero duplicate text when
 * peers synchronize over `sys.pubsub@1`.
 */
export function createSeededYDoc(
  baseText: string,
  liveClientId = generateLiveClientId(),
): { doc: Y.Doc; ytext: Y.Text } {
  const seedDoc = new Y.Doc();
  seedDoc.clientID = SEED_CLIENT_ID;
  if (baseText.length > 0) {
    seedDoc.transact(() => {
      seedDoc.getText("content").insert(0, baseText);
    }, SEED_ORIGIN);
  }
  const seedUpdate = Y.encodeStateAsUpdate(seedDoc);
  seedDoc.destroy();

  const doc = new Y.Doc();
  doc.clientID = Math.max(MIN_LIVE_CLIENT_ID, liveClientId | 0);
  if (seedUpdate.byteLength > 0) {
    Y.applyUpdate(doc, seedUpdate, SEED_ORIGIN);
  }
  const ytext = doc.getText("content");
  return { doc, ytext };
}

/**
 * Deterministic, commutative character/token-level CRDT 3-way merge backed by Yjs.
 *
 * Unlike line-level 3-way merge, concurrent edits on the same line (including CJK sentences)
 * converge automatically without conflict markers or blocking conflict resolution modals.
 * Passing `oursKey` and `theirsKey` (e.g. DAG tip version hashes) ensures two offline devices
 * independently compute the exact same byte-for-byte merged output.
 */
export function mergeTextCrdt(
  base: string,
  ours: string,
  theirs: string,
  opts?: { oursKey?: string; theirsKey?: string },
): string {
  if (ours === theirs) return ours;
  if (ours === base) return theirs;
  if (theirs === base) return ours;

  const seedDoc = new Y.Doc();
  seedDoc.clientID = SEED_CLIENT_ID;
  if (base.length > 0) {
    seedDoc.getText("content").insert(0, base);
  }
  const baseUpdate = Y.encodeStateAsUpdate(seedDoc);
  seedDoc.destroy();

  // Assign deterministic clientIDs ordered by canonical key (falling back to code-unit text
  // order if keys are omitted or identical) so merge(base, A, B) === merge(base, B, A).
  const oursFirst =
    opts?.oursKey !== undefined &&
    opts?.theirsKey !== undefined &&
    opts.oursKey !== opts.theirsKey
      ? compareCodeUnits(opts.oursKey, opts.theirsKey) <= 0
      : compareCodeUnits(ours, theirs) <= 0;
  const oursClientId = oursFirst ? 2 : 3;
  const theirsClientId = oursFirst ? 3 : 2;

  const docOurs = new Y.Doc();
  docOurs.clientID = oursClientId;
  Y.applyUpdate(docOurs, baseUpdate, SEED_ORIGIN);
  applyStringDiffToYText(docOurs.getText("content"), base, ours, "ours");

  const docTheirs = new Y.Doc();
  docTheirs.clientID = theirsClientId;
  Y.applyUpdate(docTheirs, baseUpdate, SEED_ORIGIN);
  applyStringDiffToYText(docTheirs.getText("content"), base, theirs, "theirs");

  const theirsUpdate = Y.encodeStateAsUpdate(docTheirs);
  Y.applyUpdate(docOurs, theirsUpdate, "merge");
  const merged = docOurs.getText("content").toString();

  docOurs.destroy();
  docTheirs.destroy();
  return merged;
}

export function createRemoteCursorTheme(): Extension {
  return EditorView.theme({
    ".cm-ySelection": {
      borderRadius: "2px",
    },
    ".cm-ySelectionCaret": {
      position: "relative",
      borderLeft: "2px solid",
      borderRight: "none",
      marginLeft: "-1px",
      marginRight: "-1px",
      boxSizing: "border-box",
      display: "inline",
      pointerEvents: "auto",
    },
    ".cm-ySelectionCaretDot": {
      borderRadius: "9999px",
      position: "absolute",
      width: "6px",
      height: "6px",
      top: "-3px",
      left: "-4px",
      backgroundColor: "inherit",
      boxSizing: "border-box",
      transition: "transform 0.18s ease",
    },
    ".cm-ySelectionInfo": {
      position: "absolute",
      top: "-1.55em",
      left: "-2px",
      fontSize: "10.5px",
      fontFamily: "var(--ui-font-sans)",
      fontStyle: "normal",
      fontWeight: "600",
      lineHeight: "1.35",
      letterSpacing: "0.01em",
      userSelect: "none",
      color: "#ffffff",
      padding: "1px 5px",
      maxWidth: "140px",
      overflow: "hidden",
      textOverflow: "ellipsis",
      borderRadius: "4px",
      boxShadow: "0 1px 3px rgba(0, 0, 0, 0.24)",
      zIndex: "101",
      backgroundColor: "inherit",
      opacity: "0.92",
      whiteSpace: "nowrap",
      pointerEvents: "none",
      transition: "opacity 0.18s ease",
    },
  });
}

function buildEditorBinding(
  doc: Y.Doc,
  ytext: Y.Text,
  awareness: awarenessProtocol.Awareness,
): CollabEditorBinding {
  const undoManager = new Y.UndoManager(ytext, {
    captureTimeout: 400,
    trackedOrigins: new Set([null]),
  });
  const extension: Extension = [
    yCollab(ytext, awareness, { undoManager }),
    keymap.of(yUndoManagerKeymap),
    createRemoteCursorTheme(),
  ];
  return { doc, ytext, awareness, undoManager, extension };
}

// ── Binary Wire Codec (strictly bounded under kernel 16 KiB ephemeral frame cap) ──

interface DecodedFrame {
  kind: number;
  transferId: number;
  chunkIndex: number;
  chunkCount: number;
  epoch: string;
  persistedVersionHex: string;
  payload: Uint8Array;
}

function clampFieldBytes(value: string): Uint8Array {
  const raw = textEncoder.encode(value);
  return raw.byteLength <= MAX_UTF8_HEADER_FIELD_BYTES
    ? raw
    : raw.subarray(0, MAX_UTF8_HEADER_FIELD_BYTES);
}

function encodeChunkedFrames(
  kind: number,
  transferId: number,
  epoch: string,
  persistedVersionHex: string,
  payload: Uint8Array,
): Uint8Array[] {
  const epochBytes = clampFieldBytes(epoch);
  const persistedBytes = clampFieldBytes(persistedVersionHex);
  const headerLen = 2 + 4 + 2 + 2 + 1 + epochBytes.byteLength + 1 + persistedBytes.byteLength;
  const maxSlice = Math.max(256, MAX_COLLAB_CHUNK_BYTES - headerLen);
  if (payload.byteLength > MAX_REASSEMBLY_BYTES) return [];
  const chunkCount = Math.max(1, Math.ceil(payload.byteLength / maxSlice));
  if (chunkCount > MAX_REASSEMBLY_CHUNKS) return [];

  const frames: Uint8Array[] = [];
  for (let idx = 0; idx < chunkCount; idx++) {
    const start = idx * maxSlice;
    const end = Math.min(payload.byteLength, start + maxSlice);
    const slice = payload.subarray(start, end);
    const out = new Uint8Array(headerLen + slice.byteLength);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    let offset = 0;
    out[offset++] = WIRE_VERSION;
    out[offset++] = kind;
    view.setUint32(offset, transferId >>> 0, false);
    offset += 4;
    view.setUint16(offset, idx, false);
    offset += 2;
    view.setUint16(offset, chunkCount, false);
    offset += 2;
    out[offset++] = epochBytes.byteLength;
    out.set(epochBytes, offset);
    offset += epochBytes.byteLength;
    out[offset++] = persistedBytes.byteLength;
    out.set(persistedBytes, offset);
    offset += persistedBytes.byteLength;
    out.set(slice, offset);
    frames.push(out);
  }
  return frames;
}

function decodeFrame(bytes: Uint8Array): DecodedFrame | null {
  if (bytes.byteLength < 12) return null;
  const version = bytes[0];
  if (version !== WIRE_VERSION) return null;
  const kind = bytes[1]!;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 2;
  const transferId = view.getUint32(offset, false);
  offset += 4;
  const chunkIndex = view.getUint16(offset, false);
  offset += 2;
  const chunkCount = view.getUint16(offset, false);
  offset += 2;
  if (chunkCount === 0 || chunkCount > MAX_REASSEMBLY_CHUNKS || chunkIndex >= chunkCount) {
    return null;
  }

  if (offset >= bytes.byteLength) return null;
  const epochLen = bytes[offset++]!;
  if (epochLen > MAX_UTF8_HEADER_FIELD_BYTES || offset + epochLen >= bytes.byteLength) {
    return null;
  }
  const epoch = textDecoder.decode(bytes.subarray(offset, offset + epochLen));
  offset += epochLen;

  const persistedLen = bytes[offset++]!;
  if (persistedLen > MAX_UTF8_HEADER_FIELD_BYTES || offset + persistedLen > bytes.byteLength) {
    return null;
  }
  const persistedVersionHex = textDecoder.decode(
    bytes.subarray(offset, offset + persistedLen),
  );
  offset += persistedLen;

  const payload = bytes.subarray(offset);
  if (payload.byteLength > MAX_REASSEMBLY_BYTES) return null;
  return {
    kind,
    transferId,
    chunkIndex,
    chunkCount,
    epoch,
    persistedVersionHex,
    payload,
  };
}

interface PendingTransfer {
  createdAt: number;
  chunkCount: number;
  totalBytes: number;
  chunks: Map<number, Uint8Array>;
  epoch: string;
  persistedVersionHex: string;
  kind: number;
}

function isNonEmptyYjsUpdate(update: Uint8Array): boolean {
  // An empty Yjs v1 update encodes as [0, 0] (2 bytes).
  return update.byteLength > 2;
}

function formatFallbackPeerName(userHex: string): string {
  const clean = userHex.trim();
  if (!clean) return "Peer";
  return clean.length > 8 ? clean.slice(0, 8) : clean;
}

export function createEditorCollabSession(
  options: EditorCollabSessionOptions,
): EditorCollabSession {
  const path = options.path;
  let epoch = normalizeEpoch(options.baseVersionHex);
  let persistedVersionHex: string | null = options.baseVersionHex;
  let seedBaseText = options.baseText;
  const committedVersions = new Set<string>();
  if (persistedVersionHex && persistedVersionHex.trim()) {
    committedVersions.add(persistedVersionHex.trim());
  }
  let writable = options.writable;
  let identity = options.identity;
  let disposed = false;
  let nextTransferSeq = (generateLiveClientId() & 0xffff) << 16;

  let { doc, ytext } = createSeededYDoc(options.baseText);
  let awareness = new awarenessProtocol.Awareness(doc);
  let binding = buildEditorBinding(doc, ytext, awareness);

  let pendingOutboundUpdates: Uint8Array[] = [];
  let updateFlushTimer: ReturnType<typeof setTimeout> | null = null;
  let awarenessThrottleTimer: ReturnType<typeof setTimeout> | null = null;
  let awarenessKeepaliveTimer: ReturnType<typeof setInterval> | null = null;
  let awarenessDirty = false;
  const syncReplyTimers = new Set<ReturnType<typeof setTimeout>>();
  const handshakeTimers = new Set<ReturnType<typeof setTimeout>>();
  let syncProbeTimer: ReturnType<typeof setTimeout> | null = null;

  const inflightTransfers = new Map<string, PendingTransfer>();
  let totalInflightBytes = 0;
  let crdtSubId: string | null = null;
  let awarenessSubId: string | null = null;
  let offPubsubEvent: (() => void) | null = null;

  const pubsub = options.pubsub ?? null;

  function allocTransferId(): number {
    nextTransferSeq = (nextTransferSeq + 1) >>> 0;
    return nextTransferSeq;
  }

  function recordCommittedVersion(ver: string | null) {
    const clean = (ver ?? "").trim();
    if (!clean) return;
    persistedVersionHex = clean;
    committedVersions.add(clean);
    while (committedVersions.size > MAX_TRACKED_COMMITTED_VERSIONS) {
      const oldest = committedVersions.values().next().value;
      if (oldest === undefined) break;
      committedVersions.delete(oldest);
    }
  }

  function clearHandshakeTimers() {
    for (const t of handshakeTimers) clearTimeout(t);
    handshakeTimers.clear();
  }

  function hasSameEpochRemotePeer(): boolean {
    for (const [clientId, state] of awareness.getStates().entries()) {
      if (clientId === doc.clientID) continue;
      if ((state as { epoch?: unknown } | undefined)?.epoch === epoch) {
        return true;
      }
    }
    return false;
  }

  function applyLocalAwarenessUser() {
    const colorSeed = `${identity.userHex}:${doc.clientID}`;
    const { color, colorLight } = pickCollaboratorColor(colorSeed);
    const name = identity.displayName?.trim() || formatFallbackPeerName(identity.userHex);
    awareness.setLocalStateField("epoch", epoch);
    awareness.setLocalStateField("user", {
      name,
      color,
      colorLight,
      userHex: identity.userHex,
    });
  }

  function readRemotePeers(): CollabPeer[] {
    const peers: CollabPeer[] = [];
    for (const [clientId, state] of awareness.getStates().entries()) {
      if (clientId === doc.clientID) continue;
      const user = (state as { user?: Record<string, unknown> } | undefined)?.user;
      if (!user || typeof user !== "object") continue;
      const userHex = typeof user.userHex === "string" ? user.userHex : "";
      const name =
        typeof user.name === "string" && user.name.trim()
          ? user.name.trim()
          : formatFallbackPeerName(userHex);
      const fallback = pickCollaboratorColor(`${userHex}:${clientId}`);
      const color = typeof user.color === "string" && user.color ? user.color : fallback.color;
      const colorLight =
        typeof user.colorLight === "string" && user.colorLight
          ? user.colorLight
          : fallback.colorLight;
      peers.push({ clientId, userHex, name, color, colorLight });
    }
    peers.sort((a, b) => a.clientId - b.clientId);
    return peers;
  }

  function emitPeers() {
    options.onPeersChange?.(readRemotePeers());
  }

  async function publishBinary(
    channel: string,
    mode: "read" | "write",
    payload: Uint8Array,
  ): Promise<void> {
    if (disposed || !pubsub) return;
    try {
      await pubsub.call("publish", {
        path,
        channel,
        mode,
        payload,
      });
    } catch {
      // Ephemeral collaboration traffic is best-effort; disk persistence handles durability.
    }
  }

  function publishFramed(
    kind: number,
    mode: "read" | "write",
    frameEpoch: string,
    framePersisted: string,
    payload: Uint8Array,
  ) {
    const frames = encodeChunkedFrames(
      kind,
      allocTransferId(),
      frameEpoch,
      framePersisted,
      payload,
    );
    for (const frame of frames) {
      void publishBinary(EDITOR_CRDT_CHANNEL, mode, frame);
    }
  }

  function flushPendingUpdates() {
    if (updateFlushTimer !== null) {
      clearTimeout(updateFlushTimer);
      updateFlushTimer = null;
    }
    if (disposed || !writable || pendingOutboundUpdates.length === 0) {
      pendingOutboundUpdates = [];
      return;
    }
    const merged =
      pendingOutboundUpdates.length === 1
        ? pendingOutboundUpdates[0]!
        : Y.mergeUpdates(pendingOutboundUpdates);
    pendingOutboundUpdates = [];
    if (isNonEmptyYjsUpdate(merged)) {
      publishFramed(MSG_UPDATE, "write", epoch, persistedVersionHex ?? "", merged);
    }
  }

  function publishLocalAwarenessNow() {
    if (awarenessThrottleTimer !== null) {
      clearTimeout(awarenessThrottleTimer);
      awarenessThrottleTimer = null;
    }
    awarenessDirty = false;
    if (disposed || !pubsub) return;
    const encoded = awarenessProtocol.encodeAwarenessUpdate(awareness, [doc.clientID]);
    void publishBinary(EDITOR_AWARENESS_CHANNEL, "read", encoded);
  }

  function scheduleAwarenessPublish() {
    if (disposed || !pubsub) return;
    awarenessDirty = true;
    if (awarenessThrottleTimer !== null) return;
    awarenessThrottleTimer = setTimeout(() => {
      awarenessThrottleTimer = null;
      if (awarenessDirty) {
        publishLocalAwarenessNow();
      }
    }, AWARENESS_THROTTLE_MS);
  }

  function sendSyncStep1() {
    if (disposed || !pubsub) return;
    const sv = Y.encodeStateVector(doc);
    // Use mode "read" so read-only Viewers can also request live document state.
    publishFramed(MSG_SYNC_STEP1, "read", epoch, persistedVersionHex ?? "", sv);
  }

  function scheduleSyncProbe() {
    if (disposed || !pubsub || syncProbeTimer !== null) return;
    const jitter =
      SYNC_REPLY_MIN_JITTER_MS +
      Math.floor(Math.random() * SYNC_REPLY_JITTER_SPAN_MS);
    syncProbeTimer = setTimeout(() => {
      syncProbeTimer = null;
      if (!disposed) {
        sendSyncStep1();
      }
    }, jitter);
  }

  function handleLocalDocUpdate(update: Uint8Array, origin: unknown) {
    if (disposed) return;
    if (origin === SEED_ORIGIN || origin === REMOTE_ORIGIN || origin === EXTERNAL_SYNC_ORIGIN) {
      return;
    }
    if (!writable || !pubsub) return;
    pendingOutboundUpdates.push(update);
    if (updateFlushTimer === null) {
      updateFlushTimer = setTimeout(flushPendingUpdates, UPDATE_BATCH_MS);
    }
  }

  function handleLocalAwarenessChange(
    changes: { added: number[]; updated: number[]; removed: number[] },
    origin: unknown,
  ) {
    if (disposed) return;
    emitPeers();
    if (origin === "local") {
      scheduleAwarenessPublish();
      return;
    }
    if (origin === REMOTE_ORIGIN) {
      if (hasSameEpochRemotePeer()) {
        clearHandshakeTimers();
      }
      const hasNewRemote = changes.added.some((id) => id !== doc.clientID);
      if (hasNewRemote) {
        // Immediately reply with our presence and trigger CRDT state/epoch reconciliation
        // so peers discovering each other after delayed NeighborUp converge in <1s.
        scheduleAwarenessPublish();
        scheduleSyncProbe();
      }
    }
  }

  function attachDocListeners() {
    doc.on("update", handleLocalDocUpdate);
    awareness.on("change", handleLocalAwarenessChange);
    applyLocalAwarenessUser();
  }

  function detachDocListeners() {
    doc.off("update", handleLocalDocUpdate);
    awareness.off("change", handleLocalAwarenessChange);
  }

  function adoptRemoteEpoch(
    nextEpoch: string,
    nextPersisted: string | null,
    fullUpdate: Uint8Array,
  ) {
    const localTextBeforeAdopt = ytext.toString();
    const hadEarlyLocalEdits = localTextBeforeAdopt !== seedBaseText;
    const preservedRemoteAwarenessStates: Array<[number, Record<string, unknown>]> = [];
    for (const [cid, st] of awareness.getStates().entries()) {
      if (cid !== doc.clientID && st && typeof st === "object") {
        preservedRemoteAwarenessStates.push([cid, st as Record<string, unknown>]);
      }
    }

    detachDocListeners();
    clearHandshakeTimers();
    const oldDoc = doc;
    const oldAwareness = awareness;
    const oldUndoManager = binding.undoManager;

    // Broadcast explicit departure for oldDoc.clientID so remote peers never keep a ghost avatar.
    if (pubsub) {
      try {
        awarenessProtocol.removeAwarenessStates(oldAwareness, [oldDoc.clientID], "local");
        const leaveBytes = awarenessProtocol.encodeAwarenessUpdate(oldAwareness, [oldDoc.clientID]);
        void publishBinary(EDITOR_AWARENESS_CHANNEL, "read", leaveBytes);
      } catch {
        // Best-effort cleanup of prior client ID.
      }
    }

    const nextDoc = new Y.Doc();
    nextDoc.clientID = generateLiveClientId();
    Y.applyUpdate(nextDoc, fullUpdate, REMOTE_ORIGIN);
    const nextYText = nextDoc.getText("content");
    const nextAwareness = new awarenessProtocol.Awareness(nextDoc);
    // Carry forward already-known remote peers immediately so presence avatars do not flicker.
    for (const [cid, st] of preservedRemoteAwarenessStates) {
      nextAwareness.states.set(cid, st);
    }
    const nextBinding = buildEditorBinding(nextDoc, nextYText, nextAwareness);

    doc = nextDoc;
    ytext = nextYText;
    awareness = nextAwareness;
    binding = nextBinding;
    epoch = nextEpoch;
    recordCommittedVersion(nextPersisted);

    attachDocListeners();
    oldUndoManager.destroy();
    oldAwareness.destroy();
    oldDoc.destroy();

    const remoteLiveText = nextYText.toString();
    if (hadEarlyLocalEdits && writable) {
      const mergedEarly = mergeTextCrdt(seedBaseText, localTextBeforeAdopt, remoteLiveText);
      if (mergedEarly !== remoteLiveText) {
        // Local origin (null) so the merged early keystrokes broadcast to the adopted room.
        applyStringDiffToYText(nextYText, remoteLiveText, mergedEarly, null);
      }
    }
    seedBaseText = remoteLiveText;

    options.onEpochAdopted?.(binding);
    publishLocalAwarenessNow();
    emitPeers();
  }

  function handleCompleteCrdtMessage(
    kind: number,
    msgEpoch: string,
    msgPersisted: string,
    payload: Uint8Array,
  ) {
    if (disposed) return;

    if (kind === MSG_SYNC_STEP1) {
      // Someone opened the file and asked for missing updates.
      const sameEpoch = msgEpoch === epoch;
      const newcomerJoinedOurSavedVersion =
        !sameEpoch &&
        msgEpoch.length > 0 &&
        (persistedVersionHex === msgEpoch || committedVersions.has(msgEpoch));
      if (!sameEpoch && !newcomerJoinedOurSavedVersion) {
        // If an older live room that already committed our seed version probed us first,
        // probe back so it sends us its full SYNC_STEP2 state and we adopt its epoch.
        if (msgPersisted && msgPersisted === epoch) {
          scheduleSyncProbe();
        }
        return;
      }
      // Refresh our presence so the newcomer sees our cursor immediately.
      scheduleAwarenessPublish();
      if (!writable) return;

      const replyPersisted = sameEpoch ? (persistedVersionHex ?? "") : msgEpoch;
      const jitter =
        SYNC_REPLY_MIN_JITTER_MS +
        Math.floor(Math.random() * SYNC_REPLY_JITTER_SPAN_MS);
      const timer = setTimeout(() => {
        syncReplyTimers.delete(timer);
        if (disposed || !writable) return;
        try {
          const update = sameEpoch
            ? Y.encodeStateAsUpdate(doc, payload)
            : Y.encodeStateAsUpdate(doc);
          if (sameEpoch && !isNonEmptyYjsUpdate(update)) return;
          publishFramed(MSG_SYNC_STEP2, "write", epoch, replyPersisted, update);
        } catch {
          // Ignore malformed remote state vectors.
        }
      }, jitter);
      syncReplyTimers.add(timer);
      return;
    }

    if (kind === MSG_SYNC_STEP2) {
      if (msgEpoch === epoch) {
        clearHandshakeTimers();
        try {
          Y.applyUpdate(doc, payload, REMOTE_ORIGIN);
        } catch {
          // Ignore malformed updates.
        }
        return;
      }
      // Strictly acyclic causal adoption: the sender's live room (`msgEpoch`) already committed
      // our seed version (`msgPersisted === epoch`), so adopt its epoch while preserving any
      // local keystrokes typed before connection establishment.
      if (msgPersisted === epoch) {
        try {
          adoptRemoteEpoch(msgEpoch, msgPersisted || null, payload);
        } catch {
          // Ignore malformed epoch adoption payload.
        }
      }
      return;
    }

    if (kind === MSG_UPDATE) {
      if (msgEpoch !== epoch) {
        if (msgPersisted && msgPersisted === epoch) {
          scheduleSyncProbe();
        }
        return;
      }
      try {
        Y.applyUpdate(doc, payload, REMOTE_ORIGIN);
      } catch {
        // Ignore malformed incremental updates.
      }
      return;
    }

    if (kind === MSG_COMMITTED) {
      if (msgEpoch !== epoch) return;
      const committedVer = msgPersisted.trim();
      if (committedVer) {
        recordCommittedVersion(committedVer);
        options.onRemoteCommitted?.(committedVer);
      }
    }
  }

  function deleteTransfer(key: string) {
    const existing = inflightTransfers.get(key);
    if (!existing) return;
    totalInflightBytes = Math.max(0, totalInflightBytes - existing.totalBytes);
    inflightTransfers.delete(key);
  }

  function pruneExpiredTransfers(now: number, incomingBytes = 0) {
    for (const [key, entry] of inflightTransfers.entries()) {
      if (now - entry.createdAt > TRANSFER_TTL_MS) {
        deleteTransfer(key);
      }
    }
    while (
      inflightTransfers.size >= MAX_INFLIGHT_TRANSFERS ||
      (inflightTransfers.size > 0 &&
        totalInflightBytes + incomingBytes > MAX_TOTAL_INFLIGHT_REASSEMBLY_BYTES)
    ) {
      const oldestKey = inflightTransfers.keys().next().value;
      if (oldestKey === undefined) break;
      deleteTransfer(oldestKey);
    }
  }

  function handlePubsubEvent(ev: PubsubServiceEvent) {
    if (disposed) return;
    if (ev.raw.kind !== "ephemeral") return;
    const subId = ev.raw.subId;
    if (ev.raw.channel === EDITOR_AWARENESS_CHANNEL) {
      if (awarenessSubId !== null && subId !== awarenessSubId) return;
      if (ev.payload.byteLength === 0) return;
      try {
        awarenessProtocol.applyAwarenessUpdate(awareness, ev.payload, REMOTE_ORIGIN);
      } catch {
        // Ignore malformed awareness payload.
      }
      return;
    }
    if (ev.raw.channel === EDITOR_CRDT_CHANNEL) {
      if (crdtSubId !== null && subId !== crdtSubId) return;
      const frame = decodeFrame(ev.payload);
      if (!frame) return;
      if (frame.chunkCount === 1) {
        handleCompleteCrdtMessage(
          frame.kind,
          frame.epoch,
          frame.persistedVersionHex,
          frame.payload,
        );
        return;
      }

      const now = Date.now();
      const senderKey = `${ev.raw.authorDeviceHex ?? ""}:${frame.transferId}`;
      const existingEntry = inflightTransfers.get(senderKey);
      let entry: PendingTransfer;
      if (
        !existingEntry ||
        existingEntry.chunkCount !== frame.chunkCount ||
        existingEntry.kind !== frame.kind
      ) {
        if (existingEntry) {
          deleteTransfer(senderKey);
        }
        pruneExpiredTransfers(now, frame.payload.byteLength);
        if (totalInflightBytes + frame.payload.byteLength > MAX_TOTAL_INFLIGHT_REASSEMBLY_BYTES) {
          return;
        }
        entry = {
          createdAt: now,
          chunkCount: frame.chunkCount,
          totalBytes: 0,
          chunks: new Map(),
          epoch: frame.epoch,
          persistedVersionHex: frame.persistedVersionHex,
          kind: frame.kind,
        };
        inflightTransfers.set(senderKey, entry);
      } else {
        entry = existingEntry;
      }
      if (!entry.chunks.has(frame.chunkIndex)) {
        const nextTransferBytes = entry.totalBytes + frame.payload.byteLength;
        if (nextTransferBytes > MAX_REASSEMBLY_BYTES) {
          deleteTransfer(senderKey);
          return;
        }
        while (
          inflightTransfers.size > 1 &&
          totalInflightBytes + frame.payload.byteLength > MAX_TOTAL_INFLIGHT_REASSEMBLY_BYTES
        ) {
          let evicted = false;
          for (const key of inflightTransfers.keys()) {
            if (key !== senderKey) {
              deleteTransfer(key);
              evicted = true;
              break;
            }
          }
          if (!evicted) break;
        }
        if (totalInflightBytes + frame.payload.byteLength > MAX_TOTAL_INFLIGHT_REASSEMBLY_BYTES) {
          deleteTransfer(senderKey);
          return;
        }
        entry.chunks.set(frame.chunkIndex, frame.payload.slice());
        entry.totalBytes = nextTransferBytes;
        totalInflightBytes += frame.payload.byteLength;
      }
      if (entry.chunks.size === entry.chunkCount) {
        deleteTransfer(senderKey);
        const assembled = new Uint8Array(entry.totalBytes);
        let pos = 0;
        for (let i = 0; i < entry.chunkCount; i++) {
          const chunk = entry.chunks.get(i);
          if (!chunk) return;
          assembled.set(chunk, pos);
          pos += chunk.byteLength;
        }
        handleCompleteCrdtMessage(entry.kind, entry.epoch, entry.persistedVersionHex, assembled);
      }
    }
  }

  attachDocListeners();

  if (pubsub) {
    offPubsubEvent = pubsub.onEvent(handlePubsubEvent);
    void (async () => {
      try {
        const [crdtRes, awarenessRes] = await Promise.all([
          pubsub.call("subscribe", { path, channel: EDITOR_CRDT_CHANNEL }),
          pubsub.call("subscribe", { path, channel: EDITOR_AWARENESS_CHANNEL }),
        ]);
        if (disposed) {
          await Promise.all([
            pubsub.call("unsubscribe", { subId: crdtRes.subId }).catch(() => {}),
            pubsub.call("unsubscribe", { subId: awarenessRes.subId }).catch(() => {}),
          ]);
          return;
        }
        crdtSubId = crdtRes.subId;
        awarenessSubId = awarenessRes.subId;
        publishLocalAwarenessNow();
        sendSyncStep1();
        // Fast bounded retry bursts while sub-topic sparse discovery (PeerQuery/PeerOffer ->
        // join_peers -> NeighborUp) finishes establishing remote mesh links over P2P/Relay.
        for (const delayMs of INITIAL_HANDSHAKE_DELAYS_MS) {
          const t = setTimeout(() => {
            handshakeTimers.delete(t);
            if (disposed || hasSameEpochRemotePeer()) return;
            publishLocalAwarenessNow();
            sendSyncStep1();
          }, delayMs);
          handshakeTimers.add(t);
        }
      } catch {
        // Gracefully degrade to local-only Yjs mode if pubsub capability is unavailable.
      }
    })();

    awarenessKeepaliveTimer = setInterval(() => {
      if (!disposed) {
        publishLocalAwarenessNow();
      }
    }, AWARENESS_KEEPALIVE_MS);
  }

  return {
    path,
    getEpoch() {
      return epoch;
    },
    getPersistedVersionHex() {
      return persistedVersionHex;
    },
    getBinding() {
      return binding;
    },
    getText() {
      return ytext.toString();
    },
    getPeers() {
      return readRemotePeers();
    },
    setWritable(nextWritable: boolean) {
      writable = nextWritable;
    },
    setLocalIdentity(nextIdentity: CollabUserIdentity) {
      identity = nextIdentity;
      if (!disposed) {
        applyLocalAwarenessUser();
        scheduleAwarenessPublish();
      }
    },
    notifyCommitted(nextVersionHex: string | null, committedText: string) {
      if (disposed) return;
      flushPendingUpdates();
      seedBaseText = committedText;
      if (nextVersionHex) {
        recordCommittedVersion(nextVersionHex);
        if (writable && pubsub) {
          publishFramed(MSG_COMMITTED, "write", epoch, nextVersionHex, new Uint8Array(0));
        }
      }
    },
    reconcileExternalText(
      remoteVersionHex: string | null,
      remoteText: string,
      previousSavedText: string,
    ) {
      const currentText = ytext.toString();
      if (remoteVersionHex) {
        recordCommittedVersion(remoteVersionHex);
      }
      seedBaseText = remoteText;
      if (currentText === remoteText) {
        return { mergedText: currentText, hadLocalChanges: false, changed: false };
      }
      const hadLocalChanges = currentText !== previousSavedText;
      const mergedText = hadLocalChanges
        ? mergeTextCrdt(previousSavedText, currentText, remoteText)
        : remoteText;
      const changed = applyStringDiffToYText(
        ytext,
        currentText,
        mergedText,
        EXTERNAL_SYNC_ORIGIN,
      );
      return { mergedText, hadLocalChanges, changed };
    },
    replaceText(nextText: string, origin: "local" | "external" = "local") {
      const currentText = ytext.toString();
      if (currentText === nextText) return;
      applyStringDiffToYText(
        ytext,
        currentText,
        nextText,
        origin === "local" ? null : EXTERNAL_SYNC_ORIGIN,
      );
    },
    dispose() {
      if (disposed) return;
      flushPendingUpdates();
      disposed = true;
      if (updateFlushTimer !== null) clearTimeout(updateFlushTimer);
      if (awarenessThrottleTimer !== null) clearTimeout(awarenessThrottleTimer);
      if (awarenessKeepaliveTimer !== null) clearInterval(awarenessKeepaliveTimer);
      if (syncProbeTimer !== null) {
        clearTimeout(syncProbeTimer);
        syncProbeTimer = null;
      }
      clearHandshakeTimers();
      for (const t of syncReplyTimers) clearTimeout(t);
      syncReplyTimers.clear();
      inflightTransfers.clear();
      totalInflightBytes = 0;

      if (pubsub) {
        try {
          awarenessProtocol.removeAwarenessStates(awareness, [doc.clientID], "local");
          const leaveBytes = awarenessProtocol.encodeAwarenessUpdate(awareness, [doc.clientID]);
          void pubsub
            .call("publish", {
              path,
              channel: EDITOR_AWARENESS_CHANNEL,
              mode: "read",
              payload: leaveBytes,
            })
            .catch(() => {});
        } catch {
          // Best-effort presence departure.
        }
      }

      detachDocListeners();
      offPubsubEvent?.();
      offPubsubEvent = null;

      const sub1 = crdtSubId;
      const sub2 = awarenessSubId;
      crdtSubId = null;
      awarenessSubId = null;
      if (pubsub) {
        if (sub1) void pubsub.call("unsubscribe", { subId: sub1 }).catch(() => {});
        if (sub2) void pubsub.call("unsubscribe", { subId: sub2 }).catch(() => {});
      }

      binding.undoManager.destroy();
      awareness.destroy();
      doc.destroy();
    },
  };
}
