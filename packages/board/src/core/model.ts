export type BoardBackground = "plain" | "dot" | "grid";
export type BoardBrushKind = "pen" | "marker" | "highlighter" | "calligraphy";
export type BoardFontStyle = "sans" | "hand" | "mono";
export type BoardToolKind =
  | "select"
  | "pen"
  | "marker"
  | "highlighter"
  | "calligraphy"
  | "eraser"
  | "text"
  | "sticker"
  | "pan";

/**
 * Extensible discriminated union for stickers:
 * - `unicode`: standard Unicode emoji glyph
 * - `custom`: app/Space-scoped custom sticker asset referenced by stable id
 */
export interface UnicodeStickerToken {
  kind: "unicode";
  value: string;
}

export interface CustomStickerToken {
  kind: "custom";
  id: string;
  label?: string;
  assetPath?: string;
}

export type BoardStickerToken = UnicodeStickerToken | CustomStickerToken;

/** World-space point: [x, y, pressure (0.05..1)] */
export type BoardPoint = readonly [number, number, number];

export interface BoardStrokeObject {
  kind: "stroke";
  id: string;
  brush: BoardBrushKind;
  color: string;
  size: number;
  opacity: number;
  points: BoardPoint[];
}

export interface BoardStickerObject {
  kind: "sticker";
  id: string;
  token: BoardStickerToken;
  x: number;
  y: number;
  scale: number;
  rotation: number;
}

export interface BoardTextObject {
  kind: "text";
  id: string;
  text: string;
  x: number;
  y: number;
  color: string;
  fontSize: number;
  fontStyle: BoardFontStyle;
}

export type BoardObject =
  | BoardStrokeObject
  | BoardStickerObject
  | BoardTextObject;

export interface BoardObjectRecord {
  object: BoardObject | null;
  zIndex: number;
  hlc: number;
  recordHex: string;
  payloadHlc?: number;
  payloadRecordHex?: string;
  authorId: string;
  deleted: boolean;
}

export interface BoardCrdtState {
  objects: Record<string, BoardObjectRecord>;
}

export type BoardCrdtDelta =
  | {
      kind: "upsert";
      object: BoardObject;
      zIndex: number;
      hlc: number;
    }
  | {
      kind: "delete";
      objectId: string;
      hlc: number;
    }
  | {
      kind: "restore";
      objectId: string;
      hlc: number;
    };

export type BoardCrdtDeltaInput =
  | {
      kind: "upsert";
      object: BoardObject;
      zIndex: number;
      hlc?: number;
    }
  | {
      kind: "delete";
      objectId: string;
      hlc?: number;
    }
  | {
      kind: "restore";
      objectId: string;
      hlc?: number;
    };

export interface BoardHlcClock {
  /** Issues a strictly monotonic HLC timestamp >= max(lastHlc + 1, now()). */
  tick(): number;
  /** Advances the clock upon observing a remote or persisted HLC timestamp. */
  observe(remoteHlc: number): void;
  /** Advances the clock across all records in a board state snapshot. */
  observeState(state: BoardCrdtState): void;
  /** Returns the latest observed or issued HLC timestamp. */
  current(): number;
}

export function createBoardHlcClock(now: () => number = () => Date.now()): BoardHlcClock {
  let lastHlc = 0;

  function observe(remoteHlc: number): void {
    if (!Number.isFinite(remoteHlc) || remoteHlc < 0) return;
    const physical = now();
    const ceiling = Math.max(lastHlc, remoteHlc, physical);
    if (ceiling > lastHlc) {
      lastHlc = ceiling;
    }
  }

  return {
    tick(): number {
      const physical = now();
      lastHlc = physical > lastHlc ? physical : lastHlc + 1;
      return lastHlc;
    },
    observe,
    observeState(state: BoardCrdtState): void {
      for (const rec of Object.values(state.objects)) {
        if (Number.isFinite(rec.hlc)) observe(rec.hlc);
        if (rec.payloadHlc !== undefined && Number.isFinite(rec.payloadHlc)) {
          observe(rec.payloadHlc);
        }
      }
    },
    current(): number {
      return lastHlc;
    },
  };
}

export function resolveBoardDeltaHlc(
  input: BoardCrdtDeltaInput,
  clock: BoardHlcClock,
): BoardCrdtDelta {
  const hlc =
    input.hlc !== undefined && Number.isFinite(input.hlc) && input.hlc >= 0
      ? (clock.observe(input.hlc), input.hlc)
      : clock.tick();
  if (input.kind === "upsert") {
    return { kind: "upsert", object: input.object, zIndex: input.zIndex, hlc };
  }
  return { kind: input.kind, objectId: input.objectId, hlc };
}

export type BoardPresencePacket =
  | {
      kind: "cursor";
      x: number;
      y: number;
      tool: BoardToolKind;
      color: string;
    }
  | {
      kind: "live_stroke";
      stroke: BoardStrokeObject;
    }
  | {
      kind: "leave";
    };

export interface BoardBounds {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
  width: number;
  height: number;
}

export interface BoardCodecMeta {
  recordHex: string;
  authorUserHex: string;
}

/**
 * Pure structural CRDT codec contract (compatible with `@spacekernel/sdk`'s `CrdtCodec`
 * without importing any backend SDK dependency into core).
 */
export interface BoardCrdtCodec {
  createInitialState(): BoardCrdtState;
  encodeDelta(delta: BoardCrdtDelta): Uint8Array;
  decodeDelta(bytes: Uint8Array): BoardCrdtDelta;
  applyDelta(state: BoardCrdtState, delta: BoardCrdtDelta, meta: BoardCodecMeta): BoardCrdtState;
  exportSnapshot(state: BoardCrdtState): BoardCrdtState;
  importSnapshot(snapshot: unknown): BoardCrdtState;
}

export const BOARD_PALETTE: readonly string[] = [
  "#1e293b",
  "#2563eb",
  "#ef4444",
  "#f59e0b",
  "#10b981",
  "#8b5cf6",
  "#ec4899",
  "#06b6d4",
];

export const BOARD_STICKERS: readonly BoardStickerToken[] = [
  { kind: "unicode", value: "⭐" },
  { kind: "unicode", value: "🔥" },
  { kind: "unicode", value: "💡" },
  { kind: "unicode", value: "❤️" },
  { kind: "unicode", value: "🎉" },
  { kind: "unicode", value: "🚀" },
  { kind: "unicode", value: "👀" },
  { kind: "unicode", value: "😂" },
  { kind: "unicode", value: "✅" },
  { kind: "unicode", value: "📌" },
  { kind: "unicode", value: "🎯" },
  { kind: "unicode", value: "✨" },
  { kind: "unicode", value: "🎨" },
  { kind: "unicode", value: "🎵" },
  { kind: "unicode", value: "🧠" },
  { kind: "unicode", value: "🌈" },
];

export const BOARD_SIZE_PRESETS: readonly number[] = [2.5, 5, 10, 18];

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SAFE_OBJECT_ID_RE = /^[a-zA-Z0-9._:-]{1,96}$/;
const CUSTOM_STICKER_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const SAFE_COLOR_RE = /^(#[0-9a-fA-F]{3,8}|rgba?\([0-9.,\s%]+\)|hsla?\([0-9.,\s%deg]+\))$/;
const VALID_BRUSHES: ReadonlySet<string> = new Set([
  "pen",
  "marker",
  "highlighter",
  "calligraphy",
]);
const VALID_FONT_STYLES: ReadonlySet<string> = new Set(["sans", "hand", "mono"]);
const MAX_STROKE_POINTS = 2000;
const MAX_TEXT_LENGTH = 2000;
const MAX_COORD = 1_000_000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

let boardObjSeq = 0;

export function generateBoardObjectId(prefix = "obj"): string {
  boardObjSeq += 1;
  let rand = "";
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const bytes = new Uint8Array(5);
    globalThis.crypto.getRandomValues(bytes);
    rand = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  } else {
    rand = Math.floor(Math.random() * 0xffffffff)
      .toString(16)
      .padStart(8, "0");
  }
  return `${prefix}_${Date.now().toString(36)}_${boardObjSeq.toString(36)}_${rand}`;
}

export function isSafeBoardObjectId(id: unknown): id is string {
  return typeof id === "string" && SAFE_OBJECT_ID_RE.test(id) && !FORBIDDEN_KEYS.has(id);
}

export function sanitizeBoardBackground(raw: unknown): BoardBackground {
  if (raw === "plain" || raw === "dot" || raw === "grid") return raw;
  return "dot";
}

function clampFinite(val: unknown, min: number, max: number, fallback: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function roundCoord(n: number): number {
  return Math.round(n * 10) / 10;
}

function roundPressure(p: number): number {
  return Math.round(Math.max(0.05, Math.min(1, p)) * 100) / 100;
}

export function sanitizeBoardColor(raw: unknown, fallback = "#1e293b"): string {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 48) return fallback;
  return SAFE_COLOR_RE.test(trimmed) ? trimmed : fallback;
}

function isSafeAssetPath(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.length > 256 ||
    trimmed.includes("\\") ||
    trimmed.includes("\0") ||
    trimmed.includes("//")
  ) {
    return false;
  }
  return !trimmed.split("/").some((seg) => seg === "." || seg === "..");
}

export function sanitizeBoardStickerToken(raw: unknown): BoardStickerToken | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (obj.kind === "unicode") {
    if (typeof obj.value !== "string") return null;
    const trimmed = obj.value.trim();
    if (trimmed.length === 0 || trimmed.length > 32 || /[\s\r\n\t\0]/.test(trimmed)) {
      return null;
    }
    for (let i = 0; i < trimmed.length; i += 1) {
      const code = trimmed.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) return null;
    }
    return { kind: "unicode", value: trimmed };
  }
  if (obj.kind === "custom") {
    const id = typeof obj.id === "string" ? obj.id.trim() : "";
    if (!CUSTOM_STICKER_ID_RE.test(id)) return null;
    const rawLabel = typeof obj.label === "string" ? obj.label.trim() : "";
    const label =
      rawLabel.length > 0 && rawLabel.length <= 48 && !/[\r\n\0]/.test(rawLabel)
        ? rawLabel
        : undefined;
    const assetPath = isSafeAssetPath(obj.assetPath) ? obj.assetPath.trim() : undefined;
    return {
      kind: "custom",
      id,
      ...(label ? { label } : {}),
      ...(assetPath ? { assetPath } : {}),
    };
  }
  return null;
}

export function stickerDisplayLabel(token: BoardStickerToken): string {
  if (token.kind === "unicode") return token.value;
  return token.label || `:${token.id}:`;
}

export function shortAuthorLabel(authorId: string): string {
  const clean = String(authorId || "").trim();
  if (clean.length <= 12) return clean;
  return `${clean.slice(0, 6)}…${clean.slice(-4)}`;
}

export function sanitizeBoardObject(raw: unknown): BoardObject | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (!isSafeBoardObjectId(obj.id)) return null;

  if (obj.kind === "stroke") {
    const brush =
      typeof obj.brush === "string" && VALID_BRUSHES.has(obj.brush)
        ? (obj.brush as BoardBrushKind)
        : "pen";
    if (!Array.isArray(obj.points) || obj.points.length === 0) return null;
    const points: BoardPoint[] = [];
    const limit = Math.min(obj.points.length, MAX_STROKE_POINTS);
    for (let i = 0; i < limit; i += 1) {
      const pt = obj.points[i];
      if (!Array.isArray(pt) || pt.length < 2) continue;
      const x = Number(pt[0]);
      const y = Number(pt[1]);
      if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
      const pressure = pt.length >= 3 ? Number(pt[2]) : 0.5;
      points.push([
        roundCoord(clampFinite(x, -MAX_COORD, MAX_COORD, 0)),
        roundCoord(clampFinite(y, -MAX_COORD, MAX_COORD, 0)),
        roundPressure(Number.isFinite(pressure) ? pressure : 0.5),
      ]);
    }
    if (points.length === 0) return null;
    return {
      kind: "stroke",
      id: obj.id,
      brush,
      color: sanitizeBoardColor(obj.color),
      size: clampFinite(obj.size, 1, 96, 4),
      opacity: clampFinite(obj.opacity, 0.05, 1, brush === "highlighter" ? 0.34 : 1),
      points,
    };
  }

  if (obj.kind === "sticker") {
    const token = sanitizeBoardStickerToken(obj.token);
    if (!token) return null;
    return {
      kind: "sticker",
      id: obj.id,
      token,
      x: roundCoord(clampFinite(obj.x, -MAX_COORD, MAX_COORD, 0)),
      y: roundCoord(clampFinite(obj.y, -MAX_COORD, MAX_COORD, 0)),
      scale: clampFinite(obj.scale, 0.3, 6, 1),
      rotation: clampFinite(obj.rotation, -360, 360, 0),
    };
  }

  if (obj.kind === "text") {
    if (typeof obj.text !== "string") return null;
    const cleaned = obj.text.slice(0, MAX_TEXT_LENGTH);
    if (cleaned.trim().length === 0) return null;
    const fontStyle =
      typeof obj.fontStyle === "string" && VALID_FONT_STYLES.has(obj.fontStyle)
        ? (obj.fontStyle as BoardFontStyle)
        : "sans";
    return {
      kind: "text",
      id: obj.id,
      text: cleaned,
      x: roundCoord(clampFinite(obj.x, -MAX_COORD, MAX_COORD, 0)),
      y: roundCoord(clampFinite(obj.y, -MAX_COORD, MAX_COORD, 0)),
      color: sanitizeBoardColor(obj.color),
      fontSize: clampFinite(obj.fontSize, 10, 128, 20),
      fontStyle,
    };
  }

  return null;
}

/**
 * Ramer-Douglas-Peucker polyline simplification preserving pressure values.
 */
export function simplifyStrokePoints(
  points: readonly BoardPoint[],
  epsilon = 1.2,
): BoardPoint[] {
  if (points.length <= 2 || epsilon <= 0) {
    return points.map((p) => [roundCoord(p[0]), roundCoord(p[1]), roundPressure(p[2])]);
  }

  const keep = new Uint8Array(points.length);
  keep[0] = 1;
  keep[points.length - 1] = 1;
  const stack: Array<[number, number]> = [[0, points.length - 1]];
  const epsSq = epsilon * epsilon;

  while (stack.length > 0) {
    const [start, end] = stack.pop()!;
    if (end - start <= 1) continue;
    const [ax, ay] = points[start]!;
    const [bx, by] = points[end]!;
    const dx = bx - ax;
    const dy = by - ay;
    const lenSq = dx * dx + dy * dy;

    let maxDistSq = -1;
    let maxIdx = -1;
    for (let i = start + 1; i < end; i += 1) {
      const [px, py] = points[i]!;
      let distSq: number;
      if (lenSq === 0) {
        const ex = px - ax;
        const ey = py - ay;
        distSq = ex * ex + ey * ey;
      } else {
        const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / lenSq));
        const projX = ax + t * dx;
        const projY = ay + t * dy;
        const ex = px - projX;
        const ey = py - projY;
        distSq = ex * ex + ey * ey;
      }
      if (distSq > maxDistSq) {
        maxDistSq = distSq;
        maxIdx = i;
      }
    }

    if (maxDistSq > epsSq && maxIdx !== -1) {
      keep[maxIdx] = 1;
      stack.push([start, maxIdx], [maxIdx, end]);
    }
  }

  const out: BoardPoint[] = [];
  for (let i = 0; i < points.length; i += 1) {
    if (keep[i]) {
      const p = points[i]!;
      out.push([roundCoord(p[0]), roundCoord(p[1]), roundPressure(p[2])]);
    }
  }
  return out;
}

export function computeObjectBounds(obj: BoardObject): BoardBounds {
  if (obj.kind === "stroke") {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    const pad = Math.max(4, obj.size * 0.75);
    for (const [x, y] of obj.points) {
      if (x < minX) minX = x;
      if (y < minY) minY = y;
      if (x > maxX) maxX = x;
      if (y > maxY) maxY = y;
    }
    if (!Number.isFinite(minX)) {
      return { minX: 0, minY: 0, maxX: 0, maxY: 0, width: 0, height: 0 };
    }
    return {
      minX: minX - pad,
      minY: minY - pad,
      maxX: maxX + pad,
      maxY: maxY + pad,
      width: maxX - minX + pad * 2,
      height: maxY - minY + pad * 2,
    };
  }

  if (obj.kind === "sticker") {
    const half = 24 * obj.scale;
    return {
      minX: obj.x - half,
      minY: obj.y - half,
      maxX: obj.x + half,
      maxY: obj.y + half,
      width: half * 2,
      height: half * 2,
    };
  }

  const lines = obj.text.split("\n");
  const maxLineChars = lines.reduce((acc, line) => Math.max(acc, line.length), 1);
  const estWidth = Math.max(obj.fontSize * 1.6, maxLineChars * obj.fontSize * 0.62);
  const estHeight = Math.max(obj.fontSize * 1.35, lines.length * obj.fontSize * 1.35);
  return {
    minX: obj.x - 4,
    minY: obj.y - 4,
    maxX: obj.x + estWidth + 4,
    maxY: obj.y + estHeight + 4,
    width: estWidth + 8,
    height: estHeight + 8,
  };
}

export function computeBoardBounds(objects: readonly BoardObject[]): BoardBounds | null {
  if (objects.length === 0) return null;
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const obj of objects) {
    const b = computeObjectBounds(obj);
    if (b.minX < minX) minX = b.minX;
    if (b.minY < minY) minY = b.minY;
    if (b.maxX > maxX) maxX = b.maxX;
    if (b.maxY > maxY) maxY = b.maxY;
  }
  if (!Number.isFinite(minX)) return null;
  return {
    minX,
    minY,
    maxX,
    maxY,
    width: Math.max(1, maxX - minX),
    height: Math.max(1, maxY - minY),
  };
}

function pointToSegmentDistanceSq(
  px: number,
  py: number,
  ax: number,
  ay: number,
  bx: number,
  by: number,
): number {
  const dx = bx - ax;
  const dy = by - ay;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) {
    const ex = px - ax;
    const ey = py - ay;
    return ex * ex + ey * ey;
  }
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / lenSq));
  const projX = ax + t * dx;
  const projY = ay + t * dy;
  const ex = px - projX;
  const ey = py - projY;
  return ex * ex + ey * ey;
}

export function hitTestBoardObject(
  orderedObjects: readonly BoardObject[],
  worldX: number,
  worldY: number,
  tolerance = 8,
): BoardObject | null {
  for (let i = orderedObjects.length - 1; i >= 0; i -= 1) {
    const obj = orderedObjects[i]!;
    if (obj.kind === "stroke") {
      const b = computeObjectBounds(obj);
      if (
        worldX < b.minX - tolerance ||
        worldX > b.maxX + tolerance ||
        worldY < b.minY - tolerance ||
        worldY > b.maxY + tolerance
      ) {
        continue;
      }
      const thresh = Math.max(6, obj.size * 0.65) + tolerance;
      const threshSq = thresh * thresh;
      if (obj.points.length === 1) {
        const [x0, y0] = obj.points[0]!;
        if ((worldX - x0) ** 2 + (worldY - y0) ** 2 <= threshSq) {
          return obj;
        }
      } else {
        for (let p = 1; p < obj.points.length; p += 1) {
          const [ax, ay] = obj.points[p - 1]!;
          const [bx, by] = obj.points[p]!;
          if (pointToSegmentDistanceSq(worldX, worldY, ax, ay, bx, by) <= threshSq) {
            return obj;
          }
        }
      }
      continue;
    }

    const b = computeObjectBounds(obj);
    if (
      worldX >= b.minX - tolerance &&
      worldX <= b.maxX + tolerance &&
      worldY >= b.minY - tolerance &&
      worldY <= b.maxY + tolerance
    ) {
      return obj;
    }
  }
  return null;
}

export function getActiveBoardObjects(state: BoardCrdtState): BoardObject[] {
  return Object.values(state.objects)
    .filter((rec): rec is BoardObjectRecord & { object: BoardObject } => !rec.deleted && rec.object !== null)
    .sort(
      (a, b) =>
        a.zIndex - b.zIndex ||
        (a.object.id < b.object.id ? -1 : a.object.id > b.object.id ? 1 : 0),
    )
    .map((rec) => rec.object);
}

export function getBoardContributorIds(state: BoardCrdtState): string[] {
  const authors = new Set<string>();
  for (const rec of Object.values(state.objects)) {
    if (!rec.deleted && rec.object !== null && rec.authorId) {
      authors.add(rec.authorId.trim().toLowerCase());
    }
  }
  return Array.from(authors).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function authorCursorColor(authorId: string): string {
  const clean = authorId.trim().toLowerCase();
  let hash = 0;
  for (let i = 0; i < clean.length; i += 1) {
    hash = (hash * 31 + clean.charCodeAt(i)) >>> 0;
  }
  const palette = [
    "#2563eb",
    "#dc2626",
    "#059669",
    "#d97706",
    "#7c3aed",
    "#db2777",
    "#0891b2",
    "#4f46e5",
  ];
  return palette[hash % palette.length]!;
}

function emptyObjectMap(): Record<string, BoardObjectRecord> {
  return Object.create(null) as Record<string, BoardObjectRecord>;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function compareVersion(
  aHlc: number,
  aRecHex: string,
  bHlc: number,
  bRecHex: string,
): number {
  if (aHlc !== bHlc) return aHlc - bHlc;
  return aRecHex < bRecHex ? -1 : aRecHex > bRecHex ? 1 : 0;
}

function payloadVersionOf(rec: BoardObjectRecord): { hlc: number; recordHex: string } {
  return {
    hlc: rec.payloadHlc ?? (rec.object !== null ? rec.hlc : -1),
    recordHex: rec.payloadRecordHex ?? (rec.object !== null ? rec.recordHex : ""),
  };
}

function mergeBoardRecords(
  a: BoardObjectRecord,
  b: BoardObjectRecord,
): BoardObjectRecord {
  const lifecycleWinner =
    compareVersion(b.hlc, b.recordHex, a.hlc, a.recordHex) > 0 ? b : a;

  let payloadWinner: BoardObjectRecord;
  if (a.object === null && b.object === null) {
    payloadWinner = lifecycleWinner;
  } else if (a.object === null) {
    payloadWinner = b;
  } else if (b.object === null) {
    payloadWinner = a;
  } else {
    const av = payloadVersionOf(a);
    const bv = payloadVersionOf(b);
    payloadWinner =
      compareVersion(bv.hlc, bv.recordHex, av.hlc, av.recordHex) > 0 ? b : a;
  }

  const pv = payloadVersionOf(payloadWinner);
  return {
    object: payloadWinner.object,
    zIndex: payloadWinner.object !== null ? payloadWinner.zIndex : 0,
    hlc: lifecycleWinner.hlc,
    recordHex: lifecycleWinner.recordHex,
    ...(payloadWinner.object !== null
      ? { payloadHlc: pv.hlc, payloadRecordHex: pv.recordHex }
      : {}),
    authorId: payloadWinner.object !== null ? payloadWinner.authorId : "",
    deleted: lifecycleWinner.deleted,
  };
}

export function mergeBoardStates(
  base: BoardCrdtState,
  overlay: BoardCrdtState,
): BoardCrdtState {
  const next = Object.assign(emptyObjectMap(), base.objects);
  for (const [id, rec] of Object.entries(overlay.objects)) {
    if (!isSafeBoardObjectId(id)) continue;
    const prev = Object.hasOwn(next, id) ? next[id] : undefined;
    next[id] = prev ? mergeBoardRecords(prev, rec) : rec;
  }
  return { objects: next };
}

export const boardCrdtCodec: BoardCrdtCodec = {
  createInitialState: () => ({ objects: emptyObjectMap() }),

  encodeDelta(delta) {
    if (delta.kind === "upsert") {
      const clean = sanitizeBoardObject(delta.object);
      if (!clean) throw new Error("Invalid board object delta");
      return textEncoder.encode(
        JSON.stringify({
          schema_version: 1,
          kind: "upsert",
          object: clean,
          zIndex: Number.isFinite(delta.zIndex) ? delta.zIndex : delta.hlc,
          hlc: delta.hlc,
        }),
      );
    }
    if (!isSafeBoardObjectId(delta.objectId)) {
      throw new Error("Invalid board object id");
    }
    return textEncoder.encode(
      JSON.stringify({
        schema_version: 1,
        kind: delta.kind,
        objectId: delta.objectId,
        hlc: delta.hlc,
      }),
    );
  },

  decodeDelta(bytes) {
    const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
    if (!isPlainRecord(parsed)) {
      throw new Error("Board delta must be an object");
    }
    if (parsed.schema_version !== 1) {
      throw new Error(
        `Unsupported board delta schema_version ${String(parsed.schema_version)}`,
      );
    }
    const hlc = Number(parsed.hlc);
    if (!Number.isFinite(hlc) || hlc < 0) {
      throw new Error("Invalid board delta hlc");
    }
    if (parsed.kind === "upsert") {
      const obj = sanitizeBoardObject(parsed.object);
      if (!obj) throw new Error("Invalid board upsert object");
      const zIndex = Number.isFinite(Number(parsed.zIndex)) ? Number(parsed.zIndex) : hlc;
      return { kind: "upsert", object: obj, zIndex, hlc };
    }
    if (parsed.kind === "delete" || parsed.kind === "restore") {
      if (!isSafeBoardObjectId(parsed.objectId)) {
        throw new Error("Invalid board delta objectId");
      }
      return { kind: parsed.kind, objectId: parsed.objectId, hlc };
    }
    throw new Error("Unknown board delta kind");
  },

  applyDelta(state, delta, meta) {
    const author = String(meta.authorUserHex || "").trim().toLowerCase();
    const recHex = String(meta.recordHex || "");
    if (delta.kind === "upsert") {
      const obj = sanitizeBoardObject(delta.object);
      if (!obj) return state;
      const prev = Object.hasOwn(state.objects, obj.id)
        ? state.objects[obj.id]
        : undefined;
      const incoming: BoardObjectRecord = {
        object: obj,
        zIndex: Number.isFinite(delta.zIndex) ? delta.zIndex : delta.hlc,
        hlc: delta.hlc,
        recordHex: recHex,
        payloadHlc: delta.hlc,
        payloadRecordHex: recHex,
        authorId: author,
        deleted: false,
      };
      const merged = prev ? mergeBoardRecords(prev, incoming) : incoming;
      const next = Object.assign(emptyObjectMap(), state.objects);
      next[obj.id] = merged;
      return { objects: next };
    }

    const id = delta.objectId;
    if (!isSafeBoardObjectId(id)) return state;
    const prev = Object.hasOwn(state.objects, id) ? state.objects[id] : undefined;
    const incoming: BoardObjectRecord = {
      object: null,
      zIndex: 0,
      hlc: delta.hlc,
      recordHex: recHex,
      authorId: "",
      deleted: delta.kind === "delete",
    };
    const merged = prev ? mergeBoardRecords(prev, incoming) : incoming;
    const next = Object.assign(emptyObjectMap(), state.objects);
    next[id] = merged;
    return { objects: next };
  },

  exportSnapshot(state) {
    const out: Record<string, BoardObjectRecord> = {};
    for (const [id, rec] of Object.entries(state.objects)) {
      if (isSafeBoardObjectId(id)) {
        out[id] = rec;
      }
    }
    return { schema_version: 1, objects: out } as unknown as BoardCrdtState;
  },

  importSnapshot(raw) {
    const objects = emptyObjectMap();
    if (!isPlainRecord(raw) || !isPlainRecord(raw.objects)) {
      throw new Error("Invalid board snapshot");
    }
    if (
      raw.schema_version !== undefined &&
      raw.schema_version !== 1
    ) {
      throw new Error(`Unsupported board snapshot schema_version ${String(raw.schema_version)}`);
    }
    for (const [id, entry] of Object.entries(raw.objects)) {
      if (!isSafeBoardObjectId(id) || !isPlainRecord(entry)) continue;
      const obj = entry.object === null ? null : sanitizeBoardObject(entry.object);
      if (entry.object !== null && (!obj || obj.id !== id)) continue;
      const hlc = Number(entry.hlc);
      const zIndex = Number(entry.zIndex);
      if (!Number.isFinite(hlc)) continue;
      const payloadHlc = Number(entry.payloadHlc);
      const payloadRecordHex =
        typeof entry.payloadRecordHex === "string" ? entry.payloadRecordHex : undefined;
      objects[id] = {
        object: obj,
        zIndex: Number.isFinite(zIndex) ? zIndex : hlc,
        hlc,
        recordHex: typeof entry.recordHex === "string" ? entry.recordHex : "",
        ...(obj !== null && Number.isFinite(payloadHlc) ? { payloadHlc } : {}),
        ...(obj !== null && payloadRecordHex !== undefined ? { payloadRecordHex } : {}),
        authorId: typeof entry.authorId === "string" ? entry.authorId : "",
        deleted: Boolean(entry.deleted),
      };
    }
    return { objects };
  },
};

export function encodeBoardPresence(packet: BoardPresencePacket): Uint8Array {
  return textEncoder.encode(JSON.stringify(packet));
}

export function decodeBoardPresence(bytes: Uint8Array): BoardPresencePacket | null {
  try {
    const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
    if (!isPlainRecord(parsed)) return null;
    if (parsed.kind === "leave") {
      return { kind: "leave" };
    }
    if (parsed.kind === "cursor") {
      const x = Number(parsed.x);
      const y = Number(parsed.y);
      if (!Number.isFinite(x) || !Number.isFinite(y)) return null;
      return {
        kind: "cursor",
        x: clampFinite(x, -MAX_COORD, MAX_COORD, 0),
        y: clampFinite(y, -MAX_COORD, MAX_COORD, 0),
        tool: typeof parsed.tool === "string" ? (parsed.tool as BoardToolKind) : "pen",
        color: sanitizeBoardColor(parsed.color, "#2563eb"),
      };
    }
    if (parsed.kind === "live_stroke") {
      const stroke = sanitizeBoardObject(parsed.stroke);
      if (!stroke || stroke.kind !== "stroke") return null;
      return { kind: "live_stroke", stroke };
    }
    return null;
  } catch {
    return null;
  }
}
