import { personalConfigPath, type CallOptions, type VfsFileTip } from "@spacekernel/sdk";

export function placesStorePath(personalSpaceHex: string): string {
  return personalConfigPath(personalSpaceHex, "files", "places.json");
}

const SPACE_HEX_RE = /^[0-9a-f]{64}$/;

export interface PinnedPlaceEntry {
  id: string;
  spaceHex: string;
  relativePath: string;
  label: string;
  group?: string | null;
  updatedAtMs: number;
  deleted?: boolean;
}

export interface PlacesDocument {
  schemaVersion: 1;
  pins: PinnedPlaceEntry[];
}

export interface PlacesVfsAdapter {
  mkdir?(path: string, opts?: CallOptions): Promise<void>;
  readTips(path: string, opts?: CallOptions): Promise<VfsFileTip[]>;
  readVersionText(path: string, versionHex: string, opts?: CallOptions): Promise<string>;
  mergeWrite(
    path: string,
    parentVersionHexes: string[],
    content: Uint8Array | string,
    opts?: CallOptions,
  ): Promise<string | null>;
  writeText(path: string, text: string, opts?: CallOptions): Promise<void>;
}

export function isValidSpaceHex(raw: string): boolean {
  return SPACE_HEX_RE.test(raw.toLowerCase());
}

export function normalizeRelativePath(raw: string): string | null {
  const trimmed = raw.trim().replace(/\/+/g, "/");
  if (!trimmed || trimmed === "/") return "/";
  if (trimmed.includes("\0") || trimmed.includes("\\")) return null;
  const stripped = trimmed.replace(/^\/+|\/+$/g, "");
  if (!stripped) return "/";
  const segs = stripped.split("/");
  for (const seg of segs) {
    if (!seg || seg === "." || seg === "..") return null;
  }
  return `/${segs.join("/")}`;
}

export function makePlaceId(spaceHex: string, relativePath: string): string {
  const norm = normalizeRelativePath(relativePath) ?? "/";
  return `${spaceHex.toLowerCase()}:${norm}`;
}

export function emptyPlacesDocument(): PlacesDocument {
  return { schemaVersion: 1, pins: [] };
}

export function parsePlacesDocument(raw: unknown): PlacesDocument {
  if (!raw || typeof raw !== "object") return emptyPlacesDocument();
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== 1 || !Array.isArray(obj.pins)) {
    return emptyPlacesDocument();
  }
  const pins: PinnedPlaceEntry[] = [];
  for (const item of obj.pins) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const spaceHex = typeof rec.spaceHex === "string" ? rec.spaceHex.toLowerCase() : "";
    if (!isValidSpaceHex(spaceHex)) continue;
    const relativePath = normalizeRelativePath(
      typeof rec.relativePath === "string" ? rec.relativePath : "/",
    );
    if (!relativePath) continue;
    const id = makePlaceId(spaceHex, relativePath);
    const label =
      typeof rec.label === "string" && rec.label.trim().length > 0
        ? rec.label.trim()
        : relativePath === "/"
          ? spaceHex.slice(0, 8)
          : relativePath.slice(relativePath.lastIndexOf("/") + 1);
    const group =
      typeof rec.group === "string" && rec.group.trim().length > 0
        ? rec.group.trim()
        : null;
    const updatedAtMs =
      typeof rec.updatedAtMs === "number" && Number.isFinite(rec.updatedAtMs)
        ? Math.max(0, Math.floor(rec.updatedAtMs))
        : 0;
    const deleted = rec.deleted === true;
    pins.push({
      id,
      spaceHex,
      relativePath,
      label,
      ...(group ? { group } : {}),
      updatedAtMs,
      ...(deleted ? { deleted: true } : {}),
    });
  }
  return mergePlacesDocuments([{ schemaVersion: 1, pins }]);
}

function comparePinPrecedence(a: PinnedPlaceEntry, b: PinnedPlaceEntry): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  const aDel = a.deleted === true ? 1 : 0;
  const bDel = b.deleted === true ? 1 : 0;
  if (aDel !== bDel) return aDel - bDel;
  const labelCmp = a.label.localeCompare(b.label);
  if (labelCmp !== 0) return labelCmp;
  return (a.group ?? "").localeCompare(b.group ?? "");
}

/**
 * Deterministic LWW-element-set merge across arbitrary concurrent tips.
 * Commutative, associative, and idempotent.
 */
export function mergePlacesDocuments(docs: readonly PlacesDocument[]): PlacesDocument {
  const byId = new Map<string, PinnedPlaceEntry>();
  for (const doc of docs) {
    for (const entry of doc.pins) {
      const spaceHex = entry.spaceHex.toLowerCase();
      if (!isValidSpaceHex(spaceHex)) continue;
      const relativePath = normalizeRelativePath(entry.relativePath);
      if (!relativePath) continue;
      const normalized: PinnedPlaceEntry = {
        id: makePlaceId(spaceHex, relativePath),
        spaceHex,
        relativePath,
        label: entry.label,
        ...(entry.group ? { group: entry.group } : {}),
        updatedAtMs: entry.updatedAtMs,
        ...(entry.deleted ? { deleted: true } : {}),
      };
      const existing = byId.get(normalized.id);
      if (!existing || comparePinPrecedence(normalized, existing) > 0) {
        byId.set(normalized.id, normalized);
      }
    }
  }
  const pins = Array.from(byId.values()).sort((a, b) => {
    const grp = (a.group ?? "").localeCompare(b.group ?? "");
    if (grp !== 0) return grp;
    const lbl = a.label.localeCompare(b.label);
    if (lbl !== 0) return lbl;
    return a.id.localeCompare(b.id);
  });
  return { schemaVersion: 1, pins };
}

export function activePinnedPlaces(doc: PlacesDocument): PinnedPlaceEntry[] {
  return doc.pins.filter((p) => !p.deleted);
}

export function upsertPinnedPlace(
  doc: PlacesDocument,
  entry: { spaceHex: string; relativePath: string; label: string; group?: string | null },
  nowMs: number = Date.now(),
): PlacesDocument {
  const spaceHex = entry.spaceHex.toLowerCase();
  if (!isValidSpaceHex(spaceHex)) return doc;
  const relativePath = normalizeRelativePath(entry.relativePath);
  if (!relativePath) return doc;
  const id = makePlaceId(spaceHex, relativePath);
  const existing = doc.pins.find((p) => p.id === id);
  const next: PinnedPlaceEntry = {
    id,
    spaceHex,
    relativePath,
    label: entry.label.trim() || relativePath,
    ...(entry.group ? { group: entry.group.trim() } : {}),
    updatedAtMs: Math.max(nowMs, (existing?.updatedAtMs ?? 0) + 1),
  };
  return mergePlacesDocuments([doc, { schemaVersion: 1, pins: [next] }]);
}

export function removePinnedPlace(
  doc: PlacesDocument,
  spaceHex: string,
  relativePath: string,
  nowMs: number = Date.now(),
): PlacesDocument {
  const normHex = spaceHex.toLowerCase();
  if (!isValidSpaceHex(normHex)) return doc;
  const normRel = normalizeRelativePath(relativePath);
  if (!normRel) return doc;
  const id = makePlaceId(normHex, normRel);
  const existing = doc.pins.find((p) => p.id === id);
  const tombstone: PinnedPlaceEntry = {
    id,
    spaceHex: normHex,
    relativePath: normRel,
    label: existing?.label ?? normRel,
    updatedAtMs: Math.max(nowMs, (existing?.updatedAtMs ?? 0) + 1),
    deleted: true,
  };
  return mergePlacesDocuments([doc, { schemaVersion: 1, pins: [tombstone] }]);
}

async function readAllTipsMerged(
  vfs: PlacesVfsAdapter,
  path: string,
  opts?: CallOptions,
): Promise<{ doc: PlacesDocument; tipHexes: string[]; validTipCount: number }> {
  let tips: VfsFileTip[] = [];
  try {
    tips = await vfs.readTips(path, opts);
  } catch (err) {
    const code = (err as { code?: string } | null)?.code;
    if (code === "NotFound") {
      return { doc: emptyPlacesDocument(), tipHexes: [], validTipCount: 0 };
    }
    throw err;
  }
  if (tips.length === 0) {
    return { doc: emptyPlacesDocument(), tipHexes: [], validTipCount: 0 };
  }
  const parsedDocs: PlacesDocument[] = [];
  for (const tip of tips) {
    // Propagate I/O or transport errors so unread tips are NEVER silently clobbered.
    const text = await vfs.readVersionText(path, tip.versionHex, opts);
    try {
      parsedDocs.push(parsePlacesDocument(JSON.parse(text)));
    } catch {
      // Skip malformed JSON tip while preserving valid concurrent tips.
    }
  }
  const merged =
    parsedDocs.length > 0 ? mergePlacesDocuments(parsedDocs) : emptyPlacesDocument();
  return {
    doc: merged,
    tipHexes: tips.map((t) => t.versionHex),
    validTipCount: parsedDocs.length,
  };
}

async function ensureParentDirs(
  vfs: PlacesVfsAdapter,
  filePath: string,
  opts?: CallOptions,
): Promise<void> {
  if (!vfs.mkdir) return;
  const m = /^(\/spaces\/[0-9a-f]{64}\/data)(\/.+)\/[^/]+$/.exec(filePath);
  if (!m) return;
  const base = m[1]!;
  const relParts = m[2]!.split("/").filter(Boolean);
  let cur = base;
  for (const seg of relParts) {
    cur = `${cur}/${seg}`;
    try {
      await vfs.mkdir(cur, opts);
    } catch (err) {
      const code = (err as { code?: unknown } | null)?.code;
      if (code === "AlreadyExists") continue;
      if (err instanceof Error && /already\s*exists/i.test(err.message)) continue;
      throw err;
    }
  }
}

export async function loadAndReconcilePlaces(
  vfs: PlacesVfsAdapter,
  path: string,
  opts?: CallOptions,
): Promise<PlacesDocument> {
  const { doc, tipHexes, validTipCount } = await readAllTipsMerged(vfs, path, opts);
  if (tipHexes.length > 1 && validTipCount > 0) {
    await vfs.mergeWrite(path, tipHexes, JSON.stringify(doc, null, 2), opts).catch(() => {});
  }
  return doc;
}

export async function mutatePlacesDocument(
  vfs: PlacesVfsAdapter,
  updater: (current: PlacesDocument) => PlacesDocument,
  path: string,
  opts?: CallOptions,
): Promise<PlacesDocument> {
  const { doc: current, tipHexes } = await readAllTipsMerged(vfs, path, opts);
  const next = updater(current);
  const serialized = JSON.stringify(next, null, 2);
  if (tipHexes.length > 0) {
    await vfs.mergeWrite(path, tipHexes, serialized, opts);
  } else {
    await ensureParentDirs(vfs, path, opts);
    await vfs.writeText(path, serialized, opts);
  }
  return next;
}
