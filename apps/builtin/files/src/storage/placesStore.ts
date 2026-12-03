import {
  compareCodeUnits,
  isNotFoundFsError,
  isVersionTooNewError,
  mergeUnknownJsonFields,
  parseVersionedJson,
  parseVersionedJsonObject,
  personalConfigPath,
  serializeVersionedJson,
  type CallOptions,
  type FsFileTip,
} from "@spacekernel/sdk";

export function placesStorePath(personalSpaceHex: string): string {
  return personalConfigPath(personalSpaceHex, "files", "places.json");
}

const PLACES_DOC_KNOWN_KEYS = new Set(["schema_version", "pins"]);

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
  schema_version: 1;
  pins: PinnedPlaceEntry[];
}

export interface PlacesFsAdapter {
  mkdir?(path: string, opts?: CallOptions): Promise<void>;
  versions: {
    tips(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
    readText(path: string, versionHex: string, opts?: CallOptions): Promise<string>;
    merge(
      path: string,
      parentVersionHexes: string[],
      content: Uint8Array | string,
      opts?: CallOptions,
    ): Promise<string | null>;
  };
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
  return { schema_version: 1, pins: [] };
}

function validatePlacesObject(obj: Record<string, unknown>): PlacesDocument {
  if (!Array.isArray(obj.pins)) {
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
  return mergePlacesDocuments([{ schema_version: 1, pins }]);
}

export function parsePlacesDocument(raw: unknown): PlacesDocument {
  try {
    return parseVersionedJsonObject(raw, {
      documentName: "places store",
      knownKeys: PLACES_DOC_KNOWN_KEYS,
      validate: validatePlacesObject,
    }).data;
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return emptyPlacesDocument();
  }
}

function comparePinPrecedence(a: PinnedPlaceEntry, b: PinnedPlaceEntry): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  const aDel = a.deleted === true ? 1 : 0;
  const bDel = b.deleted === true ? 1 : 0;
  if (aDel !== bDel) return aDel - bDel;
  const labelCmp = compareCodeUnits(a.label, b.label);
  if (labelCmp !== 0) return labelCmp;
  return compareCodeUnits(a.group ?? "", b.group ?? "");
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
    const grp = compareCodeUnits(a.group ?? "", b.group ?? "");
    if (grp !== 0) return grp;
    const lbl = compareCodeUnits(a.label, b.label);
    if (lbl !== 0) return lbl;
    return compareCodeUnits(a.id, b.id);
  });
  return { schema_version: 1, pins };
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
  return mergePlacesDocuments([doc, { schema_version: 1, pins: [next] }]);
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
  return mergePlacesDocuments([doc, { schema_version: 1, pins: [tombstone] }]);
}

async function readAllTipsMerged(
  fs: PlacesFsAdapter,
  path: string,
  opts?: CallOptions,
): Promise<{
  doc: PlacesDocument;
  tipHexes: string[];
  validTipCount: number;
  unknownFields: Record<string, unknown>;
}> {
  let tips: FsFileTip[] = [];
  try {
    tips = await fs.versions.tips(path, opts);
  } catch (err) {
    if (isNotFoundFsError(err)) {
      return {
        doc: emptyPlacesDocument(),
        tipHexes: [],
        validTipCount: 0,
        unknownFields: {},
      };
    }
    throw err;
  }
  if (tips.length === 0) {
    return {
      doc: emptyPlacesDocument(),
      tipHexes: [],
      validTipCount: 0,
      unknownFields: {},
    };
  }
  const orderedTips = [...tips].sort((a, b) =>
    compareCodeUnits(a.versionHex, b.versionHex),
  );
  const parsedDocs: PlacesDocument[] = [];
  const unknownSources: Array<Record<string, unknown>> = [];
  for (const tip of orderedTips) {
    // Propagate I/O or transport errors so unread tips are NEVER silently clobbered.
    const text = await fs.versions.readText(path, tip.versionHex, opts);
    try {
      const env = parseVersionedJson(text, {
        documentName: "places store",
        knownKeys: PLACES_DOC_KNOWN_KEYS,
        validate: validatePlacesObject,
      });
      parsedDocs.push(env.data);
      unknownSources.push(env.unknownFields);
    } catch (err) {
      if (isVersionTooNewError(err)) {
        throw err;
      }
      // Skip malformed JSON tip while preserving valid concurrent tips.
    }
  }
  const merged =
    parsedDocs.length > 0 ? mergePlacesDocuments(parsedDocs) : emptyPlacesDocument();
  return {
    doc: merged,
    tipHexes: tips.map((t) => t.versionHex),
    validTipCount: parsedDocs.length,
    unknownFields: mergeUnknownJsonFields(unknownSources),
  };
}

async function ensureParentDirs(
  fs: PlacesFsAdapter,
  filePath: string,
  opts?: CallOptions,
): Promise<void> {
  if (!fs.mkdir) return;
  const m = /^(\/spaces\/[0-9a-f]{64}\/data)(\/.+)\/[^/]+$/.exec(filePath);
  if (!m) return;
  const base = m[1]!;
  const relParts = m[2]!.split("/").filter(Boolean);
  let cur = base;
  for (const seg of relParts) {
    cur = `${cur}/${seg}`;
    try {
      await fs.mkdir(cur, opts);
    } catch (err) {
      const code = (err as { code?: unknown } | null)?.code;
      if (code === "AlreadyExists") continue;
      if (err instanceof Error && /already\s*exists/i.test(err.message)) continue;
      throw err;
    }
  }
}

export async function loadAndReconcilePlaces(
  fs: PlacesFsAdapter,
  path: string,
  opts?: CallOptions,
): Promise<PlacesDocument> {
  const { doc, tipHexes, validTipCount, unknownFields } = await readAllTipsMerged(
    fs,
    path,
    opts,
  );
  if (tipHexes.length > 1 && validTipCount > 0) {
    await fs
      .versions.merge(
        path,
        tipHexes,
        serializeVersionedJson(
          doc as unknown as Record<string, unknown>,
          unknownFields,
          true,
        ),
        opts,
      )
      .catch(() => {});
  }
  return doc;
}

export async function mutatePlacesDocument(
  fs: PlacesFsAdapter,
  updater: (current: PlacesDocument) => PlacesDocument,
  path: string,
  opts?: CallOptions,
): Promise<PlacesDocument> {
  const { doc: current, tipHexes, unknownFields } = await readAllTipsMerged(
    fs,
    path,
    opts,
  );
  const next = updater(current);
  const serialized = serializeVersionedJson(
    next as unknown as Record<string, unknown>,
    unknownFields,
    true,
  );
  if (tipHexes.length > 0) {
    await fs.versions.merge(path, tipHexes, serialized, opts);
  } else {
    await ensureParentDirs(fs, path, opts);
    await fs.writeText(path, serialized, opts);
  }
  return next;
}
