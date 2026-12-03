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
  type SpaceStatusSummary,
  type FsFileTip,
} from "@spacekernel/sdk";

export function workbenchPrefsPath(personalSpaceHex: string): string {
  return personalConfigPath(personalSpaceHex, "workbench", "prefs.json");
}

const WORKBENCH_PREFS_KNOWN_KEYS = new Set([
  "schema_version",
  "spaceOrder",
  "dockPins",
  "aliases",
  "groups",
]);

const SPACE_HEX_RE = /^[0-9a-f]{64}$/;
const APP_ID_RE = /^[a-zA-Z0-9._-]{1,128}$/;
const MAX_ALIAS_LEN = 64;
const MAX_GROUP_LEN = 48;
const MAX_DOCK_PINS = 24;
const MAX_SAFE_TS = Number.MAX_SAFE_INTEGER - 1;

export interface SpaceOrderPref {
  order: string[];
  updatedAtMs: number;
}

export interface DockPinSpec {
  appId: string;
  spaceHex: string | null;
}

export interface DockPinsPref {
  items: DockPinSpec[];
  updatedAtMs: number;
}

export interface SpaceAliasEntry {
  spaceHex: string;
  alias: string;
  updatedAtMs: number;
  deleted?: boolean;
}

export interface SpaceGroupEntry {
  spaceHex: string;
  group: string;
  updatedAtMs: number;
  deleted?: boolean;
}

export interface WorkbenchPrefsDocument {
  schema_version: 1;
  spaceOrder: SpaceOrderPref;
  dockPins: DockPinsPref;
  aliases: SpaceAliasEntry[];
  groups: SpaceGroupEntry[];
}

export interface WorkbenchPrefsFsAdapter {
  versions: {
    tips(path: string, opts?: CallOptions): Promise<FsFileTip[]>;
    readText(
      path: string,
      versionHex: string,
      opts?: CallOptions,
    ): Promise<string>;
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

function normalizeTs(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return 0;
  return Math.min(MAX_SAFE_TS, Math.max(0, Math.floor(raw)));
}

function bumpLogicalClock(nowMs: number, prevTs: number | undefined): number {
  const baseNow = normalizeTs(nowMs);
  const prev = normalizeTs(prevTs ?? 0);
  return Math.min(MAX_SAFE_TS, Math.max(baseNow, prev + 1));
}

function normalizeOrderList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const hex = item.trim().toLowerCase();
    if (!isValidSpaceHex(hex) || seen.has(hex)) continue;
    seen.add(hex);
    out.push(hex);
  }
  return out;
}

export function dockPinKey(pin: DockPinSpec): string {
  const hex = pin.spaceHex ? pin.spaceHex.trim().toLowerCase() : "global";
  return `${pin.appId.trim()}::${hex}`;
}

function normalizeDockPinsList(raw: unknown): DockPinSpec[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: DockPinSpec[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const appId = typeof rec.appId === "string" ? rec.appId.trim() : "";
    if (!APP_ID_RE.test(appId)) continue;
    let spaceHex: string | null = null;
    if (typeof rec.spaceHex === "string" && rec.spaceHex.trim().length > 0) {
      const normalized = rec.spaceHex.trim().toLowerCase();
      if (!isValidSpaceHex(normalized)) continue;
      spaceHex = normalized;
    } else if (rec.spaceHex !== null && rec.spaceHex !== undefined) {
      continue;
    }
    const spec: DockPinSpec = { appId, spaceHex };
    const key = dockPinKey(spec);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(spec);
    if (out.length >= MAX_DOCK_PINS) break;
  }
  return out;
}

export function emptyWorkbenchPrefsDocument(): WorkbenchPrefsDocument {
  return {
    schema_version: 1,
    spaceOrder: { order: [], updatedAtMs: 0 },
    dockPins: { items: [], updatedAtMs: 0 },
    aliases: [],
    groups: [],
  };
}

function validateWorkbenchPrefsObject(
  obj: Record<string, unknown>,
): WorkbenchPrefsDocument {
  const rawOrder =
    obj.spaceOrder && typeof obj.spaceOrder === "object"
      ? (obj.spaceOrder as Record<string, unknown>)
      : null;
  const spaceOrder: SpaceOrderPref = rawOrder
    ? {
        order: normalizeOrderList(rawOrder.order),
        updatedAtMs: normalizeTs(rawOrder.updatedAtMs),
      }
    : { order: [], updatedAtMs: 0 };

  const rawDockPins =
    obj.dockPins && typeof obj.dockPins === "object"
      ? (obj.dockPins as Record<string, unknown>)
      : null;
  const dockPins: DockPinsPref = rawDockPins
    ? {
        items: normalizeDockPinsList(rawDockPins.items),
        updatedAtMs: normalizeTs(rawDockPins.updatedAtMs),
      }
    : { items: [], updatedAtMs: 0 };

  const aliases: SpaceAliasEntry[] = [];
  if (Array.isArray(obj.aliases)) {
    for (const item of obj.aliases) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const spaceHex =
        typeof rec.spaceHex === "string" ? rec.spaceHex.trim().toLowerCase() : "";
      if (!isValidSpaceHex(spaceHex)) continue;
      const deleted = rec.deleted === true;
      const alias =
        typeof rec.alias === "string"
          ? rec.alias.trim().slice(0, MAX_ALIAS_LEN)
          : "";
      if (!deleted && !alias) continue;
      aliases.push({
        spaceHex,
        alias,
        updatedAtMs: normalizeTs(rec.updatedAtMs),
        ...(deleted ? { deleted: true } : {}),
      });
    }
  }

  const groups: SpaceGroupEntry[] = [];
  if (Array.isArray(obj.groups)) {
    for (const item of obj.groups) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const spaceHex =
        typeof rec.spaceHex === "string" ? rec.spaceHex.trim().toLowerCase() : "";
      if (!isValidSpaceHex(spaceHex)) continue;
      const deleted = rec.deleted === true;
      const group =
        typeof rec.group === "string"
          ? rec.group.trim().slice(0, MAX_GROUP_LEN)
          : "";
      if (!deleted && !group) continue;
      groups.push({
        spaceHex,
        group,
        updatedAtMs: normalizeTs(rec.updatedAtMs),
        ...(deleted ? { deleted: true } : {}),
      });
    }
  }

  return mergeWorkbenchPrefsDocuments([
    { schema_version: 1, spaceOrder, dockPins, aliases, groups },
  ]);
}

export function parseWorkbenchPrefsDocument(
  raw: unknown,
): WorkbenchPrefsDocument {
  try {
    return parseVersionedJsonObject(raw, {
      documentName: "workbench prefs",
      knownKeys: WORKBENCH_PREFS_KNOWN_KEYS,
      validate: validateWorkbenchPrefsObject,
    }).data;
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return emptyWorkbenchPrefsDocument();
  }
}

function compareOrderPref(a: SpaceOrderPref, b: SpaceOrderPref): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  return compareCodeUnits(a.order.join(","), b.order.join(","));
}

function compareDockPinsPref(a: DockPinsPref, b: DockPinsPref): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  return compareCodeUnits(
    a.items.map(dockPinKey).join(","),
    b.items.map(dockPinKey).join(","),
  );
}

function compareLwwEntry<T extends { updatedAtMs: number; deleted?: boolean }>(
  a: T,
  b: T,
  tieValue: (entry: T) => string,
): number {
  if (a.updatedAtMs !== b.updatedAtMs) return a.updatedAtMs - b.updatedAtMs;
  const aDel = a.deleted === true ? 1 : 0;
  const bDel = b.deleted === true ? 1 : 0;
  if (aDel !== bDel) return aDel - bDel;
  return compareCodeUnits(tieValue(a), tieValue(b));
}

/**
 * Deterministic, locale-independent LWW merge across arbitrary concurrent tips.
 * Commutative, associative, and idempotent.
 */
export function mergeWorkbenchPrefsDocuments(
  docs: readonly WorkbenchPrefsDocument[],
): WorkbenchPrefsDocument {
  let bestOrder: SpaceOrderPref = { order: [], updatedAtMs: 0 };
  let bestDockPins: DockPinsPref = { items: [], updatedAtMs: 0 };
  const aliasByHex = new Map<string, SpaceAliasEntry>();
  const groupByHex = new Map<string, SpaceGroupEntry>();

  for (const doc of docs) {
    if (compareOrderPref(bestOrder, doc.spaceOrder) < 0) {
      bestOrder = {
        order: [...doc.spaceOrder.order],
        updatedAtMs: doc.spaceOrder.updatedAtMs,
      };
    }
    if (compareDockPinsPref(bestDockPins, doc.dockPins) < 0) {
      bestDockPins = {
        items: doc.dockPins.items.map((item) => ({ ...item })),
        updatedAtMs: doc.dockPins.updatedAtMs,
      };
    }
    for (const entry of doc.aliases) {
      const prev = aliasByHex.get(entry.spaceHex);
      if (!prev || compareLwwEntry(prev, entry, (e) => e.alias) < 0) {
        aliasByHex.set(entry.spaceHex, entry);
      }
    }
    for (const entry of doc.groups) {
      const prev = groupByHex.get(entry.spaceHex);
      if (!prev || compareLwwEntry(prev, entry, (e) => e.group) < 0) {
        groupByHex.set(entry.spaceHex, entry);
      }
    }
  }

  return {
    schema_version: 1,
    spaceOrder: bestOrder,
    dockPins: bestDockPins,
    aliases: Array.from(aliasByHex.values()).sort((a, b) =>
      compareCodeUnits(a.spaceHex, b.spaceHex),
    ),
    groups: Array.from(groupByHex.values()).sort((a, b) =>
      compareCodeUnits(a.spaceHex, b.spaceHex),
    ),
  };
}

export function resolveEffectiveDockPins(
  prefs: WorkbenchPrefsDocument,
  fallbackPins: readonly DockPinSpec[] = [],
): DockPinSpec[] {
  if (prefs.dockPins.updatedAtMs === 0) {
    return normalizeDockPinsList(fallbackPins);
  }
  return prefs.dockPins.items.map((p) => ({ ...p }));
}

export function setDockPinsInPrefs(
  doc: WorkbenchPrefsDocument,
  items: readonly DockPinSpec[],
  nowMs = Date.now(),
): WorkbenchPrefsDocument {
  const normalized = normalizeDockPinsList(items);
  const nextTs = bumpLogicalClock(nowMs, doc.dockPins.updatedAtMs);
  return mergeWorkbenchPrefsDocuments([
    doc,
    {
      schema_version: 1,
      spaceOrder: { order: [], updatedAtMs: 0 },
      dockPins: { items: normalized, updatedAtMs: nextTs },
      aliases: [],
      groups: [],
    },
  ]);
}

export function pinToDockInPrefs(
  doc: WorkbenchPrefsDocument,
  pin: DockPinSpec,
  nowMs = Date.now(),
  fallbackPins: readonly DockPinSpec[] = [],
): WorkbenchPrefsDocument {
  const normalized = normalizeDockPinsList([pin]);
  if (normalized.length === 0) return doc;
  const target = normalized[0]!;
  const current = resolveEffectiveDockPins(doc, fallbackPins);
  const key = dockPinKey(target);
  if (current.some((item) => dockPinKey(item) === key)) {
    return doc.dockPins.updatedAtMs > 0
      ? doc
      : setDockPinsInPrefs(doc, current, nowMs);
  }
  return setDockPinsInPrefs(doc, [...current, target], nowMs);
}

export function unpinFromDockInPrefs(
  doc: WorkbenchPrefsDocument,
  pin: DockPinSpec,
  nowMs = Date.now(),
  fallbackPins: readonly DockPinSpec[] = [],
): WorkbenchPrefsDocument {
  const targetKey = dockPinKey(pin);
  const current = resolveEffectiveDockPins(doc, fallbackPins);
  const next = current.filter((item) => dockPinKey(item) !== targetKey);
  if (next.length === current.length && doc.dockPins.updatedAtMs > 0) {
    return doc;
  }
  return setDockPinsInPrefs(doc, next, nowMs);
}

export function moveDockPinInPrefs(
  doc: WorkbenchPrefsDocument,
  pin: DockPinSpec,
  delta: -1 | 1,
  nowMs = Date.now(),
  fallbackPins: readonly DockPinSpec[] = [],
): WorkbenchPrefsDocument {
  const targetKey = dockPinKey(pin);
  const current = resolveEffectiveDockPins(doc, fallbackPins);
  const idx = current.findIndex((item) => dockPinKey(item) === targetKey);
  if (idx < 0) return doc;
  const nextIdx = idx + delta;
  if (nextIdx < 0 || nextIdx >= current.length) return doc;
  const reordered = [...current];
  const [moved] = reordered.splice(idx, 1);
  reordered.splice(nextIdx, 0, moved!);
  return setDockPinsInPrefs(doc, reordered, nowMs);
}

export function setSpaceOrderInPrefs(
  doc: WorkbenchPrefsDocument,
  order: readonly string[],
  nowMs = Date.now(),
): WorkbenchPrefsDocument {
  const normalized = normalizeOrderList(order);
  const nextTs = bumpLogicalClock(nowMs, doc.spaceOrder.updatedAtMs);
  return mergeWorkbenchPrefsDocuments([
    doc,
    {
      schema_version: 1,
      spaceOrder: { order: normalized, updatedAtMs: nextTs },
      dockPins: { items: [], updatedAtMs: 0 },
      aliases: [],
      groups: [],
    },
  ]);
}

export function setSpaceAliasInPrefs(
  doc: WorkbenchPrefsDocument,
  spaceHex: string,
  alias: string | null,
  nowMs = Date.now(),
): WorkbenchPrefsDocument {
  const hex = spaceHex.trim().toLowerCase();
  if (!isValidSpaceHex(hex)) return doc;
  const prev = doc.aliases.find((e) => e.spaceHex === hex);
  const nextTs = bumpLogicalClock(nowMs, prev?.updatedAtMs);
  const trimmed = alias?.trim().slice(0, MAX_ALIAS_LEN) ?? "";
  const entry: SpaceAliasEntry = trimmed
    ? { spaceHex: hex, alias: trimmed, updatedAtMs: nextTs }
    : { spaceHex: hex, alias: "", updatedAtMs: nextTs, deleted: true };
  return mergeWorkbenchPrefsDocuments([
    doc,
    {
      schema_version: 1,
      spaceOrder: { order: [], updatedAtMs: 0 },
      dockPins: { items: [], updatedAtMs: 0 },
      aliases: [entry],
      groups: [],
    },
  ]);
}

export function setSpaceGroupInPrefs(
  doc: WorkbenchPrefsDocument,
  spaceHex: string,
  group: string | null,
  nowMs = Date.now(),
): WorkbenchPrefsDocument {
  const hex = spaceHex.trim().toLowerCase();
  if (!isValidSpaceHex(hex)) return doc;
  const prev = doc.groups.find((e) => e.spaceHex === hex);
  const nextTs = bumpLogicalClock(nowMs, prev?.updatedAtMs);
  const trimmed = group?.trim().slice(0, MAX_GROUP_LEN) ?? "";
  const entry: SpaceGroupEntry = trimmed
    ? { spaceHex: hex, group: trimmed, updatedAtMs: nextTs }
    : { spaceHex: hex, group: "", updatedAtMs: nextTs, deleted: true };
  return mergeWorkbenchPrefsDocuments([
    doc,
    {
      schema_version: 1,
      spaceOrder: { order: [], updatedAtMs: 0 },
      dockPins: { items: [], updatedAtMs: 0 },
      aliases: [],
      groups: [entry],
    },
  ]);
}

export function applyPrefsToSpaces(
  spaces: readonly SpaceStatusSummary[],
  prefs: WorkbenchPrefsDocument,
): SpaceStatusSummary[] {
  const aliasMap = new Map<string, string>();
  for (const a of prefs.aliases) {
    if (!a.deleted && a.alias) {
      aliasMap.set(a.spaceHex, a.alias);
    }
  }
  const orderIndex = new Map<string, number>();
  prefs.spaceOrder.order.forEach((hex, idx) => {
    orderIndex.set(hex, idx);
  });

  const decorated = spaces.map((space, originalIdx) => {
    const hex = space.spaceHex.toLowerCase();
    const alias = aliasMap.get(hex);
    return {
      space: alias ? { ...space, name: alias } : space,
      originalIdx,
      explicitOrder: orderIndex.get(hex),
    };
  });

  decorated.sort((a, b) => {
    const aHas = a.explicitOrder !== undefined;
    const bHas = b.explicitOrder !== undefined;
    if (aHas && bHas) return a.explicitOrder! - b.explicitOrder!;
    if (aHas !== bHas) {
      if (!aHas && a.space.isPersonal) return -1;
      if (!bHas && b.space.isPersonal) return 1;
      return aHas ? -1 : 1;
    }
    return a.originalIdx - b.originalIdx;
  });

  return decorated.map((d) => d.space);
}

export function moveSpaceInOrder(
  spaces: readonly SpaceStatusSummary[],
  spaceHex: string,
  delta: -1 | 1,
): string[] {
  const hexes = spaces.map((s) => s.spaceHex.toLowerCase());
  const idx = hexes.indexOf(spaceHex.toLowerCase());
  if (idx < 0) return hexes;
  const target = idx + delta;
  if (target < 0 || target >= hexes.length) return hexes;
  const next = [...hexes];
  const [moved] = next.splice(idx, 1);
  next.splice(target, 0, moved!);
  return next;
}

export interface LoadWorkbenchPrefsResult {
  doc: WorkbenchPrefsDocument;
  tips: FsFileTip[];
  reconciled: boolean;
}

async function readAndMergePrefsTips(
  fs: WorkbenchPrefsFsAdapter,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<{
  doc: WorkbenchPrefsDocument;
  tips: FsFileTip[];
  path: string;
  unknownFields: Record<string, unknown>;
}> {
  const path = workbenchPrefsPath(personalSpaceHex);
  let tips: FsFileTip[];
  try {
    tips = await fs.versions.tips(path, opts);
  } catch (err) {
    if (isNotFoundFsError(err)) {
      return { doc: emptyWorkbenchPrefsDocument(), tips: [], path, unknownFields: {} };
    }
    throw err;
  }
  if (!tips || tips.length === 0) {
    return { doc: emptyWorkbenchPrefsDocument(), tips: [], path, unknownFields: {} };
  }

  const orderedTips = [...tips].sort((a, b) =>
    compareCodeUnits(a.versionHex, b.versionHex),
  );
  const docs: WorkbenchPrefsDocument[] = [];
  const unknownSources: Array<Record<string, unknown>> = [];
  for (const tip of orderedTips) {
    const rawText = await fs.versions.readText(path, tip.versionHex, opts);
    try {
      const env = parseVersionedJson(rawText, {
        documentName: "workbench prefs",
        knownKeys: WORKBENCH_PREFS_KNOWN_KEYS,
        validate: validateWorkbenchPrefsObject,
      });
      docs.push(env.data);
      unknownSources.push(env.unknownFields);
    } catch (err) {
      if (isVersionTooNewError(err)) {
        throw err;
      }
      // Ignore corrupt tip JSON while preserving valid sibling tips.
    }
  }

  return {
    doc: mergeWorkbenchPrefsDocuments(docs),
    tips,
    path,
    unknownFields: mergeUnknownJsonFields(unknownSources),
  };
}

export async function loadAndReconcileWorkbenchPrefs(
  fs: WorkbenchPrefsFsAdapter,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<LoadWorkbenchPrefsResult> {
  const { doc: merged, tips, path, unknownFields } = await readAndMergePrefsTips(
    fs,
    personalSpaceHex,
    opts,
  );
  if (tips.length > 1) {
    const mergedHex = await fs.versions.merge(
      path,
      tips.map((t) => t.versionHex),
      serializeVersionedJson(
        merged as unknown as Record<string, unknown>,
        unknownFields,
        true,
      ),
      opts,
    );
    const nextTips = mergedHex
      ? [{ ...tips[0]!, versionHex: mergedHex }]
      : tips;
    return { doc: merged, tips: nextTips, reconciled: true };
  }
  return { doc: merged, tips, reconciled: false };
}

export async function mutateWorkbenchPrefsDocument(
  fs: WorkbenchPrefsFsAdapter,
  personalSpaceHex: string,
  mutator: (current: WorkbenchPrefsDocument) => WorkbenchPrefsDocument,
  opts?: CallOptions,
): Promise<WorkbenchPrefsDocument> {
  const { doc: current, tips, path, unknownFields } = await readAndMergePrefsTips(
    fs,
    personalSpaceHex,
    opts,
  );
  const next = mutator(current);
  const serialized = serializeVersionedJson(
    next as unknown as Record<string, unknown>,
    unknownFields,
    true,
  );
  if (tips.length > 0) {
    await fs.versions.merge(
      path,
      tips.map((t) => t.versionHex),
      serialized,
      opts,
    );
  } else {
    await fs.writeText(path, serialized, opts);
  }
  return next;
}
