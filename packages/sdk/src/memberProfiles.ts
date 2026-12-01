import { AVATAR_SAFE_IMAGE_BOUNDS } from "./avatarLoader.ts";
import { personalConfigPath } from "./pathUtil.ts";
import {
  compareCodeUnits,
  isNotFoundVfsError,
  isPlainJsonObject,
  parseVersionedJson,
  serializeVersionedJson,
} from "./versionedJson.ts";
import type {
  CallOptions,
  MemberAvatarInfo,
  MemberInfo,
  MemberRole,
  ProfilePatch,
  SafeRasterImage,
  SelfProfileInfo,
  SpaceKernelApi,
  SpaceStatusSummary,
  VfsLogEvent,
} from "./types.ts";

export const CONTRACT_MEMBERS_DIRECTORY = "std.members.directory@1" as const;
export const CONTRACT_HOST_BACKDROP = "std.host.backdrop@1" as const;

export const MAX_MEMBER_NAME_BYTES = 128;
export const MAX_MEMBER_NAME_CHARS = 64;

export function spaceMembersBasePath(spaceHex: string): string {
  const clean = String(spaceHex || "").trim().toLowerCase();
  if (!clean) {
    throw new Error("spaceHex is required for member profile path");
  }
  return `/spaces/${clean}/.meta/members`;
}

export function memberAliasesPath(personalSpaceHex: string): string {
  return personalConfigPath(personalSpaceHex, "members", "aliases.json");
}

const PROFILE_LOG_PAGE_LIMIT = 200;
const MAX_PROFILE_LOG_PAGES = 100;
const AVATAR_BOUNDS = AVATAR_SAFE_IMAGE_BOUNDS;
const VALID_AVATAR_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
]);

export interface MemberAvatarMetaWire {
  digest: string;
  mime: string;
  width: number;
  height: number;
  size_bytes: number;
  frames: number;
  animated: boolean;
}

export interface SpaceMemberProfileEntryWire {
  schema_version: 1;
  profile_rev: number;
  display_name?: string | null;
  avatar?: MemberAvatarMetaWire | null;
  custom_name_for_space: boolean;
  custom_avatar_for_space: boolean;
  updated_at_ms: number;
}

export interface RedundantProfileSubkey {
  subkeyOwnerHex: string;
  subkeyNonceHex: string;
  activeRecordHexes: string[];
}

export interface ResolvedSpaceMemberProfile {
  entry: {
    profileRev: number;
    displayName: string | null;
    avatar: MemberAvatarInfo | null;
    avatarMeta: MemberAvatarMetaWire | null;
    customNameForSpace: boolean;
    customAvatarForSpace: boolean;
    updatedAtMs: number;
  };
  subkeyOwnerHex: string;
  subkeyNonceHex: string;
  latestCausalHeight: number;
  latestRecordHex: string;
  activeRecordHexes: string[];
  redundantSubkeys: RedundantProfileSubkey[];
}

export interface MemberAliasRecord {
  alias: string;
  updatedAtMs: number;
}

export interface MemberAliasesDocument {
  schema_version: 1;
  aliases: Record<string, MemberAliasRecord>;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function isForbiddenDisplayChar(codePoint: number): boolean {
  if (codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f)) return true;
  if (codePoint === 0x061c || codePoint === 0xfeff) return true;
  if (codePoint >= 0x200b && codePoint <= 0x200f) return true;
  if (codePoint >= 0x202a && codePoint <= 0x202e) return true;
  if (codePoint >= 0x2066 && codePoint <= 0x2069) return true;
  return false;
}

/**
 * Validates and normalizes an optional member display name or private alias.
 * Empty or whitespace-only inputs normalize to `null`.
 */
export function normalizeMemberName(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const byteLen = textEncoder.encode(trimmed).byteLength;
  const chars = Array.from(trimmed);
  if (byteLen > MAX_MEMBER_NAME_BYTES || chars.length > MAX_MEMBER_NAME_CHARS) {
    throw new Error(
      `display name must be at most ${MAX_MEMBER_NAME_CHARS} characters (${MAX_MEMBER_NAME_BYTES} bytes)`,
    );
  }
  for (const ch of chars) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isForbiddenDisplayChar(cp)) {
      throw new Error(
        "display name cannot contain control or bidirectional override characters",
      );
    }
  }
  return trimmed;
}

export function normalizeUserHex(raw: string): string {
  const clean = String(raw || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error("target user id must be a 64-character hex string");
  }
  return clean;
}

/**
 * Parses canonical `"blake3:<64-hex>"` digest and produces the exact content-addressed
 * avatar filename `<author_hex>-<alg>-<digest_hex>`.
 */
export function memberAvatarFileName(authorHex: string, canonicalDigest: string): string {
  const author = String(authorHex || "").trim().toLowerCase();
  const digest = String(canonicalDigest || "").trim().toLowerCase();
  const sep = digest.indexOf(":");
  if (sep <= 0) {
    throw new Error(`invalid avatar digest '${canonicalDigest}'`);
  }
  const alg = digest.slice(0, sep);
  const hex = digest.slice(sep + 1);
  if (!/^[a-z0-9]+$/.test(alg) || !/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error(`invalid avatar digest '${canonicalDigest}'`);
  }
  return `${author}-${alg}-${hex}`;
}

function validateAvatarMeta(raw: unknown): MemberAvatarMetaWire | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const digest = typeof obj.digest === "string" ? obj.digest.trim().toLowerCase() : "";
  const mime = typeof obj.mime === "string" ? obj.mime.trim().toLowerCase() : "";
  const width = Number(obj.width ?? 0);
  const height = Number(obj.height ?? 0);
  const sizeBytes = Number(obj.size_bytes ?? obj.sizeBytes ?? 0);
  const frames = Number(obj.frames ?? 1);
  const animated = Boolean(obj.animated);
  if (!/^blake3:[0-9a-f]{64}$/.test(digest)) return null;
  if (!VALID_AVATAR_MIMES.has(mime)) return null;
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    !Number.isInteger(frames) ||
    !Number.isFinite(sizeBytes) ||
    width <= 0 ||
    height <= 0 ||
    frames <= 0 ||
    sizeBytes <= 0 ||
    sizeBytes > AVATAR_BOUNDS.maxBytes ||
    width > AVATAR_BOUNDS.maxWidth ||
    height > AVATAR_BOUNDS.maxHeight ||
    frames > AVATAR_BOUNDS.maxFrames ||
    width * height * frames > AVATAR_BOUNDS.maxTotalPixels
  ) {
    return null;
  }
  return {
    digest,
    mime,
    width,
    height,
    size_bytes: sizeBytes,
    frames,
    animated,
  };
}

function avatarMetaToInfo(authorHex: string, meta: MemberAvatarMetaWire): MemberAvatarInfo {
  return {
    digest: meta.digest,
    mime: meta.mime,
    width: meta.width,
    height: meta.height,
    sizeBytes: meta.size_bytes,
    animated: meta.animated,
    fileName: memberAvatarFileName(authorHex, meta.digest),
  };
}

function compareRankDesc(
  a: ResolvedSpaceMemberProfile,
  b: ResolvedSpaceMemberProfile,
): number {
  if (b.entry.profileRev !== a.entry.profileRev) {
    return b.entry.profileRev - a.entry.profileRev;
  }
  if (b.latestCausalHeight !== a.latestCausalHeight) {
    return b.latestCausalHeight - a.latestCausalHeight;
  }
  if (b.latestRecordHex > a.latestRecordHex) return 1;
  if (b.latestRecordHex < a.latestRecordHex) return -1;
  return 0;
}

/**
 * Pure arrival-order-independent reducer for `/.meta/members/profiles` AppendLog events.
 * Enforces strict `authorUserHex === subkeyOwnerHex` binding and ranks concurrent subkeys
 * strictly by `(profileRev DESC, latestCausalHeight DESC, latestRecordHex DESC)` without wall-clock LWW.
 */
export function reduceProfileEvents(
  events: Iterable<VfsLogEvent>,
): Map<string, ResolvedSpaceMemberProfile> {
  const perAuthor = new Map<string, ResolvedSpaceMemberProfile[]>();
  for (const ev of events) {
    if (!ev || ev.redacted) continue;
    const authorHex = String(ev.authorUserHex || "").trim().toLowerCase();
    const ownerHex = String(ev.subkeyOwnerHex || "").trim().toLowerCase();
    if (authorHex.length !== 64 || authorHex !== ownerHex) continue;
    const rawBody = ev.body;
    if (!rawBody || rawBody.byteLength === 0) continue;

    let parsed: Record<string, unknown>;
    try {
      const json = JSON.parse(textDecoder.decode(rawBody));
      if (!json || typeof json !== "object" || Array.isArray(json)) continue;
      parsed = json as Record<string, unknown>;
    } catch {
      continue;
    }

    let displayName: string | null;
    try {
      displayName = normalizeMemberName(
        typeof parsed.display_name === "string"
          ? parsed.display_name
          : typeof parsed.displayName === "string"
            ? parsed.displayName
            : null,
      );
    } catch {
      continue;
    }

    const avatarMeta = validateAvatarMeta(parsed.avatar);
    const profileRevRaw = Number(parsed.profile_rev ?? parsed.profileRev ?? 0);
    const profileRev =
      Number.isFinite(profileRevRaw) && profileRevRaw >= 0 ? Math.floor(profileRevRaw) : 0;
    const updatedAtRaw = Number(parsed.updated_at_ms ?? parsed.updatedAtMs ?? 0);
    const updatedAtMs =
      Number.isFinite(updatedAtRaw) && updatedAtRaw >= 0 ? Math.floor(updatedAtRaw) : 0;

    const candidate: ResolvedSpaceMemberProfile = {
      entry: {
        profileRev,
        displayName,
        avatar: avatarMeta ? avatarMetaToInfo(authorHex, avatarMeta) : null,
        avatarMeta,
        customNameForSpace: Boolean(
          parsed.custom_name_for_space ?? parsed.customNameForSpace,
        ),
        customAvatarForSpace: Boolean(
          parsed.custom_avatar_for_space ?? parsed.customAvatarForSpace,
        ),
        updatedAtMs,
      },
      subkeyOwnerHex: ownerHex,
      subkeyNonceHex: String(ev.subkeyNonceHex || "").trim().toLowerCase(),
      latestCausalHeight: Number(ev.latestCausalHeight ?? 0) || 0,
      latestRecordHex: String(ev.latestRecordHex || "").trim().toLowerCase(),
      activeRecordHexes: Array.isArray(ev.activeRecordHexes)
        ? ev.activeRecordHexes.map((x) => String(x))
        : [],
      redundantSubkeys: [],
    };
    const bucket = perAuthor.get(authorHex);
    if (bucket) {
      bucket.push(candidate);
    } else {
      perAuthor.set(authorHex, [candidate]);
    }
  }

  const out = new Map<string, ResolvedSpaceMemberProfile>();
  for (const [authorHex, candidates] of perAuthor.entries()) {
    candidates.sort(compareRankDesc);
    const winner = candidates[0];
    if (!winner) continue;
    for (let i = 1; i < candidates.length; i++) {
      const loser = candidates[i]!;
      if (loser.activeRecordHexes.length > 0) {
        winner.redundantSubkeys.push({
          subkeyOwnerHex: loser.subkeyOwnerHex,
          subkeyNonceHex: loser.subkeyNonceHex,
          activeRecordHexes: loser.activeRecordHexes,
        });
      }
    }
    out.set(authorHex, winner);
  }
  return out;
}

export interface ProfileVfsSubset {
  stat: SpaceKernelApi["vfs"]["stat"];
  readdir: SpaceKernelApi["vfs"]["readdir"];
  readBytes: SpaceKernelApi["vfs"]["readBytes"];
  readText: SpaceKernelApi["vfs"]["readText"];
  writeBytes: SpaceKernelApi["vfs"]["writeBytes"];
  writeText: SpaceKernelApi["vfs"]["writeText"];
  remove: SpaceKernelApi["vfs"]["remove"];
  mkdir: SpaceKernelApi["vfs"]["mkdir"];
  createLog: SpaceKernelApi["vfs"]["createLog"];
  appendLog: SpaceKernelApi["vfs"]["appendLog"];
  mutateLog: SpaceKernelApi["vfs"]["mutateLog"];
  readLog: SpaceKernelApi["vfs"]["readLog"];
}

export interface ProcessMetaSnapshot {
  mounts?: ReadonlyArray<{ mountPoint: string }>;
  capabilities?: ReadonlyArray<string>;
  personalSpaceHex?: string | null;
  env?: {
    userHex?: string | null;
    personalSpaceHex?: string | null;
    spaceHex?: string | null;
  };
}

export interface ProfileRuntimeMetaProvider {
  env?: () => {
    userHex?: string | null;
    personalSpaceHex?: string | null;
    spaceHex?: string | null;
  };
  info?: () => ProcessMetaSnapshot;
  meta?: ProcessMetaSnapshot | (() => ProcessMetaSnapshot);
}

function resolveProcessMeta(api: ProfileRuntimeMetaProvider): ProcessMetaSnapshot {
  if (typeof api.info === "function") {
    return api.info();
  }
  if (typeof api.meta === "function") {
    return api.meta();
  }
  if (api.meta && typeof api.meta === "object") {
    return api.meta;
  }
  return {};
}

function resolveProcessEnv(api: ProfileRuntimeMetaProvider): {
  userHex?: string | null;
  personalSpaceHex?: string | null;
  spaceHex?: string | null;
} {
  if (typeof api.env === "function") {
    return api.env() ?? {};
  }
  return resolveProcessMeta(api).env ?? {};
}

export function resolvePersonalSpaceHex(api: ProfileRuntimeMetaProvider): string {
  const procEnv = resolveProcessEnv(api);
  const fromEnv = String(procEnv.personalSpaceHex || "").trim().toLowerCase();
  if (fromEnv) return fromEnv;
  const fromMeta = String(resolveProcessMeta(api).personalSpaceHex || "")
    .trim()
    .toLowerCase();
  return fromMeta;
}

function isErrorCode(err: unknown, code: string): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { code?: unknown }).code === code
  );
}

function toBytes(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
  if (ArrayBuffer.isView(raw)) {
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  if (Array.isArray(raw)) return Uint8Array.from(raw);
  if (typeof raw === "string" && raw.length > 0 && typeof atob === "function") {
    try {
      const bin = atob(raw);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch {
      return textEncoder.encode(raw);
    }
  }
  return new Uint8Array(0);
}

function normalizeLogEventFromWire(raw: VfsLogEvent): VfsLogEvent {
  if (!raw.redacted && !(raw.body instanceof Uint8Array)) {
    return {
      ...raw,
      redacted: false,
      body: toBytes((raw as { body?: unknown }).body),
    };
  }
  return raw;
}

export async function readSpaceProfilesFromVfs(
  vfs: Pick<ProfileVfsSubset, "readLog">,
  membersBasePath: string,
  opts?: CallOptions,
): Promise<Map<string, ResolvedSpaceMemberProfile>> {
  const base = membersBasePath.replace(/\/+$/, "");
  const logPath = `${base}/profiles`;
  const allEvents: VfsLogEvent[] = [];
  let cursor: string | undefined;
  for (let pageIdx = 0; pageIdx < MAX_PROFILE_LOG_PAGES; pageIdx++) {
    try {
      const page = await vfs.readLog(logPath, {
        cursor,
        limit: PROFILE_LOG_PAGE_LIMIT,
        direction: "Forward",
        signal: opts?.signal,
      });
      if (Array.isArray(page.events)) {
        for (const ev of page.events) {
          allEvents.push(normalizeLogEventFromWire(ev));
        }
      }
      if (page.nextCursor) {
        cursor = page.nextCursor;
      } else {
        break;
      }
    } catch (err) {
      if (isErrorCode(err, "NotFound")) {
        return new Map();
      }
      throw err;
    }
  }
  return reduceProfileEvents(allEvents);
}

async function writeAuthorAvatarBlob(
  vfs: Pick<ProfileVfsSubset, "stat" | "writeBytes" | "mkdir">,
  membersBasePath: string,
  selfHex: string,
  avatar: { digest: string; sizeBytes: number; bytes: Uint8Array },
  opts?: CallOptions,
): Promise<void> {
  const base = membersBasePath.replace(/\/+$/, "");
  const avatarsDir = `${base}/avatars`;
  const fileName = memberAvatarFileName(selfHex, avatar.digest);
  const avatarPath = `${avatarsDir}/${fileName}`;
  try {
    const st = await vfs.stat(avatarPath, opts);
    if (st.kind === "File" && st.size === avatar.sizeBytes) {
      return;
    }
  } catch (err) {
    if (!isErrorCode(err, "NotFound")) {
      throw err;
    }
  }
  try {
    await vfs.mkdir(avatarsDir, opts);
  } catch (err) {
    if (!isErrorCode(err, "AlreadyExists")) {
      // Directory may already exist or parent is pre-provisioned.
    }
  }
  await vfs.writeBytes(avatarPath, avatar.bytes, {
    writePolicy: "author_only",
    signal: opts?.signal,
  });
}

async function sweepOwnOrphanAvatars(
  vfs: Pick<ProfileVfsSubset, "readdir" | "remove">,
  membersBasePath: string,
  selfHex: string,
  winnerDigest: string | null,
  hasOwnConflict: boolean,
  opts?: CallOptions,
): Promise<void> {
  if (hasOwnConflict) return;
  const base = membersBasePath.replace(/\/+$/, "");
  const avatarsDir = `${base}/avatars`;
  let entries;
  try {
    entries = await vfs.readdir(avatarsDir, opts);
  } catch {
    return;
  }
  const authorPrefix = `${selfHex.toLowerCase()}-`;
  const winnerName = winnerDigest ? memberAvatarFileName(selfHex, winnerDigest) : null;
  for (const entry of entries) {
    if (entry.kind !== "File") continue;
    if (!entry.name.startsWith(authorPrefix)) continue;
    if (entry.creatorUserHex && entry.creatorUserHex.toLowerCase() !== selfHex.toLowerCase()) {
      continue;
    }
    if (winnerName && entry.name === winnerName) continue;
    await vfs.remove(`${avatarsDir}/${entry.name}`, opts).catch(() => {});
  }
}

/**
 * Atomic three-step profile+avatar commit for a Space `/.meta/members` mount:
 * 1. Write content-addressed avatar blob (`writePolicy: "author_only"`) BEFORE updating `profiles`.
 * 2. Mutate/Append `profiles` with `profile_rev = prev + 1` and redact redundant own subkeys.
 * 3. Remove superseded own avatar blob and lazily sweep own orphan blobs when conflict-free.
 */
export async function commitSelfProfileInMount(
  vfs: ProfileVfsSubset,
  membersBasePath: string,
  selfHex: string,
  baseEntry: {
    displayName: string | null;
    avatarMeta: MemberAvatarMetaWire | null;
    customNameForSpace: boolean;
    customAvatarForSpace: boolean;
    updatedAtMs: number;
  },
  newAvatarImage: { digest: string; sizeBytes: number; bytes: Uint8Array } | null,
  opts?: CallOptions,
): Promise<SpaceMemberProfileEntryWire> {
  const normSelf = normalizeUserHex(selfHex);
  const base = membersBasePath.replace(/\/+$/, "");
  const logPath = `${base}/profiles`;

  if (newAvatarImage) {
    await writeAuthorAvatarBlob(vfs, base, normSelf, newAvatarImage, opts);
  }

  let committed: SpaceMemberProfileEntryWire = {
    schema_version: 1,
    profile_rev: 1,
    ...(baseEntry.displayName !== null ? { display_name: baseEntry.displayName } : {}),
    ...(baseEntry.avatarMeta !== null ? { avatar: baseEntry.avatarMeta } : {}),
    custom_name_for_space: baseEntry.customNameForSpace,
    custom_avatar_for_space: baseEntry.customAvatarForSpace,
    updated_at_ms: baseEntry.updatedAtMs,
  };
  let prevAvatarDigest: string | null = null;

  for (let attempt = 0; attempt < 2; attempt++) {
    const existing = await readSpaceProfilesFromVfs(vfs, base, opts);
    const prev = existing.get(normSelf);
    prevAvatarDigest = prev?.entry.avatarMeta?.digest ?? null;
    committed = {
      schema_version: 1,
      profile_rev: (prev?.entry.profileRev ?? 0) + 1,
      ...(baseEntry.displayName !== null ? { display_name: baseEntry.displayName } : {}),
      ...(baseEntry.avatarMeta !== null ? { avatar: baseEntry.avatarMeta } : {}),
      custom_name_for_space: baseEntry.customNameForSpace,
      custom_avatar_for_space: baseEntry.customAvatarForSpace,
      updated_at_ms: baseEntry.updatedAtMs,
    };
    const encoded = textEncoder.encode(JSON.stringify(committed));

    if (prev && prev.activeRecordHexes.length > 0) {
      try {
        await vfs.mutateLog(
          logPath,
          prev.subkeyOwnerHex,
          prev.subkeyNonceHex,
          prev.activeRecordHexes,
          { kind: "Edit", body: encoded },
          opts,
        );
        for (const redundant of prev.redundantSubkeys) {
          await vfs
            .mutateLog(
              logPath,
              redundant.subkeyOwnerHex,
              redundant.subkeyNonceHex,
              redundant.activeRecordHexes,
              { kind: "Redact" },
              opts,
            )
            .catch(() => {});
        }
        break;
      } catch (err) {
        if (isErrorCode(err, "Conflict") && attempt === 0) {
          continue;
        }
        throw err;
      }
    } else {
      try {
        await vfs.appendLog(logPath, encoded, opts);
      } catch (err) {
        if (isErrorCode(err, "NotFound")) {
          await vfs.createLog(logPath, opts).catch(() => {});
          await vfs.appendLog(logPath, encoded, opts);
        } else {
          throw err;
        }
      }
      break;
    }
  }

  let hasOwnConflict = false;
  try {
    const refreshed = await readSpaceProfilesFromVfs(vfs, base, opts);
    const cur = refreshed.get(normSelf);
    if (cur) {
      hasOwnConflict =
        cur.activeRecordHexes.length > 1 || cur.redundantSubkeys.length > 0;
    }
  } catch {
    // Ignore post-write conflict scan error.
  }

  const newDigest = committed.avatar?.digest ?? null;
  if (prevAvatarDigest && prevAvatarDigest !== newDigest) {
    const oldFile = memberAvatarFileName(normSelf, prevAvatarDigest);
    await vfs.remove(`${base}/avatars/${oldFile}`, opts).catch(() => {});
  }
  await sweepOwnOrphanAvatars(vfs, base, normSelf, newDigest, hasOwnConflict, opts);

  return committed;
}

const ALIASES_KNOWN_KEYS = new Set(["aliases"]);

async function readMemberAliasesEnvelope(
  vfs: Pick<ProfileVfsSubset, "readText">,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<{ aliases: Record<string, string>; unknownFields: Record<string, unknown> }> {
  const aliasesPath = memberAliasesPath(personalSpaceHex);
  let rawText: string;
  try {
    rawText = await vfs.readText(aliasesPath, opts);
  } catch (err) {
    if (isNotFoundVfsError(err)) {
      return { aliases: {}, unknownFields: {} };
    }
    throw err;
  }
  const envelope = parseVersionedJson(rawText, {
    documentName: "member aliases",
    knownKeys: ALIASES_KNOWN_KEYS,
    validate: (parsed) => {
      const map = parsed.aliases;
      const out: Record<string, string> = {};
      if (!isPlainJsonObject(map)) return out;
      for (const [k, v] of Object.entries(map)) {
        try {
          const uid = normalizeUserHex(k);
          const rawAlias =
            typeof v === "string"
              ? v
              : isPlainJsonObject(v) && typeof v.alias === "string"
                ? v.alias
                : null;
          const clean = normalizeMemberName(rawAlias);
          if (clean) out[uid] = clean;
        } catch {
          // Ignore malformed alias entries.
        }
      }
      return out;
    },
  });
  return { aliases: envelope.data, unknownFields: envelope.unknownFields };
}

export async function readMemberAliasesFile(
  vfs: Pick<ProfileVfsSubset, "readText">,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<Record<string, string>> {
  const { aliases } = await readMemberAliasesEnvelope(vfs, personalSpaceHex, opts);
  return aliases;
}

export async function writeMemberAliasFile(
  vfs: Pick<ProfileVfsSubset, "readText" | "writeText">,
  personalSpaceHex: string,
  selfHex: string,
  targetUserHex: string,
  alias: string | null,
  opts?: CallOptions & { nowMs?: number },
): Promise<string | null> {
  const aliasesPath = memberAliasesPath(personalSpaceHex);
  const normSelf = normalizeUserHex(selfHex);
  const normTarget = normalizeUserHex(targetUserHex);
  if (normTarget === normSelf) {
    throw new Error(
      "cannot set a local alias on your own identity; edit your profile instead",
    );
  }
  const normalized = normalizeMemberName(alias);
  const { aliases: existing, unknownFields } = await readMemberAliasesEnvelope(
    vfs,
    personalSpaceHex,
    opts,
  );
  const nowMs = opts?.nowMs ?? Date.now();
  if (normalized === null) {
    delete existing[normTarget];
  } else {
    existing[normTarget] = normalized;
  }
  const aliases = Object.fromEntries(
    Object.entries(existing)
      .sort(([a], [b]) => compareCodeUnits(a, b))
      .map(([uid, val]) => [uid, { alias: val, updatedAtMs: nowMs }]),
  );
  const serialized = serializeVersionedJson({ aliases }, unknownFields, true);
  await vfs.writeText(aliasesPath, serialized, opts);
  return normalized;
}

function safeImageToAvatarMeta(img: SafeRasterImage): MemberAvatarMetaWire {
  return {
    digest: img.digest,
    mime: img.mime,
    width: img.width,
    height: img.height,
    size_bytes: img.sizeBytes,
    frames: img.frames,
    animated: img.animated,
  };
}

export async function readSelfProfileFromVfs(
  api: ProfileRuntimeMetaProvider & {
    vfs: Pick<ProfileVfsSubset, "readLog">;
  },
  opts?: CallOptions & { spaceHex?: string; personalSpaceHex?: string },
): Promise<SelfProfileInfo> {
  const selfHex = String(resolveProcessEnv(api).userHex || "").trim().toLowerCase();
  if (!selfHex) {
    return {
      defaultDisplayName: null,
      defaultAvatar: null,
      spaceDisplayName: null,
      spaceAvatar: null,
      hasSpaceNameOverride: false,
      hasSpaceAvatarOverride: false,
    };
  }
  const personalHex = (opts?.personalSpaceHex ?? resolvePersonalSpaceHex(api))
    .trim()
    .toLowerCase();
  const requestedSpace = opts?.spaceHex?.trim().toLowerCase() || "";
  const homeProfiles = personalHex
    ? await readSpaceProfilesFromVfs(
        api.vfs,
        spaceMembersBasePath(personalHex),
        opts,
      ).catch(() => new Map<string, ResolvedSpaceMemberProfile>())
    : new Map<string, ResolvedSpaceMemberProfile>();
  const defaultResolved = homeProfiles.get(selfHex);
  const defaultDisplayName = defaultResolved?.entry.displayName ?? null;
  const defaultAvatar = defaultResolved?.entry.avatar ?? null;

  if (!requestedSpace || requestedSpace === personalHex) {
    return {
      defaultDisplayName,
      defaultAvatar,
      spaceDisplayName: null,
      spaceAvatar: null,
      hasSpaceNameOverride: false,
      hasSpaceAvatarOverride: false,
    };
  }

  const spProfiles = await readSpaceProfilesFromVfs(
    api.vfs,
    spaceMembersBasePath(requestedSpace),
    opts,
  ).catch(() => new Map<string, ResolvedSpaceMemberProfile>());
  const sp = spProfiles.get(selfHex)?.entry;
  const hasSpaceNameOverride = Boolean(sp?.customNameForSpace);
  const hasSpaceAvatarOverride = Boolean(sp?.customAvatarForSpace);
  return {
    defaultDisplayName,
    defaultAvatar,
    spaceDisplayName: hasSpaceNameOverride
      ? (sp?.displayName ?? null)
      : (sp?.displayName ?? defaultDisplayName),
    spaceAvatar: hasSpaceAvatarOverride
      ? (sp?.avatar ?? null)
      : (sp?.avatar ?? defaultAvatar),
    hasSpaceNameOverride,
    hasSpaceAvatarOverride,
  };
}

/**
 * Updates the user's default profile in Personal Space (`/spaces/<personalHex>/.meta/members`)
 * and independently propagates unchanged default fields to all writable collaborative Spaces
 * without wall-clock LWW.
 */
export async function setSelfProfileAndPropagateVfs(
  api: ProfileRuntimeMetaProvider & {
    vfs: ProfileVfsSubset;
    media: Pick<SpaceKernelApi["media"], "sanitizeRaster" | "readSafeImage">;
    spaces: Pick<SpaceKernelApi["spaces"], "list">;
  },
  patch: ProfilePatch,
  opts?: CallOptions & { nowMs?: number; personalSpaceHex?: string },
): Promise<SelfProfileInfo> {
  const selfHex = normalizeUserHex(String(resolveProcessEnv(api).userHex || ""));
  const nowMs = opts?.nowMs ?? Date.now();

  let spaces: SpaceStatusSummary[] = [];
  try {
    spaces = await api.spaces.list(opts);
  } catch {
    spaces = [];
  }
  const personalHex = (
    opts?.personalSpaceHex ??
    resolvePersonalSpaceHex(api) ??
    spaces.find((s) => s.isPersonal)?.spaceHex ??
    ""
  )
    .trim()
    .toLowerCase();
  if (!personalHex) {
    throw new Error("personalSpaceHex is required to update default member profile");
  }
  const personalBase = spaceMembersBasePath(personalHex);

  const prevHome = (await readSpaceProfilesFromVfs(api.vfs, personalBase, opts)).get(selfHex);

  const nextName =
    patch.displayName === undefined
      ? (prevHome?.entry.displayName ?? null)
      : normalizeMemberName(patch.displayName);

  let sanitizedAvatar: SafeRasterImage | null = null;
  let nextAvatarMeta: MemberAvatarMetaWire | null;
  if (patch.avatarBytes === undefined) {
    nextAvatarMeta = prevHome?.entry.avatarMeta ?? null;
  } else if (patch.avatarBytes === null || patch.avatarBytes.byteLength === 0) {
    nextAvatarMeta = null;
  } else {
    sanitizedAvatar = await api.media.sanitizeRaster(
      patch.avatarBytes,
      AVATAR_BOUNDS,
      opts,
    );
    nextAvatarMeta = safeImageToAvatarMeta(sanitizedAvatar);
  }

  const saved = await commitSelfProfileInMount(
    api.vfs,
    personalBase,
    selfHex,
    {
      displayName: nextName,
      avatarMeta: nextAvatarMeta,
      customNameForSpace: false,
      customAvatarForSpace: false,
      updatedAtMs: nowMs,
    },
    sanitizedAvatar
      ? {
          digest: sanitizedAvatar.digest,
          sizeBytes: sanitizedAvatar.sizeBytes,
          bytes: sanitizedAvatar.bytes,
        }
      : null,
    opts,
  );

  let propAvatarImg: { digest: string; sizeBytes: number; bytes: Uint8Array } | null =
    sanitizedAvatar
      ? {
          digest: sanitizedAvatar.digest,
          sizeBytes: sanitizedAvatar.sizeBytes,
          bytes: sanitizedAvatar.bytes,
        }
      : null;

  if (!propAvatarImg && saved.avatar) {
    const fileName = memberAvatarFileName(selfHex, saved.avatar.digest);
    const verified = await api.media
      .readSafeImage(`${personalBase}/avatars/${fileName}`, AVATAR_BOUNDS, opts)
      .catch(() => null);
    if (verified && verified.digest === saved.avatar.digest) {
      propAvatarImg = {
        digest: verified.digest,
        sizeBytes: verified.sizeBytes,
        bytes: verified.bytes,
      };
    }
  }

  for (const sp of spaces) {
    if (sp.isPersonal || !sp.canWrite) continue;
    const spBase = spaceMembersBasePath(sp.spaceHex);
    try {
      const existingMap = await readSpaceProfilesFromVfs(api.vfs, spBase, opts);
      const existing = existingMap.get(selfHex)?.entry;
      const customName = Boolean(existing?.customNameForSpace);
      const customAvatar = Boolean(existing?.customAvatarForSpace);
      const desiredName = customName
        ? (existing?.displayName ?? null)
        : (saved.display_name ?? null);
      const desiredAvatar = customAvatar
        ? (existing?.avatarMeta ?? null)
        : (saved.avatar ?? null);

      const curName = existing?.displayName ?? null;
      const curAvDigest = existing?.avatarMeta?.digest ?? null;
      const desAvDigest = desiredAvatar?.digest ?? null;

      const nameDiffers = !customName && curName !== desiredName;
      const avatarDiffers = !customAvatar && curAvDigest !== desAvDigest;
      if (!existing && desiredName === null && desiredAvatar === null) continue;
      if (existing && !nameDiffers && !avatarDiffers) continue;

      const avatarToWrite =
        avatarDiffers && desAvDigest !== null ? propAvatarImg : null;
      const finalAvatar =
        avatarDiffers && desAvDigest !== null && !avatarToWrite
          ? (existing?.avatarMeta ?? null)
          : desiredAvatar;

      await commitSelfProfileInMount(
        api.vfs,
        spBase,
        selfHex,
        {
          displayName: desiredName,
          avatarMeta: finalAvatar,
          customNameForSpace: customName,
          customAvatarForSpace: customAvatar,
          updatedAtMs: nowMs,
        },
        avatarToWrite,
        opts,
      );
    } catch {
      // Best-effort propagation per writable Space.
    }
  }

  return {
    defaultDisplayName: saved.display_name ?? null,
    defaultAvatar: saved.avatar ? avatarMetaToInfo(selfHex, saved.avatar) : null,
    spaceDisplayName: null,
    spaceAvatar: null,
    hasSpaceNameOverride: false,
    hasSpaceAvatarOverride: false,
  };
}

/**
 * Sets or resets the local user's Space-specific display name and/or avatar independently.
 */
export async function setSpaceMemberProfileVfs(
  api: ProfileRuntimeMetaProvider & {
    vfs: ProfileVfsSubset;
    media: Pick<SpaceKernelApi["media"], "sanitizeRaster" | "readSafeImage">;
  },
  patch: ProfilePatch,
  opts?: CallOptions & { spaceHex?: string; personalSpaceHex?: string; nowMs?: number },
): Promise<SelfProfileInfo> {
  const procEnv = resolveProcessEnv(api);
  const selfHex = normalizeUserHex(String(procEnv.userHex || ""));
  const nowMs = opts?.nowMs ?? Date.now();
  const targetSpaceHex = (opts?.spaceHex ?? procEnv.spaceHex ?? "").trim().toLowerCase();
  if (!targetSpaceHex) {
    throw new Error("spaceHex is required to update Space member profile");
  }
  const personalHex = (opts?.personalSpaceHex ?? resolvePersonalSpaceHex(api))
    .trim()
    .toLowerCase();
  const personalBase = personalHex ? spaceMembersBasePath(personalHex) : null;

  const homeProfiles = personalBase
    ? await readSpaceProfilesFromVfs(api.vfs, personalBase, opts).catch(
        () => new Map<string, ResolvedSpaceMemberProfile>(),
      )
    : new Map<string, ResolvedSpaceMemberProfile>();
  const defaultEntry = homeProfiles.get(selfHex)?.entry;

  const spBase = spaceMembersBasePath(targetSpaceHex);
  const spProfiles = await readSpaceProfilesFromVfs(api.vfs, spBase, opts);
  const prevSpace = spProfiles.get(selfHex)?.entry;

  let nextName: string | null;
  let nextCustomName: boolean;
  if (patch.displayName === undefined) {
    nextName = prevSpace ? prevSpace.displayName : (defaultEntry?.displayName ?? null);
    nextCustomName = Boolean(prevSpace?.customNameForSpace);
  } else if (patch.displayName === null) {
    nextName = defaultEntry?.displayName ?? null;
    nextCustomName = false;
  } else {
    const cleaned = normalizeMemberName(patch.displayName);
    if (cleaned !== null) {
      nextName = cleaned;
      nextCustomName = true;
    } else {
      nextName = defaultEntry?.displayName ?? null;
      nextCustomName = false;
    }
  }

  let avatarToWrite: { digest: string; sizeBytes: number; bytes: Uint8Array } | null = null;
  let nextAvatarMeta: MemberAvatarMetaWire | null;
  let nextCustomAvatar: boolean;
  if (patch.avatarBytes === undefined) {
    nextAvatarMeta = prevSpace ? prevSpace.avatarMeta : (defaultEntry?.avatarMeta ?? null);
    nextCustomAvatar = Boolean(prevSpace?.customAvatarForSpace);
  } else if (patch.avatarBytes === null || patch.avatarBytes.byteLength === 0) {
    nextCustomAvatar = false;
    const defAv = defaultEntry?.avatarMeta ?? null;
    if (defAv && personalBase) {
      const fileName = memberAvatarFileName(selfHex, defAv.digest);
      const verified = await api.media
        .readSafeImage(`${personalBase}/avatars/${fileName}`, AVATAR_BOUNDS, opts)
        .catch(() => null);
      if (verified && verified.digest === defAv.digest) {
        avatarToWrite = {
          digest: verified.digest,
          sizeBytes: verified.sizeBytes,
          bytes: verified.bytes,
        };
        nextAvatarMeta = defAv;
      } else {
        nextAvatarMeta = null;
      }
    } else {
      nextAvatarMeta = null;
    }
  } else {
    const safe = await api.media.sanitizeRaster(patch.avatarBytes, AVATAR_BOUNDS, opts);
    avatarToWrite = {
      digest: safe.digest,
      sizeBytes: safe.sizeBytes,
      bytes: safe.bytes,
    };
    nextAvatarMeta = safeImageToAvatarMeta(safe);
    nextCustomAvatar = true;
  }

  const saved = await commitSelfProfileInMount(
    api.vfs,
    spBase,
    selfHex,
    {
      displayName: nextName,
      avatarMeta: nextAvatarMeta,
      customNameForSpace: nextCustomName,
      customAvatarForSpace: nextCustomAvatar,
      updatedAtMs: nowMs,
    },
    avatarToWrite,
    opts,
  );

  return {
    defaultDisplayName: defaultEntry?.displayName ?? null,
    defaultAvatar: defaultEntry?.avatar ?? null,
    spaceDisplayName: saved.display_name ?? null,
    spaceAvatar: saved.avatar ? avatarMetaToInfo(selfHex, saved.avatar) : null,
    hasSpaceNameOverride: saved.custom_name_for_space,
    hasSpaceAvatarOverride: saved.custom_avatar_for_space,
  };
}

export interface CryptographicDomainMember {
  userHex: string;
  role: MemberRole;
}

/**
 * Reads the authoritative cryptographic member roster for a Space via
 * `kernel.domains.all.read@1` or `kernel.domains.read@1`.
 */
export async function listCryptographicDomainMembers(
  api: ProfileRuntimeMetaProvider & {
    srv: Pick<SpaceKernelApi["srv"], "connect">;
  },
  opts?: CallOptions & { spaceHex?: string },
): Promise<CryptographicDomainMember[]> {
  const caps = resolveProcessMeta(api).capabilities ?? [];
  const hasAll = caps.includes("srv:connect:kernel.domains.all.read@1");
  const contract = hasAll
    ? "kernel.domains.all.read@1"
    : "kernel.domains.read@1";
  const conn = await api.srv.connect({ kind: "contract", contract }, opts);
  try {
    const params: Record<string, unknown> = {};
    if (opts?.spaceHex && opts.spaceHex.trim().length > 0) {
      params.spaceHex = opts.spaceHex.trim().toLowerCase();
    }
    const reply = await conn.call<{ members?: CryptographicDomainMember[] }>(
      "listMembers",
      params,
      opts,
    );
    const list = reply.data?.members;
    if (!Array.isArray(list)) return [];
    return list.map((m) => ({
      userHex: String(m.userHex || "").trim().toLowerCase(),
      role: m.role as MemberRole,
    }));
  } finally {
    await conn.close().catch(() => {});
  }
}

/**
 * Combines the kernel's cryptographic member roster with reduced `/.meta/members/profiles`
 * entries and optional private user aliases (`alias > profileName > null`).
 */
export async function resolveSpaceMembersFromVfs(
  api: ProfileRuntimeMetaProvider & {
    vfs: Pick<ProfileVfsSubset, "readLog">;
    srv: Pick<SpaceKernelApi["srv"], "connect">;
  },
  opts?: CallOptions & {
    spaceHex?: string;
    personalSpaceHex?: string;
    aliases?: Record<string, string>;
  },
): Promise<MemberInfo[]> {
  const procEnv = resolveProcessEnv(api);
  const selfHex = String(procEnv.userHex || "").trim().toLowerCase();
  const targetSpaceHex = (opts?.spaceHex ?? procEnv.spaceHex ?? "").trim().toLowerCase();
  const personalHex = (opts?.personalSpaceHex ?? resolvePersonalSpaceHex(api))
    .trim()
    .toLowerCase();
  if (!targetSpaceHex) {
    throw new Error("spaceHex is required to resolve Space members");
  }
  const membersBase = spaceMembersBasePath(targetSpaceHex);

  const [roster, spaceProfiles, homeProfiles] = await Promise.all([
    listCryptographicDomainMembers(api, {
      spaceHex: targetSpaceHex,
      signal: opts?.signal,
    }),
    readSpaceProfilesFromVfs(api.vfs, membersBase, opts).catch(
      () => new Map<string, ResolvedSpaceMemberProfile>(),
    ),
    personalHex && personalHex !== targetSpaceHex
      ? readSpaceProfilesFromVfs(api.vfs, spaceMembersBasePath(personalHex), opts).catch(
          () => new Map<string, ResolvedSpaceMemberProfile>(),
        )
      : Promise.resolve(new Map<string, ResolvedSpaceMemberProfile>()),
  ]);

  const defaultName = homeProfiles.get(selfHex)?.entry.displayName ?? null;
  const aliases = opts?.aliases ?? {};

  return roster.map(({ userHex, role }) => {
    const sp = spaceProfiles.get(userHex)?.entry;
    let profileName = sp?.displayName ?? null;
    const hasSpaceNameOverride = Boolean(sp?.customNameForSpace);
    const hasSpaceAvatarOverride = Boolean(sp?.customAvatarForSpace);
    const avatar = sp?.avatar ?? null;
    if (userHex === selfHex && profileName === null && !hasSpaceNameOverride) {
      profileName = defaultName;
    }
    const localAlias =
      userHex !== selfHex && typeof aliases[userHex] === "string"
        ? aliases[userHex]!
        : null;
    const displayName = localAlias ?? profileName;
    return {
      userHex,
      role,
      displayName,
      profileName,
      localAlias,
      avatar,
      hasSpaceNameOverride,
      hasSpaceAvatarOverride,
    };
  });
}
