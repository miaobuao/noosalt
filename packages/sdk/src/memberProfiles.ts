import { AVATAR_SAFE_IMAGE_BOUNDS } from "./avatarLoader.ts";
import { personalConfigPath } from "./pathUtil.ts";
import {
  compareCodeUnits,
  isNotFoundFsError,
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
  FsLogEvent,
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

function parseProfileCandidate(ev: FsLogEvent): {
  authorHex: string;
  candidate: ResolvedSpaceMemberProfile;
} | null {
  if (!ev || ev.redacted) return null;
  const authorHex = String(ev.authorUserHex || "").trim().toLowerCase();
  const ownerHex = String(ev.subkeyOwnerHex || "").trim().toLowerCase();
  if (authorHex.length !== 64 || authorHex !== ownerHex) return null;
  const rawBody = ev.body;
  if (!rawBody || rawBody.byteLength === 0) return null;

  let parsed: Record<string, unknown>;
  try {
    const json = JSON.parse(textDecoder.decode(rawBody));
    if (!json || typeof json !== "object" || Array.isArray(json)) return null;
    parsed = json as Record<string, unknown>;
  } catch {
    return null;
  }

  if (parsed.schema_version !== 1) return null;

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
    return null;
  }

  const avatarMeta = validateAvatarMeta(parsed.avatar);
  const profileRevRaw = Number(parsed.profile_rev ?? parsed.profileRev ?? 0);
  const profileRev =
    Number.isFinite(profileRevRaw) && profileRevRaw >= 0 ? Math.floor(profileRevRaw) : 0;
  const updatedAtRaw = Number(parsed.updated_at_ms ?? parsed.updatedAtMs ?? 0);
  const updatedAtMs =
    Number.isFinite(updatedAtRaw) && updatedAtRaw >= 0 ? Math.floor(updatedAtRaw) : 0;

  return {
    authorHex,
    candidate: {
      entry: {
        profileRev,
        displayName,
        avatar: avatarMeta ? avatarMetaToInfo(authorHex, avatarMeta) : null,
        avatarMeta,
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
    },
  };
}

function addRedundantSubkey(
  target: ResolvedSpaceMemberProfile,
  loser: {
    subkeyOwnerHex: string;
    subkeyNonceHex: string;
    activeRecordHexes: string[];
  },
): void {
  if (loser.activeRecordHexes.length === 0) return;
  if (
    loser.subkeyOwnerHex === target.subkeyOwnerHex &&
    loser.subkeyNonceHex === target.subkeyNonceHex
  ) {
    return;
  }
  const alreadyPresent = target.redundantSubkeys.some(
    (s) =>
      s.subkeyOwnerHex === loser.subkeyOwnerHex &&
      s.subkeyNonceHex === loser.subkeyNonceHex,
  );
  if (!alreadyPresent) {
    target.redundantSubkeys.push({
      subkeyOwnerHex: loser.subkeyOwnerHex,
      subkeyNonceHex: loser.subkeyNonceHex,
      activeRecordHexes: loser.activeRecordHexes,
    });
  }
}

function mergeProfileEventIntoMap(
  out: Map<string, ResolvedSpaceMemberProfile>,
  ev: FsLogEvent,
): void {
  const parsed = parseProfileCandidate(ev);
  if (!parsed) return;
  const { authorHex, candidate } = parsed;
  const existing = out.get(authorHex);
  if (!existing) {
    out.set(authorHex, candidate);
    return;
  }
  if (compareRankDesc(candidate, existing) < 0) {
    for (const r of existing.redundantSubkeys) {
      addRedundantSubkey(candidate, r);
    }
    addRedundantSubkey(candidate, existing);
    out.set(authorHex, candidate);
  } else {
    addRedundantSubkey(existing, candidate);
  }
}

/**
 * Pure arrival-order-independent reducer for `/.meta/members/profiles` AppendLog events.
 * Enforces strict `authorUserHex === subkeyOwnerHex` binding and ranks concurrent subkeys
 * strictly by `(profileRev DESC, latestCausalHeight DESC, latestRecordHex DESC)` without wall-clock LWW.
 */
export function reduceProfileEvents(
  events: Iterable<FsLogEvent>,
): Map<string, ResolvedSpaceMemberProfile> {
  const out = new Map<string, ResolvedSpaceMemberProfile>();
  for (const ev of events) {
    mergeProfileEventIntoMap(out, ev);
  }
  return out;
}

export interface ProfileFsSubset {
  stat: SpaceKernelApi["fs"]["stat"];
  readdir: SpaceKernelApi["fs"]["readdir"];
  readBytes: SpaceKernelApi["fs"]["readBytes"];
  readText: SpaceKernelApi["fs"]["readText"];
  writeBytes: SpaceKernelApi["fs"]["writeBytes"];
  writeText: SpaceKernelApi["fs"]["writeText"];
  remove: SpaceKernelApi["fs"]["remove"];
  mkdir: SpaceKernelApi["fs"]["mkdir"];
  log: SpaceKernelApi["fs"]["log"];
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

function normalizeLogEventFromWire(raw: FsLogEvent): FsLogEvent {
  if (!raw.redacted && !(raw.body instanceof Uint8Array)) {
    return {
      ...raw,
      redacted: false,
      body: toBytes((raw as { body?: unknown }).body),
    };
  }
  return raw;
}

export async function readSpaceProfilesFromFs(
  fs: Pick<ProfileFsSubset, "log">,
  membersBasePath: string,
  opts?: CallOptions,
): Promise<Map<string, ResolvedSpaceMemberProfile>> {
  const base = membersBasePath.replace(/\/+$/, "");
  const logPath = `${base}/profiles`;
  const reduced = new Map<string, ResolvedSpaceMemberProfile>();
  let cursor: string | undefined;
  const seenCursors = new Set<string>();
  while (true) {
    if (opts?.signal?.aborted) {
      break;
    }
    try {
      const page = await fs.log.read(logPath, {
        cursor,
        limit: PROFILE_LOG_PAGE_LIMIT,
        direction: "Backward",
        signal: opts?.signal,
      });
      if (Array.isArray(page.events)) {
        for (const ev of page.events) {
          mergeProfileEventIntoMap(reduced, normalizeLogEventFromWire(ev));
        }
      }
      if (page.nextCursor) {
        if (seenCursors.has(page.nextCursor)) {
          break;
        }
        seenCursors.add(page.nextCursor);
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
  return reduced;
}

async function writeAuthorAvatarBlob(
  fs: Pick<ProfileFsSubset, "stat" | "writeBytes" | "mkdir">,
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
    const st = await fs.stat(avatarPath, opts);
    if (st.kind === "File" && st.size === avatar.sizeBytes) {
      return;
    }
  } catch (err) {
    if (!isErrorCode(err, "NotFound")) {
      throw err;
    }
  }
  try {
    await fs.mkdir(avatarsDir, opts);
  } catch (err) {
    if (!isErrorCode(err, "AlreadyExists")) {
      // Directory may already exist or parent is pre-provisioned.
    }
  }
  await fs.writeBytes(avatarPath, avatar.bytes, {
    writePolicy: "author_only",
    signal: opts?.signal,
  });
}

async function sweepOwnOrphanAvatars(
  fs: Pick<ProfileFsSubset, "readdir" | "remove">,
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
    entries = await fs.readdir(avatarsDir, opts);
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
    await fs.remove(`${avatarsDir}/${entry.name}`, opts).catch(() => {});
  }
}

/**
 * Atomic three-step profile+avatar commit for a Space `/.meta/members` mount:
 * 1. Write content-addressed avatar blob (`writePolicy: "author_only"`) BEFORE updating `profiles`.
 * 2. Mutate/Append `profiles` with `profile_rev = prev + 1` and redact redundant own subkeys.
 * 3. Remove superseded own avatar blob and lazily sweep own orphan blobs when conflict-free.
 */
export async function commitSelfProfileInMount(
  fs: ProfileFsSubset,
  membersBasePath: string,
  selfHex: string,
  baseEntry: {
    displayName: string | null;
    avatarMeta: MemberAvatarMetaWire | null;
    updatedAtMs: number;
  },
  newAvatarImage: { digest: string; sizeBytes: number; bytes: Uint8Array } | null,
  opts?: CallOptions,
): Promise<SpaceMemberProfileEntryWire> {
  const normSelf = normalizeUserHex(selfHex);
  const base = membersBasePath.replace(/\/+$/, "");
  const logPath = `${base}/profiles`;

  if (newAvatarImage) {
    await writeAuthorAvatarBlob(fs, base, normSelf, newAvatarImage, opts);
  }

  let committed: SpaceMemberProfileEntryWire = {
    schema_version: 1,
    profile_rev: 1,
    ...(baseEntry.displayName !== null ? { display_name: baseEntry.displayName } : {}),
    ...(baseEntry.avatarMeta !== null ? { avatar: baseEntry.avatarMeta } : {}),
    updated_at_ms: baseEntry.updatedAtMs,
  };
  let prevAvatarDigest: string | null = null;

  for (let attempt = 0; attempt < 2; attempt++) {
    const existing = await readSpaceProfilesFromFs(fs, base, opts);
    const prev = existing.get(normSelf);
    prevAvatarDigest = prev?.entry.avatarMeta?.digest ?? null;
    committed = {
      schema_version: 1,
      profile_rev: (prev?.entry.profileRev ?? 0) + 1,
      ...(baseEntry.displayName !== null ? { display_name: baseEntry.displayName } : {}),
      ...(baseEntry.avatarMeta !== null ? { avatar: baseEntry.avatarMeta } : {}),
      updated_at_ms: baseEntry.updatedAtMs,
    };
    const encoded = textEncoder.encode(JSON.stringify(committed));

    if (prev && prev.activeRecordHexes.length > 0) {
      try {
        await fs.log.mutate(
          logPath,
          prev.subkeyOwnerHex,
          prev.subkeyNonceHex,
          prev.activeRecordHexes,
          { kind: "Edit", body: encoded },
          opts,
        );
        for (const redundant of prev.redundantSubkeys) {
          await fs
            .log.mutate(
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
        await fs.log.append(logPath, encoded, opts);
      } catch (err) {
        if (isErrorCode(err, "NotFound")) {
          await fs.log.create(logPath, opts).catch(() => {});
          await fs.log.append(logPath, encoded, opts);
        } else {
          throw err;
        }
      }
      break;
    }
  }

  let hasOwnConflict = false;
  try {
    const refreshed = await readSpaceProfilesFromFs(fs, base, opts);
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
    await fs.remove(`${base}/avatars/${oldFile}`, opts).catch(() => {});
  }
  await sweepOwnOrphanAvatars(fs, base, normSelf, newDigest, hasOwnConflict, opts);

  return committed;
}

const ALIASES_KNOWN_KEYS = new Set(["aliases"]);

async function readMemberAliasesEnvelope(
  fs: Pick<ProfileFsSubset, "readText">,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<{ aliases: Record<string, string>; unknownFields: Record<string, unknown> }> {
  const aliasesPath = memberAliasesPath(personalSpaceHex);
  let rawText: string;
  try {
    rawText = await fs.readText(aliasesPath, opts);
  } catch (err) {
    if (isNotFoundFsError(err)) {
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
  fs: Pick<ProfileFsSubset, "readText">,
  personalSpaceHex: string,
  opts?: CallOptions,
): Promise<Record<string, string>> {
  const { aliases } = await readMemberAliasesEnvelope(fs, personalSpaceHex, opts);
  return aliases;
}

export async function writeMemberAliasFile(
  fs: Pick<ProfileFsSubset, "readText" | "writeText">,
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
    fs,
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
  await fs.writeText(aliasesPath, serialized, opts);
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

export async function readSelfProfileFromFs(
  api: ProfileRuntimeMetaProvider & {
    fs: Pick<ProfileFsSubset, "log">;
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
    };
  }
  const personalHex = (opts?.personalSpaceHex ?? resolvePersonalSpaceHex(api))
    .trim()
    .toLowerCase();
  const requestedSpace = opts?.spaceHex?.trim().toLowerCase() || "";
  const homeProfiles = personalHex
    ? await readSpaceProfilesFromFs(
        api.fs,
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
    };
  }

  const spProfiles = await readSpaceProfilesFromFs(
    api.fs,
    spaceMembersBasePath(requestedSpace),
    opts,
  ).catch(() => new Map<string, ResolvedSpaceMemberProfile>());
  const sp = spProfiles.get(selfHex)?.entry;
  return {
    defaultDisplayName,
    defaultAvatar,
    spaceDisplayName: sp?.displayName ?? null,
    spaceAvatar: sp?.avatar ?? null,
  };
}

/**
 * Updates the user's default profile in Personal Space (`/spaces/<personalHex>/.meta/members`).
 *
 * The default profile is used strictly as a pre-filled template when creating or joining
 * future Spaces; editing it does NOT broadcast or overwrite existing collaborative Spaces.
 */
export async function setSelfProfileFs(
  api: ProfileRuntimeMetaProvider & {
    fs: ProfileFsSubset;
    media: Pick<SpaceKernelApi["media"], "sanitizeRaster">;
  },
  patch: ProfilePatch,
  opts?: CallOptions & { nowMs?: number; personalSpaceHex?: string },
): Promise<SelfProfileInfo> {
  const selfHex = normalizeUserHex(String(resolveProcessEnv(api).userHex || ""));
  const nowMs = opts?.nowMs ?? Date.now();
  const personalHex = (opts?.personalSpaceHex ?? resolvePersonalSpaceHex(api))
    .trim()
    .toLowerCase();
  if (!personalHex) {
    throw new Error("personalSpaceHex is required to update default member profile");
  }
  const personalBase = spaceMembersBasePath(personalHex);

  const prevHome = (await readSpaceProfilesFromFs(api.fs, personalBase, opts)).get(selfHex);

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
    api.fs,
    personalBase,
    selfHex,
    {
      displayName: nextName,
      avatarMeta: nextAvatarMeta,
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

  return {
    defaultDisplayName: saved.display_name ?? null,
    defaultAvatar: saved.avatar ? avatarMetaToInfo(selfHex, saved.avatar) : null,
    spaceDisplayName: null,
    spaceAvatar: null,
  };
}

/**
 * Updates the local user's independent profile facts (`display_name`, `avatar`) inside a single Space.
 */
export async function setSpaceMemberProfileFs(
  api: ProfileRuntimeMetaProvider & {
    fs: ProfileFsSubset;
    media: Pick<SpaceKernelApi["media"], "sanitizeRaster">;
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

  const homeProfiles =
    personalBase && personalHex !== targetSpaceHex
      ? await readSpaceProfilesFromFs(api.fs, personalBase, opts).catch(
          () => new Map<string, ResolvedSpaceMemberProfile>(),
        )
      : new Map<string, ResolvedSpaceMemberProfile>();
  const defaultEntry = homeProfiles.get(selfHex)?.entry;

  const spBase = spaceMembersBasePath(targetSpaceHex);
  const spProfiles = await readSpaceProfilesFromFs(api.fs, spBase, opts);
  const prevSpace = spProfiles.get(selfHex)?.entry;

  const nextName =
    patch.displayName === undefined
      ? (prevSpace?.displayName ?? null)
      : normalizeMemberName(patch.displayName);

  let avatarToWrite: { digest: string; sizeBytes: number; bytes: Uint8Array } | null = null;
  let nextAvatarMeta: MemberAvatarMetaWire | null;
  if (patch.avatarBytes === undefined) {
    nextAvatarMeta = prevSpace?.avatarMeta ?? null;
  } else if (patch.avatarBytes === null || patch.avatarBytes.byteLength === 0) {
    nextAvatarMeta = null;
  } else {
    const safe = await api.media.sanitizeRaster(patch.avatarBytes, AVATAR_BOUNDS, opts);
    avatarToWrite = {
      digest: safe.digest,
      sizeBytes: safe.sizeBytes,
      bytes: safe.bytes,
    };
    nextAvatarMeta = safeImageToAvatarMeta(safe);
  }

  const saved = await commitSelfProfileInMount(
    api.fs,
    spBase,
    selfHex,
    {
      displayName: nextName,
      avatarMeta: nextAvatarMeta,
      updatedAtMs: nowMs,
    },
    avatarToWrite,
    opts,
  );

  const savedAvatarInfo = saved.avatar ? avatarMetaToInfo(selfHex, saved.avatar) : null;
  if (targetSpaceHex === personalHex) {
    return {
      defaultDisplayName: saved.display_name ?? null,
      defaultAvatar: savedAvatarInfo,
      spaceDisplayName: null,
      spaceAvatar: null,
    };
  }

  return {
    defaultDisplayName: defaultEntry?.displayName ?? null,
    defaultAvatar: defaultEntry?.avatar ?? null,
    spaceDisplayName: saved.display_name ?? null,
    spaceAvatar: savedAvatarInfo,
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
export async function resolveSpaceMembersFromFs(
  api: ProfileRuntimeMetaProvider & {
    fs: Pick<ProfileFsSubset, "log">;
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
  if (!targetSpaceHex) {
    throw new Error("spaceHex is required to resolve Space members");
  }
  const membersBase = spaceMembersBasePath(targetSpaceHex);

  const [roster, spaceProfiles] = await Promise.all([
    listCryptographicDomainMembers(api, {
      spaceHex: targetSpaceHex,
      signal: opts?.signal,
    }),
    readSpaceProfilesFromFs(api.fs, membersBase, opts).catch(
      () => new Map<string, ResolvedSpaceMemberProfile>(),
    ),
  ]);

  const aliases = opts?.aliases ?? {};

  return roster.map(({ userHex, role }) => {
    const sp = spaceProfiles.get(userHex)?.entry;
    const profileName = sp?.displayName ?? null;
    const avatar = sp?.avatar ?? null;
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
    };
  });
}
