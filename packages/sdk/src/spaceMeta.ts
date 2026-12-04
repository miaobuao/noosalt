import type {
  CallOptions,
  FsWritePolicy,
  SpaceKernelApi,
} from "./types.ts";
import {
  type MemberAvatarMetaWire,
  type ProfileFsSubset,
  commitSelfProfileInMount,
  normalizeMemberName,
} from "./memberProfiles.ts";
import {
  isNotFoundFsError,
  parseVersionedJson,
  serializeVersionedJson,
} from "./versionedJson.ts";

export const SPACE_DATA_DIR = "/data" as const;
export const SPACE_META_DIR = "/.meta" as const;
export const SPACE_META_INFO_DIR = "/.meta/space" as const;
export const SPACE_META_INFO_PATH = "/.meta/space/info.json" as const;
export const SPACE_META_MEMBERS_DIR = "/.meta/members" as const;
export const SPACE_META_PROFILES_PATH = "/.meta/members/profiles" as const;
export const SPACE_META_AVATARS_DIR = "/.meta/members/avatars" as const;

export const MAX_SPACE_NAME_CHARS = 128;
export const MAX_SPACE_NAME_BYTES = 256;

const SPACE_META_KNOWN_KEYS = new Set(["name"]);
const textEncoder = new TextEncoder();

export interface SpaceMetaDocument {
  name: string;
}

export interface SpaceMetaEnvelope {
  meta: SpaceMetaDocument;
  unknownFields: Record<string, unknown>;
}

function isForbiddenSpaceNameChar(codePoint: number): boolean {
  if (codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f)) return true;
  if (codePoint === 0x061c || codePoint === 0xfeff) return true;
  if (codePoint >= 0x200b && codePoint <= 0x200f) return true;
  if (codePoint >= 0x202a && codePoint <= 0x202e) return true;
  if (codePoint >= 0x2066 && codePoint <= 0x2069) return true;
  return false;
}

function normalizeSpaceHexOpt(spaceHex?: string | null): string | null {
  if (spaceHex === null || spaceHex === undefined) return null;
  const clean = String(spaceHex).trim().toLowerCase();
  if (!clean) return null;
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error("spaceHex must be a 64-character hex string");
  }
  return clean;
}

function spacePathPrefix(spaceHex?: string | null): string {
  const norm = normalizeSpaceHexOpt(spaceHex);
  return norm ? `/spaces/${norm}` : "";
}

export function spaceMetaDirPath(spaceHex?: string | null): string {
  return `${spacePathPrefix(spaceHex)}${SPACE_META_INFO_DIR}`;
}

export function spaceInfoPath(spaceHex?: string | null): string {
  return `${spacePathPrefix(spaceHex)}${SPACE_META_INFO_PATH}`;
}

/**
 * Validates and trims a Space display name.
 * Rejects empty strings, control/bidirectional override characters, and oversize inputs.
 */
export function normalizeSpaceName(raw: string): string {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) {
    throw new Error("space name must not be empty");
  }
  const chars = Array.from(trimmed);
  const byteLen = textEncoder.encode(trimmed).byteLength;
  if (chars.length > MAX_SPACE_NAME_CHARS || byteLen > MAX_SPACE_NAME_BYTES) {
    throw new Error(
      `space name must be at most ${MAX_SPACE_NAME_CHARS} characters (${MAX_SPACE_NAME_BYTES} bytes)`,
    );
  }
  for (const ch of chars) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isForbiddenSpaceNameChar(cp)) {
      throw new Error(
        "space name cannot contain control or bidirectional override characters",
      );
    }
  }
  return trimmed;
}

export function resolveSpaceDisplayName(
  spaceHex: string,
  isPersonal: boolean,
  metaName?: string | null,
): string {
  if (typeof metaName === "string") {
    const trimmed = metaName.trim();
    if (trimmed.length > 0) return trimmed;
  }
  if (isPersonal) return "Personal";
  const clean = String(spaceHex || "").trim();
  return clean.length >= 8 ? clean.slice(0, 8) : clean || "Space";
}

/**
 * Parses `/.meta/space/info.json` through the strict v1 version gate.
 * Rejects `schema_version > 1` with `JsonVersionTooNewError` (`StorageVersionTooNew`)
 * and preserves unknown additive v1 fields for lossless roundtrips.
 */
export function parseSpaceMetaJson(rawText: string): SpaceMetaEnvelope {
  const envelope = parseVersionedJson<SpaceMetaDocument>(rawText, {
    documentName: "space metadata",
    knownKeys: SPACE_META_KNOWN_KEYS,
    validate: (parsed) => {
      if (typeof parsed.name !== "string") {
        throw new Error("space metadata requires a string 'name' field");
      }
      return {
        name: normalizeSpaceName(parsed.name),
      };
    },
  });
  return {
    meta: envelope.data,
    unknownFields: envelope.unknownFields,
  };
}

export function serializeSpaceMetaJson(
  meta: SpaceMetaDocument,
  unknownFields?: Readonly<Record<string, unknown>>,
): string {
  const cleanName = normalizeSpaceName(meta.name);
  return serializeVersionedJson({ name: cleanName }, unknownFields, true);
}

function isAlreadyExistsError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { code?: unknown }).code === "AlreadyExists"
  );
}

async function ensureDir(
  fs: Pick<SpaceKernelApi["fs"], "mkdir">,
  path: string,
  writePolicy: FsWritePolicy,
  opts?: CallOptions,
): Promise<void> {
  try {
    await fs.mkdir(path, { writePolicy, signal: opts?.signal });
  } catch (err) {
    if (!isAlreadyExistsError(err)) {
      throw err;
    }
  }
}

export async function readSpaceMetaEnvelopeFromFs(
  fs: Pick<SpaceKernelApi["fs"], "readText">,
  spaceHex?: string | null,
  opts?: CallOptions,
): Promise<SpaceMetaEnvelope | null> {
  const path = spaceInfoPath(spaceHex);
  let rawText: string;
  try {
    rawText = await fs.readText(path, opts);
  } catch (err) {
    if (isNotFoundFsError(err)) {
      return null;
    }
    throw err;
  }
  return parseSpaceMetaJson(rawText);
}

export async function readSpaceMetaFromFs(
  fs: Pick<SpaceKernelApi["fs"], "readText">,
  spaceHex?: string | null,
  opts?: CallOptions,
): Promise<SpaceMetaDocument | null> {
  const envelope = await readSpaceMetaEnvelopeFromFs(fs, spaceHex, opts);
  return envelope?.meta ?? null;
}

export async function writeSpaceMetaToFs(
  fs: Pick<SpaceKernelApi["fs"], "readText" | "writeText" | "mkdir">,
  patch: SpaceMetaDocument,
  opts?: CallOptions & { spaceHex?: string | null },
): Promise<SpaceMetaDocument> {
  const cleanName = normalizeSpaceName(patch.name);
  const existing = await readSpaceMetaEnvelopeFromFs(fs, opts?.spaceHex, opts);
  const prefix = spacePathPrefix(opts?.spaceHex);
  await ensureDir(fs, `${prefix}${SPACE_META_DIR}`, "managers_only", opts);
  await ensureDir(fs, `${prefix}${SPACE_META_INFO_DIR}`, "managers_only", opts);
  const serialized = serializeSpaceMetaJson(
    { name: cleanName },
    existing?.unknownFields,
  );
  await fs.writeText(`${prefix}${SPACE_META_INFO_PATH}`, serialized, {
    writePolicy: "managers_only",
    signal: opts?.signal,
  });
  return { name: cleanName };
}

export interface FounderInitialAvatar {
  meta: MemberAvatarMetaWire;
  bytes: Uint8Array;
}

export interface InitializeSpaceVolumeOptions extends CallOptions {
  spaceName: string;
  /** Optional Space hex when operating through a process namespace (`/spaces/<hex>/...`). Omit for direct staged/Space-relative FS backends. */
  spaceHex?: string | null;
  founderHex?: string | null;
  founderDisplayName?: string | null;
  founderAvatar?: FounderInitialAvatar | null;
  nowMs?: number;
}

/**
 * Initializes the canonical userland directory layout of a Space volume:
 * - `/data` (`domain_editors`)
 * - `/.meta` (`managers_only`)
 * - `/.meta/space` (`managers_only`) + `/.meta/space/info.json` (`managers_only`)
 * - `/.meta/members` (`managers_only`)
 * - `/.meta/members/profiles` (`AppendLog`, `domain_editors`)
 * - `/.meta/members/avatars` (`domain_editors`)
 *
 * Optionally seeds the founder's initial profile (display name and/or avatar) in
 * `/.meta/members/profiles` before the Space is materialized via `SetDomainRoot`.
 */
export async function initializeSpaceVolume(
  fs: ProfileFsSubset,
  options: InitializeSpaceVolumeOptions,
): Promise<SpaceMetaDocument> {
  const cleanName = normalizeSpaceName(options.spaceName);
  const prefix = spacePathPrefix(options.spaceHex);
  const callOpts: CallOptions | undefined = options.signal
    ? { signal: options.signal }
    : undefined;

  await ensureDir(fs, `${prefix}${SPACE_DATA_DIR}`, "domain_editors", callOpts);
  await ensureDir(fs, `${prefix}${SPACE_META_DIR}`, "managers_only", callOpts);
  await ensureDir(fs, `${prefix}${SPACE_META_INFO_DIR}`, "managers_only", callOpts);

  const serializedMeta = serializeSpaceMetaJson({ name: cleanName });
  await fs.writeText(`${prefix}${SPACE_META_INFO_PATH}`, serializedMeta, {
    writePolicy: "managers_only",
    signal: options.signal,
  });

  await ensureDir(fs, `${prefix}${SPACE_META_MEMBERS_DIR}`, "managers_only", callOpts);
  try {
    await fs.log.create(`${prefix}${SPACE_META_PROFILES_PATH}`, {
      flags: 0,
      writePolicy: "domain_editors",
      signal: options.signal,
    });
  } catch (err) {
    if (!isAlreadyExistsError(err)) {
      throw err;
    }
  }
  await ensureDir(fs, `${prefix}${SPACE_META_AVATARS_DIR}`, "domain_editors", callOpts);

  const founderHex = options.founderHex?.trim().toLowerCase() ?? "";
  const founderDisplayName = normalizeMemberName(options.founderDisplayName);
  const founderAvatar = options.founderAvatar ?? null;
  if (founderHex && (founderDisplayName !== null || founderAvatar !== null)) {
    await commitSelfProfileInMount(
      fs,
      `${prefix}${SPACE_META_MEMBERS_DIR}`,
      founderHex,
      {
        displayName: founderDisplayName,
        avatarMeta: founderAvatar?.meta ?? null,
        updatedAtMs: options.nowMs ?? Date.now(),
      },
      founderAvatar
        ? {
            digest: founderAvatar.meta.digest,
            sizeBytes: founderAvatar.meta.size_bytes,
            bytes: founderAvatar.bytes,
          }
        : null,
      callOpts,
    );
  }

  return { name: cleanName };
}
