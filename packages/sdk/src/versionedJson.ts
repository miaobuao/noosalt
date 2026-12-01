import type { SpaceKernelErrorCode } from "./types.ts";

export const SUPPORTED_JSON_SCHEMA_VERSION = 1 as const;

const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Deterministic locale-independent UTF-16 code-unit comparator.
 * MUST be used instead of `String.prototype.localeCompare` in all distributed merge/sort paths
 * so peers across different OS/browser locales always converge to identical orderings.
 */
export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export class JsonVersionTooNewError extends Error {
  readonly code: SpaceKernelErrorCode = "StorageVersionTooNew";
  readonly documentName: string;
  readonly foundVersion: number;
  readonly supportedVersion: number;

  constructor(
    documentName: string,
    foundVersion: number,
    supportedVersion: number = SUPPORTED_JSON_SCHEMA_VERSION,
  ) {
    super(
      `${documentName} schema_version ${foundVersion} is newer than supported version ${supportedVersion}`,
    );
    this.name = "SpaceKernelError";
    this.documentName = documentName;
    this.foundVersion = foundVersion;
    this.supportedVersion = supportedVersion;
  }
}

export class JsonSchemaCorruptError extends Error {
  readonly code: SpaceKernelErrorCode = "StorageCorrupt";
  readonly documentName: string;

  constructor(documentName: string, reason: string) {
    super(`${documentName} corrupt JSON document: ${reason}`);
    this.name = "SpaceKernelError";
    this.documentName = documentName;
  }
}

export function isNotFoundVfsError(err: unknown): boolean {
  if (!err) return false;
  if (typeof err === "object" && "code" in err && (err as { code?: unknown }).code === "NotFound") {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes("NotFound");
}

export function isConflictVfsError(err: unknown): boolean {
  if (!err) return false;
  if (typeof err === "object" && "code" in err && (err as { code?: unknown }).code === "Conflict") {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes("Conflict");
}

export function isVersionTooNewError(err: unknown): err is JsonVersionTooNewError {
  if (err instanceof JsonVersionTooNewError) return true;
  if (
    err &&
    typeof err === "object" &&
    "code" in err &&
    (err as { code?: unknown }).code === "StorageVersionTooNew"
  ) {
    return true;
  }
  return false;
}

export function isPlainJsonObject(raw: unknown): raw is Record<string, unknown> {
  return raw !== null && typeof raw === "object" && !Array.isArray(raw);
}

export interface VersionedJsonEnvelope<T> {
  schema_version: 1;
  data: T;
  unknownFields: Record<string, unknown>;
}

export interface ParseVersionedJsonOptions<T> {
  documentName: string;
  knownKeys: ReadonlySet<string>;
  validate: (obj: Record<string, unknown>) => T;
  supportedVersion?: number;
}

/**
 * Validates the linear monotonic `schema_version` gate on a parsed JSON object:
 * - Rejects `schema_version > supportedVersion` (as well as future `schemaVersion`/`version` tags)
 *   with `JsonVersionTooNewError` (`StorageVersionTooNew`) so callers refuse overwrite.
 * - Rejects missing, non-integer, or `< 1` `schema_version` with `JsonSchemaCorruptError`.
 */
export function assertJsonSchemaVersion(
  obj: Record<string, unknown>,
  documentName: string,
  supportedVersion: number = SUPPORTED_JSON_SCHEMA_VERSION,
): 1 {
  const rawVer = obj.schema_version;
  if (typeof rawVer !== "number" || !Number.isInteger(rawVer) || rawVer < 1) {
    // Even if a future format moved or duplicated a higher version tag under camelCase/short name,
    // fail closed as VersionTooNew rather than corrupt/reset.
    for (const altKey of ["schemaVersion", "version"] as const) {
      const alt = obj[altKey];
      if (typeof alt === "number" && Number.isInteger(alt) && alt > supportedVersion) {
        throw new JsonVersionTooNewError(documentName, alt, supportedVersion);
      }
    }
    throw new JsonSchemaCorruptError(
      documentName,
      `missing or invalid schema_version (got ${String(rawVer)})`,
    );
  }
  if (rawVer > supportedVersion) {
    throw new JsonVersionTooNewError(documentName, rawVer, supportedVersion);
  }
  if (rawVer !== supportedVersion) {
    throw new JsonSchemaCorruptError(
      documentName,
      `unsupported schema_version ${rawVer} (expected ${supportedVersion})`,
    );
  }
  return 1;
}

export function extractUnknownJsonFields(
  obj: Record<string, unknown>,
  knownKeys: ReadonlySet<string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  const keys = Object.keys(obj).sort(compareCodeUnits);
  for (const key of keys) {
    if (key === "schema_version" || FORBIDDEN_OBJECT_KEYS.has(key) || knownKeys.has(key)) {
      continue;
    }
    out[key] = obj[key];
  }
  return out;
}

export function parseVersionedJsonObject<T>(
  raw: unknown,
  options: ParseVersionedJsonOptions<T>,
): VersionedJsonEnvelope<T> {
  if (!isPlainJsonObject(raw)) {
    throw new JsonSchemaCorruptError(options.documentName, "expected JSON object");
  }
  assertJsonSchemaVersion(
    raw,
    options.documentName,
    options.supportedVersion ?? SUPPORTED_JSON_SCHEMA_VERSION,
  );
  const unknownFields = extractUnknownJsonFields(raw, options.knownKeys);
  const data = options.validate(raw);
  return {
    schema_version: 1,
    data,
    unknownFields,
  };
}

export function parseVersionedJson<T>(
  rawText: string,
  options: ParseVersionedJsonOptions<T>,
): VersionedJsonEnvelope<T> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new JsonSchemaCorruptError(
      options.documentName,
      err instanceof Error ? err.message : "invalid JSON syntax",
    );
  }
  return parseVersionedJsonObject(parsed, options);
}

/**
 * Merges unknown additive v1.x fields from multiple concurrent tips deterministically
 * (later tips in canonical order override earlier ones for the same unknown key).
 */
export function mergeUnknownJsonFields(
  sources: ReadonlyArray<Readonly<Record<string, unknown>> | undefined>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const src of sources) {
    if (!src) continue;
    for (const key of Object.keys(src).sort(compareCodeUnits)) {
      if (key === "schema_version" || FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      merged[key] = src[key];
    }
  }
  return merged;
}

/**
 * Serializes a v1 JSON document with `schema_version: 1` while preserving unknown additive
 * fields from prior v1 reads (known fields and `schema_version: 1` always take precedence).
 */
export function serializeVersionedJson<T extends Record<string, unknown>>(
  data: T,
  unknownFields?: Readonly<Record<string, unknown>>,
  pretty = false,
): string {
  const out: Record<string, unknown> = { schema_version: SUPPORTED_JSON_SCHEMA_VERSION };
  if (unknownFields) {
    for (const key of Object.keys(unknownFields).sort(compareCodeUnits)) {
      if (key === "schema_version" || FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      out[key] = unknownFields[key];
    }
  }
  for (const [key, value] of Object.entries(data)) {
    if (key === "schema_version" || FORBIDDEN_OBJECT_KEYS.has(key)) continue;
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return JSON.stringify(out, null, pretty ? 2 : undefined);
}
