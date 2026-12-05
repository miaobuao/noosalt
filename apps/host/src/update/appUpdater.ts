export interface ChangelogItem {
  scope?: string;
  text: string;
  commit?: string;
  details?: string[];
}

export interface ChangelogSection {
  title: string;
  items: ChangelogItem[];
}

export interface ChangelogRelease {
  version: string;
  tag: string;
  date: string | null;
  sections: ChangelogSection[];
}

export interface ChangelogDocument {
  schemaVersion: number;
  generatedAt: string | null;
  latestVersion: string | null;
  latestTag: string | null;
  releases: ChangelogRelease[];
}

export interface LatestManifest {
  version: string;
  tag: string;
  notes: string;
  pubDate: string | null;
  releaseUrl: string | null;
  androidUrl: string | null;
  androidSha256: string | null;
}

export type NativeUpdatePlatform = "desktop" | "android" | "ios";

export interface NativeAppUpdateEnv {
  currentVersion: string;
  platform: NativeUpdatePlatform;
  updateConfigured: boolean;
  autoInstallConfigured: boolean;
  releasePageUrl: string | null;
}

export interface NativeAppUpdateCheckResult {
  currentVersion: string;
  platform: NativeUpdatePlatform;
  manifest: unknown;
  changelog: unknown;
  autoInstallReady: boolean;
}

export type UpdateActionMode = "web-reload" | "desktop-auto" | "external-download";

export interface UpdateInstallProgress {
  phase: "downloading" | "installing";
  downloadedBytes?: number;
  totalBytes?: number | null;
}

export interface UpdateAvailability {
  currentVersion: string;
  latestVersion: string | null;
  latestTag: string | null;
  releaseUrl: string | null;
  downloadUrl: string | null;
  actionMode: UpdateActionMode;
  releases: ChangelogRelease[];
  notesFallback: string;
  /** Unique key representing this detected update (version or build marker) for session dismissal. */
  key: string;
}

const RAW_VERSION_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;

function stripLeadingZeros(segment: string): string {
  return segment.replace(/^0+(?=\d)/, "");
}

/**
 * Normalizes CalVer (`v2026.01.03`) and SemVer (`2026.1.3-rc.01`) strings by removing leading
 * zeros on numeric segments. Returns `null` when input is not a valid version.
 */
export function normalizeSemver(raw: string): string | null {
  const trimmed = String(raw ?? "").trim();
  const match = RAW_VERSION_RE.exec(trimmed);
  if (!match) return null;
  const [, rawMajor, rawMinor, rawPatch, rawPre] = match;
  if (rawMajor === undefined || rawMinor === undefined || rawPatch === undefined) return null;
  const major = stripLeadingZeros(rawMajor);
  const minor = stripLeadingZeros(rawMinor);
  const patch = stripLeadingZeros(rawPatch);
  if (rawPre === undefined) {
    return `${major}.${minor}.${patch}`;
  }
  const preParts = rawPre.split(".");
  if (preParts.some((part) => part.length === 0)) return null;
  const normalizedPre = preParts
    .map((part) => (/^\d+$/.test(part) ? stripLeadingZeros(part) : part))
    .join(".");
  return `${major}.${minor}.${patch}-${normalizedPre}`;
}

/**
 * Strict SemVer 2.0.0 comparison (tolerating leading zeros and optional `v` prefix).
 * Returns -1, 0, or 1, or `null` if either version is invalid.
 */
export function compareSemver(aRaw: string, bRaw: string): -1 | 0 | 1 | null {
  const a = normalizeSemver(aRaw);
  const b = normalizeSemver(bRaw);
  if (!a || !b) return null;

  const aDash = a.indexOf("-");
  const bDash = b.indexOf("-");
  const aCore = aDash === -1 ? a : a.slice(0, aDash);
  const aPre = aDash === -1 ? "" : a.slice(aDash + 1);
  const bCore = bDash === -1 ? b : b.slice(0, bDash);
  const bPre = bDash === -1 ? "" : b.slice(bDash + 1);

  const aNums = aCore.split(".").map((n) => BigInt(n));
  const bNums = bCore.split(".").map((n) => BigInt(n));
  for (let i = 0; i < 3; i++) {
    const av = aNums[i];
    const bv = bNums[i];
    if (av === undefined || bv === undefined) return null;
    if (av < bv) return -1;
    if (av > bv) return 1;
  }

  if (!aPre && !bPre) return 0;
  if (!aPre) return 1;
  if (!bPre) return -1;

  const aIds = aPre.split(".");
  const bIds = bPre.split(".");
  const maxLen = Math.max(aIds.length, bIds.length);
  for (let i = 0; i < maxLen; i++) {
    const x = aIds[i];
    const y = bIds[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xNum = /^\d+$/.test(x);
    const yNum = /^\d+$/.test(y);
    if (xNum && yNum) {
      const bx = BigInt(x);
      const by = BigInt(y);
      if (bx < by) return -1;
      if (bx > by) return 1;
    } else if (xNum !== yNum) {
      return xNum ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

function sanitizeSafeHttpsUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || /[\r\n\t\0]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) return null;
    if (parsed.protocol === "https:") return parsed.toString();
    if (
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" ||
        parsed.hostname === "localhost" ||
        parsed.hostname === "[::1]")
    ) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function parseLatestManifest(raw: unknown): LatestManifest | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (typeof rec.version !== "string") return null;
  const version = normalizeSemver(rec.version);
  if (!version) return null;

  const tag =
    typeof rec.tag === "string" && rec.tag.trim().length > 0 ? rec.tag.trim() : `v${version}`;
  const notes = typeof rec.notes === "string" ? rec.notes.trim() : "";
  const pubDate =
    typeof rec.pub_date === "string" && rec.pub_date.trim().length > 0
      ? rec.pub_date.trim()
      : null;
  const releaseUrl = sanitizeSafeHttpsUrl(rec.release_url);

  let androidUrl: string | null = null;
  let androidSha256: string | null = null;
  if (rec.android && typeof rec.android === "object" && !Array.isArray(rec.android)) {
    const android = rec.android as Record<string, unknown>;
    androidUrl = sanitizeSafeHttpsUrl(android.url);
    if (typeof android.sha256 === "string" && /^[0-9a-f]{64}$/i.test(android.sha256.trim())) {
      androidSha256 = android.sha256.trim().toLowerCase();
    }
  }

  return {
    version,
    tag,
    notes,
    pubDate,
    releaseUrl,
    androidUrl,
    androidSha256,
  };
}

export function parseChangelogDocument(raw: unknown): ChangelogDocument | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (!Array.isArray(rec.releases)) return null;

  const releases: ChangelogRelease[] = [];
  for (const entry of rec.releases) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const r = entry as Record<string, unknown>;
    if (typeof r.version !== "string") continue;
    const version = normalizeSemver(r.version);
    if (!version) continue;
    const tag = typeof r.tag === "string" && r.tag.trim().length > 0 ? r.tag.trim() : `v${version}`;
    const date = typeof r.date === "string" && r.date.trim().length > 0 ? r.date.trim() : null;

    const sections: ChangelogSection[] = [];
    if (Array.isArray(r.sections)) {
      for (const secRaw of r.sections) {
        if (!secRaw || typeof secRaw !== "object" || Array.isArray(secRaw)) continue;
        const sec = secRaw as Record<string, unknown>;
        if (typeof sec.title !== "string" || !sec.title.trim()) continue;
        if (!Array.isArray(sec.items)) continue;
        const items: ChangelogItem[] = [];
        for (const itemRaw of sec.items) {
          if (!itemRaw || typeof itemRaw !== "object" || Array.isArray(itemRaw)) continue;
          const it = itemRaw as Record<string, unknown>;
          if (typeof it.text !== "string" || !it.text.trim()) continue;
          const parsedItem: ChangelogItem = { text: it.text.trim() };
          if (typeof it.scope === "string" && it.scope.trim()) {
            parsedItem.scope = it.scope.trim();
          }
          if (typeof it.commit === "string" && it.commit.trim()) {
            parsedItem.commit = it.commit.trim();
          }
          if (Array.isArray(it.details)) {
            const details = it.details
              .filter((d): d is string => typeof d === "string" && d.trim().length > 0)
              .map((d) => d.trim());
            if (details.length > 0) {
              parsedItem.details = details;
            }
          }
          items.push(parsedItem);
        }
        if (items.length > 0) {
          sections.push({ title: sec.title.trim(), items });
        }
      }
    }
    releases.push({ version, tag, date, sections });
  }

  return {
    schemaVersion: typeof rec.schemaVersion === "number" ? rec.schemaVersion : 1,
    generatedAt: typeof rec.generatedAt === "string" ? rec.generatedAt : null,
    latestVersion: typeof rec.latestVersion === "string" ? normalizeSemver(rec.latestVersion) : null,
    latestTag: typeof rec.latestTag === "string" ? rec.latestTag : null,
    releases,
  };
}

/**
 * Aggregates every release strictly newer than `currentVersion` and up to `latestVersion`
 * (`currentVersion < release.version <= latestVersion`), deduplicated and ordered newest-first.
 */
export function aggregateChangelogBetween(
  doc: ChangelogDocument | null,
  currentVersion: string,
  latestVersion: string | null,
): ChangelogRelease[] {
  if (!doc || doc.releases.length === 0) return [];
  const normCurrent = normalizeSemver(currentVersion);
  const normLatest = latestVersion ? normalizeSemver(latestVersion) : null;

  const seen = new Set<string>();
  const matched: ChangelogRelease[] = [];

  for (const rel of doc.releases) {
    const normRel = normalizeSemver(rel.version);
    if (!normRel || seen.has(normRel)) continue;

    if (normCurrent && normLatest) {
      const cmpCurrent = compareSemver(normRel, normCurrent);
      const cmpLatest = compareSemver(normRel, normLatest);
      if (cmpCurrent === null || cmpLatest === null) continue;
      if (cmpCurrent > 0 && cmpLatest <= 0) {
        seen.add(normRel);
        matched.push({ ...rel, version: normRel });
      }
    } else if (normCurrent) {
      const cmpCurrent = compareSemver(normRel, normCurrent);
      if (cmpCurrent !== null && cmpCurrent > 0) {
        seen.add(normRel);
        matched.push({ ...rel, version: normRel });
      }
    }
  }

  // Fallback when currentVersion == latestVersion (e.g. same-version Web rebuild)
  if (matched.length === 0 && normLatest) {
    const exact = doc.releases.find((r) => compareSemver(r.version, normLatest) === 0);
    if (exact) {
      matched.push(exact);
    }
  }

  matched.sort((a, b) => {
    const cmp = compareSemver(b.version, a.version);
    return cmp ?? 0;
  });
  return matched;
}

export function resolveUpdateActionMode(params: {
  runtimeKind: "tauri" | "web" | "remote";
  nativePlatform?: NativeUpdatePlatform;
  autoInstallReady?: boolean;
  manifest: LatestManifest | null;
}): { actionMode: UpdateActionMode; downloadUrl: string | null } {
  if (params.runtimeKind !== "tauri") {
    return { actionMode: "web-reload", downloadUrl: null };
  }
  if (params.nativePlatform === "desktop" && params.autoInstallReady) {
    return {
      actionMode: "desktop-auto",
      downloadUrl: params.manifest?.releaseUrl ?? null,
    };
  }
  if (params.nativePlatform === "android") {
    return {
      actionMode: "external-download",
      downloadUrl: params.manifest?.androidUrl ?? params.manifest?.releaseUrl ?? null,
    };
  }
  return {
    actionMode: "external-download",
    downloadUrl: params.manifest?.releaseUrl ?? null,
  };
}

export function buildUpdateAvailabilityFromNativeCheck(
  check: NativeAppUpdateCheckResult,
): UpdateAvailability | null {
  const manifest = parseLatestManifest(check.manifest);
  if (!manifest) return null;
  const cmp = compareSemver(manifest.version, check.currentVersion);
  if (cmp === null || cmp <= 0) return null;

  const changelogDoc = parseChangelogDocument(check.changelog);
  const releases = aggregateChangelogBetween(changelogDoc, check.currentVersion, manifest.version);
  const { actionMode, downloadUrl } = resolveUpdateActionMode({
    runtimeKind: "tauri",
    nativePlatform: check.platform,
    autoInstallReady: check.autoInstallReady,
    manifest,
  });

  return {
    currentVersion: normalizeSemver(check.currentVersion) ?? check.currentVersion,
    latestVersion: manifest.version,
    latestTag: manifest.tag,
    releaseUrl: manifest.releaseUrl,
    downloadUrl,
    actionMode,
    releases,
    notesFallback: manifest.notes,
    key: `v:${manifest.version}`,
  };
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

async function fetchJsonSilent(url: string, fetchImpl: FetchLike): Promise<unknown | null> {
  try {
    const res = await fetchImpl(url, { cache: "no-store" });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

/**
 * Checks same-origin `/updates/latest.json` (and `/updates/changelog.json` when newer) on Web.
 * Always fails silently when offline or when update manifests are not present (e.g. local dev).
 */
export async function checkWebUpdate(
  currentVersion: string,
  fetchImpl: FetchLike = (input, init) => fetch(input, init),
): Promise<UpdateAvailability | null> {
  const rawLatest = await fetchJsonSilent("/updates/latest.json", fetchImpl);
  const manifest = parseLatestManifest(rawLatest);
  if (!manifest) return null;

  const cmp = compareSemver(manifest.version, currentVersion);
  if (cmp === null || cmp <= 0) return null;

  const rawChangelog = await fetchJsonSilent("/updates/changelog.json", fetchImpl);
  const changelogDoc = parseChangelogDocument(rawChangelog);
  const releases = aggregateChangelogBetween(changelogDoc, currentVersion, manifest.version);

  return {
    currentVersion: normalizeSemver(currentVersion) ?? currentVersion,
    latestVersion: manifest.version,
    latestTag: manifest.tag,
    releaseUrl: manifest.releaseUrl,
    downloadUrl: null,
    actionMode: "web-reload",
    releases,
    notesFallback: manifest.notes,
    key: `v:${manifest.version}`,
  };
}

/**
 * Builds a Web update record when Service Worker `waiting` or `version.json` `buildId` mismatch
 * triggers an update, enriching it with `/updates/latest.json` and `/updates/changelog.json`
 * when available.
 */
export async function resolveWebBuildUpdate(
  currentVersion: string,
  buildKey: string,
  fetchImpl: FetchLike = (input, init) => fetch(input, init),
): Promise<UpdateAvailability> {
  const versioned = await checkWebUpdate(currentVersion, fetchImpl);
  if (versioned) return versioned;

  const rawLatest = await fetchJsonSilent("/updates/latest.json", fetchImpl);
  const manifest = parseLatestManifest(rawLatest);
  const rawChangelog = await fetchJsonSilent("/updates/changelog.json", fetchImpl);
  const changelogDoc = parseChangelogDocument(rawChangelog);
  const targetVersion = manifest?.version ?? changelogDoc?.latestVersion ?? null;
  const releases = aggregateChangelogBetween(changelogDoc, currentVersion, targetVersion);

  return {
    currentVersion: normalizeSemver(currentVersion) ?? currentVersion,
    latestVersion: targetVersion,
    latestTag: manifest?.tag ?? changelogDoc?.latestTag ?? null,
    releaseUrl: manifest?.releaseUrl ?? null,
    downloadUrl: null,
    actionMode: "web-reload",
    releases,
    notesFallback: manifest?.notes ?? "",
    key: targetVersion ? `v:${targetVersion}:${buildKey}` : `build:${buildKey}`,
  };
}

export function getBuiltAppVersion(): string {
  try {
    if (typeof __APP_VERSION__ === "string" && __APP_VERSION__.trim().length > 0) {
      return normalizeSemver(__APP_VERSION__) ?? __APP_VERSION__.trim();
    }
  } catch {
    // Fallback when imported directly in Node tests outside Vite define.
  }
  return "0.1.0";
}
