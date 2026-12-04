import {
  type FounderInitialAvatar,
  type FsDirEntry,
  type FsLogEvent,
  type FsStat,
  type FsWritePolicy,
  type MemberAvatarMetaWire,
  type ProfileFsSubset,
  SPACE_META_AVATARS_DIR,
  SPACE_META_INFO_DIR,
  SPACE_META_INFO_PATH,
  SPACE_META_MEMBERS_DIR,
  SPACE_META_PROFILES_PATH,
  commitSelfProfileInMount,
  initializeSpaceVolume,
  isNotFoundFsError,
  memberAvatarFileName,
  normalizeMemberName,
  readSpaceMetaFromFs,
  readSpaceProfilesFromFs,
  resolveSpaceDisplayName,
} from "@spacekernel/sdk";
import {
  type HostBridge,
  HostClientError,
  type HostSpaceFsTarget,
  type KernelSpaceInfo,
  type SpaceInfo,
  type StagedSpaceInfo,
} from "./transport/types.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function fsKindWire(raw: unknown): "File" | "Directory" | "AppendLog" {
  const s = String(raw ?? "").toLowerCase();
  if (s === "directory") return "Directory";
  if (s === "appendlog" || s === "append_log") return "AppendLog";
  return "File";
}

function encodeFsWritePolicy(policy?: FsWritePolicy | null): unknown {
  if (!policy) return undefined;
  if (policy === "managers_only" || policy === "author_only" || policy === "domain_editors") {
    return policy;
  }
  if (policy.startsWith("group:")) {
    const hex = policy.slice("group:".length).trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(hex)) {
      const bytes: number[] = [];
      for (let i = 0; i < 64; i += 2) {
        bytes.push(Number.parseInt(hex.slice(i, i + 2), 16));
      }
      return { group: bytes };
    }
  }
  throw new HostClientError("InvalidInput", `invalid writePolicy '${policy}'`);
}

function decodeFsWritePolicy(raw: unknown): FsWritePolicy | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "string") return raw as FsWritePolicy;
  if (typeof raw === "object" && "group" in (raw as Record<string, unknown>)) {
    const arr = (raw as { group: unknown }).group;
    if (Array.isArray(arr) && arr.length === 32) {
      return `group:${arr.map((b) => Number(b).toString(16).padStart(2, "0")).join("")}`;
    }
  }
  return null;
}

function normalizeLogEvent(raw: Record<string, unknown>): FsLogEvent {
  const content = (raw.content && typeof raw.content === "object"
    ? raw.content
    : {}) as Record<string, unknown>;
  const isRedacted = content.kind === "redacted" || Boolean(raw.redacted);
  const activeHexes = Array.isArray(raw.activeRecordHexes)
    ? raw.activeRecordHexes.map(String)
    : [];
  const base = {
    subkeyOwnerHex: String(raw.subkeyOwnerHex ?? ""),
    subkeyNonceHex: String(raw.subkeyNonceHex ?? ""),
    subkeyIdHex: String(raw.subkeyIdHex ?? ""),
    authorUserHex: String(raw.authorUserHex ?? ""),
    latestCausalHeight: Number(raw.latestCausalHeight ?? 0),
    latestRecordHex: String(raw.latestRecordHex ?? ""),
    activeRecordHexes: activeHexes,
    hasConflict: !isRedacted && activeHexes.length > 1,
  };
  if (isRedacted) {
    return { ...base, redacted: true };
  }
  let body: Uint8Array = new Uint8Array(0);
  if (content.body instanceof Uint8Array) {
    body = content.body;
  } else if (Array.isArray(content.body)) {
    body = new Uint8Array(content.body.map(Number));
  } else if (raw.body instanceof Uint8Array) {
    body = raw.body;
  } else if (Array.isArray(raw.body)) {
    body = new Uint8Array(raw.body.map(Number));
  }
  return { ...base, redacted: false, body };
}

function toBytes(content: Uint8Array | string): Uint8Array {
  return typeof content === "string" ? textEncoder.encode(content) : content;
}

/**
 * Adapts schema-blind `host_space_fs_*` kernel commands into `@spacekernel/sdk`'s
 * `ProfileFsSubset` so the host shell reuses the exact same Space volume & profile
 * logic as userland apps.
 */
export function createHostSpaceFs(
  bridge: HostBridge,
  nodeId: number,
  target: HostSpaceFsTarget,
): ProfileFsSubset {
  return {
    async stat(path) {
      const raw = (
        await bridge.invoke<Record<string, unknown>>("host_space_fs_stat", {
          nodeId,
          target,
          path,
        })
      ).result;
      const kind = fsKindWire(raw.kind);
      const base = {
        path: String(raw.path ?? path),
        size: Number(raw.size ?? 0),
        readonly: Boolean(raw.readonly),
        resourceHex: typeof raw.resourceHex === "string" ? raw.resourceHex : null,
        entryHex: typeof raw.entryHex === "string" ? raw.entryHex : null,
        writePolicy: decodeFsWritePolicy(raw.writePolicy),
        creatorUserHex: typeof raw.creatorUserHex === "string" ? raw.creatorUserHex : null,
      };
      if (kind === "Directory") {
        return { ...base, kind: "Directory" } as FsStat;
      }
      return {
        ...base,
        kind,
        versionHex: typeof raw.versionHex === "string" ? raw.versionHex : null,
      } as FsStat;
    },
    async readdir(path) {
      const items = (
        await bridge.invoke<Array<Record<string, unknown>>>("host_space_fs_readdir", {
          nodeId,
          target,
          path,
        })
      ).result;
      return (items ?? []).map(
        (raw) =>
          ({
            name: String(raw.name ?? ""),
            kind: fsKindWire(raw.kind),
            size: Number(raw.size ?? 0),
            readonly: Boolean(raw.readonly),
            resourceHex: typeof raw.resourceHex === "string" ? raw.resourceHex : null,
            entryHex: typeof raw.entryHex === "string" ? raw.entryHex : null,
            writePolicy: decodeFsWritePolicy(raw.writePolicy),
            creatorUserHex: typeof raw.creatorUserHex === "string" ? raw.creatorUserHex : null,
          }) as FsDirEntry,
      );
    },
    async readBytes(path) {
      const res = await bridge.invoke("host_space_fs_read", {
        nodeId,
        target,
        path,
      });
      return res.binary ?? new Uint8Array(0);
    },
    async readText(path) {
      const res = await bridge.invoke("host_space_fs_read", {
        nodeId,
        target,
        path,
      });
      return textDecoder.decode(res.binary ?? new Uint8Array(0));
    },
    async writeBytes(path, bytes, opts) {
      const writePolicy = encodeFsWritePolicy(opts?.writePolicy);
      await bridge.invoke(
        "host_space_fs_write",
        {
          nodeId,
          target,
          path,
          ...(writePolicy !== undefined ? { writePolicy } : {}),
        },
        bytes,
      );
    },
    async writeText(path, text, opts) {
      const writePolicy = encodeFsWritePolicy(opts?.writePolicy);
      await bridge.invoke(
        "host_space_fs_write",
        {
          nodeId,
          target,
          path,
          ...(writePolicy !== undefined ? { writePolicy } : {}),
        },
        textEncoder.encode(text),
      );
    },
    async remove(path) {
      await bridge.invoke("host_space_fs_remove", { nodeId, target, path });
    },
    async mkdir(path, opts) {
      const writePolicy = encodeFsWritePolicy(opts?.writePolicy);
      await bridge.invoke("host_space_fs_mkdir", {
        nodeId,
        target,
        path,
        ...(writePolicy !== undefined ? { writePolicy } : {}),
      });
    },
    log: {
      async create(path, opts) {
        const writePolicy = encodeFsWritePolicy(opts?.writePolicy);
        await bridge.invoke("host_space_fs_create_log", {
          nodeId,
          target,
          path,
          flags: opts?.flags ?? 0,
          ...(writePolicy !== undefined ? { writePolicy } : {}),
        });
      },
      async append(path, content) {
        const res = await bridge.invoke<Record<string, unknown>>(
          "host_space_fs_append_log",
          { nodeId, target, path },
          toBytes(content),
        );
        return normalizeLogEvent(res.result);
      },
      async mutate(path, ownerHex, nonceHex, parentRecordHexes, op) {
        const wireOp =
          op.kind === "Edit"
            ? { kind: "edit", body: Array.from(toBytes(op.body)) }
            : { kind: "redact" };
        const res = await bridge.invoke<string>("host_space_fs_mutate_log", {
          nodeId,
          target,
          path,
          ownerHex,
          nonceHex,
          parentRecordHexes,
          op: wireOp,
        });
        return res.result;
      },
      async read(path, opts) {
        const dir =
          opts?.direction === "Backward" ? "backward" : "forward";
        const page = (
          await bridge.invoke<{
            events: Array<Record<string, unknown>>;
            nextCursor?: string | null;
          }>("host_space_fs_read_log", {
            nodeId,
            target,
            path,
            cursor: opts?.cursor ?? null,
            limit: opts?.limit ?? 200,
            direction: dir,
          })
        ).result;
        return {
          events: (page.events ?? []).map(normalizeLogEvent),
          nextCursor: page.nextCursor ?? null,
        };
      },
    },
  };
}

export interface PersonalDefaultProfile {
  displayName: string | null;
  avatar: FounderInitialAvatar | null;
}

export async function readPersonalSelfProfile(
  bridge: HostBridge,
  nodeId: number,
  userHex: string,
  personalSpaceHex: string,
  opts?: { includeAvatarBytes?: boolean },
): Promise<PersonalDefaultProfile> {
  const normUser = userHex.trim().toLowerCase();
  const normPersonal = personalSpaceHex.trim().toLowerCase();
  if (!normUser || !normPersonal) {
    return { displayName: null, avatar: null };
  }
  const fs = createHostSpaceFs(bridge, nodeId, { kind: "space", spaceHex: normPersonal });
  let profiles;
  try {
    profiles = await readSpaceProfilesFromFs(fs, SPACE_META_MEMBERS_DIR);
  } catch {
    return { displayName: null, avatar: null };
  }
  const resolved = profiles.get(normUser)?.entry;
  if (!resolved) {
    return { displayName: null, avatar: null };
  }
  let avatar: FounderInitialAvatar | null = null;
  if (opts?.includeAvatarBytes && resolved.avatarMeta) {
    try {
      const fileName = memberAvatarFileName(normUser, resolved.avatarMeta.digest);
      const bytes = await fs.readBytes(`${SPACE_META_AVATARS_DIR}/${fileName}`);
      if (bytes.byteLength === resolved.avatarMeta.size_bytes) {
        avatar = { meta: resolved.avatarMeta, bytes };
      }
    } catch {
      avatar = null;
    }
  }
  return {
    displayName: resolved.displayName,
    avatar,
  };
}

/**
 * Two-phase Personal Space initialization (safe to call on fresh identity creation,
 * standalone recovery, or boot crash-recovery when `SetDomainRoot` was interrupted).
 */
export async function ensurePersonalSpaceInitialized(
  bridge: HostBridge,
  nodeId: number,
  userHex: string,
  personalSpaceHex: string,
  initialDisplayName?: string | null,
): Promise<void> {
  let staged: StagedSpaceInfo;
  try {
    staged = (
      await bridge.invoke<StagedSpaceInfo>("begin_create_space", {
        nodeId,
        spaceHex: personalSpaceHex,
      })
    ).result;
  } catch (err) {
    if (err instanceof HostClientError && err.code === "AlreadyExists") {
      return;
    }
    throw err;
  }

  try {
    const fs = createHostSpaceFs(bridge, nodeId, {
      kind: "staging",
      stagingId: staged.stagingId,
    });
    await initializeSpaceVolume(fs, {
      spaceName: "Personal",
      founderHex: userHex,
      founderDisplayName: normalizeMemberName(initialDisplayName),
    });
    await bridge.invoke<KernelSpaceInfo>("commit_create_space", {
      nodeId,
      stagingId: staged.stagingId,
    });
  } catch (err) {
    await bridge
      .invoke("abort_create_space", { nodeId, stagingId: staged.stagingId })
      .catch(() => {});
    throw err;
  }
}

/**
 * Two-phase collaborative Space creation:
 * 1. `begin_create_space` allocates an uncommitted domain + `ManagersOnly` root.
 * 2. Userland initializes `/data`, `/.meta/space/info.json`, `/.meta/members/*`,
 *    and seeds the founder's Personal Space default profile + avatar.
 * 3. `commit_create_space` publishes `SetDomainRoot` atomically; any failure before
 *    commit aborts and forgets the uncommitted domain cleanly.
 */
export async function createAndInitializeSpace(
  bridge: HostBridge,
  nodeId: number,
  args: {
    spaceName: string;
    userHex: string;
    personalSpaceHex: string | null;
  },
): Promise<SpaceInfo> {
  const founderProfile = args.personalSpaceHex
    ? await readPersonalSelfProfile(bridge, nodeId, args.userHex, args.personalSpaceHex, {
        includeAvatarBytes: true,
      })
    : { displayName: null, avatar: null };

  const staged = (
    await bridge.invoke<StagedSpaceInfo>("begin_create_space", {
      nodeId,
      spaceHex: null,
    })
  ).result;

  try {
    const fs = createHostSpaceFs(bridge, nodeId, {
      kind: "staging",
      stagingId: staged.stagingId,
    });
    const meta = await initializeSpaceVolume(fs, {
      spaceName: args.spaceName,
      founderHex: args.userHex,
      founderDisplayName: founderProfile.displayName,
      founderAvatar: founderProfile.avatar,
    });
    const committed = (
      await bridge.invoke<KernelSpaceInfo>("commit_create_space", {
        nodeId,
        stagingId: staged.stagingId,
      })
    ).result;
    return {
      ...committed,
      name: resolveSpaceDisplayName(committed.spaceHex, committed.isPersonal, meta.name),
    };
  } catch (err) {
    await bridge
      .invoke("abort_create_space", { nodeId, stagingId: staged.stagingId })
      .catch(() => {});
    throw err;
  }
}

// =============================================================================
// Userland Space Metadata Enrichment & O(1) Resource Watcher Cache
// =============================================================================

interface TrackedSpaceMetaObjects {
  rootResourceHex: string;
  trackedResourceHexes: Set<string>;
  hasInfoObject: boolean;
}

const trackedMetaByDomain = new Map<string, TrackedSpaceMetaObjects>();

export function clearTrackedSpaceMetaCache(): void {
  trackedMetaByDomain.clear();
}

/**
 * Returns true if an incoming `ResourceUpdated` event on `domainHex`/`resourceHex`
 * could have modified `/.meta/space/info.json` (or if the domain has not yet synced
 * its metadata object). Steady-state edits under `/data` return `false` in O(1) RAM.
 */
export function isSpaceMetaResourceUpdate(
  domainHex: string | null | undefined,
  resourceHex: string | null | undefined,
): boolean {
  if (!domainHex) return false;
  const key = domainHex.trim().toLowerCase();
  const entry = trackedMetaByDomain.get(key);
  if (!entry) return true;
  if (!entry.hasInfoObject) return true;
  if (!resourceHex) return true;
  return entry.trackedResourceHexes.has(resourceHex.trim().toLowerCase());
}

export async function enrichSpacesWithMeta(
  bridge: HostBridge,
  nodeId: number,
  rawSpaces: KernelSpaceInfo[],
): Promise<SpaceInfo[]> {
  const activeDomains = new Set<string>();
  const enriched = await Promise.all(
    rawSpaces.map(async (raw) => {
      const domainKey = raw.domainHex.toLowerCase();
      activeDomains.add(domainKey);
      const tracked = new Set<string>();
      if (raw.rootResourceHex) {
        tracked.add(raw.rootResourceHex.toLowerCase());
      }
      let metaName: string | null = null;
      let hasInfoObject = false;

      if (raw.cryptoReady && raw.rootResourceHex) {
        const fs = createHostSpaceFs(bridge, nodeId, {
          kind: "space",
          spaceHex: raw.spaceHex,
        });
        try {
          const [meta, infoStat, spaceDirStat] = await Promise.all([
            readSpaceMetaFromFs(fs, null).catch(() => null),
            fs.stat(SPACE_META_INFO_PATH).catch(() => null),
            fs.stat(SPACE_META_INFO_DIR).catch(() => null),
          ]);
          metaName = meta?.name ?? null;
          if (infoStat?.resourceHex) {
            tracked.add(infoStat.resourceHex.toLowerCase());
            hasInfoObject = true;
          }
          if (spaceDirStat?.resourceHex) {
            tracked.add(spaceDirStat.resourceHex.toLowerCase());
          }
        } catch {
          // Fall back cleanly when Space metadata is still syncing.
        }
      }

      trackedMetaByDomain.set(domainKey, {
        rootResourceHex: raw.rootResourceHex.toLowerCase(),
        trackedResourceHexes: tracked,
        hasInfoObject,
      });

      return {
        ...raw,
        name: resolveSpaceDisplayName(raw.spaceHex, raw.isPersonal, metaName),
      };
    }),
  );

  for (const key of trackedMetaByDomain.keys()) {
    if (!activeDomains.has(key)) {
      trackedMetaByDomain.delete(key);
    }
  }
  return enriched;
}

// =============================================================================
// Pending Join Profile Queue (Encrypted Personal-Space Persistent Delivery)
// =============================================================================

export interface PendingJoinProfileEntry {
  displayName: string | null;
  copyDefaultAvatar: boolean;
  updatedAtMs: number;
}

const PENDING_JOIN_HOST_DIR = "/.meta/host";
const PENDING_JOIN_FILE_PATH = "/.meta/host/pending-join-profiles.json";

const pendingJoinCacheByAccount = new Map<string, Record<string, PendingJoinProfileEntry>>();
const loadedPendingJoinAccounts = new Set<string>();

export function clearPendingJoinProfilesCache(accountId?: string): void {
  if (accountId) {
    pendingJoinCacheByAccount.delete(accountId);
    loadedPendingJoinAccounts.delete(accountId);
    return;
  }
  pendingJoinCacheByAccount.clear();
  loadedPendingJoinAccounts.clear();
}

function parsePendingJoinJson(raw: string): Record<string, PendingJoinProfileEntry> {
  if (!raw.trim()) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, PendingJoinProfileEntry> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      const domainHex = k.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(domainHex) || !v || typeof v !== "object") continue;
      const rec = v as Record<string, unknown>;
      let cleanName: string | null = null;
      try {
        cleanName = normalizeMemberName(
          typeof rec.displayName === "string" ? rec.displayName : null,
        );
      } catch {
        cleanName = null;
      }
      out[domainHex] = {
        displayName: cleanName,
        copyDefaultAvatar: rec.copyDefaultAvatar !== false,
        updatedAtMs: typeof rec.updatedAtMs === "number" ? rec.updatedAtMs : Date.now(),
      };
    }
    return out;
  } catch {
    return {};
  }
}

async function loadPendingJoinMap(
  bridge: HostBridge,
  nodeId: number,
  accountId: string,
  personalSpaceHex: string | null | undefined,
): Promise<Record<string, PendingJoinProfileEntry>> {
  if (!accountId) return {};
  if (loadedPendingJoinAccounts.has(accountId)) {
    return { ...pendingJoinCacheByAccount.get(accountId) };
  }
  const normPersonal = (personalSpaceHex ?? "").trim().toLowerCase();
  if (!normPersonal) {
    return { ...pendingJoinCacheByAccount.get(accountId) };
  }
  const fs = createHostSpaceFs(bridge, nodeId, { kind: "space", spaceHex: normPersonal });
  try {
    const raw = await fs.readText(PENDING_JOIN_FILE_PATH);
    const parsed = parsePendingJoinJson(raw);
    const merged = { ...parsed, ...pendingJoinCacheByAccount.get(accountId) };
    pendingJoinCacheByAccount.set(accountId, merged);
    loadedPendingJoinAccounts.add(accountId);
    return { ...merged };
  } catch (err) {
    if (isNotFoundFsError(err)) {
      const existing = pendingJoinCacheByAccount.get(accountId) ?? {};
      pendingJoinCacheByAccount.set(accountId, existing);
      loadedPendingJoinAccounts.add(accountId);
      return { ...existing };
    }
    return { ...pendingJoinCacheByAccount.get(accountId) };
  }
}

async function persistPendingJoinMap(
  bridge: HostBridge,
  nodeId: number,
  accountId: string,
  personalSpaceHex: string | null | undefined,
  map: Record<string, PendingJoinProfileEntry>,
): Promise<void> {
  if (!accountId) return;
  pendingJoinCacheByAccount.set(accountId, { ...map });
  loadedPendingJoinAccounts.add(accountId);
  const normPersonal = (personalSpaceHex ?? "").trim().toLowerCase();
  if (!normPersonal) return;
  const fs = createHostSpaceFs(bridge, nodeId, { kind: "space", spaceHex: normPersonal });
  try {
    if (Object.keys(map).length === 0) {
      try {
        await fs.remove(PENDING_JOIN_FILE_PATH);
      } catch (err) {
        if (!isNotFoundFsError(err)) throw err;
      }
      return;
    }
    try {
      await fs.mkdir(PENDING_JOIN_HOST_DIR, { writePolicy: "managers_only" });
    } catch {
      // Directory may already exist.
    }
    await fs.writeText(PENDING_JOIN_FILE_PATH, JSON.stringify(map), {
      writePolicy: "managers_only",
    });
  } catch {
    // Keep in-memory cache intact if Personal Space is not yet materialized.
  }
}

export async function enqueuePendingJoinProfile(
  bridge: HostBridge,
  nodeId: number,
  accountId: string,
  personalSpaceHex: string | null | undefined,
  domainHex: string,
  displayName: string | null,
  copyDefaultAvatar = true,
): Promise<void> {
  const normDomain = domainHex.trim().toLowerCase();
  if (!accountId || !/^[0-9a-f]{64}$/.test(normDomain)) return;
  const cleanName = normalizeMemberName(displayName);
  const map = await loadPendingJoinMap(bridge, nodeId, accountId, personalSpaceHex);
  map[normDomain] = {
    displayName: cleanName,
    copyDefaultAvatar,
    updatedAtMs: Date.now(),
  };
  await persistPendingJoinMap(bridge, nodeId, accountId, personalSpaceHex, map);
}

export async function removePendingJoinProfile(
  bridge: HostBridge,
  nodeId: number,
  accountId: string,
  personalSpaceHex: string | null | undefined,
  domainHex: string,
): Promise<void> {
  const normDomain = domainHex.trim().toLowerCase();
  if (!accountId || !normDomain) return;
  const map = await loadPendingJoinMap(bridge, nodeId, accountId, personalSpaceHex);
  if (normDomain in map) {
    delete map[normDomain];
    await persistPendingJoinMap(bridge, nodeId, accountId, personalSpaceHex, map);
  }
}

export function hasPendingJoinProfiles(accountId: string | null | undefined): boolean {
  if (!accountId) return false;
  const cached = pendingJoinCacheByAccount.get(accountId);
  return Boolean(cached && Object.keys(cached).length > 0);
}

const inFlightJoinProfileFlushes = new Set<string>();

/**
 * Attempts to write any queued join-time profiles into newly admitted & synced Spaces.
 * Safe to invoke repeatedly on Space/Resource/Invitation watch events.
 */
export async function flushPendingJoinProfiles(
  bridge: HostBridge,
  nodeId: number,
  accountId: string,
  userHex: string,
  spaces: SpaceInfo[],
): Promise<boolean> {
  const personalSpace = spaces.find((s) => s.isPersonal);
  const personalSpaceHex =
    personalSpace && personalSpace.cryptoReady && personalSpace.rootResourceHex
      ? personalSpace.spaceHex
      : null;
  const map = await loadPendingJoinMap(bridge, nodeId, accountId, personalSpaceHex);
  const pendingDomains = Object.keys(map);
  if (pendingDomains.length === 0) return false;

  const normUser = userHex.trim().toLowerCase();
  let cachedDefaultProfile: PersonalDefaultProfile | undefined;
  let flushedAny = false;

  for (const domainHex of pendingDomains) {
    const entry = map[domainHex];
    if (!entry) continue;
    const sp = spaces.find((s) => s.domainHex.toLowerCase() === domainHex);
    if (!sp || !sp.cryptoReady || !sp.rootResourceHex) continue;

    if (sp.role === null || sp.role === "Viewer") {
      await removePendingJoinProfile(bridge, nodeId, accountId, personalSpaceHex, domainHex);
      continue;
    }

    const lockKey = `${nodeId}:${domainHex}`;
    if (inFlightJoinProfileFlushes.has(lockKey)) continue;
    inFlightJoinProfileFlushes.add(lockKey);

    try {
      const fs = createHostSpaceFs(bridge, nodeId, {
        kind: "space",
        spaceHex: sp.spaceHex,
      });

      // Wait until the Space's `/.meta/members/profiles` log has synced before writing.
      try {
        const st = await fs.stat(SPACE_META_PROFILES_PATH);
        if (st.kind !== "AppendLog") continue;
      } catch (err) {
        if (isNotFoundFsError(err)) {
          continue;
        }
        throw err;
      }

      const existingProfiles = await readSpaceProfilesFromFs(fs, SPACE_META_MEMBERS_DIR);
      if (existingProfiles.has(normUser)) {
        await removePendingJoinProfile(bridge, nodeId, accountId, personalSpaceHex, domainHex);
        continue;
      }

      let avatarMeta: MemberAvatarMetaWire | null = null;
      let avatarImage: { digest: string; sizeBytes: number; bytes: Uint8Array } | null = null;
      if (entry.copyDefaultAvatar && personalSpace) {
        if (cachedDefaultProfile === undefined) {
          cachedDefaultProfile = await readPersonalSelfProfile(
            bridge,
            nodeId,
            normUser,
            personalSpace.spaceHex,
            { includeAvatarBytes: true },
          );
        }
        if (cachedDefaultProfile.avatar) {
          avatarMeta = cachedDefaultProfile.avatar.meta;
          avatarImage = {
            digest: cachedDefaultProfile.avatar.meta.digest,
            sizeBytes: cachedDefaultProfile.avatar.meta.size_bytes,
            bytes: cachedDefaultProfile.avatar.bytes,
          };
        }
      }

      if (entry.displayName !== null || avatarMeta !== null) {
        await commitSelfProfileInMount(
          fs,
          SPACE_META_MEMBERS_DIR,
          normUser,
          {
            displayName: entry.displayName,
            avatarMeta,
            updatedAtMs: Date.now(),
          },
          avatarImage,
        );
        flushedAny = true;
      }
      await removePendingJoinProfile(bridge, nodeId, accountId, personalSpaceHex, domainHex);
    } catch {
      // Transient sync/network error — keep entry queued for next retry.
    } finally {
      inFlightJoinProfileFlushes.delete(lockKey);
    }
  }

  return flushedAny;
}
