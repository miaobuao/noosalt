import {
  memberAvatarPath,
  type AvatarLoadRequest,
  type MemberInfo,
} from "@spacekernel/sdk";

export interface AvatarLoaderLike {
  peek(path: string, digest: string): string | null;
  load(req: AvatarLoadRequest): Promise<string | null>;
}

export interface OnDemandAvatarHydratorOptions {
  loader: AvatarLoaderLike;
  signal?: AbortSignal;
  maxCachedEntries?: number;
  onChange: (updates: Record<string, string | null>) => void;
}

export interface OnDemandAvatarHydrator {
  /**
   * Indexes member metadata for a Space without issuing any avatar loads.
   * Only previously hydrated avatar keys for that Space are checked for removal
   * or digest changes, keeping cost O(hydrated) rather than O(members).
   */
  indexMembers(spaceHex: string, members: readonly MemberInfo[]): void;
  /**
   * Resolves a member's avatar URL on demand. Returns a cached URL immediately
   * if available, or schedules a single deduplicated async load for that member.
   */
  request(spaceHex: string, userHex: string): string | null;
  dispose(): void;
}

const DEFAULT_MAX_CACHED_ENTRIES = 256;

function avatarVersionToken(avatar: NonNullable<MemberInfo["avatar"]>): string {
  return `${avatar.fileName}:${avatar.digest}`;
}

export function createOnDemandAvatarHydrator(
  opts: OnDemandAvatarHydratorOptions,
): OnDemandAvatarHydrator {
  const maxCachedEntries = Math.max(
    16,
    Math.floor(opts.maxCachedEntries ?? DEFAULT_MAX_CACHED_ENTRIES),
  );
  const memberByKey = new Map<string, MemberInfo>();
  const spaceKeysBySpace = new Map<string, Set<string>>();
  // Insertion-ordered LRU of currently hydrated `${spaceHex}:${userHex}` keys.
  const hydratedByKey = new Map<string, { url: string; version: string }>();
  const inFlightVersions = new Set<string>();
  let disposed = false;

  function touchHydrated(key: string, url: string, version: string): Record<string, string | null> {
    hydratedByKey.delete(key);
    hydratedByKey.set(key, { url, version });
    const updates: Record<string, string | null> = { [key]: url };
    while (hydratedByKey.size > maxCachedEntries) {
      const oldestKey = hydratedByKey.keys().next().value;
      if (oldestKey === undefined || oldestKey === key) break;
      hydratedByKey.delete(oldestKey);
      updates[oldestKey] = null;
    }
    return updates;
  }

  function startLoad(spHex: string, key: string, member: MemberInfo): void {
    const avatar = member.avatar;
    if (!avatar || disposed) return;
    const version = avatarVersionToken(avatar);
    const flightKey = `${key}:${version}`;
    if (inFlightVersions.has(flightKey)) return;
    const path = memberAvatarPath(spHex, avatar.fileName);
    const cached = opts.loader.peek(path, avatar.digest);
    if (cached) {
      const existing = hydratedByKey.get(key);
      if (!existing || existing.url !== cached || existing.version !== version) {
        const updates = touchHydrated(key, cached, version);
        queueMicrotask(() => {
          if (!disposed) opts.onChange(updates);
        });
      }
      return;
    }

    inFlightVersions.add(flightKey);
    void opts.loader
      .load({
        path,
        avatar,
        expectedUserHex: member.userHex,
        signal: opts.signal,
      })
      .then((url) => {
        if (disposed || !url) return;
        const latest = memberByKey.get(key)?.avatar;
        if (!latest || avatarVersionToken(latest) !== version) {
          return;
        }
        const updates = touchHydrated(key, url, version);
        opts.onChange(updates);
      })
      .catch(() => {
        // Avatar may still be syncing or invalid; caller can retry on next render/refresh.
      })
      .finally(() => {
        inFlightVersions.delete(flightKey);
      });
  }

  function indexMembers(spaceHex: string, members: readonly MemberInfo[]): void {
    if (disposed) return;
    const spHex = spaceHex.trim().toLowerCase();
    if (!spHex) return;

    const prevKeys = spaceKeysBySpace.get(spHex);
    const nextKeys = new Set<string>();
    for (const member of members) {
      const uid = String(member.userHex || "").trim().toLowerCase();
      if (!uid) continue;
      const key = `${spHex}:${uid}`;
      nextKeys.add(key);
      memberByKey.set(key, member);
    }
    if (prevKeys) {
      for (const oldKey of prevKeys) {
        if (!nextKeys.has(oldKey)) {
          memberByKey.delete(oldKey);
        }
      }
    }
    spaceKeysBySpace.set(spHex, nextKeys);

    // Revalidate ONLY already-hydrated avatar entries for this Space (O(hydrated), never O(members)).
    const prefix = `${spHex}:`;
    const updates: Record<string, string | null> = {};
    let hasUpdates = false;
    for (const [key, entry] of Array.from(hydratedByKey.entries())) {
      if (!key.startsWith(prefix)) continue;
      const latest = memberByKey.get(key);
      if (!latest?.avatar) {
        hydratedByKey.delete(key);
        updates[key] = null;
        hasUpdates = true;
        continue;
      }
      const nextVersion = avatarVersionToken(latest.avatar);
      if (nextVersion !== entry.version) {
        const path = memberAvatarPath(spHex, latest.avatar.fileName);
        const peeked = opts.loader.peek(path, latest.avatar.digest);
        if (peeked) {
          hydratedByKey.delete(key);
          hydratedByKey.set(key, { url: peeked, version: nextVersion });
          updates[key] = peeked;
          hasUpdates = true;
        } else {
          startLoad(spHex, key, latest);
        }
      }
    }
    if (hasUpdates) {
      opts.onChange(updates);
    }
  }

  function request(spaceHex: string, userHex: string): string | null {
    if (disposed) return null;
    const spHex = spaceHex.trim().toLowerCase();
    const uid = String(userHex || "").trim().toLowerCase();
    if (!spHex || !uid) return null;
    const key = `${spHex}:${uid}`;
    const member = memberByKey.get(key);
    if (!member?.avatar) {
      return hydratedByKey.get(key)?.url ?? null;
    }
    const version = avatarVersionToken(member.avatar);
    const existing = hydratedByKey.get(key);
    if (existing && existing.version === version) {
      // Refresh LRU recency without triggering reactive writes.
      hydratedByKey.delete(key);
      hydratedByKey.set(key, existing);
      return existing.url;
    }
    const path = memberAvatarPath(spHex, member.avatar.fileName);
    const peeked = opts.loader.peek(path, member.avatar.digest);
    if (peeked) {
      const updates = touchHydrated(key, peeked, version);
      queueMicrotask(() => {
        if (!disposed) opts.onChange(updates);
      });
      return peeked;
    }
    startLoad(spHex, key, member);
    return existing?.url ?? null;
  }

  return {
    indexMembers,
    request,
    dispose() {
      disposed = true;
      memberByKey.clear();
      spaceKeysBySpace.clear();
      hydratedByKey.clear();
      inFlightVersions.clear();
    },
  };
}
