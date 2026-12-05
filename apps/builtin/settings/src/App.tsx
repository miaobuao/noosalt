import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
} from "solid-js";
import {
  SLOT_WORKBENCH_BACKDROP,
  createAvatarLoader,
  getSpaceKernel,
  localizeError,
  memberAvatarPath,
  resolveHostAssetMedia,
  type HostAssetInfo,
  type HostNetworkPreferences,
  type HostNetworkPreferencesPatch,
  type HostNodeStatus,
  type HostPermissionDecision,
  type HostPreferencesPatch,
  type HostPreferencesState,
  type HostPushAgentPublicStatus,
  type HostPushPreferencesPatch,
  type HostPushStatusSnapshot,
  type HostSecurityAction,
  type HostStorageOverview,
  type HostStorageReclaimResult,
  type HostThemeMode,
  type HostUiScaleMode,
  type HostWallpaperFit,
  type PermissionTarget,
  type ResolvedHostAssetMedia,
  type SelfProfileInfo,
  type SpaceBinding,
  type SpaceStatusSummary,
  type SubjectPermissions,
  type SysDevicesDoc,
  type SysNodeDoc,
  type SysStorageDoc,
  isSpaceKernelError,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AvatarEditor,
  CheckIcon,
  CopyIcon,
  EjectIcon,
  ImageIcon,
  LockIcon,
  NsButton,
  NsSlider,
  NsSwitch,
  PlusIcon,
  ShieldPlusIcon,
  TrashIcon,
  UploadIcon,
  UserIcon,
  UsersIcon,
  cn,
  type AvatarEditorLabels,
} from "@spacekernel/ui";
import { getSettingsDict } from "./locales";
import { NetworkSection } from "./components/NetworkSection";
import { NotificationsSection } from "./components/NotificationsSection";
import { PermissionsSection } from "./components/PermissionsSection";
import { StorageSection, type StorageSubView } from "./components/StorageSection";

type SectionId =
  | "appearance"
  | "account"
  | "devices"
  | "spaces"
  | "notifications"
  | "network"
  | "permissions"
  | "storage";

function groupHex(hex: string): string {
  return hex.replace(/(.{8})(?=.)/g, "$1 ");
}

type GlassNumericKey =
  | "dockOpacityPct"
  | "dockBlurPx"
  | "windowOpacityPct"
  | "windowBlurPx"
  | "wallpaperDimPct";

const GLASS_BOUNDS: Record<GlassNumericKey, { min: number; max: number }> = {
  dockOpacityPct: { min: 0, max: 100 },
  dockBlurPx: { min: 0, max: 40 },
  windowOpacityPct: { min: 20, max: 100 },
  windowBlurPx: { min: 0, max: 40 },
  wallpaperDimPct: { min: 0, max: 60 },
};

const GLASS_DEFAULTS = {
  dockOpacityPct: 84,
  dockBlurPx: 20,
  windowOpacityPct: 100,
  windowBlurPx: 20,
} as const;

function hardenPreviewVideo(el: HTMLVideoElement): void {
  el.muted = true;
  el.defaultMuted = true;
  el.loop = true;
  el.controls = false;
  el.playsInline = true;
  el.setAttribute("playsinline", "");
  el.setAttribute("webkit-playsinline", "");
  el.setAttribute("controlslist", "nodownload noplaybackrate noremoteplayback");
  if ("disablePictureInPicture" in el) {
    (el as HTMLVideoElement & { disablePictureInPicture: boolean }).disablePictureInPicture =
      true;
  }
  if ("disableRemotePlayback" in el) {
    (el as HTMLVideoElement & { disableRemotePlayback: boolean }).disableRemotePlayback = true;
  }
  void el.play().catch(() => {});
}

export function App() {
  const api = getSpaceKernel();
  const locale = useLocale();
  const dict = createMemo(() => getSettingsDict(locale()));

  const [section, setSection] = createSignal<SectionId>("appearance");
  const [prefs, setPrefs] = createSignal<HostPreferencesState | null>(null);
  const [nodeStatus, setNodeStatus] = createSignal<HostNodeStatus | null>(null);
  const [storageOverview, setStorageOverview] = createSignal<HostStorageOverview | null>(null);
  const [storageLoading, setStorageLoading] = createSignal(false);
  const [storageSubView, setStorageSubView] = createSignal<StorageSubView>({ kind: "main" });
  const [pushStatus, setPushStatus] = createSignal<HostPushStatusSnapshot | null>(null);
  const [pushAgentStatus, setPushAgentStatus] = createSignal<HostPushAgentPublicStatus | null>(
    null,
  );
  const [pushLoading, setPushLoading] = createSignal(false);
  const [permissionsList, setPermissionsList] = createSignal<SubjectPermissions[]>([]);
  const [permissionsLoading, setPermissionsLoading] = createSignal(false);
  const [permissionsBusyKey, setPermissionsBusyKey] = createSignal<string | null>(null);
  const [permissionsError, setPermissionsError] = createSignal<string | null>(null);
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [copiedKey, setCopiedKey] = createSignal<string | null>(null);
  const [scaleDraftPct, setScaleDraftPct] = createSignal<number | null>(null);
  const [glassDraft, setGlassDraft] = createSignal<Partial<Record<GlassNumericKey, number>>>(
    {},
  );
  const [backdropAsset, setBackdropAsset] = createSignal<HostAssetInfo | null>(null);
  const [wallpaperMedia, setWallpaperMedia] = createSignal<ResolvedHostAssetMedia | null>(
    null,
  );
  const [wallpaperBusy, setWallpaperBusy] = createSignal(false);
  const [wallpaperError, setWallpaperError] = createSignal<string | null>(null);
  const [selfProfile, setSelfProfile] = createSignal<SelfProfileInfo | null>(null);
  const [selfAvatarUrl, setSelfAvatarUrl] = createSignal<string | null>(null);
  const [profileNameDraft, setProfileNameDraft] = createSignal("");
  const [profileSaving, setProfileSaving] = createSignal(false);
  const [profileSaved, setProfileSaved] = createSignal(false);
  const [profileError, setProfileError] = createSignal<string | null>(null);
  const avatarLoader = createAvatarLoader(api);
  let copyResetTimer: number | null = null;
  let profileSavedTimer: number | null = null;
  let scaleCommitTimer: number | null = null;
  const glassCommitTimers: Partial<Record<GlassNumericKey, number>> = {};
  let prefsRefreshSeq = 0;
  let nodeRefreshSeq = 0;
  let storageRefreshSeq = 0;
  let pushRefreshSeq = 0;
  let profileRefreshSeq = 0;
  let wallpaperLoadSeq = 0;
  let wallpaperLoadAbort: AbortController | null = null;

  const avatarEditorLabels = createMemo<AvatarEditorLabels>(() => {
    const d = dict();
    return {
      change: d.avatarChangeAction,
      remove: d.avatarRemoveAction,
      cropTitle: d.avatarCropTitle,
      cropHint: d.avatarCropHint,
      zoom: d.avatarCropZoom,
      apply: d.avatarCropApply,
      cancel: d.avatarCropCancel,
      saving: d.avatarSaving,
      errorUnsupported: d.avatarErrorUnsupported,
      errorTooLarge: d.avatarErrorTooLarge,
      errorGeneric: d.avatarErrorGeneric,
    };
  });

  async function syncSelfAvatar(profile: SelfProfileInfo | null): Promise<void> {
    const avatar = profile?.defaultAvatar;
    const pHex =
      String(api.env().personalSpaceHex || "").trim().toLowerCase() ||
      spaces().find((s) => s.isPersonal)?.spaceHex.trim().toLowerCase() ||
      "";
    if (!avatar || !pHex) {
      setSelfAvatarUrl(null);
      return;
    }
    const url = await avatarLoader.load({
      path: memberAvatarPath(pHex, avatar.fileName),
      avatar,
      expectedUserHex: nodeStatus()?.userHex ?? api.env().userHex ?? null,
    });
    setSelfAvatarUrl(url);
  }

  async function refreshSelfProfile(): Promise<void> {
    const seq = ++profileRefreshSeq;
    try {
      const profile = await api.members.getSelfProfile();
      if (seq !== profileRefreshSeq) return;
      const prevSynced = selfProfile()?.defaultDisplayName ?? "";
      const isDraftClean = profileNameDraft() === prevSynced;
      setSelfProfile(profile);
      if (!profileSaving() && isDraftClean) {
        setProfileNameDraft(profile.defaultDisplayName ?? "");
      }
      await syncSelfAvatar(profile);
    } catch {
      // Keep cached profile snapshot on transient failure.
    }
  }

  async function saveProfileDisplayName(value: string | null): Promise<void> {
    if (profileSaving()) return;
    setProfileSaving(true);
    setProfileError(null);
    setProfileSaved(false);
    try {
      const nextName = value === null ? null : value.trim() || null;
      const updated = await api.members.setSelfProfile({ displayName: nextName });
      setSelfProfile(updated);
      setProfileNameDraft(updated.defaultDisplayName ?? "");
      setProfileSaved(true);
      if (profileSavedTimer !== null) window.clearTimeout(profileSavedTimer);
      profileSavedTimer = window.setTimeout(() => {
        setProfileSaved(false);
        profileSavedTimer = null;
      }, 1800);
    } catch (err) {
      setProfileError(localizeError(err, locale(), dict().profileSaveError));
    } finally {
      setProfileSaving(false);
    }
  }

  async function commitSelfAvatar(bytes: Uint8Array | null): Promise<void> {
    setProfileError(null);
    const updated = await api.members.setSelfProfile({ avatarBytes: bytes });
    setSelfProfile(updated);
    await syncSelfAvatar(updated);
  }

  async function refreshBackdropMeta(): Promise<void> {
    try {
      const snap = await api.host.getAssetMeta(SLOT_WORKBENCH_BACKDROP);
      setBackdropAsset(snap.asset);
    } catch {
      // Keep cached backdrop metadata on transient failure.
    }
  }

  async function refreshPreferences(): Promise<void> {
    const seq = ++prefsRefreshSeq;
    try {
      const nextPrefs = await api.host.getPreferences();
      if (seq !== prefsRefreshSeq) return;
      setPrefs(nextPrefs);
    } catch {
      // Keep cached preferences snapshot on transient failure.
    }
  }

  async function refreshNodeStatus(): Promise<void> {
    const seq = ++nodeRefreshSeq;
    try {
      const [nodeText, devicesText] = await Promise.all([
        api.fs.readText("/sys/node"),
        api.fs.readText("/sys/devices"),
      ]);
      if (seq !== nodeRefreshSeq) return;
      const nodeDoc = JSON.parse(nodeText) as Partial<SysNodeDoc>;
      const devicesDoc = JSON.parse(devicesText) as Partial<SysDevicesDoc>;
      const nextNode: HostNodeStatus = {
        accountLabel: nodeDoc.accountLabel ?? null,
        userHex: nodeDoc.userHex ?? null,
        localAccountCount: typeof nodeDoc.localAccountCount === "number" ? nodeDoc.localAccountCount : 1,
        online: Boolean(nodeDoc.online),
        syncing: Boolean(nodeDoc.syncing),
        connectivityState: nodeDoc.connectivityState ?? "offline",
        relayConnected: Boolean(nodeDoc.relayConnected),
        relayUrls: Array.isArray(nodeDoc.relayUrls) ? nodeDoc.relayUrls : [],
        connectedPeers: typeof nodeDoc.connectedPeers === "number" ? nodeDoc.connectedPeers : 0,
        knownPeers: typeof nodeDoc.knownPeers === "number" ? nodeDoc.knownPeers : 0,
        syncProgress: Array.isArray(nodeDoc.syncProgress) ? nodeDoc.syncProgress : [],
        dataDir: typeof nodeDoc.dataDir === "string" ? nodeDoc.dataDir : "",
        deviceHex: nodeDoc.deviceHex ?? null,
        endpointHex: nodeDoc.endpointHex ?? null,
        addrs: Array.isArray(nodeDoc.addrs) ? nodeDoc.addrs : [],
        devices: Array.isArray(devicesDoc.devices) ? devicesDoc.devices : [],
        pendingPairingsCount:
          typeof devicesDoc.pendingPairingsCount === "number" ? devicesDoc.pendingPairingsCount : 0,
        keySecurityTier: nodeDoc.keySecurityTier,
        hasSealedRoot: Boolean(nodeDoc.hasSealedRoot),
        recoveryBackupExportedAtMs: nodeDoc.recoveryBackupExportedAtMs ?? null,
        canAssistOfflineSync: Boolean(nodeDoc.canAssistOfflineSync),
        storagePersistence: api.env().storagePersistence,
        blindCustodian: nodeDoc.blindCustodian ?? null,
        dedicatedBlindNodes: Array.isArray(nodeDoc.dedicatedBlindNodes)
          ? nodeDoc.dedicatedBlindNodes
          : [],
        blindAccessTokens: Array.isArray(nodeDoc.blindAccessTokens)
          ? nodeDoc.blindAccessTokens
          : [],
      };
      setNodeStatus(nextNode);
    } catch {
      // Keep cached node status snapshot on transient failure.
    }
  }

  async function refreshStorageOverview(): Promise<void> {
    const seq = ++storageRefreshSeq;
    setStorageLoading(true);
    try {
      const text = await api.fs.readText("/sys/storage");
      if (seq !== storageRefreshSeq) return;
      const doc = JSON.parse(text) as SysStorageDoc;
      setStorageOverview(doc);
    } catch {
      // Keep cached storage overview snapshot on transient failure.
    } finally {
      if (seq === storageRefreshSeq) {
        setStorageLoading(false);
      }
    }
  }

  async function updateStorageQuota(quotaBytes: number | null): Promise<void> {
    const updated = await api.host.setStorageQuota(quotaBytes);
    setStorageOverview(updated);
  }

  async function reclaimStorageCache(): Promise<HostStorageReclaimResult | null> {
    const result = await api.host.reclaimStorage();
    await refreshStorageOverview();
    return result;
  }

  async function refreshPushState(triggerSync = false): Promise<void> {
    const seq = ++pushRefreshSeq;
    setPushLoading(true);
    try {
      const [statusSnap, agentSnap] = await Promise.all([
        triggerSync ? api.host.triggerPushSync() : api.host.getPushStatus(),
        api.host.getPushAgentStatus().catch(() => null),
      ]);
      if (seq !== pushRefreshSeq) return;
      setPushStatus(statusSnap);
      setPushAgentStatus(agentSnap);
    } catch {
      // Keep cached push status snapshot on transient failure.
    } finally {
      if (seq === pushRefreshSeq) {
        setPushLoading(false);
      }
    }
  }

  async function updatePushPrefs(patch: HostPushPreferencesPatch): Promise<void> {
    const next = await api.host.setPushPreferences(patch);
    setPushStatus(next);
  }

  async function setPushDomainMuted(domainId: string, muted: boolean): Promise<void> {
    const next = await api.host.setPushMutedDomain(domainId, muted);
    setPushStatus(next);
  }

  async function savePushRelayService(patch: HostNetworkPreferencesPatch): Promise<void> {
    const res = await api.host.updatePreferences({ network: patch });
    setPrefs((prev) =>
      prev
        ? {
            ...prev,
            network: res.network,
          }
        : prev,
    );
    await refreshPushState(false);
  }

  async function refreshAll(): Promise<void> {
    await Promise.all([
      refreshPreferences(),
      refreshBackdropMeta(),
      refreshNodeStatus(),
      refreshSelfProfile(),
      ...(section() === "notifications" ? [refreshPushState(false)] : []),
      ...(section() === "storage" ? [refreshStorageOverview()] : []),
      api.spaces
        .list()
        .then((nextSpaces) => setSpaces(nextSpaces))
        .catch(() => {}),
    ]);
  }

  async function updatePrefs(patch: HostPreferencesPatch): Promise<void> {
    try {
      const res = await api.host.updatePreferences(patch);
      setPrefs((prev) =>
        prev
          ? {
              ...prev,
              themeMode: res.themeMode,
              locale: res.locale,
              uiScaleMode: res.uiScaleMode,
              uiScalePct: res.uiScalePct,
              effectiveUiScale:
                res.uiScaleMode === "manual"
                  ? res.uiScalePct / 100
                  : prev.effectiveUiScale,
              surfacePrefs: res.surfacePrefs,
              network: res.network,
            }
          : prev,
      );
    } catch {
      // Ignore transient write failures.
    }
  }

  async function saveNetworkPrefs(
    nextNetwork: HostNetworkPreferences,
  ): Promise<HostNetworkPreferences> {
    const res = await api.host.updatePreferences({ network: nextNetwork });
    setPrefs((prev) =>
      prev
        ? {
            ...prev,
            network: res.network,
          }
        : prev,
    );
    void refreshNodeStatus();
    return res.network;
  }

  function scheduleGlassCommit(
    key: GlassNumericKey,
    value: number,
    immediate = false,
  ): void {
    const { min, max } = GLASS_BOUNDS[key];
    const clamped = Math.max(min, Math.min(max, Math.round(value)));
    setGlassDraft((prev) => ({ ...prev, [key]: clamped }));
    const existing = glassCommitTimers[key];
    if (existing !== undefined) {
      window.clearTimeout(existing);
      delete glassCommitTimers[key];
    }
    const commit = () => {
      delete glassCommitTimers[key];
      void updatePrefs({ surfacePrefs: { [key]: String(clamped) } }).finally(() => {
        setGlassDraft((prev) => {
          if (prev[key] !== clamped) return prev;
          const next = { ...prev };
          delete next[key];
          return next;
        });
      });
    };
    if (immediate) {
      commit();
    } else {
      glassCommitTimers[key] = window.setTimeout(commit, 70);
    }
  }

  function resetGlassDefaults(): void {
    for (const key of Object.keys(glassCommitTimers) as GlassNumericKey[]) {
      const t = glassCommitTimers[key];
      if (t !== undefined) window.clearTimeout(t);
      delete glassCommitTimers[key];
    }
    setGlassDraft({});
    void updatePrefs({
      surfacePrefs: {
        dockOpacityPct: String(GLASS_DEFAULTS.dockOpacityPct),
        dockBlurPx: String(GLASS_DEFAULTS.dockBlurPx),
        windowOpacityPct: String(GLASS_DEFAULTS.windowOpacityPct),
        windowBlurPx: String(GLASS_DEFAULTS.windowBlurPx),
      },
    });
  }

  async function pickWallpaperFile(): Promise<void> {
    if (wallpaperBusy()) return;
    setWallpaperError(null);
    setWallpaperBusy(true);
    try {
      const picked = await api.portal.pick({
        kind: "file",
        source: "device",
        multiple: false,
      });
      if (!Array.isArray(picked) || picked.length === 0) return;
      const first = picked[0];
      if (!first || !first.path) return;
      const updated = await api.host.commitAssetFromFs(
        SLOT_WORKBENCH_BACKDROP,
        first.path,
      );
      setBackdropAsset(updated.asset);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (
        msg.toLowerCase().includes("unsupported") ||
        msg.toLowerCase().includes("media") ||
        msg.toLowerCase().includes("invalid")
      ) {
        setWallpaperError(dict().wallpaperErrorUnsupported);
      } else {
        setWallpaperError(dict().wallpaperErrorGeneric);
      }
    } finally {
      setWallpaperBusy(false);
    }
  }

  async function removeWallpaper(): Promise<void> {
    if (wallpaperBusy()) return;
    setWallpaperError(null);
    setWallpaperBusy(true);
    try {
      await api.host.clearAsset(SLOT_WORKBENCH_BACKDROP);
      setBackdropAsset(null);
    } catch {
      setWallpaperError(dict().wallpaperErrorGeneric);
    } finally {
      setWallpaperBusy(false);
    }
  }

  function scheduleManualScaleCommit(pct: number, immediate = false): void {
    const clamped = Math.max(75, Math.min(160, Math.round(pct)));
    setScaleDraftPct(clamped);
    if (scaleCommitTimer !== null) {
      window.clearTimeout(scaleCommitTimer);
      scaleCommitTimer = null;
    }
    const commit = () => {
      scaleCommitTimer = null;
      void updatePrefs({ uiScaleMode: "manual", uiScalePct: clamped }).finally(() => {
        if (scaleDraftPct() === clamped) {
          setScaleDraftPct(null);
        }
      });
    };
    if (immediate) {
      commit();
    } else {
      scaleCommitTimer = window.setTimeout(commit, 75);
    }
  }

  async function invokeSecurityAction(
    action: HostSecurityAction,
    opts?: { spaceHex?: string },
  ): Promise<void> {
    try {
      await api.host.openSecurityAction(action, opts);
      await refreshAll();
    } catch {
      // Host modal handles its own errors.
    }
  }

  async function copyValue(key: string, value: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      if (copyResetTimer !== null) window.clearTimeout(copyResetTimer);
      copyResetTimer = window.setTimeout(() => {
        setCopiedKey(null);
        copyResetTimer = null;
      }, 1500);
    } catch {
      // Clipboard may be restricted in headless contexts.
    }
  }

  createEffect(() => {
    const rev = backdropAsset()?.revision ?? null;
    wallpaperLoadAbort?.abort();
    if (!rev) {
      setWallpaperMedia((prev) => {
        prev?.revoke();
        return null;
      });
      return;
    }
    const seq = ++wallpaperLoadSeq;
    const ac = new AbortController();
    wallpaperLoadAbort = ac;
    void resolveHostAssetMedia(api, SLOT_WORKBENCH_BACKDROP, { signal: ac.signal })
      .then((resolved) => {
        if (seq !== wallpaperLoadSeq || ac.signal.aborted) {
          resolved?.revoke();
          return;
        }
        setWallpaperMedia((prev) => {
          if (prev && prev.url !== resolved?.url) prev.revoke();
          return resolved;
        });
      })
      .catch(() => {});
  });

  onMount(() => {
    const offHost = api.onHostUpdate((meta) => {
      const env = meta.env;
      if (env.hostAssets && SLOT_WORKBENCH_BACKDROP in env.hostAssets) {
        setBackdropAsset(env.hostAssets[SLOT_WORKBENCH_BACKDROP] ?? null);
      }
      setPrefs((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          uiScaleMode: (env.uiScaleMode as HostUiScaleMode | undefined) ?? prev.uiScaleMode,
          uiScalePct: typeof env.uiScalePct === "number" ? env.uiScalePct : prev.uiScalePct,
          effectiveUiScale:
            typeof env.uiScale === "number" ? env.uiScale : prev.effectiveUiScale,
          viewportWidth:
            typeof env.viewportWidth === "number" ? env.viewportWidth : prev.viewportWidth,
          viewportHeight:
            typeof env.viewportHeight === "number" ? env.viewportHeight : prev.viewportHeight,
          surfacePrefs: env.surfacePrefs ?? prev.surfacePrefs,
        };
      });
      if (env.storagePersistence !== undefined) {
        setNodeStatus((prev) =>
          prev && prev.storagePersistence !== env.storagePersistence
            ? { ...prev, storagePersistence: env.storagePersistence }
            : prev,
        );
      }
      void refreshPreferences();
    });
    const watchAbort = new AbortController();
    const offSpaces = api.spaces.subscribe((next) => {
      setSpaces(next);
    });
    const onFocus = () => {
      void refreshAll();
    };
    window.addEventListener("focus", onFocus);

    onCleanup(() => {
      watchAbort.abort();
      offHost();
      offSpaces();
      window.removeEventListener("focus", onFocus);
      if (copyResetTimer !== null) window.clearTimeout(copyResetTimer);
      if (profileSavedTimer !== null) window.clearTimeout(profileSavedTimer);
      if (scaleCommitTimer !== null) window.clearTimeout(scaleCommitTimer);
      for (const key of Object.keys(glassCommitTimers) as GlassNumericKey[]) {
        const t = glassCommitTimers[key];
        if (t !== undefined) window.clearTimeout(t);
      }
      wallpaperLoadAbort?.abort();
      wallpaperMedia()?.revoke();
      avatarLoader.dispose();
    });

    void api.ready().then((readyMeta) => {
      void refreshAll();
      void api.fs
        .watch(
          "/sys/node",
          () => {
            void refreshNodeStatus();
            if (section() === "notifications") {
              void refreshPushState(false);
            }
          },
          { signal: watchAbort.signal },
        )
        .catch(() => {});
      void api.fs
        .watch(
          "/sys/devices",
          () => {
            void refreshNodeStatus();
          },
          { signal: watchAbort.signal },
        )
        .catch(() => {});
      void api.fs
        .watch(
          "/sys/storage",
          () => {
            if (section() === "storage") {
              void refreshStorageOverview();
            }
          },
          { signal: watchAbort.signal },
        )
        .catch(() => {});
      const personalHex = (readyMeta?.personalSpaceHex ?? api.info().personalSpaceHex ?? "").trim();
      if (personalHex) {
        void api.fs
          .watch(
            `/spaces/${personalHex}/.meta`,
            () => {
              void refreshSelfProfile();
            },
            { recursive: true, signal: watchAbort.signal },
          )
          .catch(() => {});
      }
    });
  });

  async function refreshPermissions(): Promise<void> {
    setPermissionsLoading(true);
    setPermissionsError(null);
    try {
      const list = await api.permissions.listForActor();
      setPermissionsList(Array.isArray(list) ? list : []);
    } catch (err) {
      setPermissionsError(localizeError(err, locale(), dict().permUpdateError));
    } finally {
      setPermissionsLoading(false);
    }
  }

  async function updateSubjectPermission(
    subject: SubjectPermissions,
    target: PermissionTarget,
    decision: HostPermissionDecision,
    spaceBinding?: SpaceBinding,
  ): Promise<void> {
    const targetKey =
      target.kind === "capability"
        ? `cap:${target.key}`
        : target.kind === "httpEndpoint"
          ? `http:${target.scheme ?? "https"}://${target.host}:${target.port}`
          : `handle:${target.handleId}`;
    const busyId = `${subject.packageRefKey}|${subject.unitId}|${targetKey}`;
    setPermissionsBusyKey(busyId);
    setPermissionsError(null);
    try {
      await api.permissions.setByHost({
        packageRefKey: subject.packageRefKey,
        unitId: subject.unitId,
        target,
        decision,
        ...(spaceBinding ? { spaceBinding } : {}),
      });
      await refreshPermissions();
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        setPermissionsError(localizeError(err, locale(), dict().permUpdateError));
      }
    } finally {
      setPermissionsBusyKey(null);
    }
  }

  const spaceNamesByHex = createMemo(() => {
    const map = new Map<string, string>();
    for (const sp of spaces()) {
      map.set(sp.spaceHex.toLowerCase(), sp.name);
    }
    return map;
  });

  const navItems = createMemo<Array<{ id: SectionId; label: string; badge?: number }>>(() => [
    { id: "appearance", label: dict().navAppearance },
    { id: "account", label: dict().navAccount },
    {
      id: "devices",
      label: dict().navDevices,
      badge: nodeStatus()?.pendingPairingsCount ?? 0,
    },
    { id: "spaces", label: dict().navSpaces },
    { id: "notifications", label: dict().navNotifications },
    { id: "network", label: dict().navNetwork },
    { id: "permissions", label: dict().navPermissions },
    { id: "storage", label: dict().navStorage },
  ]);

  const connectionLabel = createMemo(() => {
    const n = nodeStatus();
    if (!n) return dict().offlineStatus;
    if (n.syncing) return dict().syncingStatus;
    return n.online ? dict().onlineStatus : dict().offlineStatus;
  });

  function renderThemePreview(mode: HostThemeMode) {
    const lightThumb = (
      <div class="flex h-14 w-full gap-1 bg-[#eeeff7] p-1.5">
        <div class="w-4 rounded bg-[#e2e5f1] p-1">
          <div class="mb-1 h-1.5 w-1.5 rounded-full bg-[#2563eb]/55" />
          <div class="h-1 w-full rounded bg-[#c5cae0]" />
        </div>
        <div class="flex flex-1 flex-col rounded bg-white p-1.5">
          <div class="mb-1 h-1 w-6 rounded bg-[#d5d9e8]" />
          <div class="h-3.5 w-full rounded bg-[#f1f3fa]" />
          <div class="mt-auto ml-auto h-1.5 w-4 rounded-full bg-[#2563eb]" />
        </div>
      </div>
    );
    const darkThumb = (
      <div class="flex h-14 w-full gap-1 bg-[#14161d] p-1.5">
        <div class="w-4 rounded bg-[#181b24] p-1">
          <div class="mb-1 h-1.5 w-1.5 rounded-full bg-[#6c8cff]/65" />
          <div class="h-1 w-full rounded bg-[#34384c]" />
        </div>
        <div class="flex flex-1 flex-col rounded bg-[#1d212d] p-1.5">
          <div class="mb-1 h-1 w-6 rounded bg-[#3b3f56]" />
          <div class="h-3.5 w-full rounded bg-[#14161d]" />
          <div class="mt-auto ml-auto h-1.5 w-4 rounded-full bg-[#6c8cff]" />
        </div>
      </div>
    );
    if (mode === "light") return lightThumb;
    if (mode === "dark") return darkThumb;
    return (
      <div class="grid h-14 w-full grid-cols-2 overflow-hidden">
        <div class="overflow-hidden">{lightThumb}</div>
        <div class="overflow-hidden">{darkThumb}</div>
      </div>
    );
  }

  return (
    <div
      data-testid="settings-app-root"
      class="flex h-full w-full flex-row overflow-hidden bg-ui-surface text-ui-ink max-[640px]:flex-col"
    >
      {/* Navigation Rail (left sidebar on desktop, scrollable pill strip on narrow/mobile) */}
      <aside class="flex w-[clamp(12rem,20vw,15rem)] shrink-0 flex-col border-r border-ui-border bg-ui-surface-low/65 p-3 max-[640px]:w-full max-[640px]:flex-row max-[640px]:items-center max-[640px]:gap-2 max-[640px]:border-r-0 max-[640px]:border-b max-[640px]:px-3 max-[640px]:py-2">
        <nav
          aria-label={dict().title}
          class="flex flex-col gap-1 max-[640px]:min-w-0 max-[640px]:flex-1 max-[640px]:flex-row max-[640px]:overflow-x-auto max-[640px]:pb-0.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
        >
          <For each={navItems()}>
            {(item) => {
              const active = () => section() === item.id;
              return (
                <button
                  type="button"
                  data-testid={`settings-nav-${item.id}`}
                  aria-current={active() ? "page" : undefined}
                  class={cn(
                    "flex shrink-0 cursor-pointer items-center justify-between gap-2 rounded-ui-control px-3 py-2 text-left text-[0.8125rem] font-medium transition-colors max-[640px]:rounded-full max-[640px]:px-3 max-[640px]:py-1.5 max-[640px]:text-[0.75rem]",
                    active()
                      ? "bg-ui-primary-container/80 font-semibold text-ui-on-primary-container ring-1 ring-inset ring-ui-primary/20"
                      : "text-ui-muted hover:bg-ui-surface-high/70 hover:text-ui-ink",
                  )}
                  onClick={() => {
                    setSection(item.id);
                    if (item.id === "devices") {
                      void refreshNodeStatus();
                    } else if (item.id === "notifications") {
                      void refreshPreferences();
                      void refreshNodeStatus();
                      void refreshPushState(false);
                    } else if (item.id === "network") {
                      void refreshPreferences();
                      void refreshNodeStatus();
                    } else if (item.id === "permissions") {
                      void refreshPermissions();
                    } else if (item.id === "storage") {
                      setStorageSubView({ kind: "main" });
                      void refreshStorageOverview();
                    }
                  }}
                >
                  <span class="truncate">{item.label}</span>
                  <Show when={(item.badge ?? 0) > 0}>
                    <span class="flex h-4 min-w-4 items-center justify-center rounded-full bg-ui-primary px-1 text-[0.625rem] font-bold text-ui-on-primary">
                      {item.badge}
                    </span>
                  </Show>
                </button>
              );
            }}
          </For>
        </nav>

        <Show when={nodeStatus()}>
          {(n) => (
            <div
              class="mt-auto flex items-center gap-2 border-t border-ui-border/60 px-2 pt-3 max-[640px]:mt-0 max-[640px]:shrink-0 max-[640px]:gap-1.5 max-[640px]:border-t-0 max-[640px]:border-l max-[640px]:px-0 max-[640px]:pt-0 max-[640px]:pl-2.5"
              title={connectionLabel()}
            >
              <span
                aria-hidden="true"
                class={cn(
                  "h-2 w-2 shrink-0 rounded-full",
                  n().syncing
                    ? "bg-ui-primary"
                    : n().online
                      ? "bg-ui-success"
                      : "bg-ui-muted/50",
                )}
              />
              <span class="truncate text-[0.75rem] font-medium text-ui-muted max-[640px]:text-[0.6875rem]">
                {connectionLabel()}
              </span>
            </div>
          )}
        </Show>
      </aside>

      {/* Main Content */}
      <main class="min-h-0 min-w-0 flex-1 overflow-y-auto px-8 py-6 max-[640px]:px-4 max-[640px]:py-4">
        <div class="mx-auto w-full max-w-[46rem] space-y-6">
          {/* 1. Appearance & Language */}
          <Show when={section() === "appearance"}>
            <Show
              when={prefs()}
              fallback={
                <div class="py-12 text-center text-xs text-ui-muted">
                  {dict().loading}
                </div>
              }
            >
              {(s) => (
                <section class="ns-anim-view space-y-5">
                    <div class="space-y-2.5">
                      <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                        {dict().themeLabel}
                      </h2>
                      <div class="grid grid-cols-1 gap-2.5 min-[300px]:grid-cols-3">
                        {(
                          [
                            { id: "system" as const, label: dict().themeSystem },
                            { id: "light" as const, label: dict().themeLight },
                            { id: "dark" as const, label: dict().themeDark },
                          ] as const
                        ).map((opt) => {
                          const selected = () => s().themeMode === opt.id;
                          return (
                            <button
                              type="button"
                              data-testid={`theme-option-${opt.id}`}
                              aria-pressed={selected()}
                              class={cn(
                                "flex cursor-pointer flex-col overflow-hidden rounded-2xl border p-2 text-left transition-all",
                                selected()
                                  ? "border-ui-primary bg-ui-primary-container/25 ring-1 ring-ui-primary"
                                  : "border-ui-border bg-ui-surface-low/60 hover:bg-ui-surface-high/60",
                              )}
                              onClick={() => void updatePrefs({ themeMode: opt.id })}
                            >
                              <div class="overflow-hidden rounded-lg border border-ui-border/60">
                                {renderThemePreview(opt.id)}
                              </div>
                              <div class="mt-2 flex items-center justify-center gap-1 text-[0.7813rem] font-medium">
                                <Show when={selected()}>
                                  <CheckIcon size={13} class="text-ui-primary" />
                                </Show>
                                <span
                                  class={
                                    selected() ? "font-semibold text-ui-primary" : "text-ui-ink"
                                  }
                                >
                                  {opt.label}
                                </span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div class="space-y-2.5">
                      <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                        {dict().languageLabel}
                      </h2>
                      <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
                        {(
                          [
                            { id: "system" as const, label: dict().languageSystem },
                            { id: "en_US" as const, label: dict().languageEnglish },
                            { id: "zh_CN" as const, label: dict().languageChinese },
                          ] as const
                        ).map((opt) => {
                          const selected = () => s().locale === opt.id;
                          return (
                            <button
                              type="button"
                              data-testid={`language-option-${opt.id}`}
                              aria-pressed={selected()}
                              class="flex w-full cursor-pointer items-center justify-between px-4 py-3 text-left text-[0.84375rem] transition-colors hover:bg-ui-surface-high/60"
                              onClick={() => void updatePrefs({ locale: opt.id })}
                            >
                              <span
                                class={
                                  selected()
                                    ? "font-semibold text-ui-primary"
                                    : "font-medium text-ui-ink"
                                }
                              >
                                {opt.label}
                              </span>
                              <Show when={selected()}>
                                <CheckIcon size={16} class="text-ui-primary" />
                              </Show>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Wallpaper & Frosted Glass Controls */}
                    {(() => {
                      const readInt = (key: GlassNumericKey, fallback: number): number => {
                        const raw = s().surfacePrefs?.[key];
                        if (typeof raw !== "string") return fallback;
                        const n = Number.parseInt(raw, 10);
                        return Number.isFinite(n) ? n : fallback;
                      };
                      const dockOpacity = () =>
                        glassDraft().dockOpacityPct ?? readInt("dockOpacityPct", 84);
                      const dockBlur = () =>
                        glassDraft().dockBlurPx ?? readInt("dockBlurPx", 20);
                      const winOpacity = () =>
                        glassDraft().windowOpacityPct ?? readInt("windowOpacityPct", 100);
                      const winBlur = () =>
                        glassDraft().windowBlurPx ?? readInt("windowBlurPx", 20);
                      const dimPct = () =>
                        glassDraft().wallpaperDimPct ?? readInt("wallpaperDimPct", 0);
                      const fit = (): HostWallpaperFit => {
                        const raw = s().surfacePrefs?.wallpaperFit;
                        return raw === "contain" || raw === "center" ? raw : "cover";
                      };
                      const fitClass = () =>
                        fit() === "contain"
                          ? "object-contain"
                          : fit() === "center"
                            ? "object-none object-center"
                            : "object-cover";
                      const isGlassModified = () =>
                        dockOpacity() !== GLASS_DEFAULTS.dockOpacityPct ||
                        dockBlur() !== GLASS_DEFAULTS.dockBlurPx ||
                        winOpacity() !== GLASS_DEFAULTS.windowOpacityPct ||
                        winBlur() !== GLASS_DEFAULTS.windowBlurPx;

                      return (
                        <>
                          <div data-testid="wallpaper-settings-card" class="space-y-2.5">
                            <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                              {dict().wallpaperSectionLabel}
                            </h2>

                            <div class="overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
                              {/* Live Wallpaper + Mini Dock/Window Glass Preview */}
                              <div class="p-3.5 pb-3">
                                <div
                                  data-testid="wallpaper-preview-stage"
                                  class="relative aspect-[16/9] max-h-[210px] w-full overflow-hidden rounded-xl border border-ui-border/70 bg-ui-surface-container"
                                >
                                  <Show
                                    when={wallpaperMedia()}
                                    fallback={
                                      <div class="flex h-full w-full flex-col items-center justify-center gap-1.5 bg-gradient-to-br from-ui-surface-high/70 via-ui-surface-container to-ui-primary-container/35 px-4 text-center">
                                        <ImageIcon size={24} class="text-ui-muted/80" />
                                        <div class="text-[0.8125rem] font-medium text-ui-ink">
                                          {dict().wallpaperNoneTitle}
                                        </div>
                                        <div class="max-w-[20rem] text-[0.7188rem] text-ui-muted">
                                          {dict().wallpaperNoneHint}
                                        </div>
                                      </div>
                                    }
                                  >
                                    {(media) => (
                                      <>
                                        <Show
                                          when={media().info.kind === "video"}
                                          fallback={
                                            <img
                                              src={media().url}
                                              alt=""
                                              draggable={false}
                                              class={cn(
                                                "pointer-events-none h-full w-full select-none",
                                                fitClass(),
                                              )}
                                            />
                                          }
                                        >
                                          <video
                                            ref={hardenPreviewVideo}
                                            src={media().url}
                                            autoplay
                                            muted
                                            loop
                                            playsinline
                                            controls={false}
                                            class={cn(
                                              "pointer-events-none h-full w-full select-none",
                                              fitClass(),
                                            )}
                                            onContextMenu={(e) => e.preventDefault()}
                                          />
                                        </Show>
                                        <div
                                          class="pointer-events-none absolute inset-0"
                                          style={{
                                            background: `rgba(0, 0, 0, ${dimPct() / 100})`,
                                          }}
                                        />
                                        {/* Miniature frosted Dock & Window preview reflecting the 4 sliders */}
                                        <div class="pointer-events-none absolute inset-2.5 flex gap-2">
                                          <div
                                            class="flex w-7 shrink-0 flex-col items-center gap-1.5 rounded-lg border border-ui-border/70 py-2"
                                            style={{
                                              background: `color-mix(in srgb, var(--ui-surface-low-solid) ${dockOpacity()}%, transparent)`,
                                              "backdrop-filter": `blur(${Math.round(dockBlur() * 0.5)}px) saturate(1.25)`,
                                              "-webkit-backdrop-filter": `blur(${Math.round(dockBlur() * 0.5)}px) saturate(1.25)`,
                                            }}
                                          >
                                            <div class="h-2.5 w-2.5 rounded-md bg-ui-primary/80" />
                                            <div class="h-2.5 w-2.5 rounded-md bg-ui-ink/20" />
                                            <div class="h-2.5 w-2.5 rounded-md bg-ui-ink/20" />
                                          </div>
                                          <div
                                            class="flex flex-1 flex-col rounded-lg border border-ui-border/70 p-2.5 shadow-sm"
                                            style={{
                                              background: `color-mix(in srgb, var(--ui-surface-solid) ${winOpacity()}%, transparent)`,
                                              "backdrop-filter": `blur(${Math.round(winBlur() * 0.5)}px) saturate(1.25)`,
                                              "-webkit-backdrop-filter": `blur(${Math.round(winBlur() * 0.5)}px) saturate(1.25)`,
                                            }}
                                          >
                                            <div class="mb-2 flex items-center gap-1">
                                              <span class="h-1.5 w-1.5 rounded-full bg-ui-ink/30" />
                                              <span class="h-1.5 w-10 rounded-full bg-ui-ink/25" />
                                            </div>
                                            <div class="h-2 w-2/3 rounded bg-ui-ink/15" />
                                            <div class="mt-1.5 h-2 w-1/2 rounded bg-ui-ink/10" />
                                          </div>
                                        </div>
                                      </>
                                    )}
                                  </Show>
                                </div>

                                <div class="mt-3 flex flex-wrap items-center gap-2">
                                  <NsButton
                                    size="sm"
                                    variant="primary"
                                    data-testid="wallpaper-choose-btn"
                                    disabled={wallpaperBusy()}
                                    onClick={() => void pickWallpaperFile()}
                                  >
                                    <UploadIcon size={14} />
                                    <span>
                                      {wallpaperBusy()
                                        ? dict().wallpaperUpdating
                                        : dict().wallpaperChooseAction}
                                    </span>
                                  </NsButton>
                                  <Show when={backdropAsset()}>
                                    <NsButton
                                      size="sm"
                                      variant="outlined"
                                      data-testid="wallpaper-clear-btn"
                                      disabled={wallpaperBusy()}
                                      onClick={() => void removeWallpaper()}
                                    >
                                      <TrashIcon size={14} />
                                      <span>{dict().wallpaperClearAction}</span>
                                    </NsButton>
                                  </Show>
                                </div>

                                <Show when={wallpaperError()}>
                                  {(err) => (
                                    <div
                                      data-testid="wallpaper-error-banner"
                                      class="ns-anim-slide-down mt-2.5 rounded-lg bg-ui-error-container px-3 py-2 text-[0.75rem] font-medium text-ui-on-error-container"
                                    >
                                      {err()}
                                    </div>
                                  )}
                                </Show>
                              </div>

                              <Show when={backdropAsset()}>
                                <div class="ns-anim-slide-down divide-y divide-ui-border/60 border-t border-ui-border/60">
                                  {/* Fit mode */}
                                  <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                                    <span class="text-[0.8125rem] font-medium text-ui-ink">
                                      {dict().wallpaperFitLabel}
                                    </span>
                                    <div class="inline-flex items-center gap-1 rounded-ui-control border border-ui-border bg-ui-surface-container/70 p-0.5">
                                      {(
                                        [
                                          { id: "cover" as const, label: dict().wallpaperFitCover },
                                          {
                                            id: "contain" as const,
                                            label: dict().wallpaperFitContain,
                                          },
                                          {
                                            id: "center" as const,
                                            label: dict().wallpaperFitCenter,
                                          },
                                        ] as const
                                      ).map((opt) => (
                                        <button
                                          type="button"
                                          data-testid={`wallpaper-fit-${opt.id}`}
                                          aria-pressed={fit() === opt.id}
                                          class={cn(
                                            "cursor-pointer rounded-[calc(var(--ui-control-radius)-2px)] px-2.5 py-1 text-[0.75rem] font-medium transition-colors",
                                            fit() === opt.id
                                              ? "bg-ui-primary text-ui-on-primary"
                                              : "text-ui-muted hover:text-ui-ink",
                                          )}
                                          onClick={() =>
                                            void updatePrefs({
                                              surfacePrefs: { wallpaperFit: opt.id },
                                            })
                                          }
                                        >
                                          {opt.label}
                                        </button>
                                      ))}
                                    </div>
                                  </div>

                                  {/* Wallpaper dim */}
                                  <div class="space-y-2 px-4 py-3">
                                    <div class="flex items-center justify-between gap-3">
                                      <div class="min-w-0 flex-1">
                                        <div class="text-[0.8125rem] font-medium text-ui-ink">
                                          {dict().wallpaperDimLabel}
                                        </div>
                                        <div class="text-[0.7188rem] text-ui-muted">
                                          {dict().wallpaperDimHint}
                                        </div>
                                      </div>
                                      <span class="shrink-0 font-mono text-[0.8125rem] font-semibold text-ui-ink">
                                        {dimPct()}%
                                      </span>
                                    </div>
                                    <NsSlider
                                      data-testid="wallpaper-dim-range"
                                      aria-label={dict().wallpaperDimLabel}
                                      min={0}
                                      max={60}
                                      step={2}
                                      value={dimPct()}
                                      onChange={(next) =>
                                        scheduleGlassCommit("wallpaperDimPct", next, false)
                                      }
                                      onChangeEnd={(next) =>
                                        scheduleGlassCommit("wallpaperDimPct", next, true)
                                      }
                                    />
                                  </div>
                                </div>
                              </Show>
                            </div>
                          </div>

                          {/* 4 Independent Translucency & Blur Sliders */}
                          {(() => {
                            const hasBackdrop = () => backdropAsset() !== null;
                            const winBlurDisabled = () =>
                              !hasBackdrop() || winOpacity() >= 100;
                            return (
                              <div data-testid="glass-settings-card" class="space-y-2.5">
                                <div class="flex flex-wrap items-center justify-between gap-2">
                                  <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                                    {dict().glassSectionLabel}
                                  </h2>
                                  <Show when={isGlassModified()}>
                                    <NsButton
                                      size="xs"
                                      variant="outlined"
                                      data-testid="glass-reset-btn"
                                      onClick={resetGlassDefaults}
                                    >
                                      {dict().glassResetAction}
                                    </NsButton>
                                  </Show>
                                </div>

                                <Show when={!hasBackdrop()}>
                                  <div
                                    data-testid="glass-needs-wallpaper-hint"
                                    class="rounded-xl border border-dashed border-ui-border bg-ui-surface-low/60 px-3.5 py-2.5 text-[0.75rem] leading-relaxed text-ui-muted"
                                  >
                                    {dict().glassNeedsWallpaperHint}
                                  </div>
                                </Show>

                                <div
                                  class={cn(
                                    "divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50 transition-opacity",
                                    !hasBackdrop() && "opacity-55",
                                  )}
                                >
                                  {/* 1. Dock Opacity */}
                                  <div class="space-y-2 px-4 py-3">
                                    <div class="flex items-center justify-between gap-3">
                                      <span class="text-[0.8125rem] font-medium text-ui-ink">
                                        {dict().dockOpacityLabel}
                                      </span>
                                      <span
                                        data-testid="dock-opacity-readout"
                                        class="font-mono text-[0.8125rem] font-semibold text-ui-ink"
                                      >
                                        {dockOpacity()}%
                                      </span>
                                    </div>
                                    <NsSlider
                                      data-testid="dock-opacity-range"
                                      aria-label={dict().dockOpacityLabel}
                                      min={0}
                                      max={100}
                                      step={2}
                                      value={dockOpacity()}
                                      disabled={!hasBackdrop()}
                                      onChange={(next) =>
                                        scheduleGlassCommit("dockOpacityPct", next, false)
                                      }
                                      onChangeEnd={(next) =>
                                        scheduleGlassCommit("dockOpacityPct", next, true)
                                      }
                                    />
                                  </div>

                                  {/* 2. Dock Blur */}
                                  <div class="space-y-2 px-4 py-3">
                                    <div class="flex items-center justify-between gap-3">
                                      <span class="text-[0.8125rem] font-medium text-ui-ink">
                                        {dict().dockBlurLabel}
                                      </span>
                                      <span
                                        data-testid="dock-blur-readout"
                                        class="font-mono text-[0.8125rem] font-semibold text-ui-ink"
                                      >
                                        {dockBlur()} px
                                      </span>
                                    </div>
                                    <NsSlider
                                      data-testid="dock-blur-range"
                                      aria-label={dict().dockBlurLabel}
                                      min={0}
                                      max={40}
                                      step={1}
                                      value={dockBlur()}
                                      disabled={!hasBackdrop()}
                                      onChange={(next) =>
                                        scheduleGlassCommit("dockBlurPx", next, false)
                                      }
                                      onChangeEnd={(next) =>
                                        scheduleGlassCommit("dockBlurPx", next, true)
                                      }
                                    />
                                  </div>

                                  {/* 3. Window Opacity */}
                                  <div class="space-y-2 px-4 py-3">
                                    <div class="flex items-center justify-between gap-3">
                                      <div class="min-w-0 flex-1">
                                        <div class="text-[0.8125rem] font-medium text-ui-ink">
                                          {dict().windowOpacityLabel}
                                        </div>
                                        <div class="text-[0.7188rem] text-ui-muted">
                                          {dict().windowOpacityHint}
                                        </div>
                                      </div>
                                      <span
                                        data-testid="window-opacity-readout"
                                        class="shrink-0 font-mono text-[0.8125rem] font-semibold text-ui-ink"
                                      >
                                        {winOpacity()}%
                                      </span>
                                    </div>
                                    <NsSlider
                                      data-testid="window-opacity-range"
                                      aria-label={dict().windowOpacityLabel}
                                      min={20}
                                      max={100}
                                      step={2}
                                      value={winOpacity()}
                                      disabled={!hasBackdrop()}
                                      onChange={(next) =>
                                        scheduleGlassCommit("windowOpacityPct", next, false)
                                      }
                                      onChangeEnd={(next) =>
                                        scheduleGlassCommit("windowOpacityPct", next, true)
                                      }
                                    />
                                  </div>

                                  {/* 4. Window Blur */}
                                  <div
                                    class={cn(
                                      "space-y-2 px-4 py-3 transition-opacity",
                                      hasBackdrop() && winOpacity() >= 100 && "opacity-60",
                                    )}
                                  >
                                    <div class="flex items-center justify-between gap-3">
                                      <span class="text-[0.8125rem] font-medium text-ui-ink">
                                        {dict().windowBlurLabel}
                                      </span>
                                      <span
                                        data-testid="window-blur-readout"
                                        class="font-mono text-[0.8125rem] font-semibold text-ui-ink"
                                      >
                                        {winBlur()} px
                                      </span>
                                    </div>
                                    <NsSlider
                                      data-testid="window-blur-range"
                                      aria-label={dict().windowBlurLabel}
                                      min={0}
                                      max={40}
                                      step={1}
                                      value={winBlur()}
                                      disabled={winBlurDisabled()}
                                      onChange={(next) =>
                                        scheduleGlassCommit("windowBlurPx", next, false)
                                      }
                                      onChangeEnd={(next) =>
                                        scheduleGlassCommit("windowBlurPx", next, true)
                                      }
                                    />
                                  </div>
                                </div>
                              </div>
                            );
                          })()}
                        </>
                      );
                    })()}

                    {/* Display Scale: Adaptive switch + Manual Range Slider */}
                    {(() => {
                      const isAuto = () => s().uiScaleMode !== "manual";
                      const sliderPct = () => scaleDraftPct() ?? s().uiScalePct ?? 100;
                      const effectivePct = () =>
                        isAuto()
                          ? Math.round((s().effectiveUiScale ?? 1) * 100)
                          : sliderPct();
                      return (
                        <div data-testid="display-scale-card" class="space-y-2.5">
                          <div class="flex flex-wrap items-center justify-between gap-2">
                            <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                              {dict().displayScaleLabel}
                            </h2>
                            <span
                              data-testid="display-scale-readout"
                              class="inline-flex items-center rounded-full bg-ui-primary-container/75 px-2.5 py-0.5 text-[0.75rem] font-semibold text-ui-on-primary-container"
                            >
                              {isAuto()
                                ? dict().displayScaleActiveAuto(
                                    effectivePct(),
                                    s().viewportWidth,
                                    s().viewportHeight,
                                  )
                                : dict().displayScaleActiveManual(effectivePct())}
                            </span>
                          </div>

                          <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
                            <div class="px-4 py-3.5">
                              <NsSwitch
                                class="w-full justify-between gap-4"
                                checked={isAuto()}
                                data-testid="display-scale-adaptive-switch"
                                label={dict().displayScaleAdaptiveLabel}
                                description={dict().displayScaleAdaptiveHint}
                                onChange={(checked) => {
                                  setScaleDraftPct(null);
                                  if (scaleCommitTimer !== null) {
                                    window.clearTimeout(scaleCommitTimer);
                                    scaleCommitTimer = null;
                                  }
                                  void updatePrefs({
                                    uiScaleMode: checked ? "auto" : "manual",
                                  });
                                }}
                              />
                            </div>

                            <div
                              class={cn(
                                "space-y-3 px-4 py-3.5 transition-opacity",
                                isAuto() && "opacity-55",
                              )}
                            >
                              <div class="flex items-center justify-between gap-3">
                                <div class="min-w-0 flex-1">
                                  <div class="text-[0.8125rem] font-medium text-ui-ink">
                                    {dict().displayScaleManualLabel}
                                  </div>
                                  <Show when={isAuto()}>
                                    <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                                      {dict().displayScaleManualDisabledHint}
                                    </div>
                                  </Show>
                                </div>
                                <div class="flex shrink-0 items-center gap-2">
                                  <span class="font-mono text-[0.8125rem] font-semibold text-ui-ink">
                                    {sliderPct()}%
                                  </span>
                                  <Show when={!isAuto() && sliderPct() !== 100}>
                                    <NsButton
                                      size="xs"
                                      variant="outlined"
                                      data-testid="display-scale-reset-btn"
                                      onClick={() => scheduleManualScaleCommit(100, true)}
                                    >
                                      {dict().displayScaleReset}
                                    </NsButton>
                                  </Show>
                                </div>
                              </div>

                              <NsSlider
                                data-testid="display-scale-range"
                                aria-label={dict().displayScaleManualLabel}
                                min={75}
                                max={160}
                                step={5}
                                disabled={isAuto()}
                                value={sliderPct()}
                                marks={[
                                  { value: 75, label: "75%" },
                                  { value: 100, label: "100%" },
                                  { value: 125, label: "125%" },
                                  { value: 160, label: "160%" },
                                ]}
                                onChange={(next) => scheduleManualScaleCommit(next, false)}
                                onChangeEnd={(next) => scheduleManualScaleCommit(next, true)}
                              />
                            </div>
                          </div>
                        </div>
                      );
                    })()}
                </section>
              )}
            </Show>
          </Show>

          {/* 2. Account */}
          <Show when={section() === "account"}>
            <Show
              when={nodeStatus()}
              fallback={
                <div class="py-12 text-center text-xs text-ui-muted">
                  {dict().loading}
                </div>
              }
            >
              {(s) => (
                <section class="ns-anim-view space-y-5">
                    {/* Default Personal Profile (pre-filled when creating or joining Spaces) */}
                    <Show when={s().userHex}>
                      {(hex) => (
                        <div data-testid="settings-profile-card" class="space-y-2.5">
                          <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                            {dict().profileSectionLabel}
                          </h2>
                          <div class="divide-y divide-ui-border/60 rounded-2xl border border-ui-border bg-ui-surface-low/50">
                            <div class="px-4 py-4">
                              <AvatarEditor
                                testId="settings-avatar-editor"
                                userHex={hex()}
                                name={selfProfile()?.defaultDisplayName || s().accountLabel}
                                src={selfAvatarUrl()}
                                hasAvatar={Boolean(selfProfile()?.defaultAvatar)}
                                size={64}
                                labels={avatarEditorLabels()}
                                onPickFiles={async () => {
                                  const picked = await api.portal.pick({
                                    kind: "file",
                                    source: "device",
                                    multiple: false,
                                  });
                                  const out: Array<{ name: string; bytes: Uint8Array }> = [];
                                  for (const h of picked) {
                                    out.push({
                                      name: h.displayName,
                                      bytes: await api.fs.readBytes(h.path),
                                    });
                                  }
                                  return out;
                                }}
                                onSanitizeRaster={(bytes, bounds) =>
                                  api.media.sanitizeRaster(bytes, bounds)
                                }
                                onCommit={(bytes) => commitSelfAvatar(bytes)}
                              />
                            </div>

                            <div class="space-y-2 px-4 py-3.5">
                              <div class="flex flex-wrap items-center justify-between gap-2">
                                <label
                                  for="settingsDisplayNameInput"
                                  class="text-[0.8125rem] font-medium text-ui-ink"
                                >
                                  {dict().profileDisplayNameLabel}
                                </label>
                                <Show when={profileSaved()}>
                                  <span
                                    data-testid="settings-profile-saved"
                                    class="inline-flex items-center gap-1 text-[0.75rem] font-medium text-ui-success"
                                  >
                                    <CheckIcon size={13} />
                                    {dict().profileSaved}
                                  </span>
                                </Show>
                              </div>
                              <div class="flex flex-wrap items-center gap-2">
                                <input
                                  id="settingsDisplayNameInput"
                                  data-testid="settings-display-name-input"
                                  type="text"
                                  maxLength={64}
                                  class="ns-input min-w-0 flex-1"
                                  placeholder={dict().profileDisplayNamePlaceholder}
                                  value={profileNameDraft()}
                                  disabled={profileSaving()}
                                  onInput={(e) => {
                                    setProfileNameDraft(e.currentTarget.value);
                                    setProfileSaved(false);
                                  }}
                                  onKeyDown={(e) => {
                                    if (e.key === "Enter") {
                                      e.preventDefault();
                                      void saveProfileDisplayName(profileNameDraft());
                                    }
                                  }}
                                />
                                <NsButton
                                  size="sm"
                                  variant="primary"
                                  data-testid="settings-save-profile-name-btn"
                                  disabled={
                                    profileSaving() ||
                                    profileNameDraft().trim() ===
                                      (selfProfile()?.defaultDisplayName ?? "")
                                  }
                                  onClick={() =>
                                    void saveProfileDisplayName(profileNameDraft())
                                  }
                                >
                                  {dict().profileSaveAction}
                                </NsButton>
                                <Show when={selfProfile()?.defaultDisplayName}>
                                  <NsButton
                                    size="sm"
                                    variant="outlined"
                                    data-testid="settings-clear-profile-name-btn"
                                    disabled={profileSaving()}
                                    onClick={() => void saveProfileDisplayName(null)}
                                  >
                                    {dict().profileClearNameAction}
                                  </NsButton>
                                </Show>
                              </div>
                              <p class="m-0 text-[0.7188rem] text-ui-muted">
                                {dict().profileDisplayNameHint}
                              </p>
                              <Show when={profileError()}>
                                {(err) => (
                                  <div
                                    role="alert"
                                    class="rounded-lg bg-ui-error-container px-3 py-2 text-[0.75rem] font-medium text-ui-on-error-container"
                                  >
                                    {err()}
                                  </div>
                                )}
                              </Show>
                            </div>
                          </div>
                        </div>
                      )}
                    </Show>

                    {/* Cryptographic Identity & Device-Local Account Controls */}
                    <div class="space-y-2.5">
                      <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                        {dict().thisDeviceAccountSectionLabel}
                      </h2>
                      <div class="divide-y divide-ui-border/60 rounded-2xl border border-ui-border bg-ui-surface-low/50">
                        <Show when={s().userHex}>
                          {(hex) => (
                            <div class="flex items-start justify-between gap-3 px-4 py-3.5">
                              <div class="min-w-0 flex-1">
                                <div class="text-[0.7188rem] font-semibold text-ui-muted">
                                  {dict().identityIdLabel}
                                </div>
                                <div class="mt-1 break-all font-mono text-[0.75rem] text-ui-ink select-text">
                                  {groupHex(hex())}
                                </div>
                              </div>
                              <NsButton
                                size="sm"
                                variant="tonal"
                                onClick={() => void copyValue("userHex", hex())}
                              >
                                <Show
                                  when={copiedKey() === "userHex"}
                                  fallback={<CopyIcon size={13} />}
                                >
                                  <CheckIcon size={13} />
                                </Show>
                                <span>
                                  {copiedKey() === "userHex" ? dict().copied : dict().copy}
                                </span>
                              </NsButton>
                            </div>
                          )}
                        </Show>

                        <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                          <div class="min-w-0 flex-1">
                            <div class="text-[0.7188rem] font-semibold text-ui-muted">
                              {dict().localAccountLabelTitle}
                            </div>
                            <div class="mt-0.5 truncate text-[0.875rem] font-medium text-ui-ink">
                              {s().accountLabel?.trim() || dict().unnamedAccount}
                            </div>
                            <p class="mt-0.5 mb-0 text-[0.7188rem] text-ui-muted">
                              {dict().localAccountLabelHint}
                            </p>
                          </div>
                          <NsButton
                            size="sm"
                            variant="outlined"
                            data-testid="settings-rename-account-btn"
                            onClick={() => void invokeSecurityAction("rename_account")}
                          >
                            {dict().renameAccount}
                          </NsButton>
                        </div>

                        <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                          <div class="flex items-center gap-2.5 text-[0.8438rem] font-medium text-ui-ink">
                            <UserIcon size={16} class="text-ui-muted" />
                            <span>{dict().localAccountsCount(s().localAccountCount)}</span>
                          </div>
                          <NsButton
                            size="sm"
                            variant="tonal"
                            data-testid="settings-switch-account-btn"
                            onClick={() => void invokeSecurityAction("accounts")}
                          >
                            {dict().switchAccount}
                          </NsButton>
                        </div>
                      </div>
                    </div>

                    {/* Recovery Backup & Local Security Tier */}
                    {(() => {
                      const exportedAt = () => s().recoveryBackupExportedAtMs ?? null;
                      const formattedBackupDate = () => {
                        const ts = exportedAt();
                        if (!ts) return null;
                        try {
                          return new Date(ts).toLocaleDateString(
                            locale() === "zh" ? "zh-CN" : "en-US",
                            { year: "numeric", month: "short", day: "numeric" },
                          );
                        } catch {
                          return new Date(ts).toISOString().slice(0, 10);
                        }
                      };
                      const keyTierInfo = () => {
                        switch (s().keySecurityTier) {
                          case "hardwareBacked":
                            return {
                              label: dict().keyTierHardwareBacked,
                              hint: dict().keyTierHardwareBackedHint,
                            };
                          case "osKeychain":
                            return {
                              label: dict().keyTierOsKeychain,
                              hint: dict().keyTierOsKeychainHint,
                            };
                          case "browserSubtleCrypto":
                            return {
                              label: dict().keyTierBrowserSubtleCrypto,
                              hint: dict().keyTierBrowserSubtleCryptoHint,
                            };
                          case "fileProtected":
                            return {
                              label: dict().keyTierFileProtected,
                              hint: dict().keyTierFileProtectedHint,
                            };
                          default:
                            return {
                              label: dict().keyTierSoftwareMemory,
                              hint: dict().keyTierSoftwareMemoryHint,
                            };
                        }
                      };
                      const nonPersistentWeb = () =>
                        s().storagePersistence === "denied" ||
                        s().storagePersistence === "unsupported";
                      return (
                        <div data-testid="settings-recovery-security-card" class="space-y-2.5">
                          <h2 class="text-[0.75rem] font-semibold tracking-wide text-ui-muted uppercase">
                            {dict().recoverySecuritySectionLabel}
                          </h2>
                          <div class="divide-y divide-ui-border/60 rounded-2xl border border-ui-border bg-ui-surface-low/50">
                            <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                              <div class="min-w-[12.5rem] flex-1 space-y-1">
                                <div class="flex flex-wrap items-center gap-2">
                                  <span class="text-[0.8438rem] font-medium text-ui-ink">
                                    {dict().recoveryBackupTitle}
                                  </span>
                                  <Show
                                    when={formattedBackupDate()}
                                    fallback={
                                      <span
                                        data-testid="settings-recovery-backup-status"
                                        class={cn(
                                          "rounded-full px-2 py-0.5 text-[0.6875rem] font-medium",
                                          s().hasSealedRoot
                                            ? "bg-ui-warning-container text-ui-on-warning-container"
                                            : "bg-ui-surface-high text-ui-muted",
                                        )}
                                      >
                                        {s().hasSealedRoot
                                          ? dict().recoveryBackupNotYet
                                          : dict().recoveryBackupPrimaryOnly}
                                      </span>
                                    }
                                  >
                                    {(dateStr) => (
                                      <span
                                        data-testid="settings-recovery-backup-status"
                                        class="rounded-full bg-ui-primary-container/80 px-2 py-0.5 text-[0.6875rem] font-semibold text-ui-on-primary-container"
                                      >
                                        {dict().recoveryBackupExportedAt(dateStr())}
                                      </span>
                                    )}
                                  </Show>
                                </div>
                                <p class="m-0 text-[0.7188rem] leading-relaxed text-ui-muted">
                                  {s().hasSealedRoot
                                    ? dict().recoveryBackupHintPrimary
                                    : dict().recoveryBackupHintSecondary}
                                </p>
                              </div>
                              <NsButton
                                size="sm"
                                variant={s().hasSealedRoot && !exportedAt() ? "primary" : "tonal"}
                                data-testid="settings-export-recovery-btn"
                                onClick={() => void invokeSecurityAction("export_recovery")}
                              >
                                <LockIcon size={14} />
                                <span>{dict().exportRecoveryBackupAction}</span>
                              </NsButton>
                            </div>

                            <Show when={s().keySecurityTier}>
                              <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                                <div class="min-w-0 flex-1 space-y-0.5">
                                  <div class="flex flex-wrap items-center gap-2">
                                    <span class="text-[0.8125rem] font-medium text-ui-ink">
                                      {dict().keyProtectionTitle}
                                    </span>
                                    <span
                                      data-testid="settings-key-tier-badge"
                                      class="rounded-full bg-ui-surface-high px-2 py-0.5 text-[0.6875rem] font-medium text-ui-ink"
                                    >
                                      {keyTierInfo().label}
                                    </span>
                                  </div>
                                  <p class="m-0 text-[0.7188rem] leading-relaxed text-ui-muted">
                                    {keyTierInfo().hint}
                                  </p>
                                </div>
                              </div>
                            </Show>

                            <Show when={nonPersistentWeb()}>
                              <div
                                data-testid="settings-storage-persistence-warning"
                                class="px-4 py-3 bg-ui-warning-container/70 space-y-1 text-ui-on-warning-container"
                              >
                                <div class="text-[0.7813rem] font-semibold">
                                  {dict().storagePersistenceWarningTitle}
                                </div>
                                <p class="m-0 text-[0.7188rem] leading-relaxed opacity-90">
                                  {dict().storagePersistenceWarningBody}
                                </p>
                              </div>
                            </Show>
                          </div>
                        </div>
                      );
                    })()}

                    <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-ui-border bg-ui-surface-low/50 px-4 py-3.5">
                      <div class="min-w-[12.5rem] flex-1 space-y-0.5">
                        <div class="text-[0.8438rem] font-semibold text-ui-ink">
                          {dict().safeModeTitle}
                        </div>
                        <p class="m-0 text-xs text-ui-muted">{dict().safeModeHint}</p>
                      </div>
                      <NsButton
                        variant="outlined"
                        size="sm"
                        data-testid="settings-open-safe-mode-btn"
                        onClick={() => void invokeSecurityAction("safe_mode")}
                      >
                        {dict().safeModeAction}
                      </NsButton>
                    </div>

                    <div class="rounded-2xl border border-ui-border bg-ui-surface-low/50 p-3">
                      <NsButton
                        variant="text"
                        data-testid="settings-remove-account-btn"
                        class="w-full justify-start !text-red-600 dark:!text-red-400"
                        onClick={() => void invokeSecurityAction("remove_account")}
                      >
                        {dict().removeAccount}
                      </NsButton>
                    </div>
                </section>
              )}
            </Show>
          </Show>

          {/* 3. Devices & Pairing */}
          <Show when={section() === "devices"}>
            <Show
              when={nodeStatus()}
              fallback={
                <div class="py-12 text-center text-xs text-ui-muted">
                  {dict().loading}
                </div>
              }
            >
              {(s) => (
                <section class="ns-anim-view space-y-4">
                    <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-ui-border bg-ui-surface-low/60 p-4">
                      <div class="min-w-0 flex-1 space-y-1">
                        <div class="flex items-center gap-2">
                          <h2 class="text-[0.9063rem] font-semibold text-ui-ink">
                            {dict().devicesTitle}
                          </h2>
                          <Show when={s().pendingPairingsCount > 0}>
                            <span class="rounded-full bg-ui-primary px-2 py-0.5 text-[0.6563rem] font-semibold text-ui-on-primary">
                              {dict().pendingPairings(s().pendingPairingsCount)}
                            </span>
                          </Show>
                        </div>
                        <p class="text-xs text-ui-muted">{dict().devicesHint}</p>
                      </div>
                      <NsButton
                        variant="primary"
                        size="sm"
                        data-testid="settings-open-pairing-btn"
                        onClick={() => void invokeSecurityAction("devices_pairing")}
                      >
                        {dict().manageDevicesAction}
                      </NsButton>
                    </div>

                    <div class="space-y-2">
                      <Show
                        when={s().devices.length > 0}
                        fallback={
                          <div class="rounded-2xl border border-ui-border bg-ui-surface-low/40 px-4 py-6 text-center text-xs text-ui-muted">
                            {dict().noDevices}
                          </div>
                        }
                      >
                        <For each={s().devices}>
                          {(dev) => (
                            <div
                              data-testid="settings-device-row"
                              class="flex flex-col gap-1.5 rounded-2xl border border-ui-border bg-ui-surface-low/50 px-4 py-3"
                            >
                              <div class="flex flex-wrap items-center gap-1.5">
                                <Show when={dev.isLocal}>
                                  <span class="rounded-full bg-ui-primary-container px-2 py-0.5 text-[0.6563rem] font-semibold text-ui-on-primary-container">
                                    {dict().thisDeviceBadge}
                                  </span>
                                </Show>
                                <Show when={dev.status === "management_host"}>
                                  <span class="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[0.6563rem] font-semibold text-emerald-700 dark:text-emerald-300">
                                    {dict().managementHostBadge}
                                  </span>
                                </Show>
                                <Show when={dev.status === "active"}>
                                  <span class="rounded-full bg-ui-surface-high px-2 py-0.5 text-[0.6563rem] font-medium text-ui-muted">
                                    {dict().activeBadge}
                                  </span>
                                </Show>
                                <Show when={dev.status === "retired"}>
                                  <span class="rounded-full bg-red-500/15 px-2 py-0.5 text-[0.6563rem] font-semibold text-red-700 dark:text-red-300">
                                    {dict().retiredBadge}
                                  </span>
                                </Show>
                              </div>
                              <div class="break-all font-mono text-[0.75rem] text-ui-ink select-text">
                                {groupHex(dev.deviceHex)}
                              </div>
                            </div>
                          )}
                        </For>
                      </Show>
                    </div>
                </section>
              )}
            </Show>
          </Show>

          {/* 4. Spaces */}
          <Show when={section() === "spaces"}>
            <section class="ns-anim-view space-y-4">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <h2 class="text-[0.9063rem] font-semibold text-ui-ink">
                        {dict().spacesTitle}
                      </h2>
                      <div class="flex items-center gap-1.5">
                        <NsButton
                          size="sm"
                          variant="tonal"
                          data-testid="settings-create-space-btn"
                          onClick={() => void invokeSecurityAction("create_space")}
                        >
                          <PlusIcon size={14} />
                          <span>{dict().newSpace}</span>
                        </NsButton>
                        <NsButton
                          size="sm"
                          variant="outlined"
                          data-testid="settings-join-space-btn"
                          onClick={() => void invokeSecurityAction("join_space")}
                        >
                          <ShieldPlusIcon size={14} />
                          <span>{dict().joinSpace}</span>
                        </NsButton>
                      </div>
                    </div>

                    <Show
                      when={spaces().length > 0}
                      fallback={
                        <div class="rounded-2xl border border-ui-border bg-ui-surface-low/40 px-4 py-6 text-center text-xs text-ui-muted">
                          {dict().noSpaces}
                        </div>
                      }
                    >
                      <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50">
                        <For each={spaces()}>
                          {(sp) => (
                            <div class="flex items-center justify-between gap-3 px-4 py-3">
                              <div class="min-w-0 flex-1">
                                <div class="truncate text-[0.8438rem] font-semibold text-ui-ink">
                                  {sp.name}
                                </div>
                                <div class="mt-0.5 flex items-center gap-1.5 text-[0.6875rem] text-ui-muted">
                                  <span>
                                    {sp.isPersonal
                                      ? dict().personalBadge
                                      : dict().membersCount(sp.memberCount)}
                                  </span>
                                  <Show when={!sp.canWrite}>
                                    <span>· {dict().readOnlyBadge}</span>
                                  </Show>
                                </div>
                              </div>
                              <div class="flex shrink-0 items-center gap-2">
                                <span
                                  class={cn(
                                    "inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-[0.6563rem] font-medium",
                                    sp.isPersonal
                                      ? "bg-ui-primary-container/70 text-ui-on-primary-container"
                                      : !sp.canWrite
                                        ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                                        : "bg-ui-surface-high text-ui-muted",
                                  )}
                                >
                                  <Show
                                    when={sp.isPersonal}
                                    fallback={
                                      <Show
                                        when={!sp.canWrite}
                                        fallback={<UsersIcon size={10} />}
                                      >
                                        <LockIcon size={10} />
                                      </Show>
                                    }
                                  >
                                    <UserIcon size={10} />
                                  </Show>
                                  <span>
                                    {sp.isPersonal
                                      ? dict().personalBadge
                                      : !sp.canWrite
                                        ? dict().readOnlyBadge
                                        : dict().sharedBadge}
                                  </span>
                                </span>
                                <Show when={!sp.isPersonal}>
                                  <NsButton
                                    size="sm"
                                    variant="text"
                                    data-testid={`settings-remove-space-${sp.spaceHex.slice(0, 8)}`}
                                    class="!text-ui-muted hover:!bg-ui-error-container/60 hover:!text-ui-error"
                                    title={dict().removeSpace}
                                    onClick={() =>
                                      void invokeSecurityAction("remove_space", {
                                        spaceHex: sp.spaceHex,
                                      })
                                    }
                                  >
                                    <EjectIcon size={13} />
                                    <span>{dict().removeSpace}</span>
                                  </NsButton>
                                </Show>
                              </div>
                            </div>
                          )}
                        </For>
                      </div>
                    </Show>
            </section>
          </Show>

          {/* 5. Notifications */}
          <Show when={section() === "notifications"}>
            <Show
              when={prefs()}
              fallback={
                <div class="py-12 text-center text-xs text-ui-muted">
                  {dict().loading}
                </div>
              }
            >
              {(s) => (
                <NotificationsSection
                  dict={dict()}
                  locale={locale()}
                  network={s().network}
                  nodeStatus={nodeStatus()}
                  spaces={spaces()}
                  pushStatus={pushStatus()}
                  agentStatus={pushAgentStatus()}
                  loading={pushLoading()}
                  copiedKey={copiedKey()}
                  onCopy={(key, val) => void copyValue(key, val)}
                  onRefresh={() => refreshPushState(true)}
                  onUpdatePushPreferences={updatePushPrefs}
                  onSetMutedDomain={setPushDomainMuted}
                  onOpenCustomRelayModal={async () => {
                    await invokeSecurityAction("push_custom_agent");
                    await refreshPushState(false);
                  }}
                  onOpenIssueInviteModal={async () => {
                    await invokeSecurityAction("push_issue_invite");
                    await refreshPushState(false);
                  }}
                  onSaveRelayService={savePushRelayService}
                />
              )}
            </Show>
          </Show>

          {/* 6. Network */}
          <Show when={section() === "network"}>
            <Show
              when={prefs()}
              fallback={
                <div class="py-12 text-center text-xs text-ui-muted">
                  {dict().loading}
                </div>
              }
            >
              {(s) => (
                <NetworkSection
                  dict={dict()}
                  locale={locale()}
                  network={s().network}
                  nodeStatus={nodeStatus()}
                  onRefresh={() => refreshNodeStatus()}
                  onSave={saveNetworkPrefs}
                  onOpenDedicatedNodes={() => invokeSecurityAction("blind_dedicated_nodes")}
                  onOpenAccessTokens={() => invokeSecurityAction("blind_access_tokens")}
                />
              )}
            </Show>
          </Show>

          {/* 6. Permissions */}
          <Show when={section() === "permissions"}>
            <PermissionsSection
              dict={dict()}
              locale={locale()}
              subjects={permissionsList()}
              spaces={spaces()}
              loading={permissionsLoading()}
              busyKey={permissionsBusyKey()}
              error={permissionsError()}
              onRefresh={() => void refreshPermissions()}
              onUpdateDecision={(subject, target, decision, spaceBinding) =>
                void updateSubjectPermission(subject, target, decision, spaceBinding)
              }
            />
          </Show>

          {/* 6. Storage */}
          <Show when={section() === "storage"}>
            <StorageSection
              dict={dict()}
              overview={storageOverview()}
              spaceNames={spaceNamesByHex()}
              loading={storageLoading()}
              nodeStatus={nodeStatus()}
              subView={storageSubView()}
              onSubViewChange={setStorageSubView}
              onRefresh={refreshStorageOverview}
              onSetQuota={updateStorageQuota}
              onReclaimCache={reclaimStorageCache}
              onRemoveSpace={(spaceHex) =>
                invokeSecurityAction("remove_space", { spaceHex })
              }
              copiedKey={copiedKey()}
              onCopy={(key, val) => void copyValue(key, val)}
            />
          </Show>
        </div>
      </main>
    </div>
  );
}
