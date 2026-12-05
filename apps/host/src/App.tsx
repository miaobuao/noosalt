import { createEffect, createMemo, createSignal, onCleanup, onMount, Show } from "solid-js";
import { RefreshCw, X } from "lucide-solid";
import { getMessages, resolveLocale } from "./i18n/index.ts";
import {
  AccountSwitcherDialog,
  RemoveAccountDialog,
  RenameAccountDialog,
} from "./modals/AccountModals.tsx";
import {
  BlindAccessTokensModal,
  DedicatedBlindNodesModal,
} from "./modals/BlindHostingModals.tsx";
import {
  HostOperationController,
  type HostOperationOwner,
} from "./modals/hostOperationController.ts";
import {
  ExternalUrlConfirmDialog,
  GovernanceConfirmDialog,
  TrustedInviteDialog,
} from "./modals/InviteAndGovernanceModals.tsx";
import type {
  ExternalUrlConfirmRequest,
  GovernanceConfirmRequest,
  HostPermissionConfirmRequest,
  HostUiModalsDelegate,
  OpenWithChoice,
  PackageActionConfirmRequest,
  PackageApprovalRequest,
  PackageApprovalResult,
  PermissionPromptRequest,
  PermissionPromptResult,
  PortalPickRequest,
  PortalPickResult,
  TrustedInviteRequest,
  TrustedInviteResult,
} from "./modals/modalTypes.ts";
import { OnboardingScreen } from "./modals/OnboardingScreen.tsx";
import {
  PackageActionConfirmDialog,
  PackageApprovalDialog,
} from "./modals/PackageModals.tsx";
import { DevicesPairingDialog } from "./modals/PairingModals.tsx";
import {
  HostPermissionConfirmDialog,
  PermissionGrantDialog,
} from "./modals/PermissionGrantDialog.tsx";
import {
  OpenWithDialog,
  PortalPickerDialog,
  triggerDevicePick,
} from "./modals/PickerModals.tsx";
import {
  PushCustomAgentModal,
  PushIssueInviteModal,
  PushPermissionModal,
} from "./modals/PushAgentModals.tsx";
import { RecoveryExportModal } from "./modals/RecoveryExportModal.tsx";
import { RemoteAuthScreen } from "./modals/RemoteAuthScreen.tsx";
import { SafeModeView } from "./modals/SafeModeView.tsx";
import {
  CreateSpaceDialog,
  JoinSpaceDialog,
  RemoveSpaceDialog,
} from "./modals/SpaceModals.tsx";
import { UpdateModal } from "./modals/UpdateModal.tsx";
import { extractColdStartNotificationRoute } from "./pwa/pushWorker.ts";
import { type PwaUpdateHandle, registerHostServiceWorker } from "./pwa/registerSw.ts";
import {
  clearReconciledWebPushCache,
  getNotificationPermissionState,
  getWebPushEnvSnapshot,
  type NotificationPermissionState,
  reconcileWebPushOnForeground,
  resolveTargetRelayKeyHex,
  subscribeWebPush,
  unsubscribeWebPush,
} from "./pwa/webPush.ts";
import {
  invokePushGetClientStatus,
  invokePushSetMutedDomain,
  invokePushSetPreferences,
  invokePushTriggerSync,
  invokePushUpdateDeviceSubscription,
} from "./transport/pushClient.ts";
import {
  checkDesktopSelftestEnabled,
  runDesktopIsolationSelftest,
} from "./selftest/desktopSelftest.ts";
import {
  clearPendingJoinProfilesCache,
  clearTrackedSpaceMetaCache,
  createAndInitializeSpace,
  enqueuePendingJoinProfile,
  enrichSpacesWithMeta,
  ensurePersonalSpaceInitialized,
  flushPendingJoinProfiles,
  readPersonalSelfProfile,
  removePendingJoinProfile,
} from "./spaceVolume.ts";
import { HostStage } from "./stage/HostStage.tsx";
import { clearCachedInviteBundlesForNode } from "./stage/rpcDispatcher.ts";
import {
  applyTokensToDocument,
  buildDesignTokens,
  buildHostAppEnv,
  DEFAULT_UI_SCALE_PCT,
  resolveEffectiveUiScale,
} from "./theme/designTokens.ts";
import { getHostBridge } from "./transport/hostBridge.ts";
import {
  type AccountSessionInfo,
  type AccountsWorkspace,
  type ClientErrorCode,
  type ClientPreferences,
  type HostAssetInfo,
  HostClientError,
  type InvitationBundlePreview,
  type InvitationClaimedInfo,
  type KernelSpaceInfo,
  type NodeStatus,
  type OpenResolutionInfo,
  type PendingInvitationInfo,
  type SpaceInfo,
} from "./transport/types.ts";
import {
  buildUpdateAvailabilityFromNativeCheck,
  checkWebUpdate,
  getBuiltAppVersion,
  resolveWebBuildUpdate,
  type UpdateAvailability,
  type UpdateInstallProgress,
} from "./update/appUpdater.ts";

function detectInitialSafeMode(): boolean {
  try {
    const search = window.location.search || "";
    const hash = window.location.hash || "";
    return (
      search.includes("safe_mode=1") ||
      search.includes("session_rescue=1") ||
      hash === "#session-rescue" ||
      hash.includes("safe_mode=1")
    );
  } catch {
    return false;
  }
}

function clearSafeModeUrlMarkers(): void {
  try {
    const url = new URL(window.location.href);
    let changed = false;
    for (const key of ["safe_mode", "session_rescue"]) {
      if (url.searchParams.has(key)) {
        url.searchParams.delete(key);
        changed = true;
      }
    }
    if (url.hash === "#session-rescue" || url.hash.includes("safe_mode=1")) {
      url.hash = "";
      changed = true;
    }
    if (changed) {
      const next = `${url.pathname}${url.search}${url.hash}` || "/";
      window.history.replaceState(null, "", next);
    }
  } catch {
    // Ignore history errors in restricted environments.
  }
}

function detectSystemDark(): boolean {
  try {
    return Boolean(window.matchMedia?.("(prefers-color-scheme: dark)").matches);
  } catch {
    return false;
  }
}

const DEFAULT_PREFS: ClientPreferences = {
  themeMode: "system",
  locale: "system",
  uiScaleMode: "auto",
  uiScalePct: DEFAULT_UI_SCALE_PCT,
  surfacePrefs: {},
  network: {
    useOfficialRelays: true,
    customRelayUrls: [],
    enableLanDiscovery: true,
    assistOfflineSync: false,
    offlineSyncCacheMb: 512,
    offlineSyncPerMailboxMb: 16,
    blindFileCacheMb: 2048,
    perSourceFileCacheMb: 64,
    blindCustodianWhitelistOnly: false,
    autoBlindFileMaxMb: 64,
    blindDedicatedOnly: false,
    pushAgentMode: "off",
    pushAgentAllowedRules: [],
    pushAgentMaxMailboxesPerClient: 64,
    pushAgentAllowPreviewForwarding: true,
    pushAgentAllowPrivateLanTargets: false,
    pushAgentVapidSubject: "mailto:push@spacekernel.invalid",
    androidForegroundSyncEnabled: false,
  },
};

export function App() {
  const bridge = getHostBridge();

  const [bootState, setBootState] = createSignal<"loading" | "auth_required" | "ready" | "error">(
    "loading",
  );
  const [bootErrorCode, setBootErrorCode] = createSignal<ClientErrorCode | null>(null);
  const [bootError, setBootError] = createSignal<string | null>(null);
  const [handoverTakenAway, setHandoverTakenAway] = createSignal(false);
  const [takingOver, setTakingOver] = createSignal(false);
  const [rootDir, setRootDir] = createSignal("web-default");
  const [workspace, setWorkspace] = createSignal<AccountsWorkspace | null>(null);
  const [nodeId, setNodeId] = createSignal<number | null>(null);
  const [nodeStatus, setNodeStatus] = createSignal<NodeStatus | null>(null);
  const [spaces, setSpaces] = createSignal<SpaceInfo[]>([]);
  const [pendingInvitations, setPendingInvitations] = createSignal<PendingInvitationInfo[]>([]);
  const [activeIsManagementHost, setActiveIsManagementHost] = createSignal(false);
  const [hostAssets, setHostAssets] = createSignal<Record<string, HostAssetInfo>>({});
  const [preferences, setPreferences] = createSignal<ClientPreferences>(DEFAULT_PREFS);
  const [safeMode, setSafeMode] = createSignal(detectInitialSafeMode());
  const [rescueSession, setRescueSession] = createSignal(false);
  const [lockedError, setLockedError] = createSignal<string | null>(null);
  const [unlocking, setUnlocking] = createSignal(false);
  const [systemDark, setSystemDark] = createSignal(detectSystemDark());
  const [viewport, setViewport] = createSignal({
    width: window.innerWidth || 1280,
    height: window.innerHeight || 800,
  });
  const [storagePersistence, setStoragePersistence] = createSignal<
    "granted" | "denied" | "unsupported"
  >(bridge.kind === "web" ? "unsupported" : "granted");
  const [pendingUpdate, setPendingUpdate] = createSignal<UpdateAvailability | null>(null);
  const [dismissedUpdateKey, setDismissedUpdateKey] = createSignal<string | null>(null);
  const [updateModalOpen, setUpdateModalOpen] = createSignal(false);
  const [updateInstalling, setUpdateInstalling] = createSignal(false);
  const [updateProgress, setUpdateProgress] = createSignal<UpdateInstallProgress | null>(null);
  const [updateError, setUpdateError] = createSignal<string | null>(null);
  let pwaHandle: PwaUpdateHandle | null = null;
  let updateCheckInFlight = false;
  let lastUpdateCheckAtMs = 0;
  let nativeUpdateSupportedCache: boolean | null = null;

  // Trusted Top-Layer Modal States (single-concurrency HostOperationController)
  const hostOps = new HostOperationController();
  const [permPrompt, setPermPrompt] = createSignal<{
    request: PermissionPromptRequest;
    resolve: (res: PermissionPromptResult) => void;
  } | null>(null);
  const [hostPermConfirm, setHostPermConfirm] = createSignal<{
    request: HostPermissionConfirmRequest;
    resolve: (ok: boolean) => void;
  } | null>(null);
  const [packagePrompt, setPackagePrompt] = createSignal<{
    request: PackageApprovalRequest;
    resolve: (res: PackageApprovalResult | null) => void;
  } | null>(null);
  const [packageActionConfirm, setPackageActionConfirm] = createSignal<{
    request: PackageActionConfirmRequest;
    resolve: (ok: boolean) => void;
  } | null>(null);
  const [portalPickPrompt, setPortalPickPrompt] = createSignal<{
    request: PortalPickRequest;
    resolve: (res: PortalPickResult | null) => void;
  } | null>(null);
  const [openWithPrompt, setOpenWithPrompt] = createSignal<{
    resolution: OpenResolutionInfo;
    resolve: (res: OpenWithChoice | null) => void;
  } | null>(null);
  const [invitePrompt, setInvitePrompt] = createSignal<{
    request: TrustedInviteRequest;
    resolve: (res: TrustedInviteResult | null) => void;
  } | null>(null);
  const [govConfirm, setGovConfirm] = createSignal<{
    request: GovernanceConfirmRequest;
    resolve: (ok: boolean) => void;
  } | null>(null);
  const [externalUrlConfirm, setExternalUrlConfirm] = createSignal<{
    request: ExternalUrlConfirmRequest;
    resolve: (ok: boolean) => void;
  } | null>(null);

  // Security action dialogs
  const [createSpaceOpen, setCreateSpaceOpen] = createSignal(false);
  const [joinSpaceOpen, setJoinSpaceOpen] = createSignal(false);
  const [joinDefaultDisplayName, setJoinDefaultDisplayName] = createSignal<string | null>(null);
  const [removeSpaceTarget, setRemoveSpaceTarget] = createSignal<SpaceInfo | null>(null);
  const [accountSwitcherOpen, setAccountSwitcherOpen] = createSignal(false);
  const [directRenameOpen, setDirectRenameOpen] = createSignal(false);
  const [directRemoveOpen, setDirectRemoveOpen] = createSignal(false);
  const [devicesPairingOpen, setDevicesPairingOpen] = createSignal(false);
  const [exportRecoveryOpen, setExportRecoveryOpen] = createSignal(false);
  const [dedicatedNodesOpen, setDedicatedNodesOpen] = createSignal(false);
  const [accessTokensOpen, setAccessTokensOpen] = createSignal(false);
  const [pushCustomAgentOpen, setPushCustomAgentOpen] = createSignal(false);
  const [pushIssueInviteOpen, setPushIssueInviteOpen] = createSignal(false);
  const [pushPermissionPrompt, setPushPermissionPrompt] = createSignal<{
    resolve: (permission: NotificationPermissionState) => void;
  } | null>(null);
  const [notificationRoute, setNotificationRoute] = createSignal<{
    seq: number;
    routeRef: string;
  } | null>(null);
  let notificationRouteSeq = 0;
  let webPushEpoch = 0;
  let webPushQueue: Promise<unknown> = Promise.resolve();
  let activeSecurityDialogFinish: (() => void) | null = null;

  const enqueueWebPushOp = <T,>(op: () => Promise<T>): Promise<T> => {
    const run = webPushQueue.then(op, op);
    webPushQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };

  const isWebPushCurrent = (epoch: number, targetNodeId: number): boolean =>
    epoch === webPushEpoch && nodeId() === targetNodeId;

  const teardownWebPushForAccountChange = async (prevNodeId: number | null) => {
    webPushEpoch += 1;
    clearReconciledWebPushCache();
    if (bridge.kind !== "web") return;
    await enqueueWebPushOp(async () => {
      await unsubscribeWebPush().catch(() => {});
      if (prevNodeId !== null) {
        await invokePushUpdateDeviceSubscription(bridge, prevNodeId, null).catch(() => {});
      }
    });
  };

  const finishActiveSecurityDialog = () => {
    const done = activeSecurityDialogFinish;
    activeSecurityDialogFinish = null;
    done?.();
  };

  const resetAllSecurityDialogs = () => {
    activeSecurityDialogFinish = null;
    setCreateSpaceOpen(false);
    setJoinSpaceOpen(false);
    setRemoveSpaceTarget(null);
    setAccountSwitcherOpen(false);
    setDirectRenameOpen(false);
    setDirectRemoveOpen(false);
    setDevicesPairingOpen(false);
    setExportRecoveryOpen(false);
    setDedicatedNodesOpen(false);
    setAccessTokensOpen(false);
    setPushCustomAgentOpen(false);
    setPushIssueInviteOpen(false);
    if (!updateInstalling()) {
      setUpdateModalOpen(false);
    }
  };

  const cancelAllHostOperations = () => {
    setNotificationRoute(null);
    hostOps.cancelAll();
    resetAllSecurityDialogs();
  };

  const isDark = createMemo(() => {
    const mode = preferences().themeMode;
    if (mode === "dark") return true;
    if (mode === "light") return false;
    return systemDark();
  });

  const resolvedLocale = createMemo(() => resolveLocale(preferences().locale));
  const messages = createMemo(() => getMessages(resolvedLocale()));

  createEffect(() => {
    const lang = resolvedLocale() === "zh" ? "zh-CN" : "en";
    if (typeof document !== "undefined") {
      document.documentElement.lang = lang;
      document.title = messages().appTitle;
    }
  });

  const effectiveUiScale = createMemo(() =>
    resolveEffectiveUiScale(
      preferences().uiScaleMode,
      preferences().uiScalePct,
      viewport().width,
      viewport().height,
    ),
  );

  const tokens = createMemo(() =>
    buildDesignTokens({
      isDark: isDark(),
      uiScale: effectiveUiScale(),
    }),
  );

  const activeSpace = createMemo(() => {
    const list = spaces();
    return list.find((s) => !s.isPersonal) ?? list[0] ?? null;
  });

  const activeAccount = createMemo(() => {
    const ws = workspace();
    if (!ws) return null;
    return ws.accounts.find((a) => a.accountId === ws.activeAccountId) ?? ws.accounts[0] ?? null;
  });

  const appEnv = createMemo(() => {
    const status = nodeStatus();
    const userHex = status?.identity.kind === "unlocked" ? status.identity.userHex : null;
    const personalSpaceHex =
      status?.identity.kind === "unlocked"
        ? status.identity.personalSpaceHex
        : (spaces().find((s) => s.isPersonal)?.spaceHex ?? "");
    return buildHostAppEnv({
      locale: resolvedLocale(),
      isDark: isDark(),
      uiScaleMode: preferences().uiScaleMode,
      uiScalePct: preferences().uiScalePct,
      effectiveUiScale: effectiveUiScale(),
      viewportWidth: viewport().width,
      viewportHeight: viewport().height,
      surfacePrefs: preferences().surfacePrefs,
      hostAssets: hostAssets(),
      userHex,
      personalSpaceHex,
      activeSpace: activeSpace(),
      storagePersistence: storagePersistence(),
    });
  });

  const hasActiveTopModal = createMemo(
    () =>
      permPrompt() !== null ||
      hostPermConfirm() !== null ||
      packagePrompt() !== null ||
      packageActionConfirm() !== null ||
      portalPickPrompt() !== null ||
      openWithPrompt() !== null ||
      invitePrompt() !== null ||
      govConfirm() !== null ||
      externalUrlConfirm() !== null ||
      createSpaceOpen() ||
      joinSpaceOpen() ||
      removeSpaceTarget() !== null ||
      accountSwitcherOpen() ||
      directRenameOpen() ||
      directRemoveOpen() ||
      devicesPairingOpen() ||
      exportRecoveryOpen() ||
      dedicatedNodesOpen() ||
      accessTokensOpen() ||
      pushCustomAgentOpen() ||
      pushIssueInviteOpen() ||
      pushPermissionPrompt() !== null ||
      updateModalOpen(),
  );

  const updateBannerVisible = createMemo(() => {
    const upd = pendingUpdate();
    return upd !== null && dismissedUpdateKey() !== upd.key;
  });

  const currentWebVersion = (): string =>
    bridge.getManifest?.().version || getBuiltAppVersion();

  const applyDetectedUpdate = (next: UpdateAvailability | null) => {
    if (!next) return;
    setPendingUpdate((prev) => {
      if (prev && prev.key === next.key && prev.releases.length >= next.releases.length) {
        return prev;
      }
      return next;
    });
  };

  const runAppUpdateCheck = async (force = false): Promise<void> => {
    if (updateCheckInFlight || updateInstalling()) return;
    const now = Date.now();
    if (!force && now - lastUpdateCheckAtMs < 15 * 60 * 1000) return;
    updateCheckInFlight = true;
    lastUpdateCheckAtMs = now;
    try {
      if (bridge.kind === "web") {
        void pwaHandle?.checkForUpdate();
        const found = await checkWebUpdate(currentWebVersion());
        applyDetectedUpdate(found);
      } else if (bridge.kind === "tauri" && bridge.checkNativeAppUpdate) {
        if (nativeUpdateSupportedCache === null && bridge.getNativeUpdateEnv) {
          try {
            const env = await bridge.getNativeUpdateEnv();
            nativeUpdateSupportedCache = env.updateConfigured;
          } catch {
            nativeUpdateSupportedCache = false;
          }
        }
        if (nativeUpdateSupportedCache === false) return;
        const result = await bridge.checkNativeAppUpdate();
        const found = buildUpdateAvailabilityFromNativeCheck(result);
        applyDetectedUpdate(found);
      }
    } catch {
      // Update checks stay silent when offline or when no release metadata is published.
    } finally {
      updateCheckInFlight = false;
    }
  };

  const handleOpenUpdateUrl = async (url: string): Promise<void> => {
    try {
      if (bridge.openExternalUrl) {
        await bridge.openExternalUrl(url);
      } else {
        window.open(url, "_blank", "noopener,noreferrer");
      }
    } catch (err) {
      setUpdateError(err instanceof Error ? err.message : messages().updateModalInstallFailed);
    }
  };

  const handleApplyUpdate = async (): Promise<void> => {
    const upd = pendingUpdate();
    if (!upd || updateInstalling()) return;
    setUpdateError(null);

    if (upd.actionMode === "web-reload") {
      setUpdateInstalling(true);
      if (pwaHandle) {
        pwaHandle.applyUpdateAndReload();
      } else {
        window.location.reload();
      }
      return;
    }

    if (upd.actionMode === "desktop-auto" && bridge.installDesktopUpdate) {
      setUpdateInstalling(true);
      setUpdateProgress({ phase: "downloading", downloadedBytes: 0, totalBytes: null });
      let unlisten: (() => void) | null = null;
      try {
        if (bridge.onUpdateProgress) {
          unlisten = await bridge.onUpdateProgress((progress) => {
            setUpdateProgress(progress);
          });
        }
        await bridge.installDesktopUpdate();
      } catch (err) {
        setUpdateError(err instanceof Error ? err.message : messages().updateModalInstallFailed);
        setUpdateInstalling(false);
        setUpdateProgress(null);
      } finally {
        unlisten?.();
      }
      return;
    }

    const targetUrl = upd.downloadUrl ?? upd.releaseUrl;
    if (targetUrl) {
      await handleOpenUpdateUrl(targetUrl);
      setUpdateModalOpen(false);
    }
  };

  createEffect(() => {
    applyTokensToDocument(tokens(), isDark());
    if (bridge.kind === "tauri" && bridge.updateNativeTokens) {
      const activeNodeId = nodeId();
      void bridge
        .updateNativeTokens({
          ...(activeNodeId !== null ? { nodeId: activeNodeId } : {}),
          tokens: tokens(),
          isDark: isDark(),
          env: appEnv(),
        })
        .catch(() => {});
    }
  });

  const refreshPendingInvitations = async (activeNodeId: number): Promise<void> => {
    try {
      const list = (
        await bridge.invoke<PendingInvitationInfo[]>("list_pending_invitations", {
          nodeId: activeNodeId,
        })
      ).result;
      setPendingInvitations(list);
    } catch {
      setPendingInvitations([]);
    }
  };

  const refreshJoinDefaultDisplayName = async (activeNodeId: number): Promise<void> => {
    const status = nodeStatus();
    if (!status || status.identity.kind !== "unlocked") {
      setJoinDefaultDisplayName(null);
      return;
    }
    try {
      const profile = await readPersonalSelfProfile(
        bridge,
        activeNodeId,
        status.identity.userHex,
        status.identity.personalSpaceHex,
      );
      setJoinDefaultDisplayName(profile.displayName);
    } catch {
      setJoinDefaultDisplayName(null);
    }
  };

  const runFlushPendingJoinProfiles = async (
    activeNodeId: number,
    currentSpaces?: SpaceInfo[],
  ): Promise<void> => {
    const status = nodeStatus();
    const accountId = workspace()?.activeAccountId;
    if (!status || status.identity.kind !== "unlocked" || !accountId) return;
    await flushPendingJoinProfiles(
      bridge,
      activeNodeId,
      accountId,
      status.identity.userHex,
      currentSpaces ?? spaces(),
    );
  };

  const refreshNodeState = async (activeNodeId: number): Promise<SpaceInfo[]> => {
    const status = (await bridge.invoke<NodeStatus>("node_status", { nodeId: activeNodeId })).result;
    setNodeStatus(status);
    if (status.identity.kind === "unlocked") {
      let rawSpaces = (
        await bridge.invoke<KernelSpaceInfo[]>("list_spaces", { nodeId: activeNodeId })
      ).result;
      let devices: Array<{ isLocal: boolean; status: string }> = [];
      try {
        devices = (
          await bridge.invoke<Array<{ isLocal: boolean; status: string }>>("list_devices", {
            nodeId: activeNodeId,
          })
        ).result;
        setActiveIsManagementHost(
          devices.some((d) => d.isLocal && d.status === "managementHost"),
        );
      } catch {
        setActiveIsManagementHost(false);
      }
      // Resume interrupted Personal Space initialization on single-device boot if
      // power loss or crash occurred between `create_node_identity` and `commit_create_space`.
      const hasMaterializedPersonal = rawSpaces.some(
        (s) => s.isPersonal && s.rootResourceHex.length > 0,
      );
      if (!hasMaterializedPersonal && devices.length <= 1 && status.hasSealedRoot) {
        try {
          await ensurePersonalSpaceInitialized(
            bridge,
            activeNodeId,
            status.identity.userHex,
            status.identity.personalSpaceHex,
            activeAccount()?.label ?? null,
          );
          rawSpaces = (
            await bridge.invoke<KernelSpaceInfo[]>("list_spaces", { nodeId: activeNodeId })
          ).result;
        } catch {
          // Best-effort boot recovery; leave rawSpaces as-is if already synced or locked.
        }
      }
      const spaceList = await enrichSpacesWithMeta(bridge, activeNodeId, rawSpaces);
      setSpaces(spaceList);
      const accountId = workspace()?.activeAccountId;
      if (accountId) {
        void flushPendingJoinProfiles(
          bridge,
          activeNodeId,
          accountId,
          status.identity.userHex,
          spaceList,
        ).catch(() => {});
      }
      return spaceList;
    }
    setActiveIsManagementHost(false);
    setSpaces([]);
    return [];
  };

  const applyWorkspaceSnapshot = async (ws: AccountsWorkspace) => {
    setWorkspace(ws);
    setPreferences({
      ...DEFAULT_PREFS,
      ...ws.preferences,
      network: {
        ...DEFAULT_PREFS.network,
        ...ws.preferences?.network,
      },
    });
    setHostAssets({});
    const active =
      ws.accounts.find((a) => a.accountId === ws.activeAccountId) ?? ws.accounts[0] ?? null;
    if (active && active.nodeState.kind === "open") {
      setBootError(null);
      setBootErrorCode(null);
      setNodeId(active.nodeState.nodeId);
      await refreshNodeState(active.nodeState.nodeId);
      setBootState("ready");
    } else if (active && active.nodeState.kind === "failed") {
      setNodeId(null);
      setNodeStatus(null);
      setSpaces([]);
      setBootErrorCode(active.nodeState.error.code);
      setBootError(
        active.nodeState.error.code === "StorageBusy"
          ? messages().storageBusyMessage
          : `${active.nodeState.error.code}: ${active.nodeState.error.message}`,
      );
      setBootState("error");
    } else {
      setNodeId(null);
      setNodeStatus(null);
      setSpaces([]);
      setBootState("ready");
    }
  };

  // Web multi-tab clean lock handover via BroadcastChannel (strictly user-triggered from Tab B)
  createEffect(() => {
    if (bridge.kind !== "web" || typeof BroadcastChannel === "undefined") return;
    const dir = rootDir();
    if (!dir) return;
    const channel = new BroadcastChannel(`spacekernel-tab-lock:${dir}`);
    channel.onmessage = (ev: MessageEvent<unknown>) => {
      const data = ev.data as { kind?: string; requestId?: string } | null;
      if (!data || data.kind !== "takeover-request" || !data.requestId) return;
      const activeId = nodeId();
      if (activeId === null && bootState() !== "ready") return;
      const reqId = data.requestId;
      void (async () => {
        try {
          if (activeId !== null) {
            await bridge.invoke("close_node", { nodeId: activeId }).catch(() => {});
          }
        } finally {
          webPushEpoch += 1;
          clearReconciledWebPushCache();
          setNotificationRoute(null);
          bridge.releaseForHandover?.();
          setNodeId(null);
          setNodeStatus(null);
          setSpaces([]);
          setHandoverTakenAway(true);
          setBootErrorCode("StorageBusy");
          setBootError(messages().storageMovedMessage);
          setBootState("error");
          channel.postMessage({ kind: "takeover-released", requestId: reqId });
        }
      })();
    };
    onCleanup(() => {
      channel.close();
    });
  });

  const handleTakeoverHere = async () => {
    if (takingOver() || bridge.kind !== "web") return;
    setTakingOver(true);
    setHandoverTakenAway(false);
    try {
      if (typeof BroadcastChannel !== "undefined") {
        const dir = rootDir();
        const requestId = `takeover-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        const channel = new BroadcastChannel(`spacekernel-tab-lock:${dir}`);
        try {
          await new Promise<void>((resolve) => {
            const timer = window.setTimeout(resolve, 2500);
            channel.onmessage = (ev: MessageEvent<unknown>) => {
              const data = ev.data as { kind?: string; requestId?: string } | null;
              if (data?.kind === "takeover-released" && data.requestId === requestId) {
                window.clearTimeout(timer);
                resolve();
              }
            };
            channel.postMessage({ kind: "takeover-request", requestId });
          });
        } finally {
          channel.close();
        }
      }
      bridge.releaseForHandover?.();
      await bootWorkspace();
    } finally {
      setTakingOver(false);
    }
  };

  const bootWorkspace = async () => {
    setBootState("loading");
    setBootError(null);
    setBootErrorCode(null);
    setHandoverTakenAway(false);
    try {
      if (bridge.remoteAuth) {
        const authStatus = await bridge.remoteAuth.status();
        if (!authStatus.authenticated) {
          setNodeId(null);
          setNodeStatus(null);
          setSpaces([]);
          setBootState("auth_required");
          return;
        }
      }
      await bridge.init();
      const dir = await bridge.defaultRootDir();
      setRootDir(dir);
      const ws = (
        await bridge.invoke<AccountsWorkspace>("open_accounts_workspace", {
          rootDir: dir,
        })
      ).result;
      await applyWorkspaceSnapshot(ws);
    } catch (err) {
      if (err instanceof HostClientError && err.code === "SessionInvalidated" && bridge.remoteAuth) {
        setNodeId(null);
        setNodeStatus(null);
        setSpaces([]);
        setBootState("auth_required");
        return;
      }
      if (err instanceof HostClientError) {
        setBootErrorCode(err.code);
        setBootError(
          err.code === "StorageBusy" ? messages().storageBusyMessage : err.message,
        );
      } else {
        setBootError(err instanceof Error ? err.message : String(err));
      }
      setBootState("error");
    }
  };

  const handleUpdatePreferences = async (next: ClientPreferences): Promise<ClientPreferences> => {
    const prev = preferences();
    setPreferences(next);
    try {
      const saved = (
        await bridge.invoke<ClientPreferences>("update_client_preferences", {
          rootDir: rootDir(),
          preferences: next,
        })
      ).result;
      setPreferences(saved);
      return saved;
    } catch (err) {
      setPreferences(prev);
      throw err;
    }
  };

  const handleToggleTheme = () => {
    const nextMode = isDark() ? "light" : "dark";
    void handleUpdatePreferences({ ...preferences(), themeMode: nextMode }).catch(() => {});
  };

  const handleToggleLocale = () => {
    const nextLocale = resolvedLocale() === "zh" ? "enUs" : "zhCn";
    void handleUpdatePreferences({ ...preferences(), locale: nextLocale }).catch(() => {});
  };

  const handleSwitchAccount = async (accountId: string) => {
    const prevNodeId = nodeId();
    cancelAllHostOperations();
    await teardownWebPushForAccountChange(prevNodeId);
    clearCachedInviteBundlesForNode();
    clearTrackedSpaceMetaCache();
    clearPendingJoinProfilesCache();
    await bridge.teardownForAccountSwitch?.().catch(() => {});
    setNodeId(null);
    await bridge.invoke<string>("set_active_account", {
      rootDir: rootDir(),
      accountId,
    });
    const ws = (
      await bridge.invoke<AccountsWorkspace>("open_accounts_workspace", {
        rootDir: rootDir(),
      })
    ).result;
    await applyWorkspaceSnapshot(ws);
  };

  const handleAddAccount = async () => {
    const prevNodeId = nodeId();
    cancelAllHostOperations();
    await teardownWebPushForAccountChange(prevNodeId);
    clearCachedInviteBundlesForNode();
    clearTrackedSpaceMetaCache();
    clearPendingJoinProfilesCache();
    await bridge.teardownForAccountSwitch?.().catch(() => {});
    setNodeId(null);
    const created = (
      await bridge.invoke<AccountSessionInfo>("create_account_slot", {
        rootDir: rootDir(),
      })
    ).result;
    await bridge.invoke<string>("set_active_account", {
      rootDir: rootDir(),
      accountId: created.accountId,
    });
    const ws = (
      await bridge.invoke<AccountsWorkspace>("open_accounts_workspace", {
        rootDir: rootDir(),
      })
    ).result;
    await applyWorkspaceSnapshot(ws);
  };

  const handleRenameAccount = async (accountId: string, label: string | null) => {
    await bridge.invoke<string | null>("rename_account", {
      rootDir: rootDir(),
      accountId,
      label,
    });
    const ws = (
      await bridge.invoke<AccountsWorkspace>("open_accounts_workspace", {
        rootDir: rootDir(),
      })
    ).result;
    setWorkspace(ws);
  };

  const handleRemoveAccount = async (accountId: string) => {
    const wasActive = workspace()?.activeAccountId === accountId;
    clearPendingJoinProfilesCache(accountId);
    if (wasActive) {
      const prevNodeId = nodeId();
      cancelAllHostOperations();
      await teardownWebPushForAccountChange(prevNodeId);
      clearCachedInviteBundlesForNode();
      clearTrackedSpaceMetaCache();
      await bridge.teardownForAccountSwitch?.().catch(() => {});
      setNodeId(null);
    }
    const ws = (
      await bridge.invoke<AccountsWorkspace>("remove_account", {
        rootDir: rootDir(),
        accountId,
      })
    ).result;
    if (wasActive) {
      await applyWorkspaceSnapshot(ws);
    } else {
      setWorkspace(ws);
    }
  };

  const defaultOwner = (pid?: number | null): HostOperationOwner => ({
    nodeId: nodeId(),
    pid: pid ?? null,
  });

  const uiModals: HostUiModalsDelegate = {
    requestPermissionPrompt: (request, owner) =>
      hostOps.runModal<PermissionPromptResult>({
        kind: "permission_prompt",
        owner: owner ?? defaultOwner(request.pid),
        open: (resolve) => setPermPrompt({ request, resolve }),
        closeUi: () => setPermPrompt(null),
        cancelValue: { decision: "deny" },
      }),
    confirmHostPermissionChange: (request, owner) =>
      hostOps.runModal<boolean>({
        kind: "host_permission_confirm",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setHostPermConfirm({ request, resolve }),
        closeUi: () => setHostPermConfirm(null),
        cancelValue: false,
      }),
    showPackageApproval: (request, owner) =>
      hostOps.runModal<PackageApprovalResult | null>({
        kind: "package_approval",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setPackagePrompt({ request, resolve }),
        closeUi: () => setPackagePrompt(null),
        cancelValue: null,
      }),
    confirmPackageAction: (request, owner) =>
      hostOps.runModal<boolean>({
        kind: "package_action_confirm",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setPackageActionConfirm({ request, resolve }),
        closeUi: () => setPackageActionConfirm(null),
        cancelValue: false,
      }),
    pickPortalHandles: async (request, owner) => {
      const opOwner = owner ?? defaultOwner(request.pid);
      if (request.source === "device") {
        return hostOps.runAsync<PortalPickResult | null>({
          kind: "portal_pick_device",
          owner: opOwner,
          cancelValue: null,
          task: () => triggerDevicePick(bridge, nodeId(), request),
        });
      }
      return hostOps.runModal<PortalPickResult | null>({
        kind: "portal_pick",
        owner: opOwner,
        open: (resolve) => setPortalPickPrompt({ request, resolve }),
        closeUi: () => setPortalPickPrompt(null),
        cancelValue: null,
      });
    },
    showOpenWithChooser: (resolution, owner) =>
      hostOps.runModal<OpenWithChoice | null>({
        kind: "open_with",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setOpenWithPrompt({ resolution, resolve }),
        closeUi: () => setOpenWithPrompt(null),
        cancelValue: null,
      }),
    showTrustedInvite: (request, owner) =>
      hostOps.runModal<TrustedInviteResult | null>({
        kind: "trusted_invite",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setInvitePrompt({ request, resolve }),
        closeUi: () => setInvitePrompt(null),
        cancelValue: null,
      }),
    confirmGovernanceAction: (request, owner) =>
      hostOps.runModal<boolean>({
        kind: "governance_confirm",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setGovConfirm({ request, resolve }),
        closeUi: () => setGovConfirm(null),
        cancelValue: false,
      }),
    confirmExternalUrl: (request, owner) =>
      hostOps.runModal<boolean>({
        kind: "external_url_confirm",
        owner: owner ?? defaultOwner(),
        open: (resolve) => setExternalUrlConfirm({ request, resolve }),
        closeUi: () => setExternalUrlConfirm(null),
        cancelValue: false,
      }),
    openSecurityAction: async (action, spaceHex, owner) => {
      if (action === "safe_mode" || action === "session_rescue") {
        cancelAllHostOperations();
        setSafeMode(true);
        return;
      }
      const opOwner = owner ?? defaultOwner();
      if (action === "create_space") {
        await hostOps.runModal<void>({
          kind: "security_create_space",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setCreateSpaceOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setCreateSpaceOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "join_space") {
        const nid = nodeId();
        if (nid !== null) {
          void refreshJoinDefaultDisplayName(nid);
        }
        await hostOps.runModal<void>({
          kind: "security_join_space",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setJoinSpaceOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setJoinSpaceOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "remove_space" && spaceHex) {
        const target = spaces().find(
          (s) => !s.isPersonal && s.spaceHex.toLowerCase() === spaceHex.toLowerCase(),
        );
        if (!target) return;
        await hostOps.runModal<void>({
          kind: "security_remove_space",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setRemoveSpaceTarget(target);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setRemoveSpaceTarget(null);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "accounts") {
        await hostOps.runModal<void>({
          kind: "security_accounts",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setAccountSwitcherOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setAccountSwitcherOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "devices_pairing") {
        await hostOps.runModal<void>({
          kind: "security_devices_pairing",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setDevicesPairingOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setDevicesPairingOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "export_recovery") {
        await hostOps.runModal<void>({
          kind: "security_export_recovery",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setExportRecoveryOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setExportRecoveryOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "rename_account") {
        await hostOps.runModal<void>({
          kind: "security_rename_account",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setDirectRenameOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setDirectRenameOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "remove_account") {
        await hostOps.runModal<void>({
          kind: "security_remove_account",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setDirectRemoveOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setDirectRemoveOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "blind_dedicated_nodes") {
        await hostOps.runModal<void>({
          kind: "security_blind_dedicated_nodes",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setDedicatedNodesOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setDedicatedNodesOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "blind_access_tokens") {
        await hostOps.runModal<void>({
          kind: "security_blind_access_tokens",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setAccessTokensOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setAccessTokensOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "push_custom_agent") {
        await hostOps.runModal<void>({
          kind: "security_push_custom_agent",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setPushCustomAgentOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setPushCustomAgentOpen(false);
          },
          cancelValue: undefined,
        });
        return;
      }
      if (action === "push_issue_invite") {
        await hostOps.runModal<void>({
          kind: "security_push_issue_invite",
          owner: opOwner,
          open: (resolve) => {
            activeSecurityDialogFinish = () => resolve(undefined);
            setPushIssueInviteOpen(true);
          },
          closeUi: () => {
            activeSecurityDialogFinish = null;
            setPushIssueInviteOpen(false);
          },
          cancelValue: undefined,
        });
      }
    },
  };

  const buildPushEnv = () => {
    const web = getWebPushEnvSnapshot();
    return {
      runtimeKind: bridge.kind,
      webPushSupported: bridge.kind === "web" && web.supported,
      iosBrowserNotInstalledPwa: bridge.kind === "web" && web.iosBrowserNotInstalledPwa,
      notificationPermission: bridge.kind === "web" ? web.permission : ("unsupported" as const),
    };
  };

  const reconcileActiveWebPush = async () => {
    if (bridge.kind !== "web") return;
    const activeId = nodeId();
    const st = nodeStatus();
    if (activeId === null || !st || st.identity.kind !== "unlocked") return;
    const epoch = webPushEpoch;
    await enqueueWebPushOp(async () => {
      if (!isWebPushCurrent(epoch, activeId)) return;
      try {
        const clientStatus = await invokePushGetClientStatus(bridge, activeId);
        if (!isWebPushCurrent(epoch, activeId)) return;
        await reconcileWebPushOnForeground(bridge, activeId, clientStatus, {
          isStillCurrent: () => isWebPushCurrent(epoch, activeId),
        });
      } catch {
        // Best-effort foreground reconciliation; never interrupt the UI.
      }
    });
  };

  const requestWebPushPermissionViaModal = (
    owner?: HostOperationOwner,
  ): Promise<NotificationPermissionState> =>
    hostOps.runModal<NotificationPermissionState>({
      kind: "push_notification_permission",
      owner: owner ?? defaultOwner(),
      open: (resolve) => setPushPermissionPrompt({ resolve }),
      closeUi: () => setPushPermissionPrompt(null),
      cancelValue: getNotificationPermissionState(),
    });

  const makePushControl = (activeNodeId: number) => ({
    getStatus: async () => {
      const epoch = webPushEpoch;
      return enqueueWebPushOp(async () => {
        let client = await invokePushGetClientStatus(bridge, activeNodeId);
        if (bridge.kind === "web" && client.enabled && isWebPushCurrent(epoch, activeNodeId)) {
          client = await reconcileWebPushOnForeground(bridge, activeNodeId, client, {
            isStillCurrent: () => isWebPushCurrent(epoch, activeNodeId),
          });
        }
        return { client, env: buildPushEnv() };
      });
    },
    setPreferences: async (
      patch: {
        enabled?: boolean;
        previewEnabled?: boolean;
        includePersonalOnThirdParty?: boolean;
      },
      owner?: HostOperationOwner,
      assertModalAllowed?: () => void,
    ) => {
      const epoch = webPushEpoch;
      if (bridge.kind === "web" && patch.enabled === true) {
        const webEnv = getWebPushEnvSnapshot();
        if (webEnv.iosBrowserNotInstalledPwa) {
          throw new HostClientError(
            "Unsupported",
            "Add this app to your Home Screen first to enable notifications on iOS.",
          );
        }
        if (!webEnv.supported) {
          throw new HostClientError(
            "Unsupported",
            "Background notifications are not supported in this browser.",
          );
        }
        let permission = getNotificationPermissionState();
        if (permission === "default") {
          // Open a top-level host modal so `Notification.requestPermission()` runs inside
          // a genuine top-level user gesture (required by iOS Safari 16.4+ PWAs and Firefox).
          assertModalAllowed?.();
          permission = await requestWebPushPermissionViaModal(owner);
        }
        if (permission !== "granted") {
          const current = await invokePushGetClientStatus(bridge, activeNodeId);
          return { client: current, env: buildPushEnv() };
        }
      }

      return enqueueWebPushOp(async () => {
        if (!isWebPushCurrent(epoch, activeNodeId)) {
          const current = await invokePushGetClientStatus(bridge, activeNodeId);
          return { client: current, env: buildPushEnv() };
        }
        if (bridge.kind === "web" && patch.enabled === false) {
          clearReconciledWebPushCache(activeNodeId);
          await unsubscribeWebPush();
          if (!isWebPushCurrent(epoch, activeNodeId)) {
            const current = await invokePushGetClientStatus(bridge, activeNodeId);
            return { client: current, env: buildPushEnv() };
          }
          try {
            await invokePushUpdateDeviceSubscription(bridge, activeNodeId, null);
          } catch {
            // Proceed to disable preferences even if push runtime was already unconfigured.
          }
        }

        let client = await invokePushSetPreferences(bridge, activeNodeId, patch);

        if (bridge.kind === "web" && client.enabled && isWebPushCurrent(epoch, activeNodeId)) {
          const targetKeyHex = resolveTargetRelayKeyHex(client);
          if (targetKeyHex) {
            try {
              const target = await subscribeWebPush(targetKeyHex, { skipPermissionPrompt: true });
              if (isWebPushCurrent(epoch, activeNodeId)) {
                client = await invokePushUpdateDeviceSubscription(bridge, activeNodeId, target);
              }
            } catch {
              // Keep enabled preference persisted; foreground reconciliation retries once ready.
            }
          }
        }
        return { client, env: buildPushEnv() };
      });
    },
    setMutedDomain: async (domainId: string, muted: boolean) => {
      const client = await invokePushSetMutedDomain(bridge, activeNodeId, domainId, muted);
      return { client, env: buildPushEnv() };
    },
    triggerSync: async () => {
      const epoch = webPushEpoch;
      return enqueueWebPushOp(async () => {
        let client = await invokePushGetClientStatus(bridge, activeNodeId);
        if (bridge.kind === "web" && client.enabled && isWebPushCurrent(epoch, activeNodeId)) {
          client = await reconcileWebPushOnForeground(bridge, activeNodeId, client, {
            isStillCurrent: () => isWebPushCurrent(epoch, activeNodeId),
          });
        }
        try {
          client = await invokePushTriggerSync(bridge, activeNodeId);
        } catch {
          // Return latest status snapshot if sync is temporarily unreachable.
        }
        return { client, env: buildPushEnv() };
      });
    },
  });

  onMount(() => {
    const mediaQuery = window.matchMedia?.("(prefers-color-scheme: dark)");
    const onSchemeChange = (ev: MediaQueryListEvent) => setSystemDark(ev.matches);
    mediaQuery?.addEventListener("change", onSchemeChange);

    const onResize = () => {
      setViewport({
        width: window.innerWidth || 1280,
        height: window.innerHeight || 800,
      });
    };
    window.addEventListener("resize", onResize);

    const unsubVersion = bridge.onVersionMismatch?.((latestBuildId) => {
      void resolveWebBuildUpdate(currentWebVersion(), latestBuildId).then((upd) => {
        applyDetectedUpdate(upd);
      });
    });
    const unsubUnauthorized = bridge.remoteAuth?.onUnauthorized(() => {
      webPushEpoch += 1;
      clearReconciledWebPushCache();
      cancelAllHostOperations();
      setNodeId(null);
      setNodeStatus(null);
      setSpaces([]);
      setBootState("auth_required");
    });

    let unsubNativeSafeMode: (() => void) | null = null;
    if (bridge.kind === "tauri" && bridge.onNativeSafeMode) {
      void bridge
        .onNativeSafeMode(() => {
          cancelAllHostOperations();
          setSafeMode(true);
        })
        .then((fn) => {
          unsubNativeSafeMode = fn;
        });
    }

    const hostDebug = {
      openDemoPermissionModal: () =>
        uiModals.requestPermissionPrompt({
          pid: 1,
          appName: "Files",
          target: { kind: "httpEndpoint", scheme: "https", host: "example.com", port: 443 },
          reason: "Connect to external endpoint to verify Top-Layer modal isolation.",
          approvalId: "demo-approval",
        }),
      enterSafeMode: () => {
        cancelAllHostOperations();
        setSafeMode(true);
      },
      exitSafeMode: () => setSafeMode(false),
      runtimeKind: bridge.kind,
    };
    const isDevBuild = Boolean(import.meta.env.DEV);
    if (isDevBuild) {
      (window as unknown as Record<string, unknown>).__spaceHostDebug = hostDebug;
    }

    void (async () => {
      const selftestEnabled = await checkDesktopSelftestEnabled();
      if (selftestEnabled) {
        (window as unknown as Record<string, unknown>).__spaceHostDebug = hostDebug;
        setBootState("ready");
        await runDesktopIsolationSelftest({
          openDemoModal: () => {
            void hostDebug.openDemoPermissionModal().catch(() => {});
          },
          closeDemoModal: () => {
            hostOps.cancelAll();
          },
          enterSafeMode: () => {
            cancelAllHostOperations();
            setSafeMode(true);
          },
        });
        return;
      }
      await bootWorkspace();
      if (bridge.kind === "web") {
        // Handle cold-start navigation from Service Worker `clients.openWindow(routeRef)`,
        // skipping static host entry paths and preserving host-owned query params + hash.
        const coldStart = extractColdStartNotificationRoute(
          window.location.pathname,
          window.location.search,
          window.location.hash,
        );
        if (coldStart) {
          notificationRouteSeq += 1;
          setNotificationRoute({ seq: notificationRouteSeq, routeRef: coldStart.routeRef });
          try {
            window.history.replaceState(window.history.state, "", coldStart.normalizedUrl);
          } catch {
            // Ignore history restrictions in constrained contexts.
          }
        }
        if (typeof navigator !== "undefined" && navigator.storage?.persisted) {
          try {
            const persisted = await navigator.storage.persisted();
            setStoragePersistence(persisted ? "granted" : "denied");
          } catch {
            setStoragePersistence("unsupported");
          }
        }
        pwaHandle = registerHostServiceWorker({
          onUpdateReady: () => {
            void resolveWebBuildUpdate(currentWebVersion(), "sw-waiting").then((upd) => {
              applyDetectedUpdate(upd);
            });
          },
          onNotificationClick: (routeRef) => {
            try {
              window.focus();
            } catch {
              // Ignore window focus restrictions.
            }
            notificationRouteSeq += 1;
            setNotificationRoute({ seq: notificationRouteSeq, routeRef });
          },
          onPushSubscriptionChanged: () => {
            clearReconciledWebPushCache();
            void reconcileActiveWebPush();
          },
        });
      }
      void runAppUpdateCheck(true);
    })();

    const updatePollTimer = window.setInterval(() => {
      void runAppUpdateCheck(false);
    }, 30 * 60 * 1000);

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void reconcileActiveWebPush();
        void runAppUpdateCheck(false);
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    onCleanup(() => {
      window.clearInterval(updatePollTimer);
      cancelAllHostOperations();
      delete (window as unknown as Record<string, unknown>).__spaceHostDebug;
      mediaQuery?.removeEventListener("change", onSchemeChange);
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      unsubVersion?.();
      unsubUnauthorized?.();
      pwaHandle?.dispose();
      unsubNativeSafeMode?.();
    });
  });

  const identityKind = createMemo(() => nodeStatus()?.identity.kind ?? null);
  const isIdentityUnlocked = createMemo(() => identityKind() === "unlocked");
  const isIdentityUninitialized = createMemo(() => identityKind() === "uninitialized");
  const isIdentityLocked = createMemo(() => identityKind() === "locked");

  createEffect(() => {
    const activeId = nodeId();
    const unlocked = isIdentityUnlocked();
    if (bridge.kind !== "web" || activeId === null || !unlocked) return;
    void reconcileActiveWebPush();
  });

  const handleExitSafeMode = () => {
    setSafeMode(false);
    setRescueSession(false);
    clearSafeModeUrlMarkers();
    if (nodeId() === null || nodeStatus() === null) {
      void bootWorkspace();
    }
  };

  const handleRetryUnlock = async () => {
    const activeId = nodeId();
    if (activeId === null || unlocking()) return;
    setUnlocking(true);
    setLockedError(null);
    try {
      await bridge.invoke("unlock_node", { nodeId: activeId });
      await refreshNodeState(activeId);
    } catch (err) {
      setLockedError(err instanceof Error ? err.message : String(err));
    } finally {
      setUnlocking(false);
    }
  };

  return (
    <div class="w-full h-full relative" data-host-runtime={bridge.kind}>
      <Show when={updateBannerVisible() && pendingUpdate()}>
        {(upd) => (
          <div
            data-testid="version-mismatch-banner"
            class="fixed top-3 left-1/2 -translate-x-1/2 z-[9999] flex items-center gap-2.5 pl-4 pr-2 py-1.5 rounded-full border text-sm font-medium max-w-[calc(100vw-1.5rem)]"
            style={{
              background: "var(--ui-surface-floating)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <span class="truncate">
              {upd().latestVersion
                ? messages().updateAvailableVersionTitle.replace(
                    "{version}",
                    upd().latestVersion ?? "",
                  )
                : messages().updateAvailableTitle}
            </span>
            <button
              type="button"
              data-testid="app-update-open-modal"
              class="inline-flex shrink-0 items-center gap-1.5 px-3 h-7 rounded-full text-xs font-semibold cursor-pointer"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
              onClick={() => {
                setUpdateError(null);
                setUpdateModalOpen(true);
              }}
            >
              <RefreshCw size={12} />
              <span>{messages().updateAvailableAction}</span>
            </button>
            <button
              type="button"
              aria-label={messages().updateBannerDismiss}
              class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full transition-colors cursor-pointer hover:bg-ui-surface-high"
              style={{ color: "var(--ui-muted)" }}
              onClick={() => {
                setDismissedUpdateKey(upd().key);
              }}
            >
              <X size={14} />
            </button>
          </div>
        )}
      </Show>

      <Show when={bootState() === "loading"}>
        <div
          class="w-full h-dvh flex flex-col items-center justify-center gap-4 px-6"
          style={{ background: "var(--ui-bg)", color: "var(--ui-muted)" }}
        >
          <img src="/favicon.svg" alt="" class="w-10 h-10 animate-pulse" />
          <p class="text-sm font-medium">{messages().bootLoading}</p>
        </div>
      </Show>

      <Show when={bootState() === "auth_required" && bridge.remoteAuth}>
        {(remoteAuth) => (
          <RemoteAuthScreen
            remoteAuth={remoteAuth()}
            messages={messages()}
            onAuthenticated={() => void bootWorkspace()}
          />
        )}
      </Show>

      <Show when={bootState() === "error"}>
        <div
          class="w-full h-dvh flex flex-col items-center justify-center px-6"
          style={{ background: "var(--ui-bg)", color: "var(--ui-ink)" }}
        >
          <div
            class="w-full max-w-md rounded-2xl border p-6 space-y-4"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <h1 class="text-lg font-semibold">{messages().bootErrorTitle}</h1>
            <p class="text-sm break-words" style={{ color: "var(--ui-error)" }}>
              {bootErrorCode() === "StorageBusy"
                ? handoverTakenAway()
                  ? messages().storageMovedMessage
                  : messages().storageBusyMessage
                : bootError()}
            </p>
            <Show
              when={
                bootErrorCode() === "KeyHostUnavailable" ||
                (bootError() ?? "").includes("KeyHostUnavailable")
              }
            >
              <p
                class="text-xs leading-relaxed rounded-xl px-3.5 py-2.5"
                style={{
                  background: "var(--ui-surface-low)",
                  color: "var(--ui-muted)",
                }}
              >
                {messages().keyHostUnavailableHint}
              </p>
            </Show>
            <div class="flex flex-wrap justify-end gap-2.5">
              <Show when={(workspace()?.accounts.length ?? 0) > 1}>
                <button
                  type="button"
                  class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                  style={{ "border-color": "var(--ui-border)" }}
                  onClick={() => setAccountSwitcherOpen(true)}
                >
                  {messages().switchAccount}
                </button>
              </Show>
              <button
                type="button"
                class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                style={{ "border-color": "var(--ui-border)" }}
                onClick={() => {
                  setNotificationRoute(null);
                  setSafeMode(true);
                  setBootState("ready");
                }}
              >
                {messages().openSafeMode}
              </button>
              <Show when={bridge.kind === "web" && bootErrorCode() === "StorageBusy"}>
                <button
                  type="button"
                  data-testid="storage-takeover-btn"
                  disabled={takingOver()}
                  class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                  style={{
                    background: "var(--ui-primary)",
                    color: "var(--ui-on-primary)",
                  }}
                  onClick={() => void handleTakeoverHere()}
                >
                  {takingOver() ? messages().storageTakingOver : messages().storageTakeoverAction}
                </button>
              </Show>
              <button
                type="button"
                class={
                  bridge.kind === "web" && bootErrorCode() === "StorageBusy"
                    ? "px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                    : "px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
                }
                style={
                  bridge.kind === "web" && bootErrorCode() === "StorageBusy"
                    ? { "border-color": "var(--ui-border)" }
                    : {
                        background: "var(--ui-primary)",
                        color: "var(--ui-on-primary)",
                      }
                }
                onClick={() => void bootWorkspace()}
              >
                {messages().retry}
              </button>
            </div>
          </div>
        </div>
      </Show>

      <Show when={bootState() === "ready" && safeMode()}>
        <SafeModeView
          bridge={bridge}
          nodeId={nodeId()}
          rootDir={workspace()?.rootDir ?? rootDir()}
          nodeStatus={nodeStatus()}
          messages={messages()}
          onExitSafeMode={handleExitSafeMode}
          onEnterRescueSession={() => {
            setNotificationRoute(null);
            setSafeMode(false);
            setRescueSession(true);
          }}
        />
      </Show>

      <Show
        when={bootState() === "ready" && !safeMode() && isIdentityLocked() && nodeId() !== null}
      >
        <div
          data-testid="locked-account-screen"
          class="w-full h-dvh flex flex-col items-center justify-center px-6"
          style={{ background: "var(--ui-bg)", color: "var(--ui-ink)" }}
        >
          <div
            class="w-full max-w-md rounded-2xl border p-6 space-y-4"
            style={{
              background: "var(--ui-surface)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <h1 class="text-lg font-semibold">{messages().lockedTitle}</h1>
            <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {messages().lockedSubtitle}
            </p>
            <Show when={lockedError()}>
              <p
                role="alert"
                class="text-sm rounded-xl px-3.5 py-2.5 break-words"
                style={{
                  background: "var(--ui-error-container)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                {lockedError()}
              </p>
            </Show>
            <Show
              when={
                bridge.kind === "tauri" &&
                (lockedError() ?? "").toLowerCase().includes("key")
              }
            >
              <p
                class="text-xs leading-relaxed rounded-xl px-3.5 py-2.5"
                style={{
                  background: "var(--ui-surface-low)",
                  color: "var(--ui-muted)",
                }}
              >
                {messages().keyHostUnavailableHint}
              </p>
            </Show>
            <div class="flex flex-wrap justify-end gap-2.5">
              <Show when={(workspace()?.accounts.length ?? 0) > 1}>
                <button
                  type="button"
                  class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                  style={{ "border-color": "var(--ui-border)" }}
                  onClick={() => setAccountSwitcherOpen(true)}
                >
                  {messages().switchAccount}
                </button>
              </Show>
              <button
                type="button"
                class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
                style={{ "border-color": "var(--ui-border)" }}
                onClick={() => {
                  setNotificationRoute(null);
                  setSafeMode(true);
                }}
              >
                {messages().openSafeMode}
              </button>
              <button
                type="button"
                disabled={unlocking()}
                class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
                style={{
                  background: "var(--ui-primary)",
                  color: "var(--ui-on-primary)",
                }}
                onClick={() => void handleRetryUnlock()}
              >
                {messages().lockedRetry}
              </button>
            </div>
          </div>
        </div>
      </Show>

      <Show
        when={
          bootState() === "ready" &&
          !safeMode() &&
          isIdentityUninitialized() &&
          nodeId() !== null
        }
      >
        <OnboardingScreen
          bridge={bridge}
          nodeId={nodeId()!}
          accounts={workspace()?.accounts ?? []}
          messages={messages()}
          isDark={isDark()}
          locale={resolvedLocale()}
          onToggleTheme={handleToggleTheme}
          onToggleLocale={handleToggleLocale}
          onEnterSafeMode={() => setSafeMode(true)}
          onOpenAccountSwitcher={() => setAccountSwitcherOpen(true)}
          onSwitchToAccount={handleSwitchAccount}
          onIdentityReady={async () => {
            const id = nodeId();
            if (id !== null) {
              await refreshNodeState(id);
            }
            const ws = (
              await bridge.invoke<AccountsWorkspace>("open_accounts_workspace", {
                rootDir: rootDir(),
              })
            ).result;
            setWorkspace(ws);
          }}
        />
      </Show>

      <Show
        when={bootState() === "ready" && !safeMode() && isIdentityUnlocked() && nodeId() !== null}
      >
        <Show when={rescueSession()}>
          <div
            data-testid="rescue-session-banner"
            class="fixed top-2.5 left-1/2 -translate-x-1/2 z-[9998] flex items-center gap-3 px-4 py-1.5 rounded-full border text-xs font-semibold"
            style={{
              background: "var(--ui-error-container)",
              color: "var(--ui-on-error-container)",
              "border-color": "var(--ui-border)",
              "box-shadow": "var(--ui-shadow-md)",
            }}
          >
            <span>{messages().safeModeBanner}</span>
            <button
              type="button"
              class="px-2.5 h-6 rounded-full text-xs font-semibold cursor-pointer"
              style={{
                background: "var(--ui-surface)",
                color: "var(--ui-ink)",
              }}
              onClick={handleExitSafeMode}
            >
              {messages().returnNormalSession}
            </button>
          </div>
        </Show>
        <Show
          when={
            nodeId() !== null ? `${nodeId()}-${rescueSession() ? "rescue" : "normal"}` : null
          }
          keyed
        >
          {(_stageKey) => {
            const activeNodeId = nodeId()!;
            return (
              <HostStage
                bridge={bridge}
                nodeId={activeNodeId}
                rootDir={rootDir()}
                workspace={workspace()}
                inert={hasActiveTopModal()}
                safeMode={rescueSession()}
                isDark={isDark()}
                effectiveUiScale={effectiveUiScale()}
                tokens={tokens()}
                appEnv={appEnv()}
                preferences={preferences()}
                spaces={spaces()}
                onUpdatePreferences={handleUpdatePreferences}
                onSpacesDirty={async () => refreshNodeState(activeNodeId)}
                onFlushPendingJoinProfiles={async () => runFlushPendingJoinProfiles(activeNodeId)}
                onHostAssetUpdated={(slot, asset) => {
                  setHostAssets((prev) => {
                    const cur = prev[slot] ?? null;
                    if (asset === null && cur === null) return prev;
                    if (
                      asset !== null &&
                      cur !== null &&
                      cur.revision === asset.revision &&
                      cur.sizeBytes === asset.sizeBytes &&
                      cur.mime === asset.mime &&
                      cur.fileName === asset.fileName
                    ) {
                      return prev;
                    }
                    const next = { ...prev };
                    if (asset) next[slot] = asset;
                    else delete next[slot];
                    return next;
                  });
                }}
                onSafeModeTriggered={() => {
                  cancelAllHostOperations();
                  setSafeMode(true);
                }}
                onCancelPidOperations={(opNodeId, pid) => {
                  hostOps.cancelForPid(opNodeId, pid);
                }}
                pushControl={makePushControl(activeNodeId)}
                notificationRoute={notificationRoute()}
                onNotificationRouteHandled={(seq) => {
                  setNotificationRoute((cur) => (cur && cur.seq === seq ? null : cur));
                }}
                uiModals={uiModals}
              />
            );
          }}
        </Show>
      </Show>

      {/* Trusted Top-Layer Host Modals */}
      <PermissionGrantDialog
        request={permPrompt()?.request ?? null}
        spaces={spaces()}
        locale={resolvedLocale()}
        messages={messages()}
        onDecide={(res) => {
          const cur = permPrompt();
          if (!cur) return;
          setPermPrompt(null);
          cur.resolve(res);
        }}
      />

      <HostPermissionConfirmDialog
        request={hostPermConfirm()?.request ?? null}
        locale={resolvedLocale()}
        messages={messages()}
        onResolve={(ok) => {
          const cur = hostPermConfirm();
          if (!cur) return;
          setHostPermConfirm(null);
          cur.resolve(ok);
        }}
      />

      <PackageApprovalDialog
        request={packagePrompt()?.request ?? null}
        spaces={spaces()}
        locale={resolvedLocale()}
        messages={messages()}
        onResolve={(res) => {
          const cur = packagePrompt();
          if (!cur) return;
          cur.resolve(res);
        }}
      />

      <PackageActionConfirmDialog
        request={packageActionConfirm()?.request ?? null}
        messages={messages()}
        onResolve={(ok) => {
          const cur = packageActionConfirm();
          if (!cur) return;
          cur.resolve(ok);
        }}
      />

      <PortalPickerDialog
        request={portalPickPrompt()?.request ?? null}
        bridge={bridge}
        nodeId={nodeId()}
        spaces={spaces()}
        messages={messages()}
        onResolve={(res) => {
          const cur = portalPickPrompt();
          if (!cur) return;
          setPortalPickPrompt(null);
          cur.resolve(res);
        }}
      />

      <OpenWithDialog
        resolution={openWithPrompt()?.resolution ?? null}
        locale={resolvedLocale()}
        messages={messages()}
        onResolve={(res) => {
          const cur = openWithPrompt();
          if (!cur) return;
          setOpenWithPrompt(null);
          cur.resolve(res);
        }}
      />

      <TrustedInviteDialog
        request={invitePrompt()?.request ?? null}
        messages={messages()}
        onResolve={(res) => {
          const cur = invitePrompt();
          if (!cur) return;
          setInvitePrompt(null);
          cur.resolve(res);
        }}
      />

      <GovernanceConfirmDialog
        request={govConfirm()?.request ?? null}
        messages={messages()}
        onResolve={(ok) => {
          const cur = govConfirm();
          if (!cur) return;
          setGovConfirm(null);
          cur.resolve(ok);
        }}
      />

      <ExternalUrlConfirmDialog
        request={externalUrlConfirm()?.request ?? null}
        messages={messages()}
        onResolve={(ok) => {
          const cur = externalUrlConfirm();
          if (!cur) return;
          setExternalUrlConfirm(null);
          cur.resolve(ok);
        }}
      />

      <CreateSpaceDialog
        open={createSpaceOpen()}
        messages={messages()}
        onClose={() => {
          setCreateSpaceOpen(false);
          finishActiveSecurityDialog();
        }}
        onSubmit={async (name) => {
          const nid = nodeId();
          const status = nodeStatus();
          if (nid === null || !status || status.identity.kind !== "unlocked") return;
          await createAndInitializeSpace(bridge, nid, {
            spaceName: name,
            userHex: status.identity.userHex,
            personalSpaceHex: status.identity.personalSpaceHex,
          });
          await refreshNodeState(nid);
        }}
      />

      <JoinSpaceDialog
        open={joinSpaceOpen()}
        messages={messages()}
        defaultDisplayName={joinDefaultDisplayName()}
        pendingInvitations={pendingInvitations()}
        onClose={() => {
          setJoinSpaceOpen(false);
          finishActiveSecurityDialog();
        }}
        onInspectInvitation={async (bundleHex) => {
          try {
            return (
              await bridge.invoke<InvitationBundlePreview>("inspect_invitation_bundle", {
                bundleHex,
              })
            ).result;
          } catch {
            return null;
          }
        }}
        onRefreshPending={async () => {
          const nid = nodeId();
          if (nid !== null) {
            await refreshPendingInvitations(nid);
            await refreshJoinDefaultDisplayName(nid);
          }
        }}
        onDismissPending={async (invitationHex, domainHex) => {
          const nid = nodeId();
          if (nid === null) return;
          await bridge.invoke("cancel_pending_invitation", { nodeId: nid, invitationHex });
          const accountId = workspace()?.activeAccountId;
          const status = nodeStatus();
          const personalSpaceHex =
            status?.identity.kind === "unlocked"
              ? status.identity.personalSpaceHex
              : (spaces().find((s) => s.isPersonal)?.spaceHex ?? null);
          if (accountId) {
            await removePendingJoinProfile(bridge, nid, accountId, personalSpaceHex, domainHex);
          }
        }}
        onSubmit={async ({ bundleHex, displayName, preview }) => {
          const nid = nodeId();
          if (nid === null) return null;
          const claimed = (
            await bridge.invoke<InvitationClaimedInfo>("claim_invitation", {
              nodeId: nid,
              bundleHex,
            })
          ).result;
          const accountId = workspace()?.activeAccountId;
          const status = nodeStatus();
          const personalSpaceHex =
            status?.identity.kind === "unlocked"
              ? status.identity.personalSpaceHex
              : (spaces().find((s) => s.isPersonal)?.spaceHex ?? null);
          const domainHex = claimed.domainHex || preview?.domainHex || "";
          if (
            accountId &&
            domainHex &&
            claimed.phase !== "rejected" &&
            preview?.role !== "Viewer"
          ) {
            await enqueuePendingJoinProfile(
              bridge,
              nid,
              accountId,
              personalSpaceHex,
              domainHex,
              displayName,
              true,
            );
          } else if (accountId && domainHex && claimed.phase === "rejected") {
            await removePendingJoinProfile(bridge, nid, accountId, personalSpaceHex, domainHex);
          }
          await refreshNodeState(nid);
          await refreshPendingInvitations(nid);
          return claimed;
        }}
      />

      <RemoveSpaceDialog
        spaceName={removeSpaceTarget()?.name ?? null}
        messages={messages()}
        onClose={() => {
          setRemoveSpaceTarget(null);
          finishActiveSecurityDialog();
        }}
        onConfirm={async () => {
          const nid = nodeId();
          const sp = removeSpaceTarget();
          if (nid === null || !sp) return;
          await bridge.invoke("remove_space", { nodeId: nid, spaceHex: sp.spaceHex });
          await refreshNodeState(nid);
        }}
      />

      <AccountSwitcherDialog
        open={accountSwitcherOpen()}
        workspace={workspace()}
        activeAccountIsManagementHost={activeIsManagementHost()}
        messages={messages()}
        onClose={() => {
          setAccountSwitcherOpen(false);
          finishActiveSecurityDialog();
        }}
        onSwitchAccount={handleSwitchAccount}
        onAddAccount={handleAddAccount}
        onRenameAccount={handleRenameAccount}
        onRemoveAccount={handleRemoveAccount}
      />

      <RenameAccountDialog
        open={directRenameOpen()}
        initialLabel={activeAccount()?.label ?? ""}
        messages={messages()}
        onClose={() => {
          setDirectRenameOpen(false);
          finishActiveSecurityDialog();
        }}
        onSubmit={async (label) => {
          const acct = activeAccount();
          if (!acct) return;
          await handleRenameAccount(acct.accountId, label);
        }}
      />

      <RemoveAccountDialog
        open={directRemoveOpen()}
        account={activeAccount()}
        isManagementHost={activeIsManagementHost()}
        messages={messages()}
        onClose={() => {
          setDirectRemoveOpen(false);
          finishActiveSecurityDialog();
        }}
        onConfirm={async () => {
          const acct = activeAccount();
          if (!acct) return;
          await handleRemoveAccount(acct.accountId);
        }}
      />

      <DevicesPairingDialog
        open={devicesPairingOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        messages={messages()}
        onClose={() => {
          setDevicesPairingOpen(false);
          finishActiveSecurityDialog();
        }}
      />

      <RecoveryExportModal
        open={exportRecoveryOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        hasSealedRoot={Boolean(nodeStatus()?.hasSealedRoot)}
        messages={messages()}
        resolveExportLabel={async () => {
          const nid = nodeId();
          const status = nodeStatus();
          if (nid !== null && status && status.identity.kind === "unlocked") {
            const profile = await readPersonalSelfProfile(
              bridge,
              nid,
              status.identity.userHex,
              status.identity.personalSpaceHex,
            );
            if (profile.displayName) return profile.displayName;
          }
          return activeAccount()?.label ?? null;
        }}
        onClose={() => {
          setExportRecoveryOpen(false);
          finishActiveSecurityDialog();
        }}
        onOpenDevices={() => {
          setExportRecoveryOpen(false);
          finishActiveSecurityDialog();
          setDevicesPairingOpen(true);
        }}
        onExported={async () => {
          const nid = nodeId();
          if (nid !== null) {
            await refreshNodeState(nid);
          }
        }}
      />

      <DedicatedBlindNodesModal
        open={dedicatedNodesOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        messages={messages()}
        onChanged={async () => {
          const nid = nodeId();
          if (nid !== null) {
            await refreshNodeState(nid);
          }
        }}
        onClose={() => {
          setDedicatedNodesOpen(false);
          finishActiveSecurityDialog();
          const nid = nodeId();
          if (nid !== null) {
            void refreshNodeState(nid).catch(() => {});
          }
        }}
      />

      <BlindAccessTokensModal
        open={accessTokensOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        messages={messages()}
        onChanged={async () => {
          const nid = nodeId();
          if (nid !== null) {
            await refreshNodeState(nid);
          }
        }}
        onClose={() => {
          setAccessTokensOpen(false);
          finishActiveSecurityDialog();
          const nid = nodeId();
          if (nid !== null) {
            void refreshNodeState(nid).catch(() => {});
          }
        }}
      />

      <PushCustomAgentModal
        open={pushCustomAgentOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        messages={messages()}
        onChanged={async (updated) => {
          const nid = nodeId();
          if (nid !== null) {
            const epoch = webPushEpoch;
            await enqueueWebPushOp(async () => {
              if (!isWebPushCurrent(epoch, nid)) return;
              clearReconciledWebPushCache(nid);
              if (bridge.kind === "web" && updated.enabled) {
                await reconcileWebPushOnForeground(bridge, nid, updated, {
                  isStillCurrent: () => isWebPushCurrent(epoch, nid),
                });
              }
            });
            await refreshNodeState(nid);
          }
        }}
        onClose={() => {
          setPushCustomAgentOpen(false);
          finishActiveSecurityDialog();
          const nid = nodeId();
          if (nid !== null) {
            void refreshNodeState(nid).catch(() => {});
          }
        }}
      />

      <PushIssueInviteModal
        open={pushIssueInviteOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        messages={messages()}
        onChanged={async () => {
          const nid = nodeId();
          if (nid !== null) {
            await refreshNodeState(nid);
          }
        }}
        onClose={() => {
          setPushIssueInviteOpen(false);
          finishActiveSecurityDialog();
          const nid = nodeId();
          if (nid !== null) {
            void refreshNodeState(nid).catch(() => {});
          }
        }}
      />

      <PushPermissionModal
        open={pushPermissionPrompt() !== null}
        messages={messages()}
        onResolve={(permission) => {
          pushPermissionPrompt()?.resolve(permission);
        }}
      />

      <UpdateModal
        open={updateModalOpen()}
        update={pendingUpdate()}
        messages={messages()}
        installing={updateInstalling()}
        progress={updateProgress()}
        error={updateError()}
        onApply={() => {
          void handleApplyUpdate();
        }}
        onOpenReleasePage={(url) => {
          void handleOpenUpdateUrl(url);
        }}
        onClose={() => {
          if (updateInstalling()) return;
          setUpdateModalOpen(false);
        }}
      />
    </div>
  );
}
