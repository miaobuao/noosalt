import { createEffect, createMemo, createSignal, onCleanup, onMount, Show } from "solid-js";
import { RefreshCw } from "lucide-solid";
import { getMessages, resolveLocale } from "./i18n/index.ts";
import {
  AccountSwitcherDialog,
  RemoveAccountDialog,
  RenameAccountDialog,
} from "./modals/AccountModals.tsx";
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
import { PackageApprovalDialog } from "./modals/PackageModals.tsx";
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
import { RecoveryExportModal } from "./modals/RecoveryExportModal.tsx";
import { RemoteAuthScreen } from "./modals/RemoteAuthScreen.tsx";
import { SafeModeView } from "./modals/SafeModeView.tsx";
import {
  CreateSpaceDialog,
  JoinSpaceDialog,
  RemoveSpaceDialog,
} from "./modals/SpaceModals.tsx";
import { type PwaUpdateHandle, registerHostServiceWorker } from "./pwa/registerSw.ts";
import {
  checkDesktopSelftestEnabled,
  runDesktopIsolationSelftest,
} from "./selftest/desktopSelftest.ts";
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
  type InvitationClaimedInfo,
  type NodeStatus,
  type OpenResolutionInfo,
  type PendingInvitationInfo,
  type SpaceInfo,
} from "./transport/types.ts";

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
  const [updateAvailable, setUpdateAvailable] = createSignal(false);
  let pwaHandle: PwaUpdateHandle | null = null;

  // Trusted Top-Layer Modal States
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
  const [removeSpaceTarget, setRemoveSpaceTarget] = createSignal<SpaceInfo | null>(null);
  const [accountSwitcherOpen, setAccountSwitcherOpen] = createSignal(false);
  const [directRenameOpen, setDirectRenameOpen] = createSignal(false);
  const [directRemoveOpen, setDirectRemoveOpen] = createSignal(false);
  const [devicesPairingOpen, setDevicesPairingOpen] = createSignal(false);
  const [exportRecoveryOpen, setExportRecoveryOpen] = createSignal(false);
  let exportRecoveryWaiter: (() => void) | null = null;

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
      activeSpace: activeSpace(),
      availableSpaces: spaces(),
    });
  });

  const hasActiveTopModal = createMemo(
    () =>
      permPrompt() !== null ||
      hostPermConfirm() !== null ||
      packagePrompt() !== null ||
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
      exportRecoveryOpen(),
  );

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

  const refreshNodeState = async (activeNodeId: number): Promise<SpaceInfo[]> => {
    const status = (await bridge.invoke<NodeStatus>("node_status", { nodeId: activeNodeId })).result;
    setNodeStatus(status);
    if (status.identity.kind === "unlocked") {
      const spaceList = (await bridge.invoke<SpaceInfo[]>("list_spaces", { nodeId: activeNodeId }))
        .result;
      setSpaces(spaceList);
      try {
        const devices = (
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
    clearCachedInviteBundlesForNode();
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
    clearCachedInviteBundlesForNode();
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
    if (wasActive) {
      clearCachedInviteBundlesForNode();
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

  const uiModals: HostUiModalsDelegate = {
    requestPermissionPrompt: (request) =>
      new Promise((resolve) => {
        setPermPrompt({ request, resolve });
      }),
    confirmHostPermissionChange: (request) =>
      new Promise((resolve) => {
        setHostPermConfirm({ request, resolve });
      }),
    showPackageApproval: (request) =>
      new Promise((resolve) => {
        setPackagePrompt({ request, resolve });
      }),
    pickPortalHandles: async (request) => {
      if (request.source === "device") {
        return triggerDevicePick(bridge, nodeId(), request);
      }
      return new Promise((resolve) => {
        setPortalPickPrompt({ request, resolve });
      });
    },
    showOpenWithChooser: (resolution) =>
      new Promise((resolve) => {
        setOpenWithPrompt({ resolution, resolve });
      }),
    showTrustedInvite: (request) =>
      new Promise((resolve) => {
        setInvitePrompt({ request, resolve });
      }),
    confirmGovernanceAction: (request) =>
      new Promise((resolve) => {
        setGovConfirm({ request, resolve });
      }),
    confirmExternalUrl: (request) =>
      new Promise((resolve) => {
        setExternalUrlConfirm({ request, resolve });
      }),
    openSecurityAction: async (action, spaceHex) => {
      if (action === "safe_mode" || action === "session_rescue") {
        setSafeMode(true);
        return;
      }
      if (action === "create_space") {
        setCreateSpaceOpen(true);
        return;
      }
      if (action === "join_space") {
        setJoinSpaceOpen(true);
        return;
      }
      if (action === "remove_space" && spaceHex) {
        const target = spaces().find(
          (s) => !s.isPersonal && s.spaceHex.toLowerCase() === spaceHex.toLowerCase(),
        );
        if (target) setRemoveSpaceTarget(target);
        return;
      }
      if (action === "accounts") {
        setAccountSwitcherOpen(true);
        return;
      }
      if (action === "devices_pairing") {
        setDevicesPairingOpen(true);
        return;
      }
      if (action === "export_recovery") {
        setExportRecoveryOpen(true);
        await new Promise<void>((resolve) => {
          const prev = exportRecoveryWaiter;
          exportRecoveryWaiter = resolve;
          prev?.();
        });
        return;
      }
      if (action === "rename_account") {
        setDirectRenameOpen(true);
        return;
      }
      if (action === "remove_account") {
        setDirectRemoveOpen(true);
      }
    },
  };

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

    const unsubVersion = bridge.onVersionMismatch?.(() => {
      setUpdateAvailable(true);
    });
    const unsubUnauthorized = bridge.remoteAuth?.onUnauthorized(() => {
      setNodeId(null);
      setNodeStatus(null);
      setSpaces([]);
      setBootState("auth_required");
    });

    let unsubNativeSafeMode: (() => void) | null = null;
    if (bridge.kind === "tauri" && bridge.onNativeSafeMode) {
      void bridge.onNativeSafeMode(() => setSafeMode(true)).then((fn) => {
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
      enterSafeMode: () => setSafeMode(true),
      exitSafeMode: () => setSafeMode(false),
      runtimeKind: bridge.kind,
    };
    (window as unknown as Record<string, unknown>).__spaceHostDebug = hostDebug;

    void (async () => {
      if (await checkDesktopSelftestEnabled()) {
        setBootState("ready");
        await runDesktopIsolationSelftest({
          openDemoModal: () => {
            void hostDebug.openDemoPermissionModal();
          },
          closeDemoModal: () => {
            const cur = permPrompt();
            if (cur) {
              setPermPrompt(null);
              cur.resolve({ decision: "deny" });
            }
          },
          enterSafeMode: () => setSafeMode(true),
        });
        return;
      }
      await bootWorkspace();
      if (bridge.kind === "web") {
        pwaHandle = registerHostServiceWorker(() => {
          setUpdateAvailable(true);
        });
      }
    })();

    onCleanup(() => {
      mediaQuery?.removeEventListener("change", onSchemeChange);
      window.removeEventListener("resize", onResize);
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
      <Show when={updateAvailable()}>
        <div
          data-testid="version-mismatch-banner"
          class="fixed top-3 left-1/2 -translate-x-1/2 z-[9999] flex items-center gap-3 px-4 py-2 rounded-full border text-sm font-medium"
          style={{
            background: "var(--ui-surface-floating)",
            "border-color": "var(--ui-border)",
            "box-shadow": "var(--ui-shadow-md)",
          }}
        >
          <span>{messages().updateAvailableTitle}</span>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 px-3 h-7 rounded-full text-xs font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => {
              if (pwaHandle) {
                pwaHandle.applyUpdateAndReload();
              } else {
                window.location.reload();
              }
            }}
          >
            <RefreshCw size={12} />
            <span>{messages().updateAvailableAction}</span>
          </button>
        </div>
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
                onClick={() => setSafeMode(true)}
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
                nodeStatus={nodeStatus()}
                onUpdatePreferences={handleUpdatePreferences}
                onSpacesDirty={async () => refreshNodeState(activeNodeId)}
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
                onSafeModeTriggered={() => setSafeMode(true)}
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
          setPackagePrompt(null);
          cur.resolve(res);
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
        onClose={() => setCreateSpaceOpen(false)}
        onSubmit={async (name) => {
          const nid = nodeId();
          if (nid === null) return;
          await bridge.invoke("create_space", { nodeId: nid, name });
          await refreshNodeState(nid);
        }}
      />

      <JoinSpaceDialog
        open={joinSpaceOpen()}
        messages={messages()}
        pendingInvitations={pendingInvitations()}
        onClose={() => setJoinSpaceOpen(false)}
        onRefreshPending={async () => {
          const nid = nodeId();
          if (nid !== null) await refreshPendingInvitations(nid);
        }}
        onDismissPending={async (invitationHex) => {
          const nid = nodeId();
          if (nid === null) return;
          await bridge.invoke("cancel_pending_invitation", { nodeId: nid, invitationHex });
        }}
        onSubmit={async (bundleHex) => {
          const nid = nodeId();
          if (nid === null) return null;
          const claimed = (
            await bridge.invoke<InvitationClaimedInfo>("claim_invitation", {
              nodeId: nid,
              bundleHex,
            })
          ).result;
          await refreshNodeState(nid);
          await refreshPendingInvitations(nid);
          return claimed;
        }}
      />

      <RemoveSpaceDialog
        spaceName={removeSpaceTarget()?.name ?? null}
        messages={messages()}
        onClose={() => setRemoveSpaceTarget(null)}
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
        onClose={() => setAccountSwitcherOpen(false)}
        onSwitchAccount={handleSwitchAccount}
        onAddAccount={handleAddAccount}
        onRenameAccount={handleRenameAccount}
        onRemoveAccount={handleRemoveAccount}
      />

      <RenameAccountDialog
        open={directRenameOpen()}
        initialLabel={activeAccount()?.label ?? ""}
        messages={messages()}
        onClose={() => setDirectRenameOpen(false)}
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
        onClose={() => setDirectRemoveOpen(false)}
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
        onClose={() => setDevicesPairingOpen(false)}
      />

      <RecoveryExportModal
        open={exportRecoveryOpen()}
        bridge={bridge}
        nodeId={nodeId()}
        hasSealedRoot={Boolean(nodeStatus()?.hasSealedRoot)}
        messages={messages()}
        onClose={() => {
          setExportRecoveryOpen(false);
          const done = exportRecoveryWaiter;
          exportRecoveryWaiter = null;
          done?.();
        }}
        onOpenDevices={() => setDevicesPairingOpen(true)}
        onExported={async () => {
          const nid = nodeId();
          if (nid !== null) {
            await refreshNodeState(nid);
          }
        }}
      />
    </div>
  );
}
