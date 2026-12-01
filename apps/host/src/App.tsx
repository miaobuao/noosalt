import { createEffect, createMemo, createSignal, onCleanup, onMount, Show } from "solid-js";
import { RefreshCw } from "lucide-solid";
import { getMessages, resolveLocale } from "./i18n/index.ts";
import { type PwaUpdateHandle, registerHostServiceWorker } from "./pwa/registerSw.ts";
import {
  checkDesktopSelftestEnabled,
  runDesktopIsolationSelftest,
} from "./selftest/desktopSelftest.ts";
import { OnboardingScreen } from "./modals/OnboardingScreen.tsx";
import { PermissionGrantDialog } from "./modals/PermissionGrantDialog.tsx";
import { SafeModeView } from "./modals/SafeModeView.tsx";
import { HostStage } from "./stage/HostStage.tsx";
import type { PermissionPromptRequest, PermissionPromptResult } from "./stage/rpcDispatcher.ts";
import {
  applyTokensToDocument,
  buildDesignTokens,
  buildHostAppEnv,
  DEFAULT_UI_SCALE_PCT,
  resolveEffectiveUiScale,
} from "./theme/designTokens.ts";
import { getHostBridge } from "./transport/hostBridge.ts";
import type {
  AccountsWorkspace,
  ClientPreferences,
  NodeStatus,
  PermissionDecisionKind,
  SpaceInfo,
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
};

export function App() {
  const bridge = getHostBridge();

  const [bootState, setBootState] = createSignal<"loading" | "ready" | "error">("loading");
  const [bootError, setBootError] = createSignal<string | null>(null);
  const [rootDir, setRootDir] = createSignal("web-opfs");
  const [workspace, setWorkspace] = createSignal<AccountsWorkspace | null>(null);
  const [nodeId, setNodeId] = createSignal<number | null>(null);
  const [nodeStatus, setNodeStatus] = createSignal<NodeStatus | null>(null);
  const [spaces, setSpaces] = createSignal<SpaceInfo[]>([]);
  const [preferences, setPreferences] = createSignal<ClientPreferences>(DEFAULT_PREFS);
  const [safeMode, setSafeMode] = createSignal(detectInitialSafeMode());
  const [systemDark, setSystemDark] = createSignal(detectSystemDark());
  const [viewport, setViewport] = createSignal({
    width: window.innerWidth || 1280,
    height: window.innerHeight || 800,
  });
  const [updateAvailable, setUpdateAvailable] = createSignal(false);
  let pwaHandle: PwaUpdateHandle | null = null;

  // Trusted Top-Layer permission prompt queue
  const [activePermPrompt, setActivePermPrompt] = createSignal<{
    request: PermissionPromptRequest;
    resolve: (res: PermissionPromptResult) => void;
  } | null>(null);

  const isDark = createMemo(() => {
    const mode = preferences().themeMode;
    if (mode === "dark") return true;
    if (mode === "light") return false;
    return systemDark();
  });

  const resolvedLocale = createMemo(() => resolveLocale(preferences().locale));
  const messages = createMemo(() => getMessages(resolvedLocale()));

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
      hostAssets: {},
      userHex,
      activeSpace: activeSpace(),
      availableSpaces: spaces(),
    });
  });

  const hasActiveTopModal = createMemo(() => activePermPrompt() !== null);

  createEffect(() => {
    applyTokensToDocument(tokens(), isDark());
    if (bridge.kind === "tauri" && bridge.updateNativeTokens) {
      void bridge
        .updateNativeTokens({
          tokens: tokens(),
          isDark: isDark(),
          env: appEnv(),
        })
        .catch(() => {});
    }
  });

  const refreshNodeState = async (activeNodeId: number) => {
    const status = (await bridge.invoke<NodeStatus>("node_status", { nodeId: activeNodeId })).result;
    setNodeStatus(status);
    if (status.identity.kind === "unlocked") {
      const spaceList = (await bridge.invoke<SpaceInfo[]>("list_spaces", { nodeId: activeNodeId }))
        .result;
      setSpaces(spaceList);
    } else {
      setSpaces([]);
    }
  };

  const bootWorkspace = async () => {
    setBootState("loading");
    setBootError(null);
    try {
      await bridge.init();
      const dir = await bridge.defaultRootDir();
      setRootDir(dir);
      const ws = (
        await bridge.invoke<AccountsWorkspace>("open_accounts_workspace", {
          rootDir: dir,
        })
      ).result;
      setWorkspace(ws);
      setPreferences(ws.preferences);

      const active =
        ws.accounts.find((a) => a.accountId === ws.activeAccountId) ?? ws.accounts[0] ?? null;
      if (active && active.nodeState.kind === "open") {
        setNodeId(active.nodeState.nodeId);
        await refreshNodeState(active.nodeState.nodeId);
      } else if (active && active.nodeState.kind === "failed") {
        setBootError(`${active.nodeState.error.code}: ${active.nodeState.error.message}`);
        setSafeMode(true);
      }
      setBootState("ready");
    } catch (err) {
      setBootError(err instanceof Error ? err.message : String(err));
      setBootState("error");
    }
  };

  const handleUpdatePreferences = async (next: ClientPreferences): Promise<ClientPreferences> => {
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
    } catch {
      return next;
    }
  };

  const handleToggleTheme = () => {
    const nextMode = isDark() ? "light" : "dark";
    void handleUpdatePreferences({ ...preferences(), themeMode: nextMode });
  };

  const handleToggleLocale = () => {
    const nextLocale = resolvedLocale() === "zh" ? "enUs" : "zhCn";
    void handleUpdatePreferences({ ...preferences(), locale: nextLocale });
  };

  const handleRequestPermissionPrompt = (
    request: PermissionPromptRequest,
  ): Promise<PermissionPromptResult> => {
    return new Promise((resolve) => {
      setActivePermPrompt({ request, resolve });
    });
  };

  const handlePermissionDecision = (decision: PermissionDecisionKind) => {
    const current = activePermPrompt();
    if (!current) return;
    setActivePermPrompt(null);
    current.resolve({ decision });
  };

  const handleOpenSecurityAction = async (action: string) => {
    if (action === "safe_mode" || action === "session_rescue") {
      setSafeMode(true);
    }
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

    let unsubNativeSafeMode: (() => void) | null = null;
    if (bridge.kind === "tauri" && bridge.onNativeSafeMode) {
      void bridge.onNativeSafeMode(() => setSafeMode(true)).then((fn) => {
        unsubNativeSafeMode = fn;
      });
    }

    // Expose safe diagnostic trigger for verifying Top-Layer modal + inert Stage behavior.
    const hostDebug = {
      openDemoPermissionModal: () =>
        handleRequestPermissionPrompt({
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
          closeDemoModal: () => handlePermissionDecision("deny"),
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
      pwaHandle?.dispose();
      unsubNativeSafeMode?.();
    });
  });

  const isIdentityUnlocked = createMemo(() => nodeStatus()?.identity.kind === "unlocked");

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
            <p class="text-sm host-mono break-words" style={{ color: "var(--ui-error)" }}>
              {bootError()}
            </p>
            <div class="flex justify-end gap-2.5">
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
              <button
                type="button"
                class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
                style={{
                  background: "var(--ui-primary)",
                  color: "var(--ui-on-primary)",
                }}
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
          onExitSafeMode={() => {
            setSafeMode(false);
            if (window.location.search.includes("safe_mode=1")) {
              window.history.replaceState(null, "", "/");
            }
          }}
        />
      </Show>

      <Show when={bootState() === "ready" && !safeMode() && !isIdentityUnlocked() && nodeId() !== null}>
        <OnboardingScreen
          bridge={bridge}
          nodeId={nodeId()!}
          messages={messages()}
          isDark={isDark()}
          locale={resolvedLocale()}
          onToggleTheme={handleToggleTheme}
          onToggleLocale={handleToggleLocale}
          onEnterSafeMode={() => setSafeMode(true)}
          onIdentityReady={async () => {
            const id = nodeId();
            if (id !== null) {
              await refreshNodeState(id);
            }
          }}
        />
      </Show>

      <Show when={bootState() === "ready" && !safeMode() && isIdentityUnlocked() && nodeId() !== null}>
        <HostStage
          bridge={bridge}
          nodeId={nodeId()!}
          rootDir={rootDir()}
          inert={hasActiveTopModal()}
          isDark={isDark()}
          tokens={tokens()}
          appEnv={appEnv()}
          preferences={preferences()}
          spaces={spaces()}
          nodeStatus={nodeStatus()}
          onUpdatePreferences={handleUpdatePreferences}
          onRequestPermissionPrompt={handleRequestPermissionPrompt}
          onOpenSecurityAction={handleOpenSecurityAction}
          onSpacesDirty={() => {
            const id = nodeId();
            if (id !== null) {
              void refreshNodeState(id);
            }
          }}
        />
      </Show>

      <PermissionGrantDialog
        request={activePermPrompt()?.request ?? null}
        messages={messages()}
        onDecide={handlePermissionDecision}
      />
    </div>
  );
}
