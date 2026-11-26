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
  PKG_APP_STORE,
  PKG_DESKTOP,
  PKG_FILES,
  noosalt,
  type LaunchedProcess,
  type OpenTarget,
  type PackageSummary,
  type WmEvent,
} from "@noosalt/sdk";
import { useLocale, useNoosaltEnv } from "@noosalt/sdk-solid";
import { AppIcon, ArrowLeftIcon, cn } from "@noosalt/ui";
import { MobileSpaceHome } from "./components/MobileSpaceHome";
import { QuickSwitcher } from "./components/QuickSwitcher";
import { SpaceSidebar } from "./components/SpaceSidebar";
import { WorkspacePane } from "./components/WorkspacePane";
import {
  displayAppName,
  filterSpaceInstalledPackages,
  formatShortPaneLabel,
  splitWorkspacePackages,
} from "./components/appHelpers";
import { getDesktopDict } from "./locales";
import {
  NoosaltAppElement,
  registerChildHostElement,
} from "./rpc/childHost";
import {
  createWorkspacePrefsSaver,
  loadWorkspacePrefs,
} from "./storage/localPrefs";
import {
  createPaneModel,
  type LayoutMode,
  type WorkspacePaneModel,
} from "./workspaceModel";

registerChildHostElement();

export function App() {
  const locale = useLocale();
  const env = useNoosaltEnv();
  const dict = createMemo(() => getDesktopDict(locale()));

  const [installed, setInstalled] = createSignal<PackageSummary[]>([]);
  const [catalog, setCatalog] = createSignal<PackageSummary[]>([]);
  const [panes, setPanes] = createSignal<WorkspacePaneModel[]>([]);
  const [activePid, setActivePid] = createSignal<number | null>(null);
  const [mobileStack, setMobileStack] = createSignal<number[]>([]);
  const [recentOrder, setRecentOrder] = createSignal<number[]>([]);
  const [layoutMode, setLayoutMode] = createSignal<LayoutMode>("single");
  const [splitRatio, setSplitRatio] = createSignal<number>(0.5);
  const [sidebarCollapsed, setSidebarCollapsed] = createSignal<boolean>(false);
  const [unpinnedAppIds, setUnpinnedAppIds] = createSignal<string[]>([]);
  const [prefsLoaded, setPrefsLoaded] = createSignal<boolean>(false);
  const [activeOverlay, setActiveOverlay] = createSignal<
    "none" | "quick-switcher" | "permissions"
  >("none");
  const [interacting, setInteracting] = createSignal<boolean>(false);
  const [isNarrow, setIsNarrow] = createSignal<boolean>(false);

  const prefsSaver = createWorkspacePrefsSaver();
  const unpinnedSet = createMemo(() => new Set(unpinnedAppIds()));
  const isCompactHost = () => Boolean(env().compactHost);
  const isMobileStack = () => isCompactHost() || isNarrow();

  function closeAllOverlays() {
    setActiveOverlay("none");
  }

  let panesHostEl: HTMLDivElement | undefined;
  let spawning = false;
  let autoBootDone = false;
  let prevMobileStackMode: boolean | null = null;
  let catalogRefreshInFlight = false;
  let catalogRefreshPending = false;
  let catalogRefreshTimer: ReturnType<typeof setTimeout> | null = null;

  function resolveWindowMeta(
    pid: number,
  ): { title: string; subtitle: string } | null {
    const pane = panes().find((p) => p.pid === pid);
    if (!pane) return null;
    const appName = displayAppName(pane.launch(), dict());
    const target = pane.target();
    const spaceName = env().spaceName || dict().defaultSpaceName;
    if (target && target.name) {
      return {
        title: target.name,
        subtitle: `${spaceName} · ${appName}`,
      };
    }
    return {
      title: appName,
      subtitle: spaceName,
    };
  }

  function syncActivePane(pid: number | null) {
    setActivePid(pid);
    if (pid === null) {
      noosalt.wm.setActiveWindow(null).catch(() => {});
      return;
    }
    const meta = resolveWindowMeta(pid);
    noosalt.wm
      .setActiveWindow(pid, meta ?? undefined)
      .catch(() => {});
  }

  function popMobileActivity() {
    const cur = mobileStack();
    if (cur.length === 0) {
      syncActivePane(null);
      return;
    }
    const next = cur.slice(0, -1);
    setMobileStack(next);
    const nextTop = next[next.length - 1] ?? null;
    syncActivePane(nextTop);
  }

  const effectiveLayout = createMemo<LayoutMode>(() =>
    isMobileStack() ? "single" : layoutMode(),
  );

  const activePane = createMemo(
    () => panes().find((p) => p.pid === activePid()) || null,
  );

  const showMobileHome = createMemo(
    () => isMobileStack() && mobileStack().length === 0,
  );

  const recommendedApps = createMemo(() =>
    catalog().filter(
      (pkg) =>
        !pkg.builtIn &&
        pkg.appId !== PKG_DESKTOP &&
        String(pkg.sourcePath || "").startsWith("/space") &&
        (pkg.installStatus === "NotInstalled" ||
          pkg.installStatus === "UpdateAvailable"),
    ),
  );

  const splitPair = createMemo<{
    primaryPid: number | null;
    secondaryPid: number | null;
  }>(() => {
    const all = panes();
    if (all.length === 0) {
      return { primaryPid: null, secondaryPid: null };
    }
    const fallback = all[0];
    if (!fallback) {
      return { primaryPid: null, secondaryPid: null };
    }
    const pidSet = new Set(all.map((p) => p.pid));
    const cur = activePid();
    const primary = cur !== null && pidSet.has(cur) ? cur : fallback.pid;
    let secondary: number | null = null;
    for (const pid of recentOrder()) {
      if (pid !== primary && pidSet.has(pid)) {
        secondary = pid;
        break;
      }
    }
    if (secondary === null) {
      const alt = all.find((p) => p.pid !== primary);
      secondary = alt ? alt.pid : null;
    }
    return { primaryPid: primary, secondaryPid: secondary };
  });

  const visiblePanes = createMemo(() => {
    if (showMobileHome()) return [];
    const all = panes();
    if (all.length === 0) return [];
    const mode = effectiveLayout();
    if (mode === "single") {
      const cur = activePid();
      const target = all.find((p) => p.pid === cur) || all[all.length - 1];
      return target ? [target] : [];
    }
    const pair = splitPair();
    return all.filter(
      (p) => p.pid === pair.primaryPid || p.pid === pair.secondaryPid,
    );
  });

  function isPaneVisible(pane: WorkspacePaneModel): boolean {
    if (showMobileHome()) return false;
    const mode = effectiveLayout();
    if (mode === "single") {
      const cur = activePid();
      const all = panes();
      const target = all.find((p) => p.pid === cur) || all[all.length - 1];
      return target?.pid === pane.pid;
    }
    const pair = splitPair();
    return pane.pid === pair.primaryPid || pane.pid === pair.secondaryPid;
  }

  function focusPane(pid: number) {
    const pane = panes().find((p) => p.pid === pid);
    if (!pane) return;
    if (isMobileStack()) {
      setMobileStack((prev) => [...prev.filter((id) => id !== pid), pid]);
    }
    syncActivePane(pid);
    setRecentOrder((prev) => [pid, ...prev.filter((id) => id !== pid)]);
  }

  function openPaneBeside(pid: number) {
    const pane = panes().find((p) => p.pid === pid);
    if (!pane || isMobileStack()) return;
    const cur = activePid();
    if (cur !== null && cur !== pid) {
      setRecentOrder((prev) => [
        cur,
        pid,
        ...prev.filter((id) => id !== cur && id !== pid),
      ]);
      setLayoutMode("split");
    } else {
      focusPane(pid);
    }
  }

  function createPane(
    launchResult: LaunchedProcess,
    target: OpenTarget | null,
  ): WorkspacePaneModel {
    const existing = panes().find((p) => p.pid === launchResult.pid);
    if (existing) {
      if (target) {
        existing.setTarget(target);
      }
      focusPane(existing.pid);
      return existing;
    }

    const el = document.createElement("noosalt-app") as NoosaltAppElement;
    const pane = createPaneModel(launchResult, target || null, el);
    setPanes((prev) => [...prev, pane]);
    el.mountProcess(launchResult);
    focusPane(pane.pid);
    return pane;
  }

  function handleWmEvent(ev: WmEvent) {
    if (ev.kind === "window-opened") {
      if (ev.reusedExisting) {
        const existing = panes().find((p) => p.pid === ev.process.pid);
        if (existing) {
          if (ev.target) {
            existing.setTarget(ev.target);
          }
          focusPane(existing.pid);
        }
        return;
      }
      createPane(ev.process, ev.target);
      return;
    }
    if (ev.kind === "target-updated") {
      const targetPane = panes().find((p) => p.pid === ev.pid);
      targetPane?.setTarget(ev.target);
      if (activePid() === ev.pid) {
        syncActivePane(ev.pid);
      }
      return;
    }
    if (ev.kind === "mounts-updated") {
      const targetPane = panes().find((p) => p.pid === ev.pid);
      targetPane?.setLaunch((prev) => ({ ...prev, mounts: ev.mounts }));
      return;
    }
    if (ev.kind === "navigate-back") {
      if (activeOverlay() === "quick-switcher") {
        setActiveOverlay("none");
        return;
      }
      if (isMobileStack()) {
        popMobileActivity();
      }
    }
  }

  async function closePane(pid: number) {
    const list = panes();
    const idx = list.findIndex((p) => p.pid === pid);
    if (idx === -1) return;
    const removed = list[idx];
    if (!removed) return;
    try {
      removed.el.remove();
    } catch {
      // Ignore DOM removal errors.
    }
    const nextList = list.filter((p) => p.pid !== pid);
    const nextStack = mobileStack().filter((id) => id !== pid);
    setPanes(nextList);
    setMobileStack(nextStack);
    setRecentOrder((prev) => prev.filter((id) => id !== pid));
    noosalt.proc.kill(pid).catch(() => {});
    if (nextList.length < 2 && layoutMode() === "split") {
      setLayoutMode("single");
    }
    if (nextList.length === 0 && activeOverlay() === "permissions") {
      setActiveOverlay("none");
    }
    if (activePid() === pid) {
      if (isMobileStack()) {
        syncActivePane(nextStack[nextStack.length - 1] ?? null);
      } else {
        const next = nextList[Math.min(idx, nextList.length - 1)] || nextList[0] || null;
        syncActivePane(next ? next.pid : null);
      }
    }
  }

  async function syncLiveProcesses() {
    try {
      const live = await noosalt.proc.list();
      const livePids = new Set((live || []).map((p) => p.pid));
      const cur = panes();
      const gone = cur.filter((p) => !livePids.has(p.pid));
      if (gone.length === 0) return;
      for (const p of gone) {
        try {
          p.el.remove();
        } catch {
          // Ignore DOM removal errors.
        }
      }
      const goneSet = new Set(gone.map((p) => p.pid));
      const kept = cur.filter((p) => livePids.has(p.pid));
      const nextStack = mobileStack().filter((id) => !goneSet.has(id));
      setPanes(kept);
      setMobileStack(nextStack);
      setRecentOrder((prev) => prev.filter((id) => !goneSet.has(id)));
      if (kept.length < 2 && layoutMode() === "split") {
        setLayoutMode("single");
      }
      if (activePid() !== null && !kept.some((p) => p.pid === activePid())) {
        if (isMobileStack()) {
          syncActivePane(nextStack[nextStack.length - 1] ?? null);
        } else {
          const next = kept[0] || null;
          syncActivePane(next ? next.pid : null);
        }
      }
    } catch {
      // Ignore transient poll errors.
    }
  }

  async function spawnPane(app: PackageSummary, forceNew: boolean) {
    if (spawning) return;
    if (!forceNew) {
      // Clicking a sidebar channel focuses its existing primary pane first.
      const existing = panes().find(
        (p) =>
          p.appId === app.appId &&
          (p.launch().sourceSpaceHex ?? null) ===
            (app.sourceSpaceHex ?? null) &&
          (app.launchMode === "single_instance" || p.target() === null),
      );
      if (existing) {
        focusPane(existing.pid);
        return;
      }
      if (app.launchMode === "multi_instance") {
        const anyExisting = panes().find(
          (p) =>
            p.appId === app.appId &&
            (p.launch().sourceSpaceHex ?? null) ===
              (app.sourceSpaceHex ?? null),
        );
        if (anyExisting) {
          focusPane(anyExisting.pid);
          return;
        }
      }
    }
    spawning = true;
    try {
      const launch = await noosalt.proc.spawn(
        app.appId,
        app.sourceSpaceHex ? { sourceSpaceHex: app.sourceSpaceHex } : undefined,
      );
      if (!launch || !launch.pid) return;
      createPane(launch, null);
    } finally {
      spawning = false;
    }
  }

  const visibleInstalled = createMemo(() =>
    filterSpaceInstalledPackages(installed(), Boolean(env().isPersonalSpace)),
  );

  async function launchByAppId(appId: string) {
    const app = visibleInstalled().find((a) => a.appId === appId);
    if (app) {
      closeAllOverlays();
      await spawnPane(app, false);
    }
  }

  async function refreshInstalled() {
    const list = await noosalt.pkg.listInstalled();
    setInstalled(list || []);
    await syncLiveProcesses();
    if (!autoBootDone) {
      autoBootDone = true;
      if (!isMobileStack() && panes().length === 0) {
        const filesApp = (list || []).find((a) => a.appId === PKG_FILES);
        if (filesApp) {
          await spawnPane(filesApp, false);
        }
      }
    }
  }

  function clearCatalogRefreshTimer() {
    if (catalogRefreshTimer !== null) {
      clearTimeout(catalogRefreshTimer);
      catalogRefreshTimer = null;
    }
  }

  function scheduleCatalogRefresh(delayMs = 250) {
    clearCatalogRefreshTimer();
    catalogRefreshTimer = setTimeout(() => {
      catalogRefreshTimer = null;
      refreshCatalog().catch(() => {});
    }, delayMs);
  }

  async function refreshCatalog() {
    if (catalogRefreshInFlight) {
      catalogRefreshPending = true;
      return;
    }
    catalogRefreshInFlight = true;
    try {
      do {
        catalogRefreshPending = false;
        const cat = await noosalt.pkg
          .listCatalog()
          .catch(() => [] as PackageSummary[]);
        setCatalog(cat || []);
      } while (catalogRefreshPending);
    } finally {
      catalogRefreshInFlight = false;
    }
  }

  async function refreshPackages() {
    clearCatalogRefreshTimer();
    await refreshInstalled();
    void refreshCatalog();
  }

  async function grantDirectory() {
    const pane = activePane();
    if (!pane) return;
    try {
      const updatedMounts = await noosalt.wm.grantMount(pane.pid, {
        appName: displayAppName(pane.launch(), dict()),
        mountPoint: "/space/shared",
        spaceSubpath: "/",
        writable: true,
      });
      if (updatedMounts) {
        pane.setLaunch((prev) => ({ ...prev, mounts: updatedMounts }));
      }
    } catch {
      // Cancelled or denied.
    }
  }

  function startSplitDrag(e: PointerEvent) {
    if (e.button !== 0 || !panesHostEl) return;
    e.preventDefault();
    const hostRect = panesHostEl.getBoundingClientRect();
    if (hostRect.width <= 0) return;
    const captureTarget = e.currentTarget as HTMLElement;
    captureTarget.setPointerCapture(e.pointerId);
    setInteracting(true);

    const onMove = (ev: PointerEvent) => {
      const ratio = (ev.clientX - hostRect.left) / hostRect.width;
      setSplitRatio(Math.min(0.75, Math.max(0.25, ratio)));
    };

    const finish = () => {
      try {
        captureTarget.releasePointerCapture(e.pointerId);
      } catch {
        // Ignore released capture.
      }
      captureTarget.removeEventListener("pointermove", onMove);
      captureTarget.removeEventListener("pointerup", finish);
      captureTarget.removeEventListener("pointercancel", finish);
      setInteracting(false);
    };

    captureTarget.addEventListener("pointermove", onMove);
    captureTarget.addEventListener("pointerup", finish);
    captureTarget.addEventListener("pointercancel", finish);
  }

  onMount(() => {
    const mq = window.matchMedia("(max-width: 639px)");
    setIsNarrow(mq.matches);
    const onMedia = (ev: MediaQueryListEvent) => {
      setIsNarrow(ev.matches);
    };
    mq.addEventListener("change", onMedia);

    const onGlobalKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setActiveOverlay((cur) =>
          cur === "quick-switcher" ? "none" : "quick-switcher",
        );
      }
    };
    document.addEventListener("keydown", onGlobalKeyDown);

    const offPkg = noosalt.onPackagesChange(() => {
      refreshPackages().catch(() => {});
    });
    const offSpace = noosalt.onSpaceChange(() => {
      refreshInstalled().catch(() => {});
      scheduleCatalogRefresh();
    });
    const offWm = noosalt.wm.onWindowEvent((ev) => {
      handleWmEvent(ev);
    });
    onCleanup(() => {
      clearCatalogRefreshTimer();
      mq.removeEventListener("change", onMedia);
      document.removeEventListener("keydown", onGlobalKeyDown);
      offPkg();
      offSpace();
      offWm();
      prefsSaver.dispose();
    });

    noosalt.ready().then(async () => {
      const prefs = await loadWorkspacePrefs();
      setLayoutMode(prefs.layoutMode);
      setSplitRatio(prefs.splitRatio);
      setSidebarCollapsed(prefs.sidebarCollapsed);
      setUnpinnedAppIds(prefs.unpinnedAppIds);
      setPrefsLoaded(true);
      await refreshPackages();
    });
  });

  createEffect(() => {
    if (!prefsLoaded()) return;
    prefsSaver.schedule({
      schemaVersion: 1,
      layoutMode: layoutMode(),
      splitRatio: splitRatio(),
      sidebarCollapsed: sidebarCollapsed(),
      unpinnedAppIds: unpinnedAppIds(),
    });
  });

  createEffect(() => {
    const mobile = isMobileStack();
    if (prevMobileStackMode === null) {
      prevMobileStackMode = mobile;
      return;
    }
    if (prevMobileStackMode === mobile) return;
    prevMobileStackMode = mobile;

    if (mobile) {
      const cur = activePid();
      if (cur !== null && panes().some((p) => p.pid === cur)) {
        setMobileStack((prev) =>
          prev.includes(cur) ? prev : [...prev, cur],
        );
        syncActivePane(cur);
      } else {
        setMobileStack([]);
        syncActivePane(null);
      }
    } else {
      const all = panes();
      if (activePid() === null) {
        if (all.length > 0) {
          const preferred =
            recentOrder().find((id) => all.some((p) => p.pid === id)) ??
            all[all.length - 1]?.pid ??
            null;
          if (preferred !== null) {
            syncActivePane(preferred);
          }
        } else {
          const filesApp = visibleInstalled().find(
            (a) => a.appId === PKG_FILES,
          );
          if (filesApp) {
            spawnPane(filesApp, false).catch(() => {});
          }
        }
      }
    }
  });

  createEffect(() => {
    if (!isMobileStack() && effectiveLayout() === "single" && panes().length > 0) {
      const all = panes();
      const last = all[all.length - 1];
      if (last && !all.some((p) => p.pid === activePid())) {
        syncActivePane(last.pid);
      }
    }
  });

  function togglePinApp(appId: string) {
    setUnpinnedAppIds((prev) =>
      prev.includes(appId)
        ? prev.filter((id) => id !== appId)
        : [...prev, appId],
    );
  }

  const hasVisiblePanes = () => visiblePanes().length > 0;
  const welcomeShortcuts = createMemo(() => {
    const { workspaceBuiltins, spaceApps } = splitWorkspacePackages(
      visibleInstalled(),
      dict(),
    );
    return [...workspaceBuiltins, ...spaceApps];
  });

  return (
    <div class="flex min-h-0 min-w-0 flex-1 flex-col bg-ns-surface">
      <div class="relative flex min-h-0 min-w-0 flex-1">
        <Show when={!isMobileStack()}>
          <SpaceSidebar
            env={env()}
            installed={visibleInstalled()}
            recommendedApps={recommendedApps()}
            unpinnedSet={unpinnedSet()}
            panes={panes()}
            activePid={activePid()}
            activePane={activePane()}
            splitPair={splitPair()}
            layoutMode={effectiveLayout()}
            collapsed={sidebarCollapsed()}
            isNarrow={false}
            mobileOpen={false}
            permOpen={activeOverlay() === "permissions"}
            dict={dict()}
            onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
            onCloseMobile={() => {}}
            onLaunchApp={(app) => {
              closeAllOverlays();
              spawnPane(app, false).catch(() => {});
            }}
            onSpawnNew={(app) => {
              closeAllOverlays();
              spawnPane(app, true).catch(() => {});
            }}
            onFocusPane={(pid) => {
              closeAllOverlays();
              focusPane(pid);
            }}
            onOpenBeside={(pid) => {
              closeAllOverlays();
              openPaneBeside(pid);
            }}
            onClosePane={(pid) => {
              closePane(pid).catch(() => {});
            }}
            onOpenQuickSwitcher={() => {
              setActiveOverlay("quick-switcher");
            }}
            onSetLayout={(next) => {
              setLayoutMode(next);
            }}
            onTogglePerm={() => {
              setActiveOverlay((cur) =>
                cur === "permissions" ? "none" : "permissions",
              );
            }}
            onClosePerm={() => {
              if (activeOverlay() === "permissions") setActiveOverlay("none");
            }}
            onGrantDir={() => {
              grantDirectory().catch(() => {});
            }}
          />
        </Show>

        <main
          class="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-ns-surface"
          id="stage"
        >
          {/* Fallback Activity Bar when running in narrow desktop pane without compact Flutter host bar */}
          <Show when={isMobileStack() && !isCompactHost() && activePane()}>
            {(pane) => (
              <div
                class="flex h-[44px] shrink-0 items-center gap-2 border-b border-ns-border bg-ns-surface px-2"
                id="mobileFallbackActivityBar"
              >
                <button
                  type="button"
                  class="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-full border-0 bg-transparent text-ns-muted transition-colors hover:bg-ns-surface-high hover:text-ns-ink"
                  aria-label={env().spaceName || dict().defaultSpaceName}
                  onClick={() => popMobileActivity()}
                >
                  <ArrowLeftIcon size={18} strokeWidth={2.1} />
                </button>
                <span class="ns-truncate min-w-0 flex-1 text-[14.5px] font-bold text-ns-ink">
                  {formatShortPaneLabel(pane(), dict())}
                </span>
              </div>
            )}
          </Show>

          <Show when={showMobileHome()}>
            <MobileSpaceHome
              env={env()}
              installed={visibleInstalled()}
              recommendedApps={recommendedApps()}
              panes={panes()}
              dict={dict()}
              onLaunchApp={(app) => {
                closeAllOverlays();
                spawnPane(app, false).catch(() => {});
              }}
              onFocusPane={(pid) => {
                closeAllOverlays();
                focusPane(pid);
              }}
              onClosePane={(pid) => {
                closePane(pid).catch(() => {});
              }}
              onOpenQuickSwitcher={() => {
                setActiveOverlay("quick-switcher");
              }}
              onOpenAppStore={() => {
                launchByAppId(PKG_APP_STORE).catch(() => {});
              }}
            />
          </Show>

          <Show when={!isMobileStack() && !hasVisiblePanes()}>
            <div class="flex flex-1 items-center justify-center p-6" id="emptyStage">
              <div class="flex w-full max-w-[440px] flex-col items-center gap-3 text-center">
                <div class="text-[20px] font-bold tracking-[-0.025em] text-ns-ink">
                  {env().spaceName || dict().defaultSpaceName}
                </div>
                <div
                  class="max-w-[340px] text-[13.5px] text-ns-muted"
                  id="emptyStageLabel"
                >
                  {dict().welcomeHint}
                </div>
                <Show when={welcomeShortcuts().length > 0}>
                  <div class="mt-2 flex flex-wrap justify-center gap-2">
                    <For each={welcomeShortcuts()}>
                      {(app) => (
                        <button
                          type="button"
                          class="inline-flex cursor-pointer items-center gap-2 rounded-[14px] border border-ns-border bg-ns-surface-low px-3.5 py-[9px] font-[inherit] text-[13px] font-semibold text-ns-ink transition duration-140 hover:-translate-y-px hover:border-transparent hover:bg-ns-secondary-container hover:text-ns-on-secondary-container"
                          onClick={() => {
                            spawnPane(app, false).catch(() => {});
                          }}
                        >
                          <AppIcon
                            appId={app.appId}
                            iconDataUrl={app.iconDataUrl}
                            accent={app.accent}
                            size={22}
                            radius={6}
                          />
                          <span class="ns-truncate">
                            {displayAppName(app, dict())}
                          </span>
                        </button>
                      )}
                    </For>
                  </div>
                </Show>
              </div>
            </div>
          </Show>

          <div
            ref={panesHostEl}
            class={cn(
              "windows-host relative min-h-0 min-w-0 flex-1",
              effectiveLayout() === "split" ? "flex-row gap-2 p-2" : "flex-col",
              interacting() && "interacting",
              hasVisiblePanes() ? "flex" : "hidden",
            )}
            id="windowsHost"
          >
            <For each={panes()}>
              {(pane) => {
                const pair = () => splitPair();
                const splitRole = () =>
                  pair().primaryPid === pane.pid
                    ? "primary"
                    : pair().secondaryPid === pane.pid
                      ? "secondary"
                      : null;
                return (
                  <WorkspacePane
                    pane={pane}
                    layoutMode={effectiveLayout()}
                    mobileActivity={isMobileStack()}
                    visible={isPaneVisible(pane)}
                    isActive={activePid() === pane.pid}
                    splitRole={splitRole()}
                    splitRatio={splitRatio()}
                    dict={dict()}
                    onFocus={focusPane}
                    onFocusSingle={(pid) => {
                      focusPane(pid);
                      setLayoutMode("single");
                    }}
                    onClose={(pid) => {
                      closePane(pid).catch(() => {});
                    }}
                  />
                );
              }}
            </For>

            <Show
              when={
                effectiveLayout() === "split" &&
                splitPair().primaryPid !== null &&
                splitPair().secondaryPid !== null
              }
            >
              <div
                class="group absolute inset-y-0 z-15 flex w-2 cursor-col-resize items-center justify-center"
                style={{
                  left: `calc(${(splitRatio() * 100).toFixed(2)}% - 4px)`,
                }}
                onPointerDown={startSplitDrag}
              >
                <span
                  class={cn(
                    "h-9 w-[3px] rounded-ns-pill bg-ns-outline-variant transition duration-140 group-hover:h-12 group-hover:bg-ns-primary group-hover:opacity-100",
                    interacting() ? "h-12 bg-ns-primary opacity-100" : "opacity-45",
                  )}
                  aria-hidden="true"
                />
              </div>
            </Show>
          </div>
        </main>
      </div>

      <QuickSwitcher
        open={activeOverlay() === "quick-switcher"}
        currentSpaceHex={env().spaceHex || ""}
        installed={visibleInstalled()}
        recommendedApps={recommendedApps()}
        panes={panes()}
        activePid={activePid()}
        unpinnedSet={unpinnedSet()}
        dict={dict()}
        onClose={() => {
          if (activeOverlay() === "quick-switcher") setActiveOverlay("none");
        }}
        onLaunch={(app) => {
          closeAllOverlays();
          spawnPane(app, false).catch(() => {});
        }}
        onFocusPane={(pid) => {
          closeAllOverlays();
          focusPane(pid);
        }}
        onClosePane={(pid) => {
          closePane(pid).catch(() => {});
        }}
        onOpenAppStore={() => {
          launchByAppId(PKG_APP_STORE).catch(() => {});
        }}
        onTogglePin={togglePinApp}
        onRefresh={() => {
          refreshPackages().catch(() => {});
        }}
      />
    </div>
  );
}
