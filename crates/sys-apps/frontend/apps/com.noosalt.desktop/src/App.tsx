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
import { AppIcon, cn } from "@noosalt/ui";
import { MobileNavBar } from "./components/MobileNavBar";
import { QuickSwitcher } from "./components/QuickSwitcher";
import { SpaceSidebar } from "./components/SpaceSidebar";
import { WorkspacePane } from "./components/WorkspacePane";
import {
  displayAppName,
  filterSpaceInstalledPackages,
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
  const [recentOrder, setRecentOrder] = createSignal<number[]>([]);
  const [layoutMode, setLayoutMode] = createSignal<LayoutMode>("single");
  const [splitRatio, setSplitRatio] = createSignal<number>(0.5);
  const [sidebarCollapsed, setSidebarCollapsed] = createSignal<boolean>(false);
  const [unpinnedAppIds, setUnpinnedAppIds] = createSignal<string[]>([]);
  const [prefsLoaded, setPrefsLoaded] = createSignal<boolean>(false);
  const [quickSwitcherOpen, setQuickSwitcherOpen] = createSignal<boolean>(false);
  const [mobileDrawerOpen, setMobileDrawerOpen] = createSignal<boolean>(false);
  const [permOpen, setPermOpen] = createSignal<boolean>(false);
  const [interacting, setInteracting] = createSignal<boolean>(false);
  const [isNarrow, setIsNarrow] = createSignal<boolean>(false);

  const prefsSaver = createWorkspacePrefsSaver();
  const unpinnedSet = createMemo(() => new Set(unpinnedAppIds()));

  function closeAllOverlays() {
    setQuickSwitcherOpen(false);
    setMobileDrawerOpen(false);
    setPermOpen(false);
  }

  let panesHostEl: HTMLDivElement | undefined;
  let spawning = false;
  let autoBootDone = false;
  let catalogRefreshInFlight = false;
  let catalogRefreshPending = false;
  let catalogRefreshTimer: ReturnType<typeof setTimeout> | null = null;

  function syncActivePane(pid: number | null) {
    setActivePid(pid);
    noosalt.wm.setActiveWindow(pid).catch(() => {});
  }

  const effectiveLayout = createMemo<LayoutMode>(() =>
    isNarrow() ? "single" : layoutMode(),
  );

  const activePane = createMemo(
    () => panes().find((p) => p.pid === activePid()) || null,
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
    syncActivePane(pid);
    setRecentOrder((prev) => [pid, ...prev.filter((id) => id !== pid)]);
  }

  function openPaneBeside(pid: number) {
    const pane = panes().find((p) => p.pid === pid);
    if (!pane || isNarrow()) return;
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
          return;
        }
      }
      createPane(ev.process, ev.target || null);
      return;
    }
    if (ev.kind === "target-updated") {
      const targetPane = panes().find((p) => p.pid === ev.pid);
      targetPane?.setTarget(ev.target);
      return;
    }
    if (ev.kind === "mounts-updated") {
      const targetPane = panes().find((p) => p.pid === ev.pid);
      targetPane?.setLaunch((prev) => ({ ...prev, mounts: ev.mounts }));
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
    setPanes(nextList);
    setRecentOrder((prev) => prev.filter((id) => id !== pid));
    noosalt.proc.kill(pid).catch(() => {});
    if (nextList.length < 2 && layoutMode() === "split") {
      setLayoutMode("single");
    }
    if (nextList.length === 0) {
      setPermOpen(false);
    }
    if (activePid() === pid) {
      const next = nextList[Math.min(idx, nextList.length - 1)] || nextList[0] || null;
      syncActivePane(next ? next.pid : null);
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
      setPanes(kept);
      setRecentOrder((prev) => prev.filter((id) => !goneSet.has(id)));
      if (kept.length < 2 && layoutMode() === "split") {
        setLayoutMode("single");
      }
      if (activePid() !== null && !kept.some((p) => p.pid === activePid())) {
        const next = kept[0] || null;
        syncActivePane(next ? next.pid : null);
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
      if (panes().length === 0) {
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
    const mq = window.matchMedia("(max-width: 700px)");
    setIsNarrow(mq.matches);
    const onMedia = (ev: MediaQueryListEvent) => {
      setIsNarrow(ev.matches);
      if (!ev.matches) setMobileDrawerOpen(false);
    };
    mq.addEventListener("change", onMedia);

    const onGlobalKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        const next = !quickSwitcherOpen();
        closeAllOverlays();
        setQuickSwitcherOpen(next);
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
    if (effectiveLayout() === "single" && panes().length > 0) {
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
          isNarrow={isNarrow()}
          mobileOpen={mobileDrawerOpen()}
          permOpen={permOpen()}
          dict={dict()}
          onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
          onCloseMobile={() => setMobileDrawerOpen(false)}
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
            closeAllOverlays();
            setQuickSwitcherOpen(true);
          }}
          onSetLayout={(next) => {
            setLayoutMode(next);
          }}
          onTogglePerm={() => {
            const next = !permOpen();
            setQuickSwitcherOpen(false);
            setPermOpen(next);
          }}
          onClosePerm={() => setPermOpen(false)}
          onGrantDir={() => {
            grantDirectory().catch(() => {});
          }}
        />

        <main
          class="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-ns-surface"
          id="stage"
        >
          <Show when={!hasVisiblePanes()}>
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

      <Show when={isNarrow()}>
        <MobileNavBar
          installed={visibleInstalled()}
          activePane={activePane()}
          openCount={panes().length}
          recommendedCount={recommendedApps().length}
          drawerOpen={mobileDrawerOpen()}
          dict={dict()}
          onOpenDrawer={() => {
            setQuickSwitcherOpen(false);
            setPermOpen(false);
            setMobileDrawerOpen((v) => !v);
          }}
          onLaunchById={(appId) => {
            launchByAppId(appId).catch(() => {});
          }}
          onOpenQuickSwitcher={() => {
            closeAllOverlays();
            setQuickSwitcherOpen(true);
          }}
        />
      </Show>

      <QuickSwitcher
        open={quickSwitcherOpen()}
        currentSpaceHex={env().spaceHex || ""}
        installed={visibleInstalled()}
        recommendedApps={recommendedApps()}
        panes={panes()}
        activePid={activePid()}
        unpinnedSet={unpinnedSet()}
        dict={dict()}
        onClose={() => setQuickSwitcherOpen(false)}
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
