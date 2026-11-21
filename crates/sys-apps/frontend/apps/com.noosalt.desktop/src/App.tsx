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
  PKG_DESKTOP,
  PKG_FILES,
  noosalt,
  type LaunchedProcess,
  type OpenTarget,
  type PackageSummary,
  type SysOpenResult,
  type VfsMountInfo,
} from "@noosalt/sdk";
import { useLocale } from "@noosalt/sdk-solid";
import { AppIcon } from "@noosalt/ui";
import { AppDrawer } from "./components/AppDrawer";
import { Taskbar, displayAppName } from "./components/Taskbar";
import { WindowFrame } from "./components/WindowFrame";
import { getDesktopDict } from "./locales";
import {
  createDesktopPrefsSaver,
  loadDesktopPrefs,
} from "./storage/localPrefs";
import {
  NoosaltAppElement,
  registerChildHostElement,
  type SdkBundleAssets,
} from "./rpc/childHost";
import {
  clampWindowRect,
  computeCascadeRect,
  createWindowModel,
  type DesktopWindowModel,
  type LayoutMode,
  type WindowRect,
} from "./windowModel";

registerChildHostElement();

export function App() {
  const locale = useLocale();
  const dict = createMemo(() => getDesktopDict(locale()));

  const [installed, setInstalled] = createSignal<PackageSummary[]>([]);
  const [windows, setWindows] = createSignal<DesktopWindowModel[]>([]);
  const [activePid, setActivePid] = createSignal<number | null>(null);
  const [recentOrder, setRecentOrder] = createSignal<number[]>([]);
  const [layoutMode, setLayoutMode] = createSignal<LayoutMode>("single");
  const [splitRatio, setSplitRatio] = createSignal<number>(0.5);
  const [unpinnedAppIds, setUnpinnedAppIds] = createSignal<string[]>([]);
  const [savedWindowRects, setSavedWindowRects] = createSignal<
    Record<string, WindowRect>
  >({});
  const [prefsLoaded, setPrefsLoaded] = createSignal<boolean>(false);
  const [drawerOpen, setDrawerOpen] = createSignal<boolean>(false);
  const [switcherOpen, setSwitcherOpen] = createSignal<boolean>(false);
  const [stackAppId, setStackAppId] = createSignal<string | null>(null);
  const [permOpen, setPermOpen] = createSignal<boolean>(false);
  const [interacting, setInteracting] = createSignal<boolean>(false);
  const [isNarrow, setIsNarrow] = createSignal<boolean>(false);

  const prefsSaver = createDesktopPrefsSaver();
  const unpinnedSet = createMemo(() => new Set(unpinnedAppIds()));

  function closeAllOverlays() {
    setDrawerOpen(false);
    setSwitcherOpen(false);
    setStackAppId(null);
    setPermOpen(false);
  }

  let windowsHostEl: HTMLDivElement | undefined;
  let sdkAssets: SdkBundleAssets = { sdkJs: "", loaderJs: "", uiKitCss: "" };
  let spawning = false;
  let autoBootDone = false;
  let nextZ = 10;

  const effectiveLayout = createMemo<LayoutMode>(() =>
    isNarrow() ? "single" : layoutMode(),
  );

  const activeWindow = createMemo(
    () => windows().find((w) => w.pid === activePid()) || null,
  );

  const openAppIds = createMemo(() => {
    const set = new Set<string>();
    for (const w of windows()) set.add(w.appId);
    return set;
  });

  const nonMinimizedWindows = createMemo(() =>
    windows().filter((w) => !w.minimized()),
  );

  const splitPair = createMemo<{
    primaryPid: number | null;
    secondaryPid: number | null;
  }>(() => {
    const visibleList = nonMinimizedWindows();
    if (visibleList.length === 0) {
      return { primaryPid: null, secondaryPid: null };
    }
    const visibleSet = new Set(visibleList.map((w) => w.pid));
    const cur = activePid();
    const primary = cur !== null && visibleSet.has(cur) ? cur : visibleList[0].pid;
    let secondary: number | null = null;
    for (const pid of recentOrder()) {
      if (pid !== primary && visibleSet.has(pid)) {
        secondary = pid;
        break;
      }
    }
    if (secondary === null) {
      const alt = visibleList.find((w) => w.pid !== primary);
      secondary = alt ? alt.pid : null;
    }
    return { primaryPid: primary, secondaryPid: secondary };
  });

  const visibleWindows = createMemo(() => {
    const mode = effectiveLayout();
    const vis = nonMinimizedWindows();
    if (vis.length === 0) return [];
    if (mode === "single") {
      const cur = activePid();
      const target = vis.find((w) => w.pid === cur) || vis[vis.length - 1];
      return target ? [target] : [];
    }
    if (mode === "split") {
      const pair = splitPair();
      return vis.filter(
        (w) => w.pid === pair.primaryPid || w.pid === pair.secondaryPid,
      );
    }
    return vis;
  });

  function isWindowVisible(win: DesktopWindowModel): boolean {
    if (win.minimized()) return false;
    const mode = effectiveLayout();
    if (mode === "single") {
      const cur = activePid();
      const vis = nonMinimizedWindows();
      const target = vis.find((w) => w.pid === cur) || vis[vis.length - 1];
      return target?.pid === win.pid;
    }
    if (mode === "split") {
      const pair = splitPair();
      return win.pid === pair.primaryPid || win.pid === pair.secondaryPid;
    }
    return true;
  }

  function getHostBounds(): { width: number; height: number } {
    const rect = windowsHostEl?.getBoundingClientRect();
    return {
      width: rect && rect.width > 0 ? Math.round(rect.width) : 960,
      height: rect && rect.height > 0 ? Math.round(rect.height) : 600,
    };
  }

  function focusWindow(pid: number) {
    const win = windows().find((w) => w.pid === pid);
    if (!win) return;
    if (win.minimized()) {
      win.setMinimized(false);
    }
    nextZ += 1;
    win.setZIndex(nextZ);
    setActivePid(pid);
    setRecentOrder((prev) => [pid, ...prev.filter((id) => id !== pid)]);
  }

  function minimizeWindow(pid: number) {
    const win = windows().find((w) => w.pid === pid);
    if (!win) return;
    win.setMinimized(true);
    if (activePid() === pid) {
      const remaining = windows().filter((w) => w.pid !== pid && !w.minimized());
      let nextPid: number | null = null;
      for (const r of recentOrder()) {
        if (remaining.some((w) => w.pid === r)) {
          nextPid = r;
          break;
        }
      }
      if (nextPid === null && remaining.length > 0) {
        nextPid = remaining[remaining.length - 1].pid;
      }
      setActivePid(nextPid);
    }
  }

  function toggleMaximizeWindow(pid: number) {
    focusWindow(pid);
    if (layoutMode() !== "single") {
      setLayoutMode("single");
    } else {
      setLayoutMode("float");
    }
  }

  function createWindow(
    launchResult: LaunchedProcess,
    target: OpenTarget | null,
  ): DesktopWindowModel {
    const existing = windows().find((w) => w.pid === launchResult.pid);
    if (existing) {
      if (target) {
        existing.setTarget(target);
        existing.el.pushOpenTarget(target);
      }
      focusWindow(existing.pid);
      return existing;
    }

    const el = document.createElement("noosalt-app") as NoosaltAppElement;
    const bounds = getHostBounds();
    const remembered = savedWindowRects()[launchResult.appId];
    const hasOpenSameApp = windows().some((w) => w.appId === launchResult.appId);
    const initialRect =
      remembered && !hasOpenSameApp
        ? clampWindowRect(remembered, bounds.width, bounds.height)
        : computeCascadeRect(windows().length, bounds.width, bounds.height);
    nextZ += 1;
    const win = createWindowModel(
      launchResult,
      target || null,
      el,
      initialRect,
      nextZ,
    );
    setWindows((prev) => [...prev, win]);
    el.mountProcess(launchResult, target || null, sdkAssets, {
      getActivePid: () => activePid(),
      onCommittedOpen: (res) => handleCommittedOpen(res),
      onSaveAsTarget: (pid, nextTarget) => {
        const targetWin = windows().find((w) => w.pid === pid);
        targetWin?.setTarget(nextTarget);
      },
      onMountsUpdated: (pid, nextMounts) => {
        const targetWin = windows().find((w) => w.pid === pid);
        targetWin?.setLaunch((prev) => ({ ...prev, mounts: nextMounts }));
      },
    });
    focusWindow(win.pid);
    return win;
  }

  function handleCommittedOpen(res: SysOpenResult) {
    const proc = res.process;
    if (!proc) return;
    const target = res.target || null;
    if (res.reusedExisting) {
      const existing = windows().find((w) => w.pid === proc.pid);
      if (existing) {
        if (target) {
          existing.setTarget(target);
          existing.el.pushOpenTarget(target);
        }
        focusWindow(existing.pid);
        return;
      }
    }
    createWindow(proc, target);
  }

  async function closeWindow(pid: number) {
    const list = windows();
    const idx = list.findIndex((w) => w.pid === pid);
    if (idx === -1) return;
    const removed = list[idx];
    try {
      removed.el.remove();
    } catch {
      // Ignore DOM removal errors.
    }
    const nextList = list.filter((w) => w.pid !== pid);
    setWindows(nextList);
    setRecentOrder((prev) => prev.filter((id) => id !== pid));
    noosalt.proc.kill(pid).catch(() => {});
    if (
      stackAppId() === removed.appId &&
      !nextList.some((w) => w.appId === removed.appId)
    ) {
      setStackAppId(null);
    }
    if (nextList.length === 0) {
      setSwitcherOpen(false);
      setPermOpen(false);
    }
    if (activePid() === pid) {
      const nonMin = nextList.filter((w) => !w.minimized());
      const next = nonMin[Math.min(idx, nonMin.length - 1)] || nonMin[0] || null;
      setActivePid(next ? next.pid : null);
    }
  }

  async function syncLiveProcesses() {
    try {
      const live = await noosalt.proc.list();
      const livePids = new Set((live || []).map((p) => p.pid));
      const cur = windows();
      const gone = cur.filter((w) => !livePids.has(w.pid));
      if (gone.length === 0) return;
      for (const w of gone) {
        try {
          w.el.remove();
        } catch {
          // Ignore DOM removal errors.
        }
      }
      const goneSet = new Set(gone.map((w) => w.pid));
      const kept = cur.filter((w) => livePids.has(w.pid));
      setWindows(kept);
      setRecentOrder((prev) => prev.filter((id) => !goneSet.has(id)));
      if (activePid() !== null && !kept.some((w) => w.pid === activePid())) {
        const next = kept.find((w) => !w.minimized()) || null;
        setActivePid(next ? next.pid : null);
      }
    } catch {
      // Ignore transient poll errors.
    }
  }

  async function spawnNewWindow(app: PackageSummary) {
    if (spawning) return;
    if (app.launchMode === "single_instance") {
      const existing = windows().find((w) => w.appId === app.appId);
      if (existing) {
        focusWindow(existing.pid);
        return;
      }
    }
    spawning = true;
    try {
      const launch = await noosalt.proc.spawn(app.appId);
      if (!launch || !launch.pid) return;
      createWindow(launch, null);
    } finally {
      spawning = false;
    }
  }

  async function openFromDock(app: PackageSummary) {
    await spawnNewWindow(app);
  }

  async function refreshPackages() {
    const list = await noosalt.pkg.listInstalled();
    setInstalled(list);
    await syncLiveProcesses();
    if (!autoBootDone) {
      autoBootDone = true;
      if (windows().length === 0) {
        const filesApp = list.find((a) => a.appId === PKG_FILES);
        if (filesApp) {
          await openFromDock(filesApp);
        }
      }
    }
  }

  async function grantDirectory() {
    const win = activeWindow();
    if (!win) return;
    try {
      const updatedMounts = await noosalt.proc.proxy<VfsMountInfo[]>(
        win.pid,
        "sys.requestMount",
        {
          appName: displayAppName(win.launch(), dict()),
          mountPoint: "/space/shared",
          spaceSubpath: "/",
          writable: true,
        },
      );
      if (updatedMounts) {
        win.setLaunch((prev) => ({ ...prev, mounts: updatedMounts }));
        win.el.pushHostUpdate({ mounts: updatedMounts });
      }
    } catch {
      // Cancelled or denied.
    }
  }

  function startSplitDrag(e: PointerEvent) {
    if (e.button !== 0 || !windowsHostEl) return;
    e.preventDefault();
    const hostRect = windowsHostEl.getBoundingClientRect();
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
    const mq = window.matchMedia("(max-width: 640px)");
    setIsNarrow(mq.matches);
    const onMedia = (ev: MediaQueryListEvent) => setIsNarrow(ev.matches);
    mq.addEventListener("change", onMedia);

    const offEnv = noosalt.onEnvChange(() => {
      const meta = { env: noosalt.env(), tokens: noosalt.tokens() };
      for (const w of windows()) {
        w.el.pushHostUpdate(meta);
      }
    });
    const offSpace = noosalt.onSpaceChange((msg) => {
      for (const w of windows()) {
        w.el.pushSpaceChange(msg);
      }
    });
    const offPkg = noosalt.onPackagesChange((msg) => {
      refreshPackages().catch(() => {});
      for (const w of windows()) {
        w.el.pushPackagesChange(msg);
      }
    });
    onCleanup(() => {
      mq.removeEventListener("change", onMedia);
      offEnv();
      offSpace();
      offPkg();
      prefsSaver.dispose();
    });

    noosalt.ready().then(async () => {
      const [[sdkJs, loaderJs, uiKitCss], prefs] = await Promise.all([
        Promise.all([
          noosalt.vfs.readText("/sys/sdk/noosalt.js"),
          noosalt.vfs.readText("/sys/sdk/loader.js"),
          noosalt.vfs.readText("/sys/sdk/ui.css"),
        ]),
        loadDesktopPrefs(),
      ]);
      sdkAssets = { sdkJs, loaderJs, uiKitCss };
      setLayoutMode(prefs.layoutMode);
      setSplitRatio(prefs.splitRatio);
      setUnpinnedAppIds(prefs.unpinnedAppIds);
      setSavedWindowRects(prefs.windowRects);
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
      unpinnedAppIds: unpinnedAppIds(),
      windowRects: savedWindowRects(),
    });
  });

  function togglePinApp(appId: string) {
    setUnpinnedAppIds((prev) =>
      prev.includes(appId)
        ? prev.filter((id) => id !== appId)
        : [...prev, appId],
    );
  }

  createEffect(() => {
    if (effectiveLayout() === "single" && windows().length > 0) {
      const vis = nonMinimizedWindows();
      if (vis.length > 0 && !vis.some((w) => w.pid === activePid())) {
        setActivePid(vis[vis.length - 1].pid);
      }
    }
  });

  const hasVisibleWins = () => visibleWindows().length > 0;
  const dockLaunchShortcuts = createMemo(() =>
    installed().filter((a) => a.appId !== PKG_DESKTOP),
  );

  return (
    <div class="workspace">
      <div class="stage" id="stage">
        <div class="stage-canvas">
          <Show when={!hasVisibleWins()}>
            <div class="ns-empty desktop-welcome" id="emptyStage">
              <div class="welcome-card">
                <div class="welcome-title">{dict().welcomeTitle}</div>
                <div class="ns-empty-title" id="emptyStageLabel">
                  {dict().welcomeHint}
                </div>
                <Show when={dockLaunchShortcuts().length > 0}>
                  <div class="welcome-shortcuts">
                    <For each={dockLaunchShortcuts()}>
                      {(app) => (
                        <button
                          type="button"
                          class="welcome-shortcut"
                          onClick={() => {
                            openFromDock(app).catch(() => {});
                          }}
                        >
                          <AppIcon
                            appId={app.appId}
                            iconDataUrl={app.iconDataUrl}
                            accent={app.accent}
                            size={44}
                            radius={13}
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
            ref={windowsHostEl}
            class={`windows-host mode-${effectiveLayout()}${
              interacting() ? " interacting" : ""
            }${hasVisibleWins() ? "" : " hidden"}`}
            id="windowsHost"
          >
            <For each={windows()}>
              {(win) => {
                const pair = () => splitPair();
                const splitRole = () =>
                  pair().primaryPid === win.pid
                    ? "primary"
                    : pair().secondaryPid === win.pid
                      ? "secondary"
                      : null;
                return (
                  <WindowFrame
                    win={win}
                    layoutMode={effectiveLayout()}
                    visible={isWindowVisible(win)}
                    isActive={activePid() === win.pid}
                    splitRole={splitRole()}
                    splitRatio={splitRatio()}
                    dict={dict()}
                    getHostBounds={getHostBounds}
                    onFocus={focusWindow}
                    onClose={(pid) => {
                      closeWindow(pid).catch(() => {});
                    }}
                    onMinimize={minimizeWindow}
                    onToggleMaximize={toggleMaximizeWindow}
                    onUpdateRect={(pid: number, nextRect: WindowRect) => {
                      const target = windows().find((w) => w.pid === pid);
                      if (target) {
                        target.setRect(nextRect);
                        setSavedWindowRects((prev) => ({
                          ...prev,
                          [target.appId]: nextRect,
                        }));
                      }
                    }}
                    onInteractChange={setInteracting}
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
                class="split-divider"
                style={{
                  left: `calc(${(splitRatio() * 100).toFixed(2)}% - 4px)`,
                }}
                onPointerDown={startSplitDrag}
              >
                <span class="split-grip" aria-hidden="true" />
              </div>
            </Show>
          </div>
        </div>
      </div>

      <AppDrawer
        open={drawerOpen()}
        installed={installed()}
        windows={windows()}
        activePid={activePid()}
        unpinnedSet={unpinnedSet()}
        dict={dict()}
        onClose={() => setDrawerOpen(false)}
        onLaunch={(app) => {
          closeAllOverlays();
          openFromDock(app).catch(() => {});
        }}
        onFocusWindow={(pid) => {
          closeAllOverlays();
          focusWindow(pid);
        }}
        onCloseWindow={(pid) => {
          closeWindow(pid).catch(() => {});
        }}
        onTogglePin={togglePinApp}
        onRefresh={() => {
          refreshPackages().catch(() => {});
        }}
      />

      <Taskbar
        installed={installed()}
        unpinnedSet={unpinnedSet()}
        windows={windows()}
        activeWindow={activeWindow()}
        layoutMode={effectiveLayout()}
        drawerOpen={drawerOpen()}
        switcherOpen={switcherOpen()}
        stackAppId={stackAppId()}
        permOpen={permOpen()}
        dict={dict()}
        onToggleDrawer={() => {
          const next = !drawerOpen();
          closeAllOverlays();
          setDrawerOpen(next);
        }}
        onToggleSwitcher={() => {
          const next = !switcherOpen();
          closeAllOverlays();
          setSwitcherOpen(next);
        }}
        onCloseSwitcher={() => setSwitcherOpen(false)}
        onOpenStack={(appId) => {
          if (appId !== null) {
            setDrawerOpen(false);
            setSwitcherOpen(false);
            setPermOpen(false);
          }
          setStackAppId(appId);
        }}
        onTogglePerm={() => {
          const next = !permOpen();
          closeAllOverlays();
          setPermOpen(next);
        }}
        onClosePerm={() => setPermOpen(false)}
        onLaunch={(app) => {
          closeAllOverlays();
          openFromDock(app).catch(() => {});
        }}
        onSpawnNew={(app) => {
          closeAllOverlays();
          spawnNewWindow(app).catch(() => {});
        }}
        onFocusWindow={(pid) => {
          closeAllOverlays();
          focusWindow(pid);
        }}
        onCloseWindow={(pid) => {
          closeWindow(pid).catch(() => {});
        }}
        onSetLayout={(nextMode) => {
          setLayoutMode(nextMode);
        }}
        onGrantDir={() => {
          grantDirectory().catch(() => {});
        }}
      />
    </div>
  );
}
