import {
  For,
  Show,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
} from "solid-js";
import { localizeError, spacekernel } from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  CompressIcon,
  KeyboardIcon,
  Maximize2Icon,
  NsButton,
  NsIconButton,
  NsPopover,
  NsPopoverContent,
  NsPopoverTrigger,
  PlusIcon,
  SquareSplitHorizontalIcon,
  SquareSplitVerticalIcon,
  XIcon,
  cn,
} from "@spacekernel/ui";
import { SplitTreeView } from "./components/SplitTreeView";
import {
  containsPane,
  countPanes,
  createLeaf,
  equalizeSplits,
  findNeighborPane,
  listLeafPaneIds,
  removePane,
  splitPane,
  updateSplitRatio,
  type FocusDirection,
  type SplitDirection,
  type TerminalTab,
} from "./layoutTree";
import { getTerminalDict } from "./locales";
import {
  DEFAULT_TERMINAL_FONT_SIZE,
  createPaneSession,
  type PaneSession,
} from "./paneSession";

interface TabEntry extends TerminalTab {
  tabNumber: number;
}

const kbdClass =
  "rounded-[5px] border border-ui-border bg-ui-surface-container px-1.5 py-0.5 font-mono text-[0.6563rem] font-semibold text-ui-ink whitespace-nowrap";

export function App() {
  const locale = useLocale();
  const dict = createMemo(() => getTerminalDict(locale()));

  const sessions = new Map<string, PaneSession>();
  let nextPaneSeq = 0;
  let nextTabSeq = 0;
  let nextSplitSeq = 0;

  const [fontSize, setFontSize] = createSignal(DEFAULT_TERMINAL_FONT_SIZE);
  const [helpOpen, setHelpOpen] = createSignal(false);

  function allocPaneSession(): string {
    nextPaneSeq += 1;
    const paneId = `pane-${nextPaneSeq}`;
    const session = createPaneSession({
      paneId,
      initialFontSize: fontSize(),
      onFocus: (focusedPaneId) => {
        setTabs((prev) =>
          prev.map((t) =>
            containsPane(t.root, focusedPaneId) &&
            t.activePaneId !== focusedPaneId
              ? { ...t, activePaneId: focusedPaneId }
              : t,
          ),
        );
      },
      onKeyEvent: (ev, sourcePaneId) => handleShortcut(ev, sourcePaneId),
      getUnsupportedMessage: () => dict().unsupportedError,
      getOpenErrorMessage: () => dict().openError,
      formatError: (err, fallback) => localizeError(err, locale(), fallback),
    });
    sessions.set(paneId, session);
    return paneId;
  }

  function makeTab(): TabEntry {
    nextTabSeq += 1;
    const tabId = `tab-${nextTabSeq}`;
    const paneId = allocPaneSession();
    return {
      id: tabId,
      tabNumber: nextTabSeq,
      title: dict().tabLabel(nextTabSeq),
      root: createLeaf(paneId),
      activePaneId: paneId,
      zoomedPaneId: null,
    };
  }

  const initialTab = makeTab();
  const [tabs, setTabs] = createSignal<TabEntry[]>([initialTab]);
  const [activeTabId, setActiveTabId] = createSignal(initialTab.id);

  const activeTab = createMemo<TabEntry>(
    () => tabs().find((t) => t.id === activeTabId()) ?? tabs()[0] ?? initialTab,
  );
  const activePaneCount = createMemo(() => countPanes(activeTab().root));
  const activeSession = createMemo(() =>
    sessions.get(activeTab().activePaneId),
  );
  const activePaneNumbers = createMemo<Record<string, number>>(() => {
    const ids = listLeafPaneIds(activeTab().root);
    const out: Record<string, number> = {};
    ids.forEach((id, idx) => {
      out[id] = idx + 1;
    });
    return out;
  });

  function focusPaneLater(paneId: string) {
    requestAnimationFrame(() => {
      sessions.get(paneId)?.focus();
    });
  }

  function selectTab(tabId: string) {
    const target = tabs().find((t) => t.id === tabId);
    if (!target) return;
    setActiveTabId(tabId);
    focusPaneLater(target.activePaneId);
  }

  function createNewTab() {
    const tab = makeTab();
    setTabs((prev) => [...prev, tab]);
    setActiveTabId(tab.id);
    focusPaneLater(tab.activePaneId);
  }

  function closeTabById(tabId: string) {
    const list = tabs();
    const idx = list.findIndex((t) => t.id === tabId);
    if (idx < 0) return;
    const victim = list[idx];
    if (!victim) return;
    for (const pid of listLeafPaneIds(victim.root)) {
      const s = sessions.get(pid);
      s?.dispose();
      sessions.delete(pid);
    }

    if (list.length === 1) {
      const replacement = makeTab();
      setTabs([replacement]);
      setActiveTabId(replacement.id);
      focusPaneLater(replacement.activePaneId);
      return;
    }

    const nextList = list.filter((t) => t.id !== tabId);
    setTabs(nextList);
    if (activeTabId() === tabId) {
      const nextIdx = Math.min(idx, nextList.length - 1);
      const nextTab = nextList[nextIdx];
      if (nextTab) {
        setActiveTabId(nextTab.id);
        focusPaneLater(nextTab.activePaneId);
      }
    }
  }

  function splitActiveOrTargetPane(
    direction: SplitDirection,
    targetPaneId?: string,
  ) {
    const tab = activeTab();
    const paneToSplit =
      targetPaneId && containsPane(tab.root, targetPaneId)
        ? targetPaneId
        : tab.activePaneId;
    nextSplitSeq += 1;
    const splitId = `split-${nextSplitSeq}`;
    const newPaneId = allocPaneSession();

    setTabs((prev) =>
      prev.map((t) => {
        if (t.id !== tab.id) return t;
        return {
          ...t,
          root: splitPane(t.root, paneToSplit, direction, newPaneId, splitId),
          activePaneId: newPaneId,
          zoomedPaneId: null,
        };
      }),
    );
    focusPaneLater(newPaneId);
  }

  function closePaneById(paneId: string) {
    const tab = tabs().find((t) => containsPane(t.root, paneId));
    if (!tab) return;
    const leavesBefore = listLeafPaneIds(tab.root);
    if (leavesBefore.length <= 1) {
      closeTabById(tab.id);
      return;
    }

    const oldIdx = leavesBefore.indexOf(paneId);
    const nextRoot = removePane(tab.root, paneId);
    sessions.get(paneId)?.dispose();
    sessions.delete(paneId);

    if (!nextRoot) {
      closeTabById(tab.id);
      return;
    }

    const leavesAfter = listLeafPaneIds(nextRoot);
    const nextActivePane = containsPane(nextRoot, tab.activePaneId)
      ? tab.activePaneId
      : (leavesAfter[
          Math.min(Math.max(0, oldIdx - 1), leavesAfter.length - 1)
        ] ?? paneId);

    setTabs((prev) =>
      prev.map((t) =>
        t.id === tab.id
          ? {
              ...t,
              root: nextRoot,
              activePaneId: nextActivePane,
              zoomedPaneId:
                t.zoomedPaneId === paneId ? null : t.zoomedPaneId,
            }
          : t,
      ),
    );
    focusPaneLater(nextActivePane);
  }

  function focusPaneInActiveTab(paneId: string) {
    const tab = activeTab();
    if (!containsPane(tab.root, paneId)) return;
    setTabs((prev) =>
      prev.map((t) =>
        t.id === tab.id ? { ...t, activePaneId: paneId } : t,
      ),
    );
  }

  function moveFocusDirection(dir: FocusDirection) {
    const tab = activeTab();
    if (tab.zoomedPaneId) return;
    const neighbor = findNeighborPane(tab.root, tab.activePaneId, dir);
    if (!neighbor) return;
    focusPaneInActiveTab(neighbor);
    focusPaneLater(neighbor);
  }

  function toggleZoom(paneId?: string) {
    const tab = activeTab();
    if (countPanes(tab.root) <= 1 && !tab.zoomedPaneId) return;
    const target = paneId ?? tab.activePaneId;
    setTabs((prev) =>
      prev.map((t) =>
        t.id === tab.id
          ? {
              ...t,
              zoomedPaneId: t.zoomedPaneId === target ? null : target,
            }
          : t,
      ),
    );
    focusPaneLater(target);
  }

  function stepTab(delta: number) {
    const list = tabs();
    if (list.length <= 1) return;
    const idx = list.findIndex((t) => t.id === activeTabId());
    const nextIdx = (idx + delta + list.length) % list.length;
    const target = list[nextIdx];
    if (target) selectTab(target.id);
  }

  function applyFontSize(nextSize: number) {
    const clamped = Math.min(22, Math.max(10, Math.round(nextSize * 2) / 2));
    setFontSize(clamped);
    for (const s of sessions.values()) {
      s.setFontSize(clamped);
    }
  }

  function equalizeActiveTabSplits() {
    const tab = activeTab();
    setTabs((prev) =>
      prev.map((t) =>
        t.id === tab.id ? { ...t, root: equalizeSplits(t.root) } : t,
      ),
    );
    for (const pid of listLeafPaneIds(tab.root)) {
      requestAnimationFrame(() => sessions.get(pid)?.fit());
    }
  }

  function handleShortcut(ev: KeyboardEvent, sourcePaneId?: string): boolean {
    if (ev.defaultPrevented || ev.isComposing) return false;

    const code = ev.code;
    const targetPane = sourcePaneId ?? activeTab().activePaneId;

    // Copy & Paste in terminal
    if (ev.ctrlKey && ev.shiftKey && !ev.altKey && !ev.metaKey) {
      if (code === "KeyC") {
        const s = sessions.get(targetPane);
        if (s?.copySelection()) return true;
        return false;
      }
      if (code === "KeyV") {
        const s = sessions.get(targetPane);
        if (s && navigator.clipboard?.readText) {
          void navigator.clipboard
            .readText()
            .then((text) => s.pasteText(text))
            .catch(() => {});
          return true;
        }
      }
    }

    // macOS Cmd+D / Cmd+Shift+D convenience aliases for binary splitting
    if (ev.metaKey && !ev.ctrlKey && !ev.altKey && code === "KeyD") {
      splitActiveOrTargetPane(
        ev.shiftKey ? "vertical" : "horizontal",
        targetPane,
      );
      return true;
    }

    // Primary cross-platform Alt+Shift shortcuts (leaves bare Alt+D/B/F/T/W free for bash readline)
    if (!ev.altKey || ev.ctrlKey || ev.metaKey) return false;

    if (code === "KeyT" && ev.shiftKey) {
      createNewTab();
      return true;
    }
    if (code === "KeyW" && ev.shiftKey) {
      closePaneById(targetPane);
      return true;
    }
    if (code === "KeyD" && ev.shiftKey) {
      splitActiveOrTargetPane("horizontal", targetPane);
      return true;
    }
    if (code === "KeyS" && ev.shiftKey) {
      splitActiveOrTargetPane("vertical", targetPane);
      return true;
    }
    if (code === "KeyZ" && ev.shiftKey) {
      toggleZoom(targetPane);
      return true;
    }
    if (!ev.shiftKey && code === "ArrowLeft") {
      moveFocusDirection("left");
      return true;
    }
    if (!ev.shiftKey && code === "ArrowRight") {
      moveFocusDirection("right");
      return true;
    }
    if (!ev.shiftKey && code === "ArrowUp") {
      moveFocusDirection("up");
      return true;
    }
    if (!ev.shiftKey && code === "ArrowDown") {
      moveFocusDirection("down");
      return true;
    }
    if (!ev.shiftKey && code === "BracketLeft") {
      stepTab(-1);
      return true;
    }
    if (!ev.shiftKey && code === "BracketRight") {
      stepTab(1);
      return true;
    }
    if (!ev.shiftKey && /^Digit[1-9]$/.test(code)) {
      const idx = Number(code.slice(5)) - 1;
      const targetTab = tabs()[idx];
      if (targetTab) selectTab(targetTab.id);
      return true;
    }
    if (code === "Equal" || ev.key === "+" || ev.key === "=") {
      applyFontSize(fontSize() + 1);
      return true;
    }
    if (code === "Minus" || ev.key === "-") {
      applyFontSize(fontSize() - 1);
      return true;
    }
    if (!ev.shiftKey && code === "Digit0") {
      applyFontSize(DEFAULT_TERMINAL_FONT_SIZE);
      return true;
    }
    if (code === "Slash" || ev.key === "?" || ev.key === "/") {
      setHelpOpen((v) => !v);
      return true;
    }

    return false;
  }

  onMount(() => {
    const offEnv = spacekernel.onEnvChange(() => {
      for (const s of sessions.values()) {
        s.applyTheme();
      }
    });

    const onWindowKeyDown = (ev: KeyboardEvent) => {
      if (handleShortcut(ev)) {
        ev.preventDefault();
        ev.stopPropagation();
      }
    };
    const onWindowPaste = (ev: ClipboardEvent) => {
      const target = ev.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable) &&
        !target.classList.contains("xterm-helper-textarea")
      ) {
        return;
      }
      const text = ev.clipboardData?.getData("text/plain");
      if (!text) return;
      const s = activeSession();
      if (!s) return;
      ev.preventDefault();
      s.pasteText(text);
    };
    window.addEventListener("keydown", onWindowKeyDown);
    window.addEventListener("paste", onWindowPaste);

    onCleanup(() => {
      window.removeEventListener("keydown", onWindowKeyDown);
      window.removeEventListener("paste", onWindowPaste);
      offEnv();
      for (const s of sessions.values()) {
        s.dispose();
      }
      sessions.clear();
    });
  });

  const shortcutItems = createMemo(() => [
    { keys: "Alt + ⇧ + T", label: dict().scNewTab },
    { keys: "Alt + ⇧ + W", label: dict().scClosePane },
    { keys: "Alt + ⇧ + D", label: dict().scSplitRight },
    { keys: "Alt + ⇧ + S", label: dict().scSplitDown },
    { keys: "Alt + ←↑↓→", label: dict().scFocusPane },
    { keys: "Alt + [ / ]", label: dict().scSwitchTab },
    { keys: "Alt + ⇧ + Z", label: dict().scZoomPane },
    { keys: "Alt + = / - / 0", label: dict().scFontSize },
    { keys: "Ctrl + ⇧ + C/V", label: dict().scCopyPaste },
  ]);

  return (
    <>
      <div class="ns-bar h-[46px] min-h-[46px] gap-1.5 bg-ui-surface-low/80 px-2.5">
        <div
          role="tablist"
          aria-label={dict().title}
          class="term-tablist flex min-w-0 flex-1 items-center gap-1 overflow-x-auto py-1"
        >
          <For each={tabs()}>
            {(tab) => {
              const isSelected = () => tab.id === activeTab().id;
              const tabPanes = () => countPanes(tab.root);
              const tabSession = () => sessions.get(tab.activePaneId);
              const dotClass = () => {
                const st = tabSession()?.status();
                if (!st || st.kind === "connecting") return "bg-ui-primary animate-pulse";
                if (st.kind === "exited" || st.kind === "error") return "bg-ui-error";
                return isSelected() ? "bg-ui-success" : "bg-ui-outline";
              };
              return (
                <div
                  role="tab"
                  tabIndex={isSelected() ? 0 : -1}
                  aria-selected={isSelected()}
                  data-tab-id={tab.id}
                  onClick={() => selectTab(tab.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      selectTab(tab.id);
                    }
                  }}
                  class={cn(
                    "ns-anim-fade group inline-flex h-[30px] max-w-[184px] shrink-0 cursor-pointer items-center gap-1.5 rounded-[8px] border px-2.5 text-[0.75rem] transition-colors duration-100 select-none",
                    isSelected()
                      ? "border-ui-border bg-ui-surface font-semibold text-ui-ink shadow-2xs"
                      : "border-transparent bg-transparent font-medium text-ui-muted hover:bg-ui-surface-high/65 hover:text-ui-ink",
                  )}
                >
                  <span
                    class={cn("h-1.5 w-1.5 shrink-0 rounded-full", dotClass())}
                  />
                  <span class="ns-truncate">
                    {tabSession()?.title() || dict().tabLabel(tab.tabNumber)}
                  </span>
                  <Show when={tabPanes() > 1}>
                    <span class="rounded bg-ui-primary-container px-1 py-px text-[0.625rem] font-bold text-ui-on-primary-container">
                      {tabPanes()}
                    </span>
                  </Show>
                  <Show when={tabs().length > 1}>
                    <button
                      type="button"
                      class="-mr-1 inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md border-0 bg-transparent text-ui-muted opacity-70 transition-colors hover:bg-ui-surface-high hover:text-ui-ink hover:opacity-100"
                      title={dict().closeTab}
                      aria-label={dict().closeTab}
                      onClick={(e) => {
                        e.stopPropagation();
                        closeTabById(tab.id);
                      }}
                    >
                      <XIcon size={12} strokeWidth={2.2} />
                    </button>
                  </Show>
                </div>
              );
            }}
          </For>

          <NsIconButton
            size="sm"
            id="newTabBtn"
            title={`${dict().newTab} (Alt+Shift+T)`}
            aria-label={dict().newTab}
            onClick={() => createNewTab()}
          >
            <PlusIcon size={15} strokeWidth={2} />
          </NsIconButton>
        </div>

        <div class="flex shrink-0 items-center gap-1">
          <Show when={activeSession()?.status().kind === "connecting"}>
            <span
              class="hidden px-1 text-[0.75rem] text-ui-muted md:inline"
              id="terminalStatus"
            >
              {dict().connecting}
            </span>
          </Show>
          <Show
            when={(() => {
              const st = activeSession()?.status();
              return st && (st.kind === "exited" || st.kind === "error") ? st : null;
            })()}
          >
            {(stopped) => (
              <>
                <span
                  class="hidden px-1 text-[0.75rem] text-ui-muted md:inline"
                  id="terminalStatus"
                >
                  {(() => {
                    const st = stopped();
                    return dict().exited(st.kind === "exited" ? st.exitCode : null);
                  })()}
                </span>
                <NsButton
                  variant="tonal"
                  size="sm"
                  id="restartSessionBtn"
                  onClick={() => {
                    void activeSession()?.restart();
                  }}
                >
                  {dict().restart}
                </NsButton>
              </>
            )}
          </Show>

          <Show when={activePaneCount() > 1 || activeTab().zoomedPaneId !== null}>
            <NsIconButton
              size="sm"
              id="zoomPaneBtn"
              title={`${
                activeTab().zoomedPaneId
                  ? dict().unzoomPane
                  : dict().zoomPane
              } (Alt+Shift+Z)`}
              aria-label={
                activeTab().zoomedPaneId
                  ? dict().unzoomPane
                  : dict().zoomPane
              }
              class={
                activeTab().zoomedPaneId
                  ? "bg-ui-primary-container text-ui-on-primary-container"
                  : undefined
              }
              onClick={() => toggleZoom()}
            >
              <Show
                when={activeTab().zoomedPaneId !== null}
                fallback={<Maximize2Icon size={14} strokeWidth={2} />}
              >
                <CompressIcon size={14} strokeWidth={2} />
              </Show>
            </NsIconButton>
          </Show>

          <NsIconButton
            size="sm"
            id="splitRightBtn"
            title={`${dict().splitRight} (Alt+Shift+D)`}
            aria-label={dict().splitRight}
            onClick={() => splitActiveOrTargetPane("horizontal")}
          >
            <SquareSplitHorizontalIcon size={15} strokeWidth={1.9} />
          </NsIconButton>

          <NsIconButton
            size="sm"
            id="splitDownBtn"
            title={`${dict().splitDown} (Alt+Shift+S)`}
            aria-label={dict().splitDown}
            onClick={() => splitActiveOrTargetPane("vertical")}
          >
            <SquareSplitVerticalIcon size={15} strokeWidth={1.9} />
          </NsIconButton>

          <NsPopover
            open={helpOpen()}
            onOpenChange={(open) => setHelpOpen(open)}
            placement="bottom-end"
            gutter={6}
          >
            <NsPopoverTrigger
              type="button"
              id="shortcutsBtn"
              title={`${dict().shortcutsTitle} (Alt+/)`}
              aria-label={dict().shortcutsTitle}
              class={cn(
                "inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ui-sm border-0 transition-colors duration-140",
                helpOpen()
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "bg-transparent text-ui-ink hover:bg-ui-surface-high",
              )}
            >
              <KeyboardIcon size={15} strokeWidth={1.9} />
            </NsPopoverTrigger>

            <NsPopoverContent
              id="shortcutsPopover"
              aria-label={dict().shortcutsTitle}
              class="w-[min(316px,calc(100vw-16px))] p-3 text-[0.75rem]"
            >
              <div class="mb-2.5 flex items-center justify-between gap-2">
                <span class="text-[0.7813rem] font-bold text-ui-ink">
                  {dict().shortcutsTitle}
                </span>
                <Show when={activePaneCount() > 1}>
                  <button
                    type="button"
                    class="cursor-pointer rounded-md border border-ui-border bg-ui-surface-low px-2 py-0.5 font-[inherit] text-[0.6875rem] font-semibold text-ui-ink hover:bg-ui-surface-high"
                    onClick={() => equalizeActiveTabSplits()}
                  >
                    {dict().equalizeSplits}
                  </button>
                </Show>
              </div>

              <div class="mb-3 flex items-center justify-between gap-2 rounded-[10px] border border-ui-border bg-ui-surface-low px-2.5 py-2">
                <span class="text-[0.75rem] font-medium text-ui-ink">
                  {dict().fontSizeLabel}
                </span>
                <div class="flex items-center gap-1">
                  <button
                    type="button"
                    id="fontDecBtn"
                    aria-label={dict().fontDecrease}
                    onClick={() => applyFontSize(fontSize() - 1)}
                    class="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md border border-ui-border bg-ui-surface font-mono text-[0.8125rem] font-bold text-ui-ink hover:bg-ui-surface-high"
                  >
                    −
                  </button>
                  <span class="min-w-[44px] text-center font-mono text-[0.7188rem] font-semibold text-ui-ink">
                    {fontSize()}px
                  </span>
                  <button
                    type="button"
                    id="fontIncBtn"
                    aria-label={dict().fontIncrease}
                    onClick={() => applyFontSize(fontSize() + 1)}
                    class="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md border border-ui-border bg-ui-surface font-mono text-[0.8125rem] font-bold text-ui-ink hover:bg-ui-surface-high"
                  >
                    +
                  </button>
                  <button
                    type="button"
                    id="fontResetBtn"
                    onClick={() => applyFontSize(DEFAULT_TERMINAL_FONT_SIZE)}
                    class="ml-0.5 cursor-pointer rounded-md border-0 bg-transparent px-1.5 py-1 font-[inherit] text-[0.6875rem] font-semibold text-ui-primary hover:bg-ui-primary-container/50"
                  >
                    {dict().fontReset}
                  </button>
                </div>
              </div>

              <div class="flex flex-col gap-1.5">
                <For each={shortcutItems()}>
                  {(item) => (
                    <div class="flex items-center justify-between gap-3">
                      <span class="ns-truncate text-[0.7188rem] text-ui-muted">
                        {item.label}
                      </span>
                      <kbd class={kbdClass}>{item.keys}</kbd>
                    </div>
                  )}
                </For>
              </div>
            </NsPopoverContent>
          </NsPopover>
        </div>
      </div>

      <div
        class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-ui-surface"
        id="terminalStage"
      >
        <SplitTreeView
          node={activeTab().root}
          activePaneId={activeTab().activePaneId}
          zoomedPaneId={activeTab().zoomedPaneId}
          paneCount={activePaneCount()}
          paneNumbers={activePaneNumbers()}
          sessions={sessions}
          dict={dict()}
          onFocusPane={focusPaneInActiveTab}
          onSplitPane={(paneId, dir) => splitActiveOrTargetPane(dir, paneId)}
          onClosePane={closePaneById}
          onToggleZoom={(paneId) => toggleZoom(paneId)}
          onRestartPane={(paneId) => {
            void sessions.get(paneId)?.restart();
          }}
          onResizeSplit={(splitId, ratio) => {
            const tab = activeTab();
            setTabs((prev) =>
              prev.map((t) =>
                t.id === tab.id
                  ? { ...t, root: updateSplitRatio(t.root, splitId, ratio) }
                  : t,
              ),
            );
          }}
          onResetSplit={(splitId) => {
            const tab = activeTab();
            setTabs((prev) =>
              prev.map((t) =>
                t.id === tab.id
                  ? { ...t, root: updateSplitRatio(t.root, splitId, 0.5) }
                  : t,
              ),
            );
          }}
        />
      </div>
    </>
  );
}
