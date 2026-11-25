import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
} from "solid-js";
import type { PackageSummary } from "@noosalt/sdk";
import {
  AppIcon,
  Dialog,
  FileIcon,
  NsIconButton,
  PinIcon,
  RefreshCwIcon,
  SearchIcon,
  XIcon,
  cn,
} from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import { matchFuzzyFields } from "../search/fuzzy";
import type { WorkspacePaneModel } from "../workspaceModel";
import {
  displayAppName,
  formatShortPaneLabel,
  packageIdentityKey,
  splitWorkspacePackages,
} from "./appHelpers";

export interface QuickSwitcherProps {
  open: boolean;
  currentSpaceHex: string;
  installed: PackageSummary[];
  recommendedApps: PackageSummary[];
  panes: WorkspacePaneModel[];
  activePid: number | null;
  unpinnedSet: Set<string>;
  dict: DesktopDict;
  onClose: () => void;
  onLaunch: (app: PackageSummary) => void;
  onFocusPane: (pid: number) => void;
  onClosePane: (pid: number) => void;
  onOpenAppStore: () => void;
  onTogglePin: (appId: string) => void;
  onRefresh: () => void;
}

interface RankedAppEntry {
  app: PackageSummary;
  label: string;
  score: number;
  indices: number[];
}

interface RankedPaneEntry {
  pane: WorkspacePaneModel;
  label: string;
  appName: string;
  score: number;
  indices: number[];
}

type FlatCommand =
  | { kind: "pane"; pid: number }
  | { kind: "app"; app: PackageSummary }
  | { kind: "available" };

interface HighlightSegment {
  text: string;
  matched: boolean;
}

function buildHighlightSegments(
  text: string,
  indices: number[],
): HighlightSegment[] {
  if (indices.length === 0) return [{ text, matched: false }];
  const markSet = new Set(indices);
  const out: HighlightSegment[] = [];
  let curText = "";
  let curMatched = markSet.has(0);

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i] ?? "";
    const m = markSet.has(i);
    if (m === curMatched) {
      curText += ch;
    } else {
      if (curText) out.push({ text: curText, matched: curMatched });
      curText = ch;
      curMatched = m;
    }
  }
  if (curText) out.push({ text: curText, matched: curMatched });
  return out;
}

function renderHighlightedText(text: string, indices: number[]) {
  return (
    <For each={buildHighlightSegments(text, indices)}>
      {(seg) =>
        seg.matched ? (
          <mark class="bg-transparent font-extrabold text-ns-primary underline underline-offset-2">
            {seg.text}
          </mark>
        ) : (
          seg.text
        )
      }
    </For>
  );
}

function appIdSearchField(appId: string, query: string): string {
  if (query.includes(".")) return appId;
  const lastDot = appId.lastIndexOf(".");
  return lastDot >= 0 ? appId.slice(lastDot + 1) : appId;
}

const rowMainClass =
  "flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 rounded-[8px] border-0 bg-transparent px-1.5 py-1 text-left font-[inherit] text-inherit outline-none";
const rowIconClass =
  "inline-flex h-8 w-8 shrink-0 items-center justify-center text-ns-ink";
const rowDocIconClass =
  "inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] bg-ns-surface-container text-ns-ink";
const rowCopyClass = "flex min-w-0 flex-1 flex-col gap-0.5";
const rowTitleClass = "ns-truncate text-[13.5px] font-semibold leading-[1.25] text-ns-ink";
const rowSubClass = "ns-truncate text-[11.5px] leading-[1.2] text-ns-muted";
const sectionLabelClass =
  "px-2.5 pt-2 pb-1 text-[10.5px] font-bold tracking-[0.06em] text-ns-muted uppercase";

function rowClass(selected: boolean, activePane = false): string {
  return cn(
    "group flex items-center gap-1 rounded-[11px] px-1.5 py-1 transition-colors duration-100",
    selected
      ? "selected bg-ns-secondary-container/75 text-ns-ink"
      : activePane
        ? "bg-ns-primary-container/35 text-ns-ink"
        : "text-ns-ink hover:bg-ns-surface-high/60",
  );
}

export function QuickSwitcher(props: QuickSwitcherProps) {
  const [query, setQuery] = createSignal("");
  const [selectedIdx, setSelectedIdx] = createSignal(0);
  let searchEl: HTMLInputElement | undefined;

  createEffect(() => {
    if (props.open) {
      setSelectedIdx(0);
      requestAnimationFrame(() => searchEl?.focus());
    } else {
      setQuery("");
      setSelectedIdx(0);
    }
  });

  const trimmedQuery = createMemo(() => query().trim());

  const grouped = createMemo(() => {
    const { workspaceBuiltins, spaceApps } = splitWorkspacePackages(
      props.installed,
      props.dict,
    );
    const q = trimmedQuery();

    const rankApps = (apps: PackageSummary[]): RankedAppEntry[] => {
      if (!q) {
        return apps.map((app) => ({
          app,
          label: displayAppName(app, props.dict),
          score: 0,
          indices: [],
        }));
      }
      const matched: RankedAppEntry[] = [];
      for (const app of apps) {
        const label = displayAppName(app, props.dict);
        const res = matchFuzzyFields(q, [
          { text: label, weight: 8 },
          { text: app.name || "", weight: 4 },
          { text: appIdSearchField(app.appId, q), weight: 2 },
        ]);
        if (res) {
          matched.push({
            app,
            label,
            score: res.score,
            indices: res.primaryIndices,
          });
        }
      }
      matched.sort((a, b) => b.score - a.score);
      return matched;
    };

    const rankedPanes: RankedPaneEntry[] = [];
    for (const pane of props.panes) {
      const label = formatShortPaneLabel(pane, props.dict);
      const appName = displayAppName(pane.launch(), props.dict);
      if (!q) {
        rankedPanes.push({ pane, label, appName, score: 0, indices: [] });
        continue;
      }
      const res = matchFuzzyFields(q, [
        { text: label, weight: 10 },
        { text: appName, weight: 4 },
        { text: appIdSearchField(pane.appId, q), weight: 2 },
      ]);
      if (res) {
        rankedPanes.push({
          pane,
          label,
          appName,
          score: res.score,
          indices: res.primaryIndices,
        });
      }
    }
    if (q) {
      rankedPanes.sort((a, b) => b.score - a.score);
    }

    const available = rankApps(props.recommendedApps);

    return {
      panes: rankedPanes,
      spaceApps: rankApps(spaceApps),
      workspace: rankApps(workspaceBuiltins),
      available,
    };
  });

  const flatCommands = createMemo<FlatCommand[]>(() => {
    const g = grouped();
    const out: FlatCommand[] = [];
    for (const p of g.panes) out.push({ kind: "pane", pid: p.pane.pid });
    for (const a of g.spaceApps) out.push({ kind: "app", app: a.app });
    for (const a of g.workspace) out.push({ kind: "app", app: a.app });
    for (let i = 0; i < g.available.length; i += 1) {
      out.push({ kind: "available" });
    }
    return out;
  });

  createEffect(() => {
    const len = flatCommands().length;
    if (selectedIdx() >= len) {
      setSelectedIdx(Math.max(0, len - 1));
    }
  });

  function executeCommand(cmd: FlatCommand | undefined) {
    if (!cmd) return;
    if (cmd.kind === "pane") {
      props.onFocusPane(cmd.pid);
    } else if (cmd.kind === "app") {
      props.onLaunch(cmd.app);
    } else {
      props.onOpenAppStore();
    }
  }

  function handleSearchKeyDown(e: KeyboardEvent) {
    const list = flatCommands();
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (list.length > 0) {
        setSelectedIdx((prev) => (prev + 1) % list.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (list.length > 0) {
        setSelectedIdx((prev) => (prev - 1 + list.length) % list.length);
      }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      executeCommand(list[selectedIdx()] ?? list[0]);
    }
  }

  const hasAnyResults = () => flatCommands().length > 0;

  function renderAppRow(entry: RankedAppEntry, flatIndex: number) {
    const isPinned = () => !props.unpinnedSet.has(entry.app.appId);
    const isSelected = () => selectedIdx() === flatIndex;

    return (
      <div
        class={rowClass(isSelected())}
        data-drawer-app={entry.app.appId}
        data-app-key={packageIdentityKey(entry.app)}
        onMouseEnter={() => setSelectedIdx(flatIndex)}
      >
        <button
          type="button"
          class={rowMainClass}
          onClick={() => props.onLaunch(entry.app)}
        >
          <span class={rowIconClass}>
            <AppIcon
              appId={entry.app.appId}
              iconDataUrl={entry.app.iconDataUrl}
              accent={entry.app.accent}
              size={26}
              radius={7}
            />
          </span>
          <span class={rowCopyClass}>
            <span class={rowTitleClass}>
              {renderHighlightedText(entry.label, entry.indices)}
            </span>
            <Show when={!entry.app.builtIn && entry.app.description}>
              <span class={rowSubClass}>{entry.app.description}</span>
            </Show>
          </span>
        </button>

        <button
          type="button"
          class={cn(
            "inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-[8px] border-0 bg-transparent transition duration-120",
            isPinned()
              ? "pinned text-ns-primary opacity-100 hover:bg-ns-primary-container/45"
              : "text-ns-muted opacity-0 group-hover:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100 hover:bg-ns-surface-high hover:text-ns-ink",
          )}
          data-pin-toggle={entry.app.appId}
          title={
            isPinned() ? props.dict.unpinFromSidebar : props.dict.pinToSidebar
          }
          aria-label={
            isPinned() ? props.dict.unpinFromSidebar : props.dict.pinToSidebar
          }
          aria-pressed={isPinned()}
          onClick={(e) => {
            e.stopPropagation();
            props.onTogglePin(entry.app.appId);
          }}
        >
          <PinIcon
            size={13}
            fill={isPinned() ? "currentColor" : "none"}
            strokeWidth={2}
          />
        </button>
      </div>
    );
  }

  return (
    <Dialog.Root
      open={props.open}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <Show when={props.open}>
        <Dialog.Portal>
        <Dialog.Overlay class="qs-fade-in fixed inset-0 z-100 bg-ns-scrim backdrop-blur-[2px]" />
        <div class="pointer-events-none fixed inset-0 z-101 flex items-start justify-center px-4 pt-[min(12vh,88px)] pb-6">
          <Dialog.Content
            id="appDrawer"
            aria-label={props.dict.quickSwitchTitle}
            onOpenAutoFocus={(e) => {
              e.preventDefault();
              requestAnimationFrame(() => searchEl?.focus());
            }}
            class="qs-pop-in pointer-events-auto flex max-h-[min(560px,76vh)] w-full max-w-[540px] flex-col overflow-hidden rounded-[18px] border border-ns-border bg-ns-surface shadow-[0_24px_64px_rgba(0,0,0,0.28)] outline-none"
          >
            <Dialog.Title class="sr-only">
              {props.dict.quickSwitchTitle}
            </Dialog.Title>
            <div class="flex items-center gap-2 border-b border-ns-border px-3.5 py-2.5">
              <SearchIcon
                class="shrink-0 text-ns-muted"
                size={17}
                strokeWidth={2}
              />
              <input
                ref={searchEl}
                id="appDrawerSearch"
                class="min-w-0 flex-1 border-0 bg-transparent font-[inherit] text-[14px] text-ns-ink outline-none placeholder:text-ns-muted"
                type="text"
                autocomplete="off"
                spellcheck={false}
                placeholder={props.dict.searchPlaceholder}
                value={query()}
                onInput={(e) => {
                  setQuery(e.currentTarget.value);
                  setSelectedIdx(0);
                }}
                onKeyDown={handleSearchKeyDown}
              />
              <NsIconButton
                size="sm"
                id="refreshBtn"
                title={props.dict.refresh}
                aria-label={props.dict.refresh}
                onClick={() => props.onRefresh()}
              >
                <RefreshCwIcon size={15} strokeWidth={2} />
              </NsIconButton>
              <NsIconButton
                size="sm"
                id="appDrawerCloseBtn"
                title={props.dict.closePane}
                aria-label={props.dict.closePane}
                onClick={() => props.onClose()}
              >
                <XIcon size={15} strokeWidth={2.1} />
              </NsIconButton>
            </div>

            <div class="flex min-h-0 flex-1 flex-col gap-1.5 overflow-y-auto px-2.5 py-2">
              <Show
                when={hasAnyResults()}
                fallback={
                  <div class="px-4 py-10 text-center text-[13px] text-ns-muted">
                    {props.dict.noMatchingItems}
                  </div>
                }
              >
                {/* Open views & documents */}
                <Show when={grouped().panes.length > 0}>
                  <div class="flex flex-col gap-0.5">
                    <div class={sectionLabelClass}>
                      {props.dict.openSection}
                    </div>
                    <For each={grouped().panes}>
                      {(entry, idx) => {
                        const flatIndex = () => idx();
                        const isActive = () =>
                          props.activePid === entry.pane.pid;
                        return (
                          <div
                            class={rowClass(
                              selectedIdx() === flatIndex(),
                              isActive(),
                            )}
                            data-drawer-win-pid={entry.pane.pid}
                            data-window-app={entry.pane.appId}
                            onMouseEnter={() => setSelectedIdx(flatIndex())}
                          >
                            <button
                              type="button"
                              class={rowMainClass}
                              onClick={() => props.onFocusPane(entry.pane.pid)}
                            >
                              <span
                                class={
                                  entry.pane.target() !== null
                                    ? rowDocIconClass
                                    : rowIconClass
                                }
                              >
                                <Show
                                  when={entry.pane.target() !== null}
                                  fallback={
                                    <AppIcon
                                      appId={entry.pane.appId}
                                      iconDataUrl={
                                        entry.pane.launch().iconDataUrl
                                      }
                                      accent={entry.pane.launch().accent}
                                      size={24}
                                      radius={7}
                                    />
                                  }
                                >
                                  <FileIcon size={16} strokeWidth={1.9} aria-hidden="true" />
                                </Show>
                              </span>
                              <span class={rowCopyClass}>
                                <span class={rowTitleClass}>
                                  {renderHighlightedText(
                                    entry.label,
                                    entry.indices,
                                  )}
                                </span>
                                <span class={rowSubClass}>
                                  {entry.label !== entry.appName
                                    ? entry.appName
                                    : props.dict.runningStatus}
                                </span>
                              </span>
                            </button>
                            <button
                              type="button"
                              class="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-[8px] border-0 bg-transparent text-ns-muted opacity-0 transition duration-120 group-hover:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100 hover:bg-ns-error/12 hover:text-ns-error"
                              data-window-close={entry.pane.pid}
                              title={props.dict.closePane}
                              aria-label={`${props.dict.closePane}: ${entry.label}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                props.onClosePane(entry.pane.pid);
                              }}
                            >
                              <XIcon size={14} strokeWidth={2.1} />
                            </button>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </Show>

                {/* Space Apps */}
                <Show when={grouped().spaceApps.length > 0}>
                  <div class="flex flex-col gap-0.5">
                    <div class={sectionLabelClass}>
                      {props.dict.spaceAppsSection}
                    </div>
                    <For each={grouped().spaceApps}>
                      {(entry, idx) =>
                        renderAppRow(entry, grouped().panes.length + idx())
                      }
                    </For>
                  </div>
                </Show>

                {/* Workspace & Tools */}
                <Show when={grouped().workspace.length > 0}>
                  <div class="flex flex-col gap-0.5">
                    <div class={sectionLabelClass}>
                      {props.dict.workspaceSection}
                    </div>
                    <For each={grouped().workspace}>
                      {(entry, idx) =>
                        renderAppRow(
                          entry,
                          grouped().panes.length +
                            grouped().spaceApps.length +
                            idx(),
                        )
                      }
                    </For>
                  </div>
                </Show>

                {/* Uninstalled Recommended Space Apps */}
                <Show when={grouped().available.length > 0}>
                  <div class="flex flex-col gap-0.5">
                    <div class={sectionLabelClass}>
                      {props.dict.availableSection}
                    </div>
                    <For each={grouped().available}>
                      {(entry, idx) => {
                        const flatIndex = () =>
                          grouped().panes.length +
                          grouped().spaceApps.length +
                          grouped().workspace.length +
                          idx();
                        return (
                          <div
                            class={rowClass(selectedIdx() === flatIndex())}
                            onMouseEnter={() => setSelectedIdx(flatIndex())}
                          >
                            <button
                              type="button"
                              class={rowMainClass}
                              onClick={() => props.onOpenAppStore()}
                            >
                              <span class={rowIconClass}>
                                <AppIcon
                                  appId={entry.app.appId}
                                  iconDataUrl={entry.app.iconDataUrl}
                                  accent={entry.app.accent}
                                  size={24}
                                  radius={7}
                                />
                              </span>
                              <span class={rowCopyClass}>
                                <span class={rowTitleClass}>
                                  {renderHighlightedText(
                                    entry.label,
                                    entry.indices,
                                  )}
                                </span>
                                <Show when={entry.app.description}>
                                  <span class={rowSubClass}>
                                    {entry.app.description}
                                  </span>
                                </Show>
                              </span>
                              <span class="shrink-0 rounded-ns-pill bg-ns-primary-container px-2.5 py-0.5 text-[11.5px] font-semibold text-ns-on-primary-container">
                                {props.dict.recommendedAction}
                              </span>
                            </button>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </Show>
              </Show>
            </div>
          </Dialog.Content>
        </div>
        </Dialog.Portal>
      </Show>
    </Dialog.Root>
  );
}
