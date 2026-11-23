import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
} from "solid-js";
import type { PackageSummary } from "@noosalt/sdk";
import { AppIcon } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import { matchFuzzyFields } from "../search/fuzzy";
import type { WorkspacePaneModel } from "../workspaceModel";
import { ChannelGlyph, DocumentGlyph } from "./ChannelGlyph";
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
        seg.matched ? <mark class="qs-match">{seg.text}</mark> : seg.text
      }
    </For>
  );
}

function appIdSearchField(appId: string, query: string): string {
  if (query.includes(".")) return appId;
  const lastDot = appId.lastIndexOf(".");
  return lastDot >= 0 ? appId.slice(lastDot + 1) : appId;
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

  createEffect(() => {
    if (!props.open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => document.removeEventListener("keydown", onKeyDown));
  });

  const trimmedQuery = createMemo(() => query().trim());

  const grouped = createMemo(() => {
    const { workspaceBuiltins, spaceApps, globalTools } = splitWorkspacePackages(
      props.installed,
      props.currentSpaceHex,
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
      workspace: rankApps([...workspaceBuiltins, ...globalTools]),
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
        class={`qs-row${isSelected() ? " selected" : ""}`}
        data-drawer-app={entry.app.appId}
        data-app-key={packageIdentityKey(entry.app)}
        onMouseEnter={() => setSelectedIdx(flatIndex)}
      >
        <button
          type="button"
          class="qs-row-main"
          onClick={() => props.onLaunch(entry.app)}
        >
          <span class="qs-row-icon">
            <Show
              when={entry.app.builtIn}
              fallback={
                <AppIcon
                  appId={entry.app.appId}
                  iconDataUrl={entry.app.iconDataUrl}
                  accent={entry.app.accent}
                  size={24}
                  radius={7}
                />
              }
            >
              <ChannelGlyph appId={entry.app.appId} size={17} />
            </Show>
          </span>
          <span class="qs-row-copy">
            <span class="qs-row-title ns-truncate">
              {renderHighlightedText(entry.label, entry.indices)}
            </span>
            <Show when={!entry.app.builtIn && entry.app.description}>
              <span class="qs-row-sub ns-truncate">
                {entry.app.description}
              </span>
            </Show>
          </span>
        </button>

        <button
          type="button"
          class={`qs-row-action${isPinned() ? " pinned" : ""}`}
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
          <svg
            width="13"
            height="13"
            viewBox="0 0 24 24"
            fill={isPinned() ? "currentColor" : "none"}
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <path d="M12 17v5" />
            <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16h14v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z" />
          </svg>
        </button>
      </div>
    );
  }

  return (
    <Show when={props.open}>
      <div
        class="qs-backdrop"
        onClick={(e) => {
          if (e.target === e.currentTarget) props.onClose();
        }}
      >
        <div
          class="qs-dialog"
          id="appDrawer"
          role="dialog"
          aria-modal="true"
          aria-label={props.dict.quickSwitchTitle}
        >
          <div class="qs-search-bar">
            <svg
              class="qs-search-icon"
              width="17"
              height="17"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
            >
              <circle cx="11" cy="11" r="7" />
              <line x1="20" y1="20" x2="16.2" y2="16.2" />
            </svg>
            <input
              ref={searchEl}
              id="appDrawerSearch"
              class="qs-search-input"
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
            <button
              type="button"
              class="ws-icon-btn"
              id="refreshBtn"
              title={props.dict.refresh}
              aria-label={props.dict.refresh}
              onClick={() => props.onRefresh()}
            >
              <svg
                width="15"
                height="15"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <polyline points="23 4 23 10 17 10" />
                <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
              </svg>
            </button>
            <button
              type="button"
              class="ws-icon-btn"
              id="appDrawerCloseBtn"
              title={props.dict.closePane}
              aria-label={props.dict.closePane}
              onClick={() => props.onClose()}
            >
              <svg
                width="15"
                height="15"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.1"
                stroke-linecap="round"
              >
                <line x1="18" y1="6" x2="6" y2="18" />
                <line x1="6" y1="6" x2="18" y2="18" />
              </svg>
            </button>
          </div>

          <div class="qs-body">
            <Show
              when={hasAnyResults()}
              fallback={
                <div class="qs-empty">{props.dict.noMatchingItems}</div>
              }
            >
              {/* Open views & documents */}
              <Show when={grouped().panes.length > 0}>
                <div class="qs-section">
                  <div class="qs-section-label">{props.dict.openSection}</div>
                  <For each={grouped().panes}>
                    {(entry, idx) => {
                      const flatIndex = () => idx();
                      const isActive = () => props.activePid === entry.pane.pid;
                      return (
                        <div
                          class={`qs-row${
                            selectedIdx() === flatIndex() ? " selected" : ""
                          }${isActive() ? " active-pane" : ""}`}
                          data-drawer-win-pid={entry.pane.pid}
                          data-window-app={entry.pane.appId}
                          onMouseEnter={() => setSelectedIdx(flatIndex())}
                        >
                          <button
                            type="button"
                            class="qs-row-main"
                            onClick={() => props.onFocusPane(entry.pane.pid)}
                          >
                            <span class="qs-row-icon">
                              <Show
                                when={entry.pane.target() !== null}
                                fallback={
                                  <Show
                                    when={entry.pane.builtIn}
                                    fallback={
                                      <AppIcon
                                        appId={entry.pane.appId}
                                        iconDataUrl={
                                          entry.pane.launch().iconDataUrl
                                        }
                                        accent={entry.pane.launch().accent}
                                        size={22}
                                        radius={6}
                                      />
                                    }
                                  >
                                    <ChannelGlyph
                                      appId={entry.pane.appId}
                                      size={16}
                                    />
                                  </Show>
                                }
                              >
                                <DocumentGlyph size={16} />
                              </Show>
                            </span>
                            <span class="qs-row-copy">
                              <span class="qs-row-title ns-truncate">
                                {renderHighlightedText(
                                  entry.label,
                                  entry.indices,
                                )}
                              </span>
                              <span class="qs-row-sub ns-truncate">
                                {entry.label !== entry.appName
                                  ? entry.appName
                                  : props.dict.runningStatus}
                              </span>
                            </span>
                          </button>
                          <button
                            type="button"
                            class="qs-row-action close"
                            data-window-close={entry.pane.pid}
                            title={props.dict.closePane}
                            aria-label={`${props.dict.closePane}: ${entry.label}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              props.onClosePane(entry.pane.pid);
                            }}
                          >
                            ×
                          </button>
                        </div>
                      );
                    }}
                  </For>
                </div>
              </Show>

              {/* Space Apps */}
              <Show when={grouped().spaceApps.length > 0}>
                <div class="qs-section">
                  <div class="qs-section-label">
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
                <div class="qs-section">
                  <div class="qs-section-label">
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
                <div class="qs-section">
                  <div class="qs-section-label">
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
                          class={`qs-row${
                            selectedIdx() === flatIndex() ? " selected" : ""
                          }`}
                          onMouseEnter={() => setSelectedIdx(flatIndex())}
                        >
                          <button
                            type="button"
                            class="qs-row-main"
                            onClick={() => props.onOpenAppStore()}
                          >
                            <span class="qs-row-icon">
                              <AppIcon
                                appId={entry.app.appId}
                                iconDataUrl={entry.app.iconDataUrl}
                                accent={entry.app.accent}
                                size={24}
                                radius={7}
                              />
                            </span>
                            <span class="qs-row-copy">
                              <span class="qs-row-title ns-truncate">
                                {renderHighlightedText(
                                  entry.label,
                                  entry.indices,
                                )}
                              </span>
                              <Show when={entry.app.description}>
                                <span class="qs-row-sub ns-truncate">
                                  {entry.app.description}
                                </span>
                              </Show>
                            </span>
                            <span class="qs-install-pill">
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
        </div>
      </div>
    </Show>
  );
}
