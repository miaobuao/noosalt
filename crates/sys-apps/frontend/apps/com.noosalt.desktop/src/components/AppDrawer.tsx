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
import type { DesktopWindowModel } from "../windowModel";
import {
  displayAppName,
  formatShortWindowLabel,
  splitPackagesByGroup,
} from "./appHelpers";

export interface AppDrawerProps {
  open: boolean;
  installed: PackageSummary[];
  windows: DesktopWindowModel[];
  activePid: number | null;
  unpinnedSet: Set<string>;
  dict: DesktopDict;
  onClose: () => void;
  onLaunch: (app: PackageSummary) => void;
  onFocusWindow: (pid: number) => void;
  onCloseWindow: (pid: number) => void;
  onTogglePin: (appId: string) => void;
  onRefresh: () => void;
}

interface RankedAppEntry {
  app: PackageSummary;
  label: string;
  score: number;
  indices: number[];
}

interface RankedWindowEntry {
  win: DesktopWindowModel;
  label: string;
  appName: string;
  score: number;
  indices: number[];
}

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
    const m = markSet.has(i);
    if (m === curMatched) {
      curText += text[i];
    } else {
      if (curText) out.push({ text: curText, matched: curMatched });
      curText = text[i];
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
          <span class="drawer-match-char">{seg.text}</span>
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

export function AppDrawer(props: AppDrawerProps) {
  const [query, setQuery] = createSignal("");
  let searchEl: HTMLInputElement | undefined;

  createEffect(() => {
    if (props.open) {
      requestAnimationFrame(() => searchEl?.focus());
    } else {
      setQuery("");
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
  const isSearching = () => trimmedQuery().length > 0;

  const grouped = createMemo(() => {
    const { builtins, customApps } = splitPackagesByGroup(props.installed);
    const q = trimmedQuery();

    const rankList = (apps: PackageSummary[]): RankedAppEntry[] => {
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

    return {
      builtins: rankList(builtins),
      customApps: rankList(customApps),
    };
  });

  const filteredWindows = createMemo<RankedWindowEntry[]>(() => {
    const q = trimmedQuery();
    if (!q) return [];
    const matched: RankedWindowEntry[] = [];
    for (const win of props.windows) {
      const label = formatShortWindowLabel(win, props.dict);
      const appName = displayAppName(win.launch(), props.dict);
      const res = matchFuzzyFields(q, [
        { text: label, weight: 10 },
        { text: appName, weight: 4 },
        { text: appIdSearchField(win.appId, q), weight: 2 },
      ]);
      if (res) {
        matched.push({
          win,
          label,
          appName,
          score: res.score,
          indices: res.primaryIndices,
        });
      }
    }
    matched.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      const aActive = a.win.pid === props.activePid ? 1 : 0;
      const bActive = b.win.pid === props.activePid ? 1 : 0;
      return bActive - aActive;
    });
    return matched;
  });

  const topTarget = createMemo<
    | { kind: "window"; pid: number; score: number }
    | { kind: "app"; app: PackageSummary; score: number }
    | null
  >(() => {
    if (!isSearching()) return null;
    const candidates: Array<
      | { kind: "window"; pid: number; score: number }
      | { kind: "app"; app: PackageSummary; score: number }
    > = [];
    const topWin = filteredWindows()[0];
    if (topWin) {
      candidates.push({
        kind: "window",
        pid: topWin.win.pid,
        score: topWin.score,
      });
    }
    const topBuiltin = grouped().builtins[0];
    if (topBuiltin) {
      candidates.push({
        kind: "app",
        app: topBuiltin.app,
        score: topBuiltin.score,
      });
    }
    const topCustom = grouped().customApps[0];
    if (topCustom) {
      candidates.push({
        kind: "app",
        app: topCustom.app,
        score: topCustom.score,
      });
    }
    if (candidates.length === 0) return null;
    candidates.sort((a, b) => b.score - a.score);
    return candidates[0];
  });

  const openAppIds = createMemo(() => {
    const ids = new Set<string>();
    for (const w of props.windows) ids.add(w.appId);
    return ids;
  });

  const hasAnyResults = () =>
    grouped().builtins.length > 0 ||
    grouped().customApps.length > 0 ||
    filteredWindows().length > 0;

  const renderAppTile = (entry: RankedAppEntry, isCustom: boolean) => {
    const app = entry.app;
    const isPinned = () => !props.unpinnedSet.has(app.appId);
    const isRunning = () => openAppIds().has(app.appId);
    const isTop = () => {
      const top = topTarget();
      return top?.kind === "app" && top.app.appId === app.appId;
    };

    return (
      <div
        class={`drawer-tile${isRunning() ? " running" : ""}${
          isCustom ? " custom" : ""
        }${isTop() ? " top-match" : ""}`}
        data-drawer-app={app.appId}
        onContextMenu={(e) => {
          e.preventDefault();
          props.onTogglePin(app.appId);
        }}
      >
        <button
          type="button"
          class="drawer-tile-launch"
          onClick={() => {
            props.onLaunch(app);
            props.onClose();
          }}
        >
          <AppIcon
            appId={app.appId}
            iconDataUrl={app.iconDataUrl}
            accent={app.accent}
            size={46}
            radius={13}
          />
          <span class="drawer-tile-label ns-truncate">
            {renderHighlightedText(entry.label, entry.indices)}
          </span>
          <Show when={isCustom}>
            <span class="drawer-tile-badge">{props.dict.installedBadge}</span>
          </Show>
          <span
            class={`drawer-run-dot${isRunning() ? " active" : ""}`}
            aria-hidden="true"
          />
        </button>

        <button
          type="button"
          class={`drawer-pin-btn${isPinned() ? " pinned" : ""}`}
          data-pin-toggle={app.appId}
          title={isPinned() ? props.dict.unpinApp : props.dict.pinApp}
          aria-label={isPinned() ? props.dict.unpinApp : props.dict.pinApp}
          aria-pressed={isPinned()}
          onClick={(e) => {
            e.stopPropagation();
            props.onTogglePin(app.appId);
          }}
        >
          <svg
            width="11"
            height="11"
            viewBox="0 0 24 24"
            fill={isPinned() ? "currentColor" : "none"}
            stroke="currentColor"
            stroke-width="2.1"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
          >
            <path d="M12 17v5" />
            <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z" />
          </svg>
        </button>
      </div>
    );
  };

  return (
    <Show when={props.open}>
      <div
        class="drawer-backdrop"
        id="appDrawerBackdrop"
        onClick={() => props.onClose()}
      >
        <section
          class="app-drawer"
          id="appDrawer"
          role="dialog"
          aria-modal="true"
          aria-label={props.dict.allApps}
          onClick={(e) => e.stopPropagation()}
        >
          <div class="drawer-header">
            <div class="drawer-search-wrap">
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <circle cx="11" cy="11" r="8" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
              <input
                ref={searchEl}
                type="search"
                id="appDrawerSearch"
                class="drawer-search"
                value={query()}
                placeholder={props.dict.searchAppsPlaceholder}
                aria-label={props.dict.searchAppsPlaceholder}
                onInput={(e) => setQuery(e.currentTarget.value)}
                onKeyDown={(e) => {
                  if (e.key !== "Enter") return;
                  const top = topTarget();
                  if (!top) return;
                  e.preventDefault();
                  if (top.kind === "window") {
                    props.onFocusWindow(top.pid);
                  } else {
                    props.onLaunch(top.app);
                  }
                  props.onClose();
                }}
              />
            </div>
            <button
              type="button"
              id="refreshBtn"
              class="drawer-icon-btn"
              title={props.dict.refresh}
              aria-label={props.dict.refresh}
              onClick={() => props.onRefresh()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <polyline points="23 4 23 10 17 10" />
                <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
              </svg>
            </button>
            <button
              type="button"
              class="drawer-icon-btn"
              id="appDrawerCloseBtn"
              title={props.dict.closeWin}
              aria-label={props.dict.closeWin}
              onClick={() => props.onClose()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="round"
                aria-hidden="true"
              >
                <line x1="6" y1="6" x2="18" y2="18" />
                <line x1="18" y1="6" x2="6" y2="18" />
              </svg>
            </button>
          </div>

          <div class="drawer-scroll">
            <Show when={filteredWindows().length > 0}>
              <div class="drawer-section">
                <div class="drawer-section-title">
                  {props.dict.openWindowsGroup}
                </div>
                <div class="drawer-win-list">
                  <For each={filteredWindows()}>
                    {(entry) => {
                      const w = entry.win;
                      const hasDoc = () => Boolean(w.target()?.name);
                      const isTop = () => {
                        const top = topTarget();
                        return top?.kind === "window" && top.pid === w.pid;
                      };
                      return (
                        <div
                          class={`drawer-win-row${
                            props.activePid === w.pid ? " active" : ""
                          }${isTop() ? " top-match" : ""}`}
                          data-drawer-win-pid={String(w.pid)}
                        >
                          <button
                            type="button"
                            class="drawer-win-focus"
                            onClick={() => {
                              props.onFocusWindow(w.pid);
                              props.onClose();
                            }}
                          >
                            <AppIcon
                              appId={w.appId}
                              iconDataUrl={w.launch().iconDataUrl}
                              accent={w.launch().accent}
                              size={18}
                              radius={5}
                            />
                            <span class="drawer-win-title ns-truncate">
                              {renderHighlightedText(entry.label, entry.indices)}
                            </span>
                            <Show when={hasDoc()}>
                              <span class="drawer-win-app ns-truncate">
                                {entry.appName}
                              </span>
                            </Show>
                          </button>
                          <button
                            type="button"
                            class="drawer-win-close"
                            title={props.dict.closeWin}
                            aria-label={props.dict.closeWin}
                            onClick={() => props.onCloseWindow(w.pid)}
                          >
                            <svg
                              width="11"
                              height="11"
                              viewBox="0 0 24 24"
                              fill="none"
                              stroke="currentColor"
                              stroke-width="2.4"
                              stroke-linecap="round"
                              aria-hidden="true"
                            >
                              <line x1="6" y1="6" x2="18" y2="18" />
                              <line x1="18" y1="6" x2="6" y2="18" />
                            </svg>
                          </button>
                        </div>
                      );
                    }}
                  </For>
                </div>
              </div>
            </Show>

            <Show when={grouped().builtins.length > 0}>
              <div class="drawer-section">
                <div class="drawer-section-title">{props.dict.systemGroup}</div>
                <div class="drawer-grid">
                  <For each={grouped().builtins}>
                    {(entry) => renderAppTile(entry, false)}
                  </For>
                </div>
              </div>
            </Show>

            <Show when={grouped().customApps.length > 0}>
              <div class="drawer-section">
                <div class="drawer-section-title">
                  {props.dict.installedGroup}
                </div>
                <div class="drawer-grid">
                  <For each={grouped().customApps}>
                    {(entry) => renderAppTile(entry, true)}
                  </For>
                </div>
              </div>
            </Show>

            <Show when={!hasAnyResults()}>
              <div class="drawer-empty">{props.dict.noMatchingApps}</div>
            </Show>
          </div>
        </section>
      </div>
    </Show>
  );
}
