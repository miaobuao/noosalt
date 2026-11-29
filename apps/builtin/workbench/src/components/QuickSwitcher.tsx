import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import {
  CAP_SRV_DOMAINS_GOVERNANCE,
  CONTRACT_SURFACE_WM,
  allLocalizedTextValues,
  resolveLocalizedText,
  type InstanceRecord,
  type PackageSummary,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import { AppIcon, SearchIcon, matchFuzzyFields, cn } from "@spacekernel/ui";
import type { Rect } from "../layout/types";
import type { WorkbenchDict } from "../locales";

function rectFromEl(el: Element | null | undefined): Rect | undefined {
  if (!el) return undefined;
  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) return undefined;
  return {
    x: Math.round(r.left),
    y: Math.round(r.top),
    width: Math.round(r.width),
    height: Math.round(r.height),
  };
}

export interface QuickSwitcherProps {
  open: boolean;
  dict: WorkbenchDict;
  spaces: SpaceStatusSummary[];
  globalApps: PackageSummary[];
  spaceAppsByDomain: Record<string, PackageSummary[]>;
  instances: InstanceRecord[];
  onLaunchApp: (appId: string, spaceHex: string | null, originRect?: Rect) => void;
  onFocusInstance: (inst: InstanceRecord, originRect?: Rect) => void;
  onClose: () => void;
}

type SwitcherItem =
  | {
      kind: "app";
      id: string;
      label: string;
      searchNames: string[];
      subtitle: string;
      appId: string;
      spaceHex: string | null;
      iconDataUrl?: string | null;
    }
  | {
      kind: "instance";
      id: string;
      label: string;
      searchNames: string[];
      subtitle: string;
      iconDataUrl?: string | null;
      instance: InstanceRecord;
    };

export function QuickSwitcher(props: QuickSwitcherProps) {
  const locale = useLocale();
  const [query, setQuery] = createSignal("");
  const [selectedIndex, setSelectedIndex] = createSignal(0);
  let inputRef: HTMLInputElement | undefined;
  let listRef: HTMLDivElement | undefined;

  createEffect(() => {
    const idx = selectedIndex();
    if (!props.open || !listRef) return;
    queueMicrotask(() => {
      const target = listRef?.querySelector<HTMLElement>(`[data-qs-index="${idx}"]`);
      target?.scrollIntoView({ block: "nearest" });
    });
  });

  createEffect(() => {
    if (props.open) {
      setQuery("");
      setSelectedIndex(0);
      queueMicrotask(() => inputRef?.focus());
      const onKey = (e: KeyboardEvent) => {
        if (e.key === "Escape") {
          e.preventDefault();
          props.onClose();
        }
      };
      window.addEventListener("keydown", onKey);
      onCleanup(() => window.removeEventListener("keydown", onKey));
    }
  });

  const spacesByHex = createMemo(() => {
    const map = new Map<string, SpaceStatusSummary>();
    for (const s of props.spaces) map.set(s.spaceHex.toLowerCase(), s);
    return map;
  });

  const items = createMemo<SwitcherItem[]>(() => {
    const all: SwitcherItem[] = [];
    const loc = locale();
    for (const inst of props.instances) {
      const space =
        inst.domainKind === "space"
          ? spacesByHex().get(inst.domainId.toLowerCase())
          : undefined;
      const resolvedName = resolveLocalizedText(inst.name, loc, inst.appId);
      const customDoc = inst.windowTitle?.trim() || inst.activeTarget?.name?.trim() || "";
      const searchNames = allLocalizedTextValues(inst.name);
      if (customDoc) searchNames.push(customDoc);
      all.push({
        kind: "instance",
        id: `inst:${inst.instanceId}`,
        label:
          customDoc && customDoc !== resolvedName
            ? `${resolvedName} — ${customDoc}`
            : resolvedName,
        searchNames,
        subtitle: space ? `${props.dict.openWindows} · ${space.name}` : props.dict.openWindows,
        iconDataUrl: inst.iconDataUrl,
        instance: inst,
      });
    }
    for (const app of props.globalApps) {
      all.push({
        kind: "app",
        id: `global:${app.appId}`,
        label: resolveLocalizedText(app.name, loc, app.appId),
        searchNames: allLocalizedTextValues(app.name),
        subtitle: props.dict.systemGlobalGroup,
        appId: app.appId,
        spaceHex: null,
        iconDataUrl: app.iconDataUrl,
      });
    }
    for (const space of props.spaces) {
      const seen = new Set<string>();
      for (const app of props.spaceAppsByDomain[space.spaceHex] ?? []) {
        if (
          app.provides.includes(CONTRACT_SURFACE_WM) ||
          app.scope === "home" ||
          (Array.isArray(app.units) &&
            app.units.length > 0 &&
            !app.units.some((u) => u.kind === "Surface")) ||
          (space.isPersonal &&
            (app.requestedCapabilities.includes(CAP_SRV_DOMAINS_GOVERNANCE) ||
              app.approvedCapabilities.includes(CAP_SRV_DOMAINS_GOVERNANCE))) ||
          seen.has(app.appId)
        ) {
          continue;
        }
        seen.add(app.appId);
        all.push({
          kind: "app",
          id: `space:${space.spaceHex}:${app.appId}`,
          label: resolveLocalizedText(app.name, loc, app.appId),
          searchNames: allLocalizedTextValues(app.name),
          subtitle: space.name,
          appId: app.appId,
          spaceHex: space.spaceHex,
          iconDataUrl: app.iconDataUrl,
        });
      }
    }

    const q = query().trim();
    if (!q) return all.slice(0, 24);
    return all
      .map((item) => ({
        item,
        match: matchFuzzyFields(q, [
          { text: item.label, weight: 20 },
          ...item.searchNames.map((text) => ({ text, weight: 18 })),
          { text: item.subtitle, weight: 8 },
        ]),
      }))
      .filter((entry) => entry.match !== null)
      .sort((a, b) => (b.match?.score ?? 0) - (a.match?.score ?? 0))
      .slice(0, 24)
      .map((entry) => entry.item);
  });

  function activate(item: SwitcherItem, originRect?: Rect) {
    if (item.kind === "app") {
      props.onLaunchApp(item.appId, item.spaceHex, originRect);
    } else {
      props.onFocusInstance(item.instance, originRect);
    }
    props.onClose();
  }

  return (
    <Show when={props.open}>
      <div
        data-testid="quick-switcher-overlay"
        class="wb-overlay-backdrop ns-anim-scrim"
        onMouseDown={(e) => {
          if (e.target === e.currentTarget) props.onClose();
        }}
      >
        <div
          role="dialog"
          aria-modal="true"
          aria-label={props.dict.quickSwitcher}
          class="wb-surface-card ns-anim-dialog flex w-[min(92vw,40rem)] flex-col overflow-hidden rounded-2xl border shadow-2xl"
          onKeyDown={(e) => {
            const list = items();
            if (e.key === "Escape") {
              e.preventDefault();
              props.onClose();
            } else if (e.key === "ArrowDown") {
              e.preventDefault();
              setSelectedIndex((idx) => (list.length === 0 ? 0 : (idx + 1) % list.length));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setSelectedIndex((idx) =>
                list.length === 0 ? 0 : (idx - 1 + list.length) % list.length,
              );
            } else if (e.key === "Enter") {
              e.preventDefault();
              const chosen = list[selectedIndex()];
              if (chosen) {
                const selectedEl = e.currentTarget.querySelector("[data-qs-selected='true']");
                activate(chosen, rectFromEl(selectedEl));
              }
            }
          }}
        >
          <div class="flex items-center gap-2.5 border-b border-[var(--ui-border)] px-3.5 py-2.5">
            <SearchIcon size={16} class="shrink-0 text-[var(--ui-muted)]" />
            <input
              ref={(el) => {
                inputRef = el;
              }}
              type="text"
              role="combobox"
              aria-expanded="true"
              aria-controls="wb-quick-switcher-list"
              value={query()}
              placeholder={props.dict.searchPlaceholder}
              class="min-w-0 flex-1 bg-transparent text-sm text-[var(--ui-ink)] outline-none placeholder:text-[var(--ui-muted)]"
              onInput={(e) => {
                setQuery(e.currentTarget.value);
                setSelectedIndex(0);
              }}
            />
          </div>

          <div
            ref={(el) => {
              listRef = el;
            }}
            id="wb-quick-switcher-list"
            role="listbox"
            class="max-h-[26rem] overflow-y-auto p-1.5"
          >
            <Show
              when={items().length > 0}
              fallback={
                <div class="px-3 py-6 text-center text-xs text-[var(--ui-muted)]">
                  {props.dict.noResults}
                </div>
              }
            >
              <For each={items()}>
                {(item, idx) => {
                  const prevItem = () => (idx() > 0 ? items()[idx() - 1] : null);
                  const showSectionHeader = () =>
                    !query().trim() && (idx() === 0 || prevItem()?.kind !== item.kind);
                  const isSelected = () => idx() === selectedIndex();
                  return (
                    <>
                      <Show when={showSectionHeader()}>
                        <div
                          class={cn(
                            "px-3 pb-1 text-[0.6563rem] font-bold tracking-[0.06em] text-[var(--ui-muted)] uppercase",
                            idx() > 0 ? "pt-2.5" : "pt-1",
                          )}
                        >
                          {item.kind === "instance" ? props.dict.openWindows : props.dict.apps}
                        </div>
                      </Show>
                      <button
                        type="button"
                        role="option"
                        aria-selected={isSelected()}
                        data-qs-index={idx()}
                        data-qs-selected={isSelected() ? "true" : "false"}
                        class={cn(
                          "flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2 text-left text-sm transition-colors",
                          isSelected()
                            ? "bg-[var(--ui-primary-container)] text-[var(--ui-on-primary-container)]"
                            : "text-[var(--ui-ink)] hover:bg-[var(--ui-surface-high)]",
                        )}
                        onMouseEnter={() => setSelectedIndex(idx())}
                        onClick={(e) => activate(item, rectFromEl(e.currentTarget))}
                      >
                        <span class="flex min-w-0 items-center gap-2.5">
                          <AppIcon
                            appId={item.kind === "app" ? item.appId : item.instance.appId}
                            iconDataUrl={item.iconDataUrl}
                            size={20}
                          />
                          <span class="truncate font-medium">{item.label}</span>
                        </span>
                        <span
                          class={cn(
                            "shrink-0 text-xs",
                            isSelected()
                              ? "text-[var(--ui-on-primary-container)]/75"
                              : "text-[var(--ui-muted)]",
                          )}
                        >
                          {item.subtitle}
                        </span>
                      </button>
                    </>
                  );
                }}
              </For>
            </Show>
          </div>

          <div class="flex items-center justify-end gap-3 border-t border-[var(--ui-border)] bg-[var(--ui-surface-low)]/60 px-3.5 py-1.5 text-[0.6875rem] text-[var(--ui-muted)]">
            <span class="inline-flex items-center gap-1">
              <kbd class="rounded border border-[var(--ui-border)] bg-[var(--ui-surface)] px-1 py-px font-mono text-[0.625rem]">
                ↑↓
              </kbd>
              <span>{props.dict.qsNavigateHint}</span>
            </span>
            <span class="inline-flex items-center gap-1">
              <kbd class="rounded border border-[var(--ui-border)] bg-[var(--ui-surface)] px-1 py-px font-mono text-[0.625rem]">
                ↵
              </kbd>
              <span>{props.dict.qsOpenHint}</span>
            </span>
            <span class="inline-flex items-center gap-1">
              <kbd class="rounded border border-[var(--ui-border)] bg-[var(--ui-surface)] px-1 py-px font-mono text-[0.625rem]">
                Esc
              </kbd>
              <span>{props.dict.close}</span>
            </span>
          </div>
        </div>
      </div>
    </Show>
  );
}
