import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import type { InstanceRecord, PackageSummary, SpaceStatusSummary } from "@noosalt/sdk";
import { AppIcon, SearchIcon, matchFuzzyFields, cn } from "@noosalt/ui";
import type { WorkbenchDict } from "../locales";

export interface QuickSwitcherProps {
  open: boolean;
  dict: WorkbenchDict;
  spaces: SpaceStatusSummary[];
  apps: PackageSummary[];
  companionApps: PackageSummary[];
  instances: InstanceRecord[];
  onSelectSpace: (spaceHex: string) => void;
  onLaunchApp: (appId: string, isCompanion: boolean) => void;
  onFocusInstance: (inst: InstanceRecord) => void;
  onClose: () => void;
}

type SwitcherItem =
  | { kind: "space"; id: string; label: string; subtitle: string; spaceHex: string }
  | {
      kind: "app";
      id: string;
      label: string;
      subtitle: string;
      appId: string;
      iconDataUrl?: string | null;
      isCompanion: boolean;
    }
  | {
      kind: "instance";
      id: string;
      label: string;
      subtitle: string;
      iconDataUrl?: string | null;
      instance: InstanceRecord;
    };

export function QuickSwitcher(props: QuickSwitcherProps) {
  const [query, setQuery] = createSignal("");
  const [selectedIndex, setSelectedIndex] = createSignal(0);
  let inputRef: HTMLInputElement | undefined;

  createEffect(() => {
    if (props.open) {
      setQuery("");
      setSelectedIndex(0);
      queueMicrotask(() => inputRef?.focus());
    }
  });

  const items = createMemo<SwitcherItem[]>(() => {
    const all: SwitcherItem[] = [];
    for (const inst of props.instances) {
      all.push({
        kind: "instance",
        id: `inst:${inst.instanceId}`,
        label: inst.activeTarget?.name ? `${inst.name} — ${inst.activeTarget.name}` : inst.name,
        subtitle: props.dict.openWindows,
        iconDataUrl: inst.iconDataUrl,
        instance: inst,
      });
    }
    for (const app of props.apps) {
      all.push({
        kind: "app",
        id: `app:${app.appId}`,
        label: app.name,
        subtitle: props.dict.apps,
        appId: app.appId,
        iconDataUrl: app.iconDataUrl,
        isCompanion: false,
      });
    }
    for (const app of props.companionApps) {
      all.push({
        kind: "app",
        id: `comp:${app.appId}`,
        label: app.name,
        subtitle: props.dict.companion,
        appId: app.appId,
        iconDataUrl: app.iconDataUrl,
        isCompanion: true,
      });
    }
    for (const space of props.spaces) {
      all.push({
        kind: "space",
        id: `space:${space.spaceHex}`,
        label: space.name,
        subtitle: props.dict.spaces,
        spaceHex: space.spaceHex,
      });
    }
    const q = query().trim();
    if (!q) return all.slice(0, 20);
    return all
      .map((item) => ({
        item,
        match: matchFuzzyFields(q, [
          { text: item.label, weight: 20 },
          { text: item.subtitle, weight: 0 },
        ]),
      }))
      .filter((entry) => entry.match !== null)
      .sort((a, b) => (b.match?.score ?? 0) - (a.match?.score ?? 0))
      .slice(0, 20)
      .map((entry) => entry.item);
  });

  function activate(item: SwitcherItem) {
    if (item.kind === "space") {
      props.onSelectSpace(item.spaceHex);
    } else if (item.kind === "app") {
      props.onLaunchApp(item.appId, item.isCompanion);
    } else {
      props.onFocusInstance(item.instance);
    }
    props.onClose();
  }

  return (
    <Show when={props.open}>
      <div
        data-testid="quick-switcher-overlay"
        class="wb-overlay-backdrop"
        onMouseDown={(e) => {
          if (e.target === e.currentTarget) props.onClose();
        }}
      >
        <div
          class="wb-surface-card flex w-[min(92vw,540px)] flex-col overflow-hidden rounded-2xl border shadow-2xl"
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
              if (chosen) activate(chosen);
            }
          }}
        >
          <div class="flex items-center gap-2.5 border-b border-[var(--ns-border)] px-3.5 py-2.5">
            <SearchIcon size={16} class="shrink-0 text-[var(--ns-muted)]" />
            <input
              ref={(el) => {
                inputRef = el;
              }}
              type="text"
              value={query()}
              placeholder={props.dict.searchPlaceholder}
              class="min-w-0 flex-1 bg-transparent text-sm text-[var(--ns-ink)] outline-none placeholder:text-[var(--ns-muted)]"
              onInput={(e) => {
                setQuery(e.currentTarget.value);
                setSelectedIndex(0);
              }}
            />
          </div>

          <div class="max-h-80 overflow-y-auto p-1.5">
            <Show
              when={items().length > 0}
              fallback={
                <div class="px-3 py-6 text-center text-xs text-[var(--ns-muted)]">
                  {props.dict.noResults}
                </div>
              }
            >
              <For each={items()}>
                {(item, idx) => (
                  <button
                    type="button"
                    class={cn(
                      "flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2 text-left text-sm transition-colors",
                      idx() === selectedIndex()
                        ? "bg-[var(--ns-primary-container,rgba(79,70,229,0.14))] text-[var(--ns-on-primary-container,var(--ns-primary,#4f46e5))]"
                        : "text-[var(--ns-text,#1e293b)] hover:bg-[var(--ns-hover,rgba(128,128,128,0.08))]",
                    )}
                    onMouseEnter={() => setSelectedIndex(idx())}
                    onClick={() => activate(item)}
                  >
                    <span class="flex min-w-0 items-center gap-2.5">
                      <Show when={item.kind !== "space"}>
                        <AppIcon
                          appId={
                            item.kind === "app"
                              ? item.appId
                              : item.kind === "instance"
                                ? item.instance.appId
                                : "com.noosalt.workbench"
                          }
                          iconDataUrl={item.kind === "space" ? null : item.iconDataUrl}
                          size={18}
                        />
                      </Show>
                      <span class="truncate font-medium">{item.label}</span>
                    </span>
                    <span class="shrink-0 text-xs text-[var(--ns-text-muted,#64748b)]">
                      {item.subtitle}
                    </span>
                  </button>
                )}
              </For>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
