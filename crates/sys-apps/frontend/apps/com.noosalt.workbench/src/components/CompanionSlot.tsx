import { For, Show } from "solid-js";
import type { InstanceRecord, PackageSummary } from "@noosalt/sdk";
import { AppIcon, CompressIcon, Maximize2Icon, XIcon, cn } from "@noosalt/ui";
import type { WorkbenchDict } from "../locales";

export interface CompanionSlotProps {
  dict: WorkbenchDict;
  companionApps: PackageSummary[];
  activeInstance: InstanceRecord | null;
  open: boolean;
  expanded: boolean;
  compact: boolean;
  onLaunchCompanion: (appId: string) => void;
  onToggleExpand: () => void;
  onCloseSlot: () => void;
  onCloseInstance: (instanceId: string) => void;
  onSlotRef: (el: HTMLDivElement | undefined) => void;
}

export function CompanionSlot(props: CompanionSlotProps) {
  return (
    <Show when={props.open}>
      <section
        data-testid="workbench-companion-slot"
        class={cn(
          "wb-chrome flex h-full shrink-0 flex-col border-l",
          props.compact
            ? "fixed inset-y-0 right-0 z-40 w-[min(92vw,380px)] shadow-2xl"
            : props.expanded
              ? "w-[520px]"
              : "w-[340px]",
        )}
      >
        <div class="flex h-11 shrink-0 items-center justify-between gap-2 border-b border-[var(--ns-border)] px-3">
          <div class="flex min-w-0 items-center gap-1.5 overflow-x-auto">
            <For each={props.companionApps}>
              {(app) => {
                const isSelected = () => props.activeInstance?.appId === app.appId;
                return (
                  <button
                    type="button"
                    class={cn(
                      "flex h-7 shrink-0 items-center gap-1.5 rounded-lg px-2 text-xs font-medium transition-colors",
                      isSelected()
                        ? "bg-[var(--ns-primary-container)] text-[var(--ns-on-primary-container)]"
                        : "text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
                    )}
                    onClick={() => props.onLaunchCompanion(app.appId)}
                  >
                    <AppIcon appId={app.appId} iconDataUrl={app.iconDataUrl} size={14} />
                    <span class="truncate">{app.name}</span>
                  </button>
                );
              }}
            </For>
          </div>
          <div class="flex shrink-0 items-center gap-1">
            <Show when={!props.compact}>
              <button
                type="button"
                class="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                title={props.expanded ? props.dict.collapseCompanion : props.dict.expandCompanion}
                aria-label={props.expanded ? props.dict.collapseCompanion : props.dict.expandCompanion}
                onClick={props.onToggleExpand}
              >
                <Show when={props.expanded} fallback={<Maximize2Icon size={14} />}>
                  <CompressIcon size={14} />
                </Show>
              </button>
            </Show>
            <button
              type="button"
              class="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
              title={props.dict.close}
              aria-label={props.dict.close}
              onClick={() => props.onCloseSlot()}
            >
              <XIcon size={14} />
            </button>
          </div>
        </div>

        <div
          ref={(el) => props.onSlotRef(el)}
          data-slot-surface-id={props.activeInstance?.surfaceId ?? ""}
          class={cn(
            "relative min-h-0 flex-1",
            props.activeInstance && props.activeInstance.lifecycle.state === "Running"
              ? "wb-slot-transparent"
              : "wb-slot-interactive flex items-center justify-center p-4",
          )}
        >
          <Show when={!props.activeInstance}>
            <div class="flex flex-col items-center gap-2 text-center text-xs text-[var(--ns-muted)]">
              <For each={props.companionApps}>
                {(app) => (
                  <button
                    type="button"
                    class="flex items-center gap-2 rounded-xl border border-[var(--ns-border)] px-3 py-2 text-sm text-[var(--ns-ink)] hover:bg-[var(--ns-surface-high)]"
                    onClick={() => props.onLaunchCompanion(app.appId)}
                  >
                    <AppIcon appId={app.appId} iconDataUrl={app.iconDataUrl} size={18} />
                    <span>{app.name}</span>
                  </button>
                )}
              </For>
            </div>
          </Show>
          <Show
            when={
              props.activeInstance && props.activeInstance.lifecycle.state !== "Running"
            }
          >
            <span class="rounded-full bg-[var(--ns-surface-high)] px-3 py-1 text-xs text-[var(--ns-muted)]">
              {props.activeInstance?.lifecycle.state === "Resuming"
                ? props.dict.resuming
                : props.dict.dormant}
            </span>
          </Show>
        </div>
      </section>
    </Show>
  );
}
