import { For } from "solid-js";
import type { HostSecurityAction, SpaceStatusSummary } from "@noosalt/sdk";
import {
  PlusIcon,
  ShieldPlusIcon,
  SlidersIcon,
  UserIcon,
  cn,
} from "@noosalt/ui";
import type { WorkbenchDict } from "../locales";

export interface SpaceSidebarProps {
  dict: WorkbenchDict;
  spaces: SpaceStatusSummary[];
  activeSpaceHex: string | null;
  onSelectSpace: (spaceHex: string) => void;
  onHostAction: (action: HostSecurityAction) => void;
}

function syncDotClass(syncState: SpaceStatusSummary["syncState"]): string {
  switch (syncState) {
    case "synced":
      return "bg-[var(--ns-success,#10b981)]/80";
    case "syncing":
      return "bg-amber-500/80 animate-pulse";
    case "offline":
      return "bg-[var(--ns-muted,#64748b)]/50";
    default:
      return "bg-[var(--ns-muted,#64748b)]/35";
  }
}

function spaceMonogram(name: string): string {
  const trimmed = name.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 1).toUpperCase() : "S";
}

/**
 * Slim Discord/Slack-style Space Rail anchored on the far-left edge.
 * Renders Space avatars with subtle sync status indicators and bottom utility triggers
 * while keeping Space-scoped apps strictly inside the active Space Frame.
 */
export function SpaceSidebar(props: SpaceSidebarProps) {
  return (
    <aside
      data-testid="workbench-sidebar"
      class="wb-rail flex h-full w-14 shrink-0 flex-col items-center border-r py-2.5"
    >
      <nav
        class="flex flex-1 flex-col items-center gap-2 overflow-y-auto px-1.5"
        aria-label={props.dict.spaces}
      >
        <For each={props.spaces}>
          {(space) => {
            const active = () => props.activeSpaceHex === space.spaceHex;
            return (
              <div class="relative flex items-center justify-center">
                <span
                  aria-hidden="true"
                  class={cn(
                    "absolute -left-1.5 w-[3px] rounded-r-full bg-[var(--ns-primary,#4f46e5)] transition-all duration-150",
                    active() ? "h-5 opacity-100" : "h-0 opacity-0",
                  )}
                />
                <button
                  type="button"
                  data-testid={`space-item-${space.spaceHex.slice(0, 8)}`}
                  data-active={active() ? "true" : "false"}
                  class={cn(
                    "relative flex h-10 w-10 items-center justify-center text-sm font-semibold transition-all duration-150",
                    active()
                      ? "rounded-[13px] bg-[var(--ns-primary-container,#e0e7ff)] text-[var(--ns-on-primary-container,#312e81)] shadow-[var(--ns-shadow-xs)]"
                      : "rounded-[16px] bg-[var(--ns-surface-high,#e5e7eb)] text-[var(--ns-ink,#1e293b)] hover:rounded-[13px] hover:bg-[var(--ns-surface-highest,#d1d5db)]",
                  )}
                  title={space.name}
                  aria-label={space.name}
                  onClick={() => props.onSelectSpace(space.spaceHex)}
                >
                  <span>{spaceMonogram(space.name)}</span>
                  <span class="sr-only">{space.name}</span>
                  <span
                    class={cn(
                      "absolute -right-0.5 -bottom-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-[var(--ns-bg,#eef0f6)]",
                      syncDotClass(space.syncState),
                    )}
                  />
                </button>
              </div>
            );
          }}
        </For>
      </nav>

      <div class="mt-2 flex flex-col items-center gap-1 border-t border-[var(--ns-border)] pt-2">
        <button
          type="button"
          data-testid="host-action-create-space"
          class="flex h-9 w-9 items-center justify-center rounded-xl text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
          title={props.dict.newSpace}
          aria-label={props.dict.newSpace}
          onClick={() => props.onHostAction("create_space")}
        >
          <PlusIcon size={17} />
        </button>
        <button
          type="button"
          data-testid="host-action-join-space"
          class="flex h-9 w-9 items-center justify-center rounded-xl text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
          title={props.dict.joinSpace}
          aria-label={props.dict.joinSpace}
          onClick={() => props.onHostAction("join_space")}
        >
          <ShieldPlusIcon size={17} />
        </button>
        <button
          type="button"
          data-testid="host-action-accounts"
          class="flex h-9 w-9 items-center justify-center rounded-xl text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
          title={props.dict.accounts}
          aria-label={props.dict.accounts}
          onClick={() => props.onHostAction("accounts")}
        >
          <UserIcon size={17} />
        </button>
        <button
          type="button"
          data-testid="host-action-settings"
          class="flex h-9 w-9 items-center justify-center rounded-xl text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
          title={props.dict.settings}
          aria-label={props.dict.settings}
          onClick={() => props.onHostAction("settings")}
        >
          <SlidersIcon size={17} />
        </button>
      </div>
    </aside>
  );
}
