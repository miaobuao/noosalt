import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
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
  aliasedSpaceHexes?: ReadonlySet<string>;
  menuOpen?: boolean;
  onSelectSpace: (spaceHex: string) => void;
  onMoveSpace?: (spaceHex: string, delta: -1 | 1) => void;
  onSetSpaceAlias?: (spaceHex: string, alias: string | null) => void;
  onMenuOpenChange?: (open: boolean) => void;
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
  const [menuSpaceHex, setMenuSpaceHex] = createSignal<string | null>(null);
  const [menuY, setMenuY] = createSignal(12);
  const [editingAlias, setEditingAlias] = createSignal(false);
  const [aliasDraft, setAliasDraft] = createSignal("");

  function closeMenu() {
    setMenuSpaceHex(null);
    setEditingAlias(false);
    setAliasDraft("");
    props.onMenuOpenChange?.(false);
  }

  createEffect(() => {
    if (props.menuOpen === false && menuSpaceHex() !== null) {
      setMenuSpaceHex(null);
      setEditingAlias(false);
      setAliasDraft("");
    }
  });

  createEffect(() => {
    if (menuSpaceHex() !== null && menuSpace() === null) {
      closeMenu();
    }
  });

  onCleanup(() => {
    if (menuSpaceHex() !== null) {
      props.onMenuOpenChange?.(false);
    }
  });

  createEffect(() => {
    const open = menuSpaceHex() !== null;
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeMenu();
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  const menuSpaceIndex = () => {
    const hex = menuSpaceHex();
    if (!hex) return -1;
    return props.spaces.findIndex((s) => s.spaceHex === hex);
  };
  const menuSpace = () => {
    const idx = menuSpaceIndex();
    return idx >= 0 ? props.spaces[idx]! : null;
  };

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
                  onPointerDown={(e) => {
                    e.currentTarget.focus({ preventScroll: true });
                  }}
                  onClick={() => props.onSelectSpace(space.spaceHex)}
                  onContextMenu={(e) => {
                    if (!props.onMoveSpace && !props.onSetSpaceAlias) return;
                    e.preventDefault();
                    e.currentTarget.focus({ preventScroll: true });
                    const rect = e.currentTarget.getBoundingClientRect();
                    setMenuY(Math.max(12, Math.min(window.innerHeight - 190, Math.round(rect.top))));
                    setEditingAlias(false);
                    setAliasDraft(space.name);
                    setMenuSpaceHex(space.spaceHex);
                    props.onMenuOpenChange?.(true);
                  }}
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

      <Show when={menuSpace()}>
        {(target) => (
          <>
            <div
              class="fixed inset-0 z-40"
              onClick={() => closeMenu()}
              onContextMenu={(e) => {
                e.preventDefault();
                closeMenu();
              }}
            />
            <div
              role="menu"
              data-testid="space-rail-context-menu"
              style={{ top: `${menuY()}px`, left: "62px" }}
              class="fixed z-50 w-48 rounded-xl border border-[var(--ns-border)] bg-[var(--ns-surface)] p-1.5 text-[12.5px] text-[var(--ns-ink)] shadow-lg"
            >
              <div class="truncate px-2 py-1 text-[11px] font-semibold text-[var(--ns-muted)]">
                {target().name}
              </div>
              <Show when={props.onMoveSpace && menuSpaceIndex() > 0}>
                <button
                  type="button"
                  role="menuitem"
                  class="flex w-full items-center rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ns-surface-high)]"
                  onClick={() => {
                    props.onMoveSpace?.(target().spaceHex, -1);
                    closeMenu();
                  }}
                >
                  {props.dict.moveSpaceUp}
                </button>
              </Show>
              <Show
                when={
                  props.onMoveSpace &&
                  menuSpaceIndex() >= 0 &&
                  menuSpaceIndex() < props.spaces.length - 1
                }
              >
                <button
                  type="button"
                  role="menuitem"
                  class="flex w-full items-center rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ns-surface-high)]"
                  onClick={() => {
                    props.onMoveSpace?.(target().spaceHex, 1);
                    closeMenu();
                  }}
                >
                  {props.dict.moveSpaceDown}
                </button>
              </Show>
              <Show when={props.onSetSpaceAlias && !editingAlias()}>
                <button
                  type="button"
                  role="menuitem"
                  class="flex w-full items-center rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ns-surface-high)]"
                  onClick={() => {
                    setAliasDraft(target().name);
                    setEditingAlias(true);
                  }}
                >
                  {props.dict.renameSpaceAlias}
                </button>
              </Show>
              <Show
                when={
                  props.onSetSpaceAlias &&
                  props.aliasedSpaceHexes?.has(target().spaceHex.toLowerCase())
                }
              >
                <button
                  type="button"
                  role="menuitem"
                  class="flex w-full items-center rounded-lg px-2 py-1.5 text-left text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  onClick={() => {
                    props.onSetSpaceAlias?.(target().spaceHex, null);
                    closeMenu();
                  }}
                >
                  {props.dict.clearSpaceAlias}
                </button>
              </Show>
              <Show when={editingAlias()}>
                <form
                  class="mt-1 flex flex-col gap-1.5 px-1 pb-1"
                  onSubmit={(e) => {
                    e.preventDefault();
                    props.onSetSpaceAlias?.(target().spaceHex, aliasDraft().trim() || null);
                    closeMenu();
                  }}
                >
                  <input
                    ref={(el) => queueMicrotask(() => el.focus())}
                    type="text"
                    value={aliasDraft()}
                    placeholder={props.dict.spaceAliasPlaceholder}
                    onInput={(e) => setAliasDraft(e.currentTarget.value)}
                    class="w-full rounded-lg border border-[var(--ns-border)] bg-[var(--ns-surface-low)] px-2 py-1 text-[12px] text-[var(--ns-ink)] outline-none focus:border-[var(--ns-primary)]"
                  />
                  <button
                    type="submit"
                    class="rounded-lg bg-[var(--ns-primary)] px-2 py-1 text-[11.5px] font-semibold text-[var(--ns-on-primary,#fff)]"
                  >
                    {props.dict.save}
                  </button>
                </form>
              </Show>
            </div>
          </>
        )}
      </Show>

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
