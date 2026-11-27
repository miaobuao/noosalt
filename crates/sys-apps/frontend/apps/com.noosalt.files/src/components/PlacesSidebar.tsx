import { For, Show } from "solid-js";
import {
  FolderIcon,
  HardDriveIcon,
  LockIcon,
  PinOffIcon,
  PlusIcon,
  ShieldPlusIcon,
  UserIcon,
  UsersIcon,
  cn,
} from "@noosalt/ui";
import type { FilesDict } from "../locales";
import type { PinnedPlaceEntry } from "../storage/placesStore";

export interface SpaceVolumeEntry {
  spaceHex: string;
  mountPoint: string;
  name: string;
  writable: boolean;
  isPersonal: boolean;
  memberCount: number;
}

export interface PlacesSidebarProps {
  volumes: SpaceVolumeEntry[];
  pinnedPlaces: PinnedPlaceEntry[];
  activeSpaceHex: string | null;
  cwd: string;
  open: boolean;
  dict: FilesDict;
  onSelectVolume: (volume: SpaceVolumeEntry) => void;
  onSelectPinned: (pin: PinnedPlaceEntry) => void;
  onUnpinPlace: (pin: PinnedPlaceEntry) => void;
  onCreateSpace?: () => void;
  onJoinSpace?: () => void;
  onCloseMobile?: () => void;
}

export function PlacesSidebar(props: PlacesSidebarProps) {
  const volumeByHex = () => {
    const map = new Map<string, SpaceVolumeEntry>();
    for (const v of props.volumes) map.set(v.spaceHex, v);
    return map;
  };

  return (
    <Show when={props.open}>
      <aside
        data-testid="files-places-sidebar"
        aria-label={props.dict.places}
        class="flex h-full w-[clamp(156px,22vw,186px)] shrink-0 flex-col border-r border-ns-border bg-ns-surface-low/80 max-[480px]:absolute max-[480px]:inset-y-0 max-[480px]:left-0 max-[480px]:z-30 max-[480px]:w-[min(228px,calc(100vw-40px))] max-[480px]:bg-ns-surface-low max-[480px]:shadow-xl"
      >
        <div class="flex-1 space-y-4 overflow-y-auto p-2.5">
          <section class="space-y-0.5">
            <div class="flex items-center justify-between gap-1 px-2 pb-1">
              <span class="text-[10.5px] font-bold tracking-[0.06em] text-ns-muted uppercase">
                {props.dict.spacesSection}
              </span>
              <Show when={props.onCreateSpace || props.onJoinSpace}>
                <div class="flex items-center gap-0.5">
                  <Show when={props.onCreateSpace}>
                    <button
                      type="button"
                      data-testid="places-create-space-btn"
                      class="flex h-5 w-5 cursor-pointer items-center justify-center rounded-md text-ns-muted transition-colors hover:bg-ns-surface-high hover:text-ns-ink"
                      title={props.dict.newSpace}
                      aria-label={props.dict.newSpace}
                      onClick={() => props.onCreateSpace?.()}
                    >
                      <PlusIcon size={13} />
                    </button>
                  </Show>
                  <Show when={props.onJoinSpace}>
                    <button
                      type="button"
                      data-testid="places-join-space-btn"
                      class="flex h-5 w-5 cursor-pointer items-center justify-center rounded-md text-ns-muted transition-colors hover:bg-ns-surface-high hover:text-ns-ink"
                      title={props.dict.joinSpace}
                      aria-label={props.dict.joinSpace}
                      onClick={() => props.onJoinSpace?.()}
                    >
                      <ShieldPlusIcon size={12} />
                    </button>
                  </Show>
                </div>
              </Show>
            </div>
            <Show
              when={props.volumes.length > 0}
              fallback={
                <div class="px-2 py-2 text-[12px] text-ns-muted">
                  {props.dict.noVolumes}
                </div>
              }
            >
              <For each={props.volumes}>
                {(vol) => {
                  const isActive = () =>
                    props.activeSpaceHex === vol.spaceHex &&
                    props.cwd === vol.mountPoint;
                  const isCurrentVol = () => props.activeSpaceHex === vol.spaceHex;
                  return (
                    <button
                      type="button"
                      data-testid={`volume-item-${vol.spaceHex.slice(0, 8)}`}
                      class={cn(
                        "flex w-full cursor-pointer items-center gap-2 rounded-[10px] px-2 py-1.5 text-left transition-colors",
                        isActive()
                          ? "bg-ns-secondary-container text-ns-on-secondary-container"
                          : isCurrentVol()
                            ? "bg-ns-surface-high/60 text-ns-ink"
                            : "text-ns-ink hover:bg-ns-surface-high/70",
                      )}
                      onClick={() => {
                        props.onSelectVolume(vol);
                        props.onCloseMobile?.();
                      }}
                    >
                      <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-ns-surface/70 text-ns-muted">
                        <Show
                          when={vol.isPersonal}
                          fallback={<UsersIcon size={14} strokeWidth={2} />}
                        >
                          <UserIcon size={14} strokeWidth={2} />
                        </Show>
                      </span>
                      <div class="min-w-0 flex-1">
                        <div class="ns-truncate text-[13px] font-medium leading-tight">
                          {vol.name}
                        </div>
                        <div class="flex items-center gap-1.5 text-[10.5px] text-ns-muted">
                          <span>
                            {vol.isPersonal
                              ? props.dict.personalBadge
                              : props.dict.membersCount(vol.memberCount)}
                          </span>
                          <Show when={!vol.writable}>
                            <span class="inline-flex items-center gap-0.5 text-ns-muted">
                              · <LockIcon size={9} /> {props.dict.readOnlyBadge}
                            </span>
                          </Show>
                        </div>
                      </div>
                    </button>
                  );
                }}
              </For>
            </Show>
          </section>

          <Show when={props.pinnedPlaces.length > 0}>
            <section class="space-y-0.5">
              <div class="px-2 pb-1 text-[10.5px] font-bold tracking-[0.06em] text-ns-muted uppercase">
                {props.dict.pinnedSection}
              </div>
              <For each={props.pinnedPlaces}>
                {(pin) => {
                  const targetPath = () => {
                    const base = `/spaces/${pin.spaceHex}`;
                    return pin.relativePath === "/" ? base : `${base}${pin.relativePath}`;
                  };
                  const active = () => props.cwd === targetPath();
                  const vol = () => volumeByHex().get(pin.spaceHex);
                  return (
                    <div
                      class={cn(
                        "group flex items-center gap-1 rounded-[10px] pr-1 transition-colors",
                        active()
                          ? "bg-ns-secondary-container text-ns-on-secondary-container"
                          : "text-ns-ink hover:bg-ns-surface-high/70",
                      )}
                    >
                      <button
                        type="button"
                        class="flex min-w-0 flex-1 cursor-pointer items-center gap-2 px-2 py-1.5 text-left"
                        onClick={() => {
                          props.onSelectPinned(pin);
                          props.onCloseMobile?.();
                        }}
                      >
                        <FolderIcon size={15} class="shrink-0 text-ns-primary" />
                        <div class="min-w-0 flex-1">
                          <div class="ns-truncate text-[12.5px] font-medium leading-tight">
                            {pin.label}
                          </div>
                          <Show when={vol()}>
                            {(v) => (
                              <div class="ns-truncate text-[10.5px] text-ns-muted">
                                {v().name}
                              </div>
                            )}
                          </Show>
                        </div>
                      </button>
                      <button
                        type="button"
                        class="flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-ns-muted opacity-0 transition group-hover:opacity-100 focus-visible:opacity-100 hover:bg-ns-surface-highest hover:text-ns-ink max-[480px]:opacity-100"
                        title={props.dict.unpinFromPlaces}
                        aria-label={props.dict.unpinFromPlaces}
                        onClick={(e) => {
                          e.stopPropagation();
                          props.onUnpinPlace(pin);
                        }}
                      >
                        <PinOffIcon size={12} />
                      </button>
                    </div>
                  );
                }}
              </For>
            </section>
          </Show>
        </div>

        <div class="flex h-7 shrink-0 items-center gap-1.5 border-t border-ns-border/60 px-3 text-[11px] text-ns-muted">
          <HardDriveIcon size={12} />
          <span>{props.volumes.length}</span>
        </div>
      </aside>
    </Show>
  );
}
