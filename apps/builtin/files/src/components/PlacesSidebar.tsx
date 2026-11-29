import { For, Show } from "solid-js";
import {
  CpuIcon,
  EjectIcon,
  FolderIcon,
  HardDriveIcon,
  LayersIcon,
  LockIcon,
  PinOffIcon,
  PlusIcon,
  ShieldPlusIcon,
  UserIcon,
  UsersIcon,
  cn,
} from "@spacekernel/ui";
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
  onSelectSystemPath: (path: string) => void;
  hasLocalMount?: boolean;
  onUnpinPlace: (pin: PinnedPlaceEntry) => void;
  onCreateSpace?: () => void;
  onJoinSpace?: () => void;
  onRemoveSpace?: (volume: SpaceVolumeEntry) => void;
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
      <Show when={props.onCloseMobile}>
        <div
          class="ns-anim-scrim fixed inset-0 z-25 hidden bg-ui-scrim max-[480px]:block"
          aria-hidden="true"
          onClick={() => props.onCloseMobile?.()}
        />
      </Show>
      <aside
        data-testid="files-places-sidebar"
        aria-label={props.dict.places}
        class="files-sidebar-anim flex h-full w-[clamp(11.5rem,17vw,15.5rem)] shrink-0 flex-col border-r border-ui-border bg-ui-surface-low/80 max-[480px]:absolute max-[480px]:inset-y-0 max-[480px]:left-0 max-[480px]:z-30 max-[480px]:w-[min(228px,calc(100vw-40px))] max-[480px]:bg-ui-surface-low max-[480px]:shadow-xl"
      >
        <div class="flex-1 space-y-4 overflow-y-auto p-2.5">
          <section class="space-y-0.5">
            <div class="flex items-center justify-between gap-1 px-2 pb-1">
              <span class="text-[0.6875rem] font-bold tracking-[0.06em] text-ui-muted uppercase">
                {props.dict.spacesSection}
              </span>
              <Show when={props.onCreateSpace || props.onJoinSpace}>
                <div class="flex items-center gap-0.5">
                  <Show when={props.onCreateSpace}>
                    <button
                      type="button"
                      data-testid="places-create-space-btn"
                      class="flex h-7 w-7 cursor-pointer items-center justify-center rounded-ui-control text-ui-muted transition-colors hover:bg-ui-surface-high hover:text-ui-ink"
                      title={props.dict.newSpace}
                      aria-label={props.dict.newSpace}
                      onClick={() => props.onCreateSpace?.()}
                    >
                      <PlusIcon size={14} />
                    </button>
                  </Show>
                  <Show when={props.onJoinSpace}>
                    <button
                      type="button"
                      data-testid="places-join-space-btn"
                      class="flex h-7 w-7 cursor-pointer items-center justify-center rounded-ui-control text-ui-muted transition-colors hover:bg-ui-surface-high hover:text-ui-ink"
                      title={props.dict.joinSpace}
                      aria-label={props.dict.joinSpace}
                      onClick={() => props.onJoinSpace?.()}
                    >
                      <ShieldPlusIcon size={14} />
                    </button>
                  </Show>
                </div>
              </Show>
            </div>
            <Show
              when={props.volumes.length > 0}
              fallback={
                <div class="px-2 py-2 text-[0.75rem] text-ui-muted">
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
                    <div
                      class={cn(
                        "group flex w-full items-center gap-1 rounded-[10px] pr-1 transition-colors",
                        isActive()
                          ? "bg-ui-secondary-container text-ui-on-secondary-container"
                          : isCurrentVol()
                            ? "bg-ui-surface-high/60 text-ui-ink"
                            : "text-ui-ink hover:bg-ui-surface-high/70",
                      )}
                    >
                      <button
                        type="button"
                        data-testid={`volume-item-${vol.spaceHex.slice(0, 8)}`}
                        class="flex min-w-0 flex-1 cursor-pointer items-center gap-2 px-2 py-1.5 text-left"
                        onClick={() => {
                          props.onSelectVolume(vol);
                          props.onCloseMobile?.();
                        }}
                      >
                        <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-ui-surface/70 text-ui-muted">
                          <Show
                            when={vol.isPersonal}
                            fallback={<UsersIcon size={14} strokeWidth={2} />}
                          >
                            <UserIcon size={14} strokeWidth={2} />
                          </Show>
                        </span>
                        <div class="min-w-0 flex-1">
                          <div class="ns-truncate text-[0.8125rem] font-medium leading-tight">
                            {vol.name}
                          </div>
                          <Show
                            when={
                              !vol.isPersonal ||
                              !vol.writable ||
                              vol.name.trim().toLowerCase() !==
                                props.dict.personalBadge.trim().toLowerCase()
                            }
                          >
                            <div class="flex items-center gap-1.5 text-[0.6563rem] text-ui-muted">
                              <span>
                                {vol.isPersonal
                                  ? props.dict.personalBadge
                                  : props.dict.membersCount(vol.memberCount)}
                              </span>
                              <Show when={!vol.writable}>
                                <span class="inline-flex items-center gap-0.5 text-ui-muted">
                                  · <LockIcon size={9} /> {props.dict.readOnlyBadge}
                                </span>
                              </Show>
                            </div>
                          </Show>
                        </div>
                      </button>
                      <Show when={!vol.isPersonal && props.onRemoveSpace}>
                        <button
                          type="button"
                          data-testid={`eject-volume-${vol.spaceHex.slice(0, 8)}`}
                          class="flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-ui-muted opacity-0 transition group-hover:opacity-75 focus-visible:opacity-100 hover:bg-ui-error-container/60 hover:text-ui-on-error-container hover:opacity-100 max-[480px]:opacity-65"
                          title={props.dict.removeSpace}
                          aria-label={props.dict.removeSpace}
                          onClick={(e) => {
                            e.stopPropagation();
                            props.onRemoveSpace?.(vol);
                          }}
                        >
                          <EjectIcon size={12} />
                        </button>
                      </Show>
                    </div>
                  );
                }}
              </For>
            </Show>
          </section>

          <Show when={props.pinnedPlaces.length > 0}>
            <section class="space-y-0.5">
              <div class="px-2 pb-1 text-[0.6563rem] font-bold tracking-[0.06em] text-ui-muted uppercase">
                {props.dict.pinnedSection}
              </div>
              <For each={props.pinnedPlaces}>
                {(pin) => {
                  const targetPath = () => {
                    const base = `/spaces/${pin.spaceHex}/files`;
                    return pin.relativePath === "/" ? base : `${base}${pin.relativePath}`;
                  };
                  const active = () => props.cwd === targetPath();
                  const vol = () => volumeByHex().get(pin.spaceHex);
                  return (
                    <div
                      class={cn(
                        "group flex items-center gap-1 rounded-[10px] pr-1 transition-colors",
                        active()
                          ? "bg-ui-secondary-container text-ui-on-secondary-container"
                          : "text-ui-ink hover:bg-ui-surface-high/70",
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
                        <FolderIcon size={15} class="shrink-0 text-ui-primary" />
                        <div class="min-w-0 flex-1">
                          <div class="ns-truncate text-[0.7813rem] font-medium leading-tight">
                            {pin.label}
                          </div>
                          <Show when={vol()}>
                            {(v) => (
                              <div class="ns-truncate text-[0.6563rem] text-ui-muted">
                                {v().name}
                              </div>
                            )}
                          </Show>
                        </div>
                      </button>
                      <button
                        type="button"
                        class="flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-ui-muted opacity-0 transition group-hover:opacity-100 focus-visible:opacity-100 hover:bg-ui-surface-highest hover:text-ui-ink max-[480px]:opacity-100"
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

          <section class="space-y-0.5">
            <div class="px-2 pb-1 text-[0.6563rem] font-bold tracking-[0.06em] text-ui-muted uppercase">
              {props.dict.systemSection}
            </div>
            <button
              type="button"
              data-testid="system-place-root"
              class={cn(
                "flex w-full cursor-pointer items-center gap-2 rounded-[10px] px-2 py-1.5 text-left transition-colors",
                props.cwd === "/"
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "text-ui-ink hover:bg-ui-surface-high/70",
              )}
              onClick={() => {
                props.onSelectSystemPath("/");
                props.onCloseMobile?.();
              }}
            >
              <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-ui-surface/70 text-ui-muted">
                <LayersIcon size={13} strokeWidth={2} />
              </span>
              <div class="min-w-0 flex-1">
                <div class="ns-truncate text-[0.7813rem] font-medium leading-tight">
                  {props.dict.systemRootLabel}
                </div>
                <div class="font-mono text-[0.625rem] text-ui-muted">/</div>
              </div>
            </button>
            <Show when={props.hasLocalMount}>
              <button
                type="button"
                data-testid="system-place-local"
                class={cn(
                  "flex w-full cursor-pointer items-center gap-2 rounded-[10px] px-2 py-1.5 text-left transition-colors",
                  props.cwd === "/local" || props.cwd.startsWith("/local/")
                    ? "bg-ui-secondary-container text-ui-on-secondary-container"
                    : "text-ui-ink hover:bg-ui-surface-high/70",
                )}
                onClick={() => {
                  props.onSelectSystemPath("/local");
                  props.onCloseMobile?.();
                }}
              >
                <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-ui-surface/70 text-ui-muted">
                  <CpuIcon size={13} strokeWidth={2} />
                </span>
                <div class="min-w-0 flex-1">
                  <div class="flex items-center gap-1.5">
                    <span class="ns-truncate text-[0.7813rem] font-medium leading-tight">
                      {props.dict.localDeviceLabel}
                    </span>
                    <span class="rounded bg-ui-surface-high px-1 py-px text-[0.5625rem] font-semibold text-ui-muted">
                      RO
                    </span>
                  </div>
                  <div class="font-mono text-[0.625rem] text-ui-muted">/local</div>
                </div>
              </button>
            </Show>
            <button
              type="button"
              data-testid="system-place-spaces"
              class={cn(
                "flex w-full cursor-pointer items-center gap-2 rounded-[10px] px-2 py-1.5 text-left transition-colors",
                props.cwd === "/spaces"
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "text-ui-ink hover:bg-ui-surface-high/70",
              )}
              onClick={() => {
                props.onSelectSystemPath("/spaces");
                props.onCloseMobile?.();
              }}
            >
              <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-ui-surface/70 text-ui-muted">
                <HardDriveIcon size={13} strokeWidth={2} />
              </span>
              <div class="min-w-0 flex-1">
                <div class="ns-truncate text-[0.7813rem] font-medium leading-tight">
                  {props.dict.allSpacesLabel}
                </div>
                <div class="font-mono text-[0.625rem] text-ui-muted">/spaces</div>
              </div>
            </button>
          </section>
        </div>

        <div class="flex h-7 shrink-0 items-center gap-1.5 border-t border-ui-border/60 px-3 text-[0.6875rem] text-ui-muted">
          <HardDriveIcon size={12} />
          <span>{props.dict.volumesCount(props.volumes.length)}</span>
        </div>
      </aside>
    </Show>
  );
}
