import { Show } from "solid-js";
import {
  PKG_APP_STORE,
  PKG_FILES,
  PKG_MEMBERS,
  type PackageSummary,
} from "@noosalt/sdk";
import { AppIcon, MenuIcon, SearchIcon, cn } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { WorkspacePaneModel } from "../workspaceModel";

export interface MobileNavBarProps {
  installed: PackageSummary[];
  activePane: WorkspacePaneModel | null;
  openCount: number;
  recommendedCount: number;
  drawerOpen: boolean;
  dict: DesktopDict;
  onOpenDrawer: () => void;
  onLaunchById: (appId: string) => void;
  onOpenQuickSwitcher: () => void;
}

const navItemClass =
  "flex-1 min-w-0 max-w-[96px] bg-transparent border-0 text-ns-muted inline-flex flex-col items-center justify-center gap-[3px] px-1 py-1 cursor-pointer font-[inherit] transition-colors duration-140";

const pillClass = (active: boolean) =>
  cn(
    "relative w-12 h-7 rounded-ns-pill inline-flex items-center justify-center transition duration-140",
    active && "bg-ns-secondary-container text-ns-on-secondary-container",
  );

const labelClass = (active: boolean) =>
  cn(
    "text-[11px] leading-[1.1] whitespace-nowrap overflow-hidden text-ellipsis max-w-full",
    active ? "font-bold text-ns-ink" : "font-semibold",
  );

export function MobileNavBar(props: MobileNavBarProps) {
  const activeAppId = () => props.activePane?.appId ?? null;

  const channels = () => [PKG_FILES, PKG_MEMBERS, PKG_APP_STORE] as const;

  return (
    <nav
      class="flex items-stretch justify-around min-h-[58px] px-1.5 pt-1 pb-[calc(4px+env(safe-area-inset-bottom,0px))] bg-ns-surface-low border-t border-ns-border shrink-0 z-30"
      id="mobileNavBar"
      aria-label={props.dict.openMenu}
    >
      <button
        type="button"
        class={cn(navItemClass, props.drawerOpen && "active")}
        id="mobileDrawerBtn"
        onClick={() => props.onOpenDrawer()}
      >
        <span class={pillClass(props.drawerOpen)}>
          <MenuIcon size={19} strokeWidth={2} />
        </span>
        <span class={labelClass(props.drawerOpen)}>
          {props.dict.mobileChannels}
        </span>
      </button>

      {channels().map((appId) => {
        const active = () => activeAppId() === appId;
        const pkg = () => props.installed.find((p) => p.appId === appId);
        return (
          <Show when={pkg()}>
            {(app) => (
              <button
                type="button"
                class={cn(navItemClass, active() && "active")}
                onClick={() => props.onLaunchById(appId)}
              >
                <span class={pillClass(active())}>
                  <AppIcon
                    appId={appId}
                    iconDataUrl={app().iconDataUrl}
                    accent={app().accent}
                    size={20}
                    radius={6}
                  />
                  <Show when={appId === PKG_APP_STORE && props.recommendedCount > 0}>
                    <span
                      class="absolute top-1 right-[11px] w-[7px] h-[7px] rounded-full bg-ns-primary"
                      aria-hidden="true"
                    />
                  </Show>
                </span>
                <span class={labelClass(active())}>
                  {props.dict.appNames[appId]}
                </span>
              </button>
            )}
          </Show>
        );
      })}

      <button
        type="button"
        class={navItemClass}
        id="mobileSwitchBtn"
        onClick={() => props.onOpenQuickSwitcher()}
      >
        <span class={pillClass(false)}>
          <SearchIcon size={18} strokeWidth={2} />
          <Show when={props.openCount >= 2}>
            <span class="absolute top-px right-1.5 min-w-[15px] h-[15px] px-1 rounded-ns-pill bg-ns-primary text-ns-on-primary text-[9.5px] font-bold inline-flex items-center justify-center">
              {props.openCount}
            </span>
          </Show>
        </span>
        <span class={labelClass(false)}>{props.dict.mobileSwitch}</span>
      </button>
    </nav>
  );
}
