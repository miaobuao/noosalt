import { Show } from "solid-js";
import {
  PKG_APP_STORE,
  PKG_FILES,
  PKG_MEMBERS,
  type PackageSummary,
} from "@noosalt/sdk";
import type { DesktopDict } from "../locales";
import type { WorkspacePaneModel } from "../workspaceModel";
import { ChannelGlyph } from "./ChannelGlyph";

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

export function MobileNavBar(props: MobileNavBarProps) {
  const activeAppId = () => props.activePane?.appId ?? null;

  const hasApp = (appId: string) =>
    props.installed.some((p) => p.appId === appId);

  return (
    <nav class="ws-mobile-bar" id="mobileNavBar" aria-label={props.dict.openMenu}>
      <button
        type="button"
        class={`ws-mob-item${props.drawerOpen ? " active" : ""}`}
        id="mobileDrawerBtn"
        onClick={() => props.onOpenDrawer()}
      >
        <span class="ws-mob-pill">
          <svg
            width="19"
            height="19"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
          >
            <line x1="4" y1="7" x2="20" y2="7" />
            <line x1="4" y1="12" x2="20" y2="12" />
            <line x1="4" y1="17" x2="14" y2="17" />
          </svg>
        </span>
        <span class="ws-mob-label">{props.dict.mobileChannels}</span>
      </button>

      <Show when={hasApp(PKG_FILES)}>
        <button
          type="button"
          class={`ws-mob-item${activeAppId() === PKG_FILES ? " active" : ""}`}
          onClick={() => props.onLaunchById(PKG_FILES)}
        >
          <span class="ws-mob-pill">
            <ChannelGlyph appId={PKG_FILES} size={19} />
          </span>
          <span class="ws-mob-label">{props.dict.appNames[PKG_FILES]}</span>
        </button>
      </Show>

      <Show when={hasApp(PKG_MEMBERS)}>
        <button
          type="button"
          class={`ws-mob-item${activeAppId() === PKG_MEMBERS ? " active" : ""}`}
          onClick={() => props.onLaunchById(PKG_MEMBERS)}
        >
          <span class="ws-mob-pill">
            <ChannelGlyph appId={PKG_MEMBERS} size={19} />
          </span>
          <span class="ws-mob-label">{props.dict.appNames[PKG_MEMBERS]}</span>
        </button>
      </Show>

      <Show when={hasApp(PKG_APP_STORE)}>
        <button
          type="button"
          class={`ws-mob-item${activeAppId() === PKG_APP_STORE ? " active" : ""}`}
          onClick={() => props.onLaunchById(PKG_APP_STORE)}
        >
          <span class="ws-mob-pill">
            <ChannelGlyph appId={PKG_APP_STORE} size={19} />
            <Show when={props.recommendedCount > 0}>
              <span class="ws-mob-dot" aria-hidden="true" />
            </Show>
          </span>
          <span class="ws-mob-label">{props.dict.appNames[PKG_APP_STORE]}</span>
        </button>
      </Show>

      <button
        type="button"
        class="ws-mob-item"
        id="mobileSwitchBtn"
        onClick={() => props.onOpenQuickSwitcher()}
      >
        <span class="ws-mob-pill">
          <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
          >
            <circle cx="11" cy="11" r="7" />
            <line x1="20" y1="20" x2="16.2" y2="16.2" />
          </svg>
          <Show when={props.openCount >= 2}>
            <span class="ws-mob-badge">{props.openCount}</span>
          </Show>
        </span>
        <span class="ws-mob-label">{props.dict.mobileSwitch}</span>
      </button>
    </nav>
  );
}
