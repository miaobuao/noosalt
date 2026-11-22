import { Show } from "solid-js";
import {
  CONTRACT_SURFACE_DESKTOP,
  type PackageInstallStatus,
  type PackageSummary,
} from "@noosalt/sdk";
import { AppIcon } from "@noosalt/ui";
import type { StoreDict } from "../locales";

function statusPill(dict: StoreDict, status: PackageInstallStatus) {
  if (status === "UpdateAvailable") {
    return { text: dict.statusUpdate, cls: "ns-pill ns-pill-warn" };
  }
  if (status === "Installed") {
    return { text: dict.statusInstalled, cls: "ns-pill ns-pill-success" };
  }
  if (status === "NotInstalled") {
    return { text: dict.statusNotInstalled, cls: "ns-pill ns-pill-primary" };
  }
  return { text: dict.statusBuiltIn, cls: "ns-pill" };
}

export interface PackageCardProps {
  pkg: PackageSummary;
  busy: boolean;
  dict: StoreDict;
  currentSpaceHex?: string | null;
  activeDesktopPackageId?: string | null;
  activeDesktopSourceSpaceHex?: string | null;
  hasExplicitDesktopBinding?: boolean;
  onInstall: (appId: string, sourceSpaceHex: string | null) => void;
  onUpdate: (appId: string, sourceSpaceHex: string | null) => void;
  onUninstall: (appId: string, sourceSpaceHex: string | null) => void;
  onSetDesktop?: (
    appId: string,
    sourceSpaceHex: string | null,
    unitId: string | null,
  ) => void;
  onResetDesktop?: () => void;
}

export function PackageCard(props: PackageCardProps) {
  const pillInfo = () => statusPill(props.dict, props.pkg.installStatus);
  const srcSpaceHex = () => props.pkg.sourceSpaceHex ?? null;
  const isCrossSpace = () =>
    !!props.pkg.sourceSpaceHex &&
    !!props.currentSpaceHex &&
    props.pkg.sourceSpaceHex !== props.currentSpaceHex;
  const desktopUnit = () =>
    (props.pkg.units || []).find((u) =>
      (u.provides || []).includes(CONTRACT_SURFACE_DESKTOP),
    ) || null;
  const providesDesktop = () =>
    (props.pkg.provides || []).includes(CONTRACT_SURFACE_DESKTOP) ||
    desktopUnit() !== null;
  const isReadyDesktop = () =>
    providesDesktop() &&
    (props.pkg.installStatus === "BuiltIn" ||
      props.pkg.installStatus === "Installed" ||
      props.pkg.installStatus === "UpdateAvailable");
  const isActiveDesktop = () =>
    providesDesktop() &&
    props.activeDesktopPackageId === props.pkg.appId &&
    (!srcSpaceHex() ||
      !props.activeDesktopSourceSpaceHex ||
      props.activeDesktopSourceSpaceHex === srcSpaceHex());

  return (
    <div
      class="pkg-card"
      data-pkg-id={props.pkg.appId}
      data-source-space={props.pkg.sourceSpaceHex || undefined}
    >
      <div class="pkg-head">
        <div class="pkg-identity">
          <AppIcon
            appId={props.pkg.appId}
            iconDataUrl={props.pkg.iconDataUrl}
            accent={props.pkg.accent}
            size={44}
            radius={13}
          />
          <div class="pkg-title-col">
            <div class="pkg-title ns-truncate">
              {props.pkg.name || props.pkg.appId}
            </div>
            <div class="pkg-id ns-mono ns-truncate">
              {`${props.pkg.appId} · v${props.pkg.version}`}
            </div>
          </div>
        </div>
        <span class={pillInfo().cls}>{pillInfo().text}</span>
      </div>

      <Show when={props.pkg.description}>
        {(desc) => <div class="pkg-desc">{desc()}</div>}
      </Show>

      <Show
        when={
          isActiveDesktop() ||
          props.pkg.availability === "Global" ||
          isCrossSpace() ||
          (props.pkg.fileHandlers && props.pkg.fileHandlers.length > 0) ||
          (props.pkg.services && props.pkg.services.length > 0)
        }
      >
        <div class="pkg-tags">
          <Show when={isActiveDesktop()}>
            <span class="ns-pill ns-pill-primary">{props.dict.activeDesktop}</span>
          </Show>
          <Show when={!props.pkg.builtIn && props.pkg.availability === "Global"}>
            <span class="ns-pill ns-pill-primary">{props.dict.availabilityGlobal}</span>
          </Show>
          <Show when={isCrossSpace()}>
            <span class="ns-pill">{props.dict.crossSpaceOrigin(props.pkg.sourceSpaceHex!)}</span>
          </Show>
          <Show when={props.pkg.fileHandlers && props.pkg.fileHandlers.length > 0}>
            <span class="ns-pill">
              {props.dict.handlersTag(props.pkg.fileHandlers.length)}
            </span>
          </Show>
          <Show when={props.pkg.services && props.pkg.services.length > 0}>
            <span class="ns-pill">
              {props.dict.servicesTag(props.pkg.services.length)}
            </span>
          </Show>
        </div>
      </Show>

      <Show
        when={
          props.pkg.installStatus !== "BuiltIn" ||
          (isReadyDesktop() &&
            ((!isActiveDesktop() && !!props.onSetDesktop) ||
              (isActiveDesktop() &&
                !!props.hasExplicitDesktopBinding &&
                !!props.onResetDesktop)))
        }
      >
        <div class="pkg-actions">
          <Show when={isReadyDesktop() && !isActiveDesktop() && props.onSetDesktop}>
            <button
              type="button"
              class="ns-btn ns-btn-tonal"
              data-pkg-set-desktop={props.pkg.appId}
              disabled={props.busy}
              onClick={() =>
                props.onSetDesktop?.(
                  props.pkg.appId,
                  srcSpaceHex(),
                  desktopUnit()?.id ?? null,
                )
              }
            >
              {props.dict.useAsDesktop}
            </button>
          </Show>
          <Show
            when={
              isReadyDesktop() &&
              isActiveDesktop() &&
              props.hasExplicitDesktopBinding &&
              props.onResetDesktop
            }
          >
            <button
              type="button"
              class="ns-btn ns-btn-outlined"
              data-pkg-reset-desktop={props.pkg.appId}
              disabled={props.busy}
              onClick={() => props.onResetDesktop?.()}
            >
              {props.dict.resetDesktop}
            </button>
          </Show>
          <Show when={props.pkg.installStatus === "NotInstalled"}>
            <button
              type="button"
              class="ns-btn ns-btn-primary"
              data-pkg-install={props.pkg.appId}
              disabled={props.busy}
              onClick={() => props.onInstall(props.pkg.appId, srcSpaceHex())}
            >
              {props.dict.install}
            </button>
          </Show>
          <Show
            when={
              props.pkg.installStatus === "Installed" ||
              props.pkg.installStatus === "UpdateAvailable"
            }
          >
            <button
              type="button"
              class="ns-btn ns-btn-outlined"
              data-pkg-uninstall={props.pkg.appId}
              disabled={props.busy}
              onClick={() => props.onUninstall(props.pkg.appId, srcSpaceHex())}
            >
              {props.dict.uninstall}
            </button>
          </Show>
          <Show when={props.pkg.installStatus === "UpdateAvailable"}>
            <button
              type="button"
              class="ns-btn ns-btn-primary"
              data-pkg-update={props.pkg.appId}
              disabled={props.busy}
              onClick={() => props.onUpdate(props.pkg.appId, srcSpaceHex())}
            >
              {props.dict.update}
            </button>
          </Show>
        </div>
      </Show>
    </div>
  );
}
