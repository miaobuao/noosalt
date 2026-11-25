import { For, Show, createMemo } from "solid-js";
import {
  CONTRACT_SURFACE_DESKTOP,
  type PackageSummary,
} from "@noosalt/sdk";
import {
  AppIcon,
  NsButton,
  NsIconButton,
  TrashIcon,
  buildHighlightSegments,
} from "@noosalt/ui";
import type { StoreDict } from "../locales";

export interface PackageCardProps {
  pkg: PackageSummary;
  busy: boolean;
  dict: StoreDict;
  variant?: "hero" | "row";
  highlightIndices?: number[];
  currentSpaceHex?: string | null;
  activeDesktopPackageId?: string | null;
  activeDesktopSourceSpaceHex?: string | null;
  hasExplicitDesktopBinding?: boolean;
  onSelect?: (pkg: PackageSummary) => void;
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

function HighlightedTitle(props: { text: string; indices?: number[] }) {
  const segments = createMemo(() =>
    buildHighlightSegments(props.text, props.indices ?? []),
  );
  return (
    <For each={segments()}>
      {(seg) =>
        seg.matched ? (
          <mark class="bg-transparent font-extrabold text-ns-primary underline decoration-ns-primary/40 underline-offset-2">
            {seg.text}
          </mark>
        ) : (
          seg.text
        )
      }
    </For>
  );
}

export function PackageCard(props: PackageCardProps) {
  const isHero = () => props.variant === "hero";
  const displayName = () => props.pkg.name || props.pkg.appId;
  const srcSpaceHex = () => props.pkg.sourceSpaceHex ?? null;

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

  const renderActions = () => (
    <div
      class="flex shrink-0 items-center gap-1.5"
      onClick={(e) => e.stopPropagation()}
    >
      <Show when={isReadyDesktop() && !isActiveDesktop() && props.onSetDesktop}>
        <NsButton
          variant="tonal"
          size="sm"
          class="min-h-[30px] rounded-full px-3 text-[12px] font-semibold"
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
        </NsButton>
      </Show>
      <Show
        when={
          isReadyDesktop() &&
          isActiveDesktop() &&
          props.hasExplicitDesktopBinding &&
          props.onResetDesktop
        }
      >
        <NsButton
          variant="outlined"
          size="sm"
          class="min-h-[30px] rounded-full px-3 text-[12px] font-semibold"
          data-pkg-reset-desktop={props.pkg.appId}
          disabled={props.busy}
          onClick={() => props.onResetDesktop?.()}
        >
          {props.dict.resetDesktop}
        </NsButton>
      </Show>

      <Show when={props.pkg.installStatus === "NotInstalled"}>
        <NsButton
          variant="primary"
          size="sm"
          class="min-h-[30px] rounded-full px-4 text-[12.5px] font-semibold shadow-2xs"
          data-pkg-install={props.pkg.appId}
          disabled={props.busy}
          onClick={() => props.onInstall(props.pkg.appId, srcSpaceHex())}
        >
          {props.dict.install}
        </NsButton>
      </Show>

      <Show when={props.pkg.installStatus === "UpdateAvailable"}>
        <NsButton
          variant="primary"
          size="sm"
          class="min-h-[30px] rounded-full px-4 text-[12.5px] font-semibold shadow-2xs"
          data-pkg-update={props.pkg.appId}
          disabled={props.busy}
          onClick={() => props.onUpdate(props.pkg.appId, srcSpaceHex())}
        >
          {props.dict.update}
        </NsButton>
        <NsIconButton
          size="sm"
          class="h-[30px] w-[30px] border border-ns-border bg-ns-surface hover:bg-ns-error-container/50 hover:text-ns-error"
          data-pkg-uninstall={props.pkg.appId}
          title={props.dict.uninstall}
          aria-label={props.dict.uninstall}
          disabled={props.busy}
          onClick={() => props.onUninstall(props.pkg.appId, srcSpaceHex())}
        >
          <TrashIcon size={13} />
        </NsIconButton>
      </Show>

      <Show when={props.pkg.installStatus === "Installed"}>
        <NsButton
          variant="outlined"
          size="sm"
          class="min-h-[30px] rounded-full px-3.5 text-[12px] font-semibold"
          data-pkg-uninstall={props.pkg.appId}
          disabled={props.busy}
          onClick={() => props.onUninstall(props.pkg.appId, srcSpaceHex())}
        >
          {props.dict.uninstall}
        </NsButton>
      </Show>

      <Show when={props.pkg.installStatus === "BuiltIn" && isActiveDesktop()}>
        <span class="inline-flex h-[28px] items-center rounded-full bg-ns-primary-container px-3 text-[11.5px] font-semibold text-ns-on-primary-container">
          {props.dict.activeDesktop}
        </span>
      </Show>
    </div>
  );

  const heroBgStyle = () => {
    const accent =
      props.pkg.accent && /^#[0-9a-fA-F]{6}$/.test(props.pkg.accent)
        ? props.pkg.accent
        : "#6366f1";
    return {
      background: `linear-gradient(140deg, color-mix(in srgb, ${accent} 13%, var(--ns-surface-low)) 0%, var(--ns-surface-low) 64%, color-mix(in srgb, var(--ns-primary) 5%, var(--ns-surface-low)) 100%)`,
    };
  };

  return (
    <Show
      when={isHero()}
      fallback={
        <div
          role="button"
          tabIndex={0}
          onClick={() => props.onSelect?.(props.pkg)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              props.onSelect?.(props.pkg);
            }
          }}
          class="group flex cursor-pointer items-center gap-3.5 rounded-[16px] border border-transparent px-3 py-2.5 transition-colors duration-140 hover:border-ns-border/70 hover:bg-ns-surface-low outline-none focus-visible:border-ns-primary"
          data-pkg-id={props.pkg.appId}
          data-source-space={props.pkg.sourceSpaceHex || undefined}
        >
          <AppIcon
            appId={props.pkg.appId}
            iconDataUrl={props.pkg.iconDataUrl}
            accent={props.pkg.accent}
            size={56}
            radius={15}
            class="shrink-0"
          />

          <div class="flex min-w-0 flex-1 flex-col gap-0.5">
            <div class="flex min-w-0 items-center gap-2">
              <span class="ns-truncate text-[14.5px] leading-snug font-semibold tracking-[-0.01em] text-ns-ink">
                <HighlightedTitle
                  text={displayName()}
                  indices={props.highlightIndices}
                />
              </span>
              <Show when={props.pkg.installStatus === "UpdateAvailable"}>
                <span class="inline-block h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
              </Show>
            </div>

            <Show when={props.pkg.description}>
              {(desc) => (
                <div class="ns-truncate text-[12.5px] leading-[1.4] text-ns-muted">
                  {desc()}
                </div>
              )}
            </Show>
          </div>

          {renderActions()}
        </div>
      }
    >
      <div
        role="button"
        tabIndex={0}
        onClick={() => props.onSelect?.(props.pkg)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            props.onSelect?.(props.pkg);
          }
        }}
        style={heroBgStyle()}
        class="group flex cursor-pointer flex-col gap-4 overflow-hidden rounded-[20px] border border-ns-border p-5 transition duration-150 hover:-translate-y-0.5 hover:border-ns-outline-variant hover:shadow-[0_12px_30px_rgba(15,23,42,0.08)] dark:hover:shadow-[0_12px_30px_rgba(0,0,0,0.36)] outline-none focus-visible:border-ns-primary"
        data-pkg-id={props.pkg.appId}
        data-source-space={props.pkg.sourceSpaceHex || undefined}
      >
        <div class="flex items-start justify-between gap-3">
          <AppIcon
            appId={props.pkg.appId}
            iconDataUrl={props.pkg.iconDataUrl}
            accent={props.pkg.accent}
            size={56}
            radius={15}
            class="shrink-0"
          />
          {renderActions()}
        </div>

        <div class="flex min-w-0 flex-col gap-1">
          <div
            class="ns-truncate text-[18px] leading-tight font-bold tracking-[-0.02em] text-ns-ink"
            data-pkg-title=""
          >
            {displayName()}
          </div>
          <Show when={props.pkg.description}>
            {(desc) => (
              <div class="line-clamp-2 text-[13px] leading-[1.48] text-ns-muted">
                {desc()}
              </div>
            )}
          </Show>
        </div>
      </div>
    </Show>
  );
}
