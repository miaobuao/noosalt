import { For, Show, createMemo } from "solid-js";
import {
  CONTRACT_SURFACE_WM,
  resolveLocalizedText,
  type PackageSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AppIcon,
  NsButton,
  NsIconButton,
  TrashIcon,
  buildHighlightSegments,
} from "@spacekernel/ui";
import type { StoreDict } from "../locales";

export interface PackageCardProps {
  pkg: PackageSummary;
  busy: boolean;
  dict: StoreDict;
  variant?: "hero" | "row";
  highlightIndices?: number[];
  spaceNames?: Map<string, string>;
  installedOnAnotherDevice?: boolean;
  activeDesktopPackageId?: string | null;
  activeDesktopSourceSpaceHex?: string | null;
  onSelect?: (pkg: PackageSummary) => void;
  onOpen?: (appId: string, sourceSpaceHex: string | null) => void;
  onInstall: (appId: string, sourceSpaceHex: string | null) => void;
  onUpdate: (appId: string, sourceSpaceHex: string | null) => void;
  onUninstall: (appId: string, sourceSpaceHex: string | null) => void;
}

function HighlightedTitle(props: { text: string; indices?: number[] }) {
  const segments = createMemo(() =>
    buildHighlightSegments(props.text, props.indices ?? []),
  );
  return (
    <For each={segments()}>
      {(seg) =>
        seg.matched ? (
          <mark class="bg-transparent font-extrabold text-ui-primary underline decoration-ui-primary/40 underline-offset-2">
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
  const locale = useLocale();
  const isHero = () => props.variant === "hero";
  const displayName = () =>
    resolveLocalizedText(props.pkg.name, locale(), props.pkg.appId);
  const localizedDescription = () =>
    resolveLocalizedText(props.pkg.description, locale(), "");
  const srcSpaceHex = () => props.pkg.sourceSpaceHex ?? null;

  const desktopUnit = () =>
    (props.pkg.units || []).find((u) =>
      (u.provides || []).includes(CONTRACT_SURFACE_WM),
    ) || null;
  const providesDesktop = () =>
    (props.pkg.provides || []).includes(CONTRACT_SURFACE_WM) ||
    desktopUnit() !== null;
  const isActiveDesktop = () =>
    providesDesktop() &&
    props.activeDesktopPackageId === props.pkg.appId &&
    (!srcSpaceHex() ||
      !props.activeDesktopSourceSpaceHex ||
      props.activeDesktopSourceSpaceHex === srcSpaceHex());
  const canOpenSurface = () => {
    if (isActiveDesktop()) return false;
    const units = props.pkg.units || [];
    if (units.length === 0) return Boolean(props.pkg.entry);
    return units.some(
      (u) =>
        u.kind === "Surface" &&
        !(u.provides || []).includes(CONTRACT_SURFACE_WM),
    );
  };
  const sourceSpaceLabel = () => {
    const hex = srcSpaceHex();
    if (!hex) return null;
    const name = props.spaceNames?.get(hex.toLowerCase());
    return name ? props.dict.fromSpaceName(name) : props.dict.crossSpaceOrigin(hex);
  };

  const renderActions = () => (
    <div
      class="flex shrink-0 items-center gap-1.5"
      onClick={(e) => e.stopPropagation()}
    >
      <Show when={props.pkg.installStatus === "NotInstalled"}>
        <NsButton
          variant="primary"
          size="sm"
          class="min-h-[30px] rounded-full px-4 text-[0.7813rem] font-semibold shadow-2xs"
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
          class="min-h-[30px] rounded-full px-4 text-[0.7813rem] font-semibold shadow-2xs"
          data-pkg-update={props.pkg.appId}
          disabled={props.busy}
          onClick={() => props.onUpdate(props.pkg.appId, srcSpaceHex())}
        >
          {props.dict.update}
        </NsButton>
        <NsIconButton
          size="sm"
          class="h-[30px] w-[30px] border border-ui-border bg-ui-surface hover:bg-ui-error-container/50 hover:text-ui-error"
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
        <Show
          when={!isActiveDesktop()}
          fallback={
            <span class="inline-flex items-center gap-1.5 rounded-md border border-ui-primary/25 bg-ui-primary-container/65 px-2 py-0.5 text-[0.6875rem] font-semibold text-ui-on-primary-container">
              <span class="h-1.5 w-1.5 rounded-full bg-ui-primary" aria-hidden="true" />
              <span>{props.dict.activeDesktop}</span>
            </span>
          }
        >
          <Show when={canOpenSurface() && props.onOpen}>
            <NsButton
              variant="tonal"
              size="sm"
              class="min-h-[30px] rounded-full px-3.5 text-[0.75rem] font-semibold"
              data-pkg-open={props.pkg.appId}
              disabled={props.busy}
              onClick={() => props.onOpen?.(props.pkg.appId, srcSpaceHex())}
            >
              {props.dict.open}
            </NsButton>
          </Show>
          <NsIconButton
            size="sm"
            class="h-[30px] w-[30px] border border-ui-border bg-ui-surface hover:bg-ui-error-container/50 hover:text-ui-error"
            data-pkg-uninstall={props.pkg.appId}
            title={props.dict.uninstall}
            aria-label={props.dict.uninstall}
            disabled={props.busy}
            onClick={() => props.onUninstall(props.pkg.appId, srcSpaceHex())}
          >
            <TrashIcon size={13} />
          </NsIconButton>
        </Show>
      </Show>
    </div>
  );

  const heroBgStyle = () => ({
    background:
      "linear-gradient(140deg, color-mix(in srgb, var(--ui-primary) 13%, var(--ui-surface-low)) 0%, var(--ui-surface-low) 64%, color-mix(in srgb, var(--ui-primary) 5%, var(--ui-surface-low)) 100%)",
  });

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
          class="group flex cursor-pointer items-center gap-3.5 rounded-[16px] border border-transparent px-3 py-2.5 transition-colors duration-140 hover:border-ui-border/70 hover:bg-ui-surface-low outline-none focus-visible:border-ui-primary"
          data-pkg-id={props.pkg.appId}
          data-source-space={props.pkg.sourceSpaceHex || undefined}
        >
          <AppIcon
            appId={props.pkg.appId}
            iconDataUrl={props.pkg.iconDataUrl}
            size={56}
            radius={15}
            class="shrink-0"
          />

          <div class="flex min-w-0 flex-1 flex-col gap-0.5">
            <div class="flex min-w-0 items-center gap-2">
              <span class="ns-truncate text-[0.9063rem] leading-snug font-semibold tracking-[-0.01em] text-ui-ink">
                <HighlightedTitle
                  text={displayName()}
                  indices={props.highlightIndices}
                />
              </span>
              <Show when={props.pkg.installStatus === "UpdateAvailable"}>
                <span class="inline-block h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
              </Show>
              <Show
                when={
                  props.installedOnAnotherDevice &&
                  props.pkg.installStatus === "NotInstalled"
                }
              >
                <span
                  data-testid="remote-installed-badge"
                  class="shrink-0 rounded-full bg-ui-primary-container px-2 py-0.5 text-[0.6563rem] font-semibold text-ui-on-primary-container"
                >
                  {props.dict.installedOnAnotherDevice}
                </span>
              </Show>
            </div>

            <Show when={localizedDescription() || sourceSpaceLabel()}>
              <div class="ns-truncate text-[0.7813rem] leading-[1.4] text-ui-muted">
                {[sourceSpaceLabel(), localizedDescription()]
                  .filter(Boolean)
                  .join(" · ")}
              </div>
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
        class="group flex cursor-pointer flex-col gap-4 overflow-hidden rounded-[20px] border border-ui-border p-5 transition duration-150 hover:-translate-y-0.5 hover:border-ui-outline-variant hover:shadow-[0_12px_30px_rgba(15,23,42,0.08)] dark:hover:shadow-[0_12px_30px_rgba(0,0,0,0.36)] outline-none focus-visible:border-ui-primary"
        data-pkg-id={props.pkg.appId}
        data-source-space={props.pkg.sourceSpaceHex || undefined}
      >
        <div class="flex items-start justify-between gap-3">
          <AppIcon
            appId={props.pkg.appId}
            iconDataUrl={props.pkg.iconDataUrl}
            size={56}
            radius={15}
            class="shrink-0"
          />
          {renderActions()}
        </div>

        <div class="flex min-w-0 flex-col gap-1">
          <div class="flex items-center gap-2">
            <div
              class="ns-truncate text-[1.125rem] leading-tight font-bold tracking-[-0.02em] text-ui-ink"
              data-pkg-title=""
            >
              {displayName()}
            </div>
            <Show
              when={
                props.installedOnAnotherDevice &&
                props.pkg.installStatus === "NotInstalled"
              }
            >
              <span
                data-testid="remote-installed-badge"
                class="shrink-0 rounded-full bg-ui-primary-container px-2 py-0.5 text-[0.6563rem] font-semibold text-ui-on-primary-container"
              >
                {props.dict.installedOnAnotherDevice}
              </span>
            </Show>
          </div>
          <Show when={sourceSpaceLabel()}>
            {(label) => (
              <div class="ns-truncate text-[0.7188rem] font-medium text-ui-primary">
                {label()}
              </div>
            )}
          </Show>
          <Show when={localizedDescription()}>
            {(desc) => (
              <div class="line-clamp-2 text-[0.8125rem] leading-[1.48] text-ui-muted">
                {desc()}
              </div>
            )}
          </Show>
        </div>
      </div>
    </Show>
  );
}
