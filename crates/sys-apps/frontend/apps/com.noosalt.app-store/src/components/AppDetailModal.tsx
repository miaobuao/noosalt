import { For, Show, createMemo } from "solid-js";
import {
  CONTRACT_SURFACE_DESKTOP,
  type PackageSummary,
} from "@noosalt/sdk";
import {
  AppIcon,
  Dialog,
  FolderIcon,
  GlobeIcon,
  NsButton,
  NsIconButton,
  ServerIcon,
  ShieldIcon,
  XIcon,
  cn,
} from "@noosalt/ui";
import type { StoreDict } from "../locales";

export interface AppDetailModalProps {
  pkg: PackageSummary | null;
  busy: boolean;
  dict: StoreDict;
  currentSpaceHex?: string | null;
  activeDesktopPackageId?: string | null;
  activeDesktopSourceSpaceHex?: string | null;
  hasExplicitDesktopBinding?: boolean;
  onClose: () => void;
  onInstall: (appId: string, sourceSpaceHex: string | null) => void;
  onUpdate: (appId: string, sourceSpaceHex: string | null) => void;
  onUninstall: (appId: string, sourceSpaceHex: string | null) => void;
  onSetDesktop: (
    appId: string,
    sourceSpaceHex: string | null,
    unitId: string | null,
  ) => void;
  onResetDesktop: () => void;
}

export function AppDetailModal(props: AppDetailModalProps) {
  const pkg = () => props.pkg;

  const srcSpaceHex = createMemo(() => pkg()?.sourceSpaceHex ?? null);
  const desktopUnit = createMemo(
    () =>
      (pkg()?.units || []).find((u) =>
        (u.provides || []).includes(CONTRACT_SURFACE_DESKTOP),
      ) || null,
  );
  const providesDesktop = createMemo(() => {
    const p = pkg();
    if (!p) return false;
    return (
      (p.provides || []).includes(CONTRACT_SURFACE_DESKTOP) ||
      desktopUnit() !== null
    );
  });
  const isReadyDesktop = createMemo(() => {
    const p = pkg();
    if (!p || !providesDesktop()) return false;
    return (
      p.installStatus === "BuiltIn" ||
      p.installStatus === "Installed" ||
      p.installStatus === "UpdateAvailable"
    );
  });
  const isActiveDesktop = createMemo(() => {
    const p = pkg();
    if (!p || !providesDesktop()) return false;
    return (
      props.activeDesktopPackageId === p.appId &&
      (!srcSpaceHex() ||
        !props.activeDesktopSourceSpaceHex ||
        props.activeDesktopSourceSpaceHex === srcSpaceHex())
    );
  });

  const scopeLabel = createMemo(() => {
    const p = pkg();
    if (!p) return "";
    if (p.builtIn) return props.dict.statusBuiltIn;
    if (p.availability === "Global") return props.dict.availabilityGlobal;
    if (
      p.sourceSpaceHex &&
      props.currentSpaceHex &&
      p.sourceSpaceHex !== props.currentSpaceHex
    ) {
      return props.dict.crossSpaceOrigin(p.sourceSpaceHex);
    }
    return props.dict.availabilitySpaceScoped;
  });

  const hasPermissions = createMemo(() => {
    const p = pkg();
    if (!p) return false;
    return (
      (p.requestedCapabilities?.length ?? 0) > 0 ||
      (p.requestedMounts?.length ?? 0) > 0 ||
      (p.fileHandlers?.length ?? 0) > 0 ||
      (p.services?.length ?? 0) > 0
    );
  });

  return (
    <Dialog.Root
      open={props.pkg !== null}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <Show when={props.pkg}>
        {(item) => (
          <Dialog.Portal>
            <Dialog.Overlay class="fixed inset-0 z-999 bg-ns-scrim backdrop-blur-[2px]" />
            <div
              class="fixed inset-0 z-1000 flex items-center justify-center p-4 sm:p-6"
              onClick={(e) => {
                if (e.target === e.currentTarget) props.onClose();
              }}
            >
              <Dialog.Content
                class="flex max-h-[min(700px,88vh)] w-full max-w-[600px] flex-col overflow-hidden rounded-[22px] border border-ns-border bg-ns-surface text-ns-ink shadow-[0_24px_64px_rgba(0,0,0,0.28)] outline-none"
                aria-label={item().name || item().appId}
              >
                {/* Hero Header */}
                <div class="flex shrink-0 items-start gap-4 px-6 pt-6 pb-4">
                  <AppIcon
                    appId={item().appId}
                    iconDataUrl={item().iconDataUrl}
                    accent={item().accent}
                    size={72}
                    radius={18}
                    class="shrink-0"
                  />
                  <div class="flex min-w-0 flex-1 flex-col gap-1 pt-0.5">
                    <div class="flex items-start justify-between gap-2">
                      <Dialog.Title class="m-0 text-[20px] leading-tight font-bold tracking-[-0.02em] text-ns-ink">
                        {item().name || item().appId}
                      </Dialog.Title>
                      <NsIconButton
                        size="sm"
                        title={props.dict.close}
                        aria-label={props.dict.close}
                        onClick={() => props.onClose()}
                      >
                        <XIcon size={16} strokeWidth={2} />
                      </NsIconButton>
                    </div>

                    {/* Primary Store Action Bar */}
                    <div class="mt-2 flex flex-wrap items-center gap-2">
                      <Show when={item().installStatus === "NotInstalled"}>
                        <NsButton
                          variant="primary"
                          class="min-h-[32px] rounded-full px-4 text-[12.5px] font-semibold"
                          disabled={props.busy}
                          onClick={() =>
                            props.onInstall(item().appId, srcSpaceHex())
                          }
                        >
                          {props.dict.install}
                        </NsButton>
                      </Show>
                      <Show when={item().installStatus === "UpdateAvailable"}>
                        <NsButton
                          variant="primary"
                          class="min-h-[32px] rounded-full px-4 text-[12.5px] font-semibold"
                          disabled={props.busy}
                          onClick={() =>
                            props.onUpdate(item().appId, srcSpaceHex())
                          }
                        >
                          {props.dict.update}
                        </NsButton>
                      </Show>
                      <Show
                        when={
                          item().installStatus === "Installed" ||
                          item().installStatus === "UpdateAvailable"
                        }
                      >
                        <NsButton
                          variant="outlined"
                          class="min-h-[32px] rounded-full px-4 text-[12.5px] font-semibold"
                          disabled={props.busy}
                          onClick={() =>
                            props.onUninstall(item().appId, srcSpaceHex())
                          }
                        >
                          {props.dict.uninstall}
                        </NsButton>
                      </Show>
                      <Show when={isReadyDesktop() && !isActiveDesktop()}>
                        <NsButton
                          variant="tonal"
                          class="min-h-[32px] rounded-full px-4 text-[12.5px] font-semibold"
                          disabled={props.busy}
                          onClick={() =>
                            props.onSetDesktop(
                              item().appId,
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
                          props.hasExplicitDesktopBinding
                        }
                      >
                        <NsButton
                          variant="outlined"
                          class="min-h-[32px] rounded-full px-4 text-[12.5px] font-semibold"
                          disabled={props.busy}
                          onClick={() => props.onResetDesktop()}
                        >
                          {props.dict.resetDesktop}
                        </NsButton>
                      </Show>
                      <Show when={item().installStatus === "BuiltIn"}>
                        <span
                          class={cn(
                            "inline-flex items-center rounded-full px-3 py-1 text-[11.5px] font-semibold",
                            isActiveDesktop()
                              ? "bg-ns-primary-container text-ns-on-primary-container"
                              : "bg-ns-surface-container text-ns-muted",
                          )}
                        >
                          {isActiveDesktop()
                            ? props.dict.activeDesktop
                            : props.dict.statusBuiltIn}
                        </span>
                      </Show>
                    </div>
                  </div>
                </div>

                {/* Apple App Store 4-column Key Metrics Strip */}
                <div class="grid shrink-0 grid-cols-4 divide-x divide-ns-border border-y border-ns-border bg-ns-surface-low/65 py-2.5 text-center">
                  <div class="px-2">
                    <div class="text-[10px] font-bold tracking-[0.05em] text-ns-muted uppercase">
                      {props.dict.detailVersion}
                    </div>
                    <div class="ns-mono mt-0.5 text-[13.5px] font-bold text-ns-ink">
                      v{item().version}
                    </div>
                  </div>
                  <div class="px-2">
                    <div class="text-[10px] font-bold tracking-[0.05em] text-ns-muted uppercase">
                      {props.dict.detailScope}
                    </div>
                    <div class="ns-truncate mt-0.5 flex items-center justify-center gap-1 text-[12.5px] font-semibold text-ns-ink">
                      <GlobeIcon size={12} class="shrink-0 text-ns-muted" />
                      <span class="ns-truncate">{scopeLabel()}</span>
                    </div>
                  </div>
                  <div class="px-2">
                    <div class="text-[10px] font-bold tracking-[0.05em] text-ns-muted uppercase">
                      {props.dict.detailHandlers}
                    </div>
                    <div class="mt-0.5 text-[13.5px] font-bold text-ns-ink">
                      {item().fileHandlers?.length || "—"}
                    </div>
                  </div>
                  <div class="px-2">
                    <div class="text-[10px] font-bold tracking-[0.05em] text-ns-muted uppercase">
                      {props.dict.detailServices}
                    </div>
                    <div class="mt-0.5 text-[13.5px] font-bold text-ns-ink">
                      {item().services?.length || "—"}
                    </div>
                  </div>
                </div>

                {/* Scrollable Product Content */}
                <div class="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-6 py-5">
                  <Show when={item().description}>
                    {(desc) => (
                      <p class="m-0 text-[13.5px] leading-[1.6] text-ns-ink/85">
                        {desc()}
                      </p>
                    )}
                  </Show>

                  <Show when={hasPermissions()}>
                    <section class="flex flex-col gap-2.5">
                      <h3 class="m-0 text-[13px] font-bold text-ns-ink">
                        {props.dict.detailPermissions}
                      </h3>
                      <div class="flex flex-col gap-3 rounded-[14px] border border-ns-border bg-ns-surface-low p-3.5">
                        <Show when={(item().requestedCapabilities?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[11px] font-semibold tracking-[0.03em] text-ns-muted uppercase">
                              {props.dict.detailCapabilities}
                            </div>
                            <div class="flex flex-wrap gap-1.5">
                              <For each={item().requestedCapabilities}>
                                {(cap) => (
                                  <span class="ns-mono inline-flex items-center gap-1 rounded-full bg-ns-surface-container px-2.5 py-0.5 text-[11px] font-medium text-ns-ink">
                                    <ShieldIcon size={11} class="text-ns-primary" />
                                    {cap}
                                  </span>
                                )}
                              </For>
                            </div>
                          </div>
                        </Show>

                        <Show when={(item().requestedMounts?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[11px] font-semibold tracking-[0.03em] text-ns-muted uppercase">
                              {props.dict.detailMounts}
                            </div>
                            <div class="flex flex-wrap gap-1.5">
                              <For each={item().requestedMounts}>
                                {(mnt) => (
                                  <span class="ns-mono inline-flex items-center gap-1.5 rounded-lg bg-ns-surface px-2.5 py-1 text-[11.5px] text-ns-ink border border-ns-border">
                                    <FolderIcon size={12} class="text-ns-muted" />
                                    {mnt.mountPoint}
                                    <span class="rounded bg-ns-primary-container px-1 py-px text-[10px] font-bold text-ns-on-primary-container">
                                      {mnt.writable ? "RW" : "RO"}
                                    </span>
                                  </span>
                                )}
                              </For>
                            </div>
                          </div>
                        </Show>

                        <Show when={(item().fileHandlers?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[11px] font-semibold tracking-[0.03em] text-ns-muted uppercase">
                              {props.dict.detailFileHandlers}
                            </div>
                            <div class="flex flex-wrap gap-1.5">
                              <For each={item().fileHandlers}>
                                {(fh) => (
                                  <span class="rounded-full bg-ns-surface-container px-2.5 py-0.5 text-[11.5px] font-medium text-ns-ink">
                                    {[
                                      ...(fh.extensions || []),
                                      ...(fh.mimeTypes || []),
                                    ].join(", ") || fh.id}
                                  </span>
                                )}
                              </For>
                            </div>
                          </div>
                        </Show>

                        <Show when={(item().services?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[11px] font-semibold tracking-[0.03em] text-ns-muted uppercase">
                              {props.dict.detailBackgroundServices}
                            </div>
                            <div class="flex flex-wrap gap-1.5">
                              <For each={item().services}>
                                {(svc) => (
                                  <span class="ns-mono inline-flex items-center gap-1 rounded-full bg-ns-surface-container px-2.5 py-0.5 text-[11.5px] text-ns-ink">
                                    <ServerIcon size={11} class="text-ns-muted" />
                                    {svc.id}
                                  </span>
                                )}
                              </For>
                            </div>
                          </div>
                        </Show>
                      </div>
                    </section>
                  </Show>

                  <section class="flex flex-col gap-2">
                    <h3 class="m-0 text-[13px] font-bold text-ns-ink">
                      {props.dict.detailPackageInfo}
                    </h3>
                    <div class="divide-y divide-ns-border overflow-hidden rounded-[14px] border border-ns-border bg-ns-surface-low text-[12.5px]">
                      <div class="flex items-center justify-between gap-4 px-3.5 py-2.5">
                        <span class="text-ns-muted">{props.dict.detailPackageId}</span>
                        <span class="ns-mono ns-truncate font-medium text-ns-ink">
                          {item().appId}
                        </span>
                      </div>
                      <div class="flex items-center justify-between gap-4 px-3.5 py-2.5">
                        <span class="text-ns-muted">{props.dict.detailSource}</span>
                        <span class="ns-mono ns-truncate font-medium text-ns-ink">
                          {item().sourcePath}
                        </span>
                      </div>
                      <div class="flex items-center justify-between gap-4 px-3.5 py-2.5">
                        <span class="text-ns-muted">{props.dict.detailLaunchMode}</span>
                        <span class="font-medium text-ns-ink">
                          {item().launchMode === "multi_instance"
                            ? props.dict.launchMulti
                            : props.dict.launchSingle}
                        </span>
                      </div>
                    </div>
                  </section>
                </div>
              </Dialog.Content>
            </div>
          </Dialog.Portal>
        )}
      </Show>
    </Dialog.Root>
  );
}
