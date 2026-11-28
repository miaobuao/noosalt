import { For, Show, createMemo } from "solid-js";
import {
  CONTRACT_SURFACE_WORKBENCH,
  resolveLocalizedText,
  type PackageSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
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
} from "@spacekernel/ui";
import type { StoreDict } from "../locales";

export interface WritableSpaceOption {
  spaceHex: string;
  name: string;
}

export interface AppDetailModalProps {
  pkg: PackageSummary | null;
  busy: boolean;
  dict: StoreDict;
  spaceNames?: Map<string, string>;
  installedOnAnotherDevice?: boolean;
  writableSpaces?: WritableSpaceOption[];
  publishNotice?: string | null;
  activeDesktopPackageId?: string | null;
  activeDesktopSourceSpaceHex?: string | null;
  onClose: () => void;
  onInstall: (appId: string, sourceSpaceHex: string | null) => void;
  onUpdate: (appId: string, sourceSpaceHex: string | null) => void;
  onUninstall: (appId: string, sourceSpaceHex: string | null) => void;
  onPublishToSpace?: (pkg: PackageSummary, targetSpaceHex: string) => void;
}

export function AppDetailModal(props: AppDetailModalProps) {
  const locale = useLocale();
  const pkg = () => props.pkg;
  const resolvedName = () => {
    const p = pkg();
    return p ? resolveLocalizedText(p.name, locale(), p.appId) : "";
  };
  const resolvedDescription = () => {
    const p = pkg();
    return p ? resolveLocalizedText(p.description, locale(), "") : "";
  };

  const srcSpaceHex = createMemo(() => pkg()?.sourceSpaceHex ?? null);
  const desktopUnit = createMemo(
    () =>
      (pkg()?.units || []).find((u) =>
        (u.provides || []).includes(CONTRACT_SURFACE_WORKBENCH),
      ) || null,
  );
  const providesDesktop = createMemo(() => {
    const p = pkg();
    if (!p) return false;
    return (
      (p.provides || []).includes(CONTRACT_SURFACE_WORKBENCH) ||
      desktopUnit() !== null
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

  const publishTargets = createMemo(() => {
    const p = pkg();
    if (!p || p.builtIn || !p.sourceSpaceHex) return [];
    const src = p.sourceSpaceHex.toLowerCase();
    return (props.writableSpaces ?? []).filter(
      (s) => s.spaceHex.toLowerCase() !== src,
    );
  });

  const scopeLabel = createMemo(() => {
    const p = pkg();
    if (!p) return "";
    if (p.builtIn) return props.dict.statusBuiltIn;
    if (p.availability === "Global") return props.dict.availabilityGlobal;
    if (p.sourceSpaceHex) {
      const name = props.spaceNames?.get(p.sourceSpaceHex.toLowerCase());
      return name
        ? props.dict.fromSpaceName(name)
        : props.dict.crossSpaceOrigin(p.sourceSpaceHex);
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
            <Dialog.Overlay class="ns-anim-scrim fixed inset-0 z-999 bg-ui-scrim backdrop-blur-[2px]" />
            <div
              class="fixed inset-0 z-1000 flex items-center justify-center p-4 sm:p-6"
              onClick={(e) => {
                if (e.target === e.currentTarget) props.onClose();
              }}
            >
              <Dialog.Content
                class="ns-anim-dialog flex max-h-[min(700px,88dvh)] w-full max-w-[600px] flex-col overflow-hidden rounded-[22px] border border-ui-border bg-ui-surface text-ui-ink shadow-[0_24px_64px_rgba(0,0,0,0.28)] outline-none"
                aria-label={resolvedName()}
              >
                {/* Hero Header */}
                <div class="flex shrink-0 items-start gap-4 px-6 pt-6 pb-4">
                  <AppIcon
                    appId={item().appId}
                    iconDataUrl={item().iconDataUrl}
                    size={72}
                    radius={18}
                    class="shrink-0"
                  />
                  <div class="flex min-w-0 flex-1 flex-col gap-1 pt-0.5">
                    <div class="flex items-start justify-between gap-2">
                      <Dialog.Title class="m-0 text-[1.25rem] leading-tight font-bold tracking-[-0.02em] text-ui-ink">
                        {resolvedName()}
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
                          class="min-h-[32px] rounded-full px-4 text-[0.7813rem] font-semibold"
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
                          class="min-h-[32px] rounded-full px-4 text-[0.7813rem] font-semibold"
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
                          class="min-h-[32px] rounded-full px-4 text-[0.7813rem] font-semibold"
                          disabled={props.busy}
                          onClick={() =>
                            props.onUninstall(item().appId, srcSpaceHex())
                          }
                        >
                          {props.dict.uninstall}
                        </NsButton>
                      </Show>
                      <Show
                        when={
                          props.installedOnAnotherDevice &&
                          item().installStatus === "NotInstalled"
                        }
                      >
                        <span class="inline-flex items-center rounded-full bg-ui-primary-container px-3 py-1 text-[0.7188rem] font-semibold text-ui-on-primary-container">
                          {props.dict.installedOnAnotherDevice}
                        </span>
                      </Show>
                      <Show when={item().installStatus === "BuiltIn"}>
                        <span
                          class={cn(
                            "inline-flex items-center rounded-full px-3 py-1 text-[0.7188rem] font-semibold",
                            isActiveDesktop()
                              ? "bg-ui-primary-container text-ui-on-primary-container"
                              : "bg-ui-surface-container text-ui-muted",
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
                <div class="grid shrink-0 grid-cols-2 gap-y-2 border-y border-ui-border bg-ui-surface-low/65 py-2.5 text-center min-[380px]:grid-cols-4 min-[380px]:gap-y-0 min-[380px]:divide-x min-[380px]:divide-ui-border">
                  <div class="px-2">
                    <div class="text-[0.625rem] font-bold tracking-[0.05em] text-ui-muted uppercase">
                      {props.dict.detailVersion}
                    </div>
                    <div class="ns-mono mt-0.5 text-[0.8438rem] font-bold text-ui-ink">
                      v{item().version}
                    </div>
                  </div>
                  <div class="px-2">
                    <div class="text-[0.625rem] font-bold tracking-[0.05em] text-ui-muted uppercase">
                      {props.dict.detailScope}
                    </div>
                    <div class="ns-truncate mt-0.5 flex items-center justify-center gap-1 text-[0.7813rem] font-semibold text-ui-ink">
                      <GlobeIcon size={12} class="shrink-0 text-ui-muted" />
                      <span class="ns-truncate">{scopeLabel()}</span>
                    </div>
                  </div>
                  <div class="px-2">
                    <div class="text-[0.625rem] font-bold tracking-[0.05em] text-ui-muted uppercase">
                      {props.dict.detailHandlers}
                    </div>
                    <div class="mt-0.5 text-[0.8438rem] font-bold text-ui-ink">
                      {item().fileHandlers?.length || "—"}
                    </div>
                  </div>
                  <div class="px-2">
                    <div class="text-[0.625rem] font-bold tracking-[0.05em] text-ui-muted uppercase">
                      {props.dict.detailServices}
                    </div>
                    <div class="mt-0.5 text-[0.8438rem] font-bold text-ui-ink">
                      {item().services?.length || "—"}
                    </div>
                  </div>
                </div>

                {/* Scrollable Product Content */}
                <div class="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-6 py-5">
                  <Show when={resolvedDescription()}>
                    {(desc) => (
                      <p class="m-0 text-[0.8438rem] leading-[1.6] text-ui-ink/85">
                        {desc()}
                      </p>
                    )}
                  </Show>

                  <Show when={hasPermissions()}>
                    <section class="flex flex-col gap-2.5">
                      <h3 class="m-0 text-[0.8125rem] font-bold text-ui-ink">
                        {props.dict.detailPermissions}
                      </h3>
                      <div class="flex flex-col gap-3 rounded-[14px] border border-ui-border bg-ui-surface-low p-3.5">
                        <Show when={(item().requestedCapabilities?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[0.6875rem] font-semibold tracking-[0.03em] text-ui-muted uppercase">
                              {props.dict.detailCapabilities}
                            </div>
                            <div class="flex flex-col gap-1.5">
                              <For each={item().requestedCapabilities}>
                                {(cap) => {
                                  const reason = () =>
                                    resolveLocalizedText(
                                      item().capabilityReasons?.[cap],
                                      locale(),
                                      "",
                                    );
                                  return (
                                    <div class="flex flex-col gap-0.5 rounded-lg border border-ui-border/70 bg-ui-surface px-2.5 py-1.5">
                                      <span class="ns-mono inline-flex max-w-full items-center gap-1.5 text-[0.6875rem] font-medium text-ui-ink break-all">
                                        <ShieldIcon size={11} class="shrink-0 text-ui-primary" />
                                        {cap}
                                      </span>
                                      <Show when={reason()}>
                                        {(text) => (
                                          <span class="text-[0.7188rem] leading-snug text-ui-muted">
                                            {text()}
                                          </span>
                                        )}
                                      </Show>
                                    </div>
                                  );
                                }}
                              </For>
                            </div>
                          </div>
                        </Show>

                        <Show when={(item().requestedMounts?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[0.6875rem] font-semibold tracking-[0.03em] text-ui-muted uppercase">
                              {props.dict.detailMounts}
                            </div>
                            <div class="flex flex-col gap-1.5">
                              <For each={item().requestedMounts}>
                                {(mnt) => {
                                  const reason = () =>
                                    resolveLocalizedText(
                                      item().mountReasons?.[mnt.mountPoint],
                                      locale(),
                                      "",
                                    );
                                  return (
                                    <div class="flex flex-col gap-0.5 rounded-lg border border-ui-border bg-ui-surface px-2.5 py-1.5">
                                      <span class="ns-mono inline-flex items-center gap-1.5 text-[0.7188rem] text-ui-ink">
                                        <FolderIcon size={12} class="text-ui-muted" />
                                        {mnt.mountPoint}
                                        <span class="rounded bg-ui-primary-container px-1 py-px text-[0.625rem] font-bold text-ui-on-primary-container">
                                          {mnt.writable ? "RW" : "RO"}
                                        </span>
                                      </span>
                                      <Show when={reason()}>
                                        {(text) => (
                                          <span class="text-[0.7188rem] leading-snug text-ui-muted">
                                            {text()}
                                          </span>
                                        )}
                                      </Show>
                                    </div>
                                  );
                                }}
                              </For>
                            </div>
                          </div>
                        </Show>

                        <Show when={(item().fileHandlers?.length ?? 0) > 0}>
                          <div class="flex flex-col gap-1.5">
                            <div class="text-[0.6875rem] font-semibold tracking-[0.03em] text-ui-muted uppercase">
                              {props.dict.detailFileHandlers}
                            </div>
                            <div class="flex flex-wrap gap-1.5">
                              <For each={item().fileHandlers}>
                                {(fh) => (
                                  <span class="rounded-full bg-ui-surface-container px-2.5 py-0.5 text-[0.7188rem] font-medium text-ui-ink">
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
                            <div class="text-[0.6875rem] font-semibold tracking-[0.03em] text-ui-muted uppercase">
                              {props.dict.detailBackgroundServices}
                            </div>
                            <div class="flex flex-wrap gap-1.5">
                              <For each={item().services}>
                                {(svc) => (
                                  <span class="ns-mono inline-flex items-center gap-1 rounded-full bg-ui-surface-container px-2.5 py-0.5 text-[0.7188rem] text-ui-ink">
                                    <ServerIcon size={11} class="text-ui-muted" />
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
                    <h3 class="m-0 text-[0.8125rem] font-bold text-ui-ink">
                      {props.dict.detailPackageInfo}
                    </h3>
                    <div class="divide-y divide-ui-border overflow-hidden rounded-[14px] border border-ui-border bg-ui-surface-low text-[0.7813rem]">
                      <div class="flex items-center justify-between gap-4 px-3.5 py-2.5">
                        <span class="text-ui-muted">{props.dict.detailPackageId}</span>
                        <span class="ns-mono ns-truncate font-medium text-ui-ink">
                          {item().appId}
                        </span>
                      </div>
                      <div class="flex items-center justify-between gap-4 px-3.5 py-2.5">
                        <span class="text-ui-muted">{props.dict.detailSource}</span>
                        <span class="ns-mono ns-truncate font-medium text-ui-ink">
                          {item().sourcePath}
                        </span>
                      </div>
                      <div class="flex items-center justify-between gap-4 px-3.5 py-2.5">
                        <span class="text-ui-muted">{props.dict.detailLaunchMode}</span>
                        <span class="font-medium text-ui-ink">
                          {item().launchType === "multiton" || item().launchType === "specified"
                            ? props.dict.launchMulti
                            : props.dict.launchSingle}
                        </span>
                      </div>
                      <Show when={publishTargets().length > 0 && props.onPublishToSpace}>
                        <div class="flex flex-col gap-1.5 px-3.5 py-2.5">
                          <div class="flex flex-wrap items-center justify-between gap-2">
                            <span class="text-ui-muted">{props.dict.publishToSpace}</span>
                            <div class="flex flex-wrap items-center gap-1.5">
                              <For each={publishTargets()}>
                                {(target) => (
                                  <NsButton
                                    variant="outlined"
                                    size="sm"
                                    class="rounded-full px-3 text-[0.7188rem]"
                                    disabled={props.busy}
                                    onClick={() =>
                                      props.onPublishToSpace?.(item(), target.spaceHex)
                                    }
                                  >
                                    {target.name}
                                  </NsButton>
                                )}
                              </For>
                            </div>
                          </div>
                          <Show when={props.publishNotice}>
                            {(msg) => (
                              <div class="text-[0.7188rem] font-medium text-ui-primary" role="status">
                                {msg()}
                              </div>
                            )}
                          </Show>
                        </div>
                      </Show>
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
