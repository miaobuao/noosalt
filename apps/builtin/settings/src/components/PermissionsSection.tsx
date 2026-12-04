import { For, Show } from "solid-js";
import {
  resolveLocalizedText,
  type HostPermissionDecision,
  type PermissionTarget,
  type SpaceBinding,
  type SpaceStatusSummary,
  type SubjectGrantItem,
  type SubjectPermissions,
} from "@spacekernel/sdk";
import { FolderIcon, LockIcon, NsButton, ShieldPlusIcon, cn } from "@spacekernel/ui";
import type { SettingsDict } from "../locales/en";

export interface PermissionsSectionProps {
  dict: SettingsDict;
  locale: string;
  subjects: SubjectPermissions[];
  spaces: SpaceStatusSummary[];
  loading: boolean;
  busyKey: string | null;
  error: string | null;
  onRefresh: () => void;
  onUpdateDecision: (
    subject: SubjectPermissions,
    target: PermissionTarget,
    decision: HostPermissionDecision,
    spaceBinding?: SpaceBinding,
  ) => void;
}

function targetUniqueKey(subject: SubjectPermissions, target: PermissionTarget): string {
  const base = `${subject.packageRefKey}|${subject.unitId}`;
  if (target.kind === "capability") return `${base}|cap:${target.key}`;
  if (target.kind === "httpEndpoint") {
    return `${base}|http:${target.scheme ?? "https"}://${target.host}:${target.port}`;
  }
  return `${base}|handle:${target.handleId}`;
}

function parseFsMountKey(key: string): { mode: "ro" | "rw"; path: string } | null {
  if (key.startsWith("fs:mount:rw:")) {
    return { mode: "rw", path: key.slice("fs:mount:rw:".length) || "/" };
  }
  if (key.startsWith("fs:mount:ro:")) {
    return { mode: "ro", path: key.slice("fs:mount:ro:".length) || "/" };
  }
  return null;
}

function defaultSpaceBindingForMount(
  mountPath: string,
  spaces: SpaceStatusSummary[],
): SpaceBinding {
  if (mountPath.startsWith("/data/.config/")) {
    const personal = spaces.find((s) => s.isPersonal);
    if (personal) {
      return { kind: "selected", spaceHexes: [personal.spaceHex.toLowerCase()] };
    }
  }
  return { kind: "all" };
}

function formatCapabilityLabel(dict: SettingsDict, key: string): string {
  if (key.startsWith("io:http:")) {
    const host = key.slice("io:http:".length);
    return host === "*" ? dict.permCapHttpAny : dict.permCapHttpHost(host);
  }
  const mount = parseFsMountKey(key);
  if (mount) {
    const rw = mount.mode === "rw";
    if (mount.path === "/") return dict.permCapMountRoot(rw);
    if (mount.path === "/data") return dict.permCapMountData(rw);
    if (mount.path === "/.meta") return dict.permCapMountMeta(rw);
    if (mount.path === "/.meta/space") return dict.permCapSpaceMeta(rw);
    if (mount.path === "/.meta/members") return dict.permCapMembers;
    if (mount.path === "/data/apps") return dict.permCapSpaceApps;
    return dict.permCapMountPath(mount.path, rw);
  }
  switch (key) {
    case "io:shell":
      return dict.permCapShell;
    case "io:media:microphone":
      return dict.permCapMicrophone;
    case "fs:local":
      return dict.permCapLocalStorage;
    case "srv:connect:kernel.portal.pick@1":
      return dict.permCapPortalPick;
    case "srv:connect:kernel.portal.open@1":
      return dict.permCapPortalOpen;
    case "srv:connect:kernel.pkg.read@1":
      return dict.permCapPkgRead;
    case "srv:connect:kernel.pkg.manage@1":
      return dict.permCapPkgManage;
    case "srv:connect:kernel.spaces.read@1":
      return dict.permCapSpacesRead;
    case "srv:connect:kernel.host.prefs.read@1":
      return dict.permCapHostPrefsRead;
    case "srv:connect:kernel.host.prefs.write@1":
      return dict.permCapHostPrefsWrite;
    case "srv:connect:kernel.host.assets.read@1":
      return dict.permCapHostAssetsRead;
    case "srv:connect:kernel.host.assets.write@1":
      return dict.permCapHostAssetsWrite;
    case "srv:connect:kernel.host.node@1":
      return dict.permCapHostNode;
    case "srv:connect:kernel.host.storage@1":
      return dict.permCapHostStorage;
    case "srv:connect:kernel.permissions.read@1":
      return dict.permCapPermissionsRead;
    case "srv:connect:kernel.permissions.manage@1":
      return dict.permCapPermissionsManage;
    case "srv:connect:kernel.wm@1":
      return dict.permCapWindowManager;
    case "srv:connect:kernel.domains.governance@1":
      return dict.permCapGovernance;
    case "srv:connect:kernel.domains.read@1":
      return dict.permCapDomainsRead;
    case "srv:connect:kernel.domains.all.read@1":
      return dict.permCapDomainsAllRead;
    case "srv:connect:kernel.domains.children.read@1":
      return dict.permCapDomainsChildrenRead;
    case "srv:connect:kernel.domains.children.manage@1":
      return dict.permCapDomainsChildrenManage;
    case "srv:connect:kernel.pubsub@1":
      return dict.permCapPubsub;
    case "srv:connect:kernel.stream@1":
      return dict.permCapStream;
    case "srv:connect:kernel.notifications.hint@1":
      return dict.permCapNotificationsHint;
    case "srv:connect:kernel.portal.security.space@1":
      return dict.permCapSecuritySpace;
    case "srv:connect:kernel.portal.security.account@1":
      return dict.permCapSecurityAccount;
    case "srv:connect:*":
      return dict.permCapSrvAny;
    default:
      if (key.startsWith("srv:connect:")) {
        return dict.permCapSrvContract(key.slice("srv:connect:".length));
      }
      return key;
  }
}

function describeGrantItem(dict: SettingsDict, item: SubjectGrantItem): {
  title: string;
  subtitle: string | null;
  badge: string | null;
} {
  if (item.target.kind === "capability") {
    return {
      title: formatCapabilityLabel(dict, item.target.key),
      subtitle: null,
      badge: dict.permKindCapability,
    };
  }
  if (item.target.kind === "httpEndpoint") {
    const scheme = item.target.scheme ?? "https";
    return {
      title: `${scheme}://${item.target.host}:${item.target.port}`,
      subtitle: dict.permKindNetwork,
      badge: dict.permKindNetwork,
    };
  }
  const h = item.handle;
  const label = h?.displayName || item.target.handleId;
  const mode = h?.writable ? dict.permModeReadWrite : dict.permModeReadOnly;
  return {
    title: label,
    subtitle: mode,
    badge: h?.kind === "directory" ? dict.permKindFolder : dict.permKindFile,
  };
}

export function PermissionsSection(props: PermissionsSectionProps) {
  const decisionForState = (state: SubjectGrantItem["state"]): HostPermissionDecision => {
    if (state === "granted") return "grant_persistent";
    if (state === "denied") return "deny";
    return "prompt";
  };

  return (
    <section data-testid="settings-permissions-section" class="ns-anim-view space-y-5">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div class="space-y-1">
          <h1 class="text-[1.0625rem] font-semibold text-ui-ink">
            {props.dict.permissionsTitle}
          </h1>
          <p class="max-w-[34rem] text-[0.8125rem] leading-[1.45] text-ui-muted">
            {props.dict.permissionsSubtitle}
          </p>
        </div>
        <NsButton
          size="sm"
          variant="outlined"
          disabled={props.loading}
          data-testid="settings-permissions-refresh"
          onClick={props.onRefresh}
        >
          {props.dict.refresh}
        </NsButton>
      </div>

      <Show when={props.error}>
        {(err) => (
          <div class="rounded-xl border border-ui-error/35 bg-ui-error-container/40 px-3.5 py-2.5 text-[0.8125rem] text-ui-error">
            {err()}
          </div>
        )}
      </Show>

      <Show
        when={!props.loading || props.subjects.length > 0}
        fallback={
          <div class="py-12 text-center text-[0.8125rem] text-ui-muted">
            {props.dict.loading}
          </div>
        }
      >
        <Show
          when={props.subjects.length > 0}
          fallback={
            <div class="rounded-2xl border border-ui-border bg-ui-surface-low/50 px-6 py-10 text-center">
              <ShieldPlusIcon size={24} class="mx-auto mb-2 text-ui-muted/70" />
              <div class="text-[0.875rem] font-medium text-ui-ink">
                {props.dict.permissionsEmptyTitle}
              </div>
              <div class="mt-1 text-[0.78125rem] text-ui-muted">
                {props.dict.permissionsEmptyHint}
              </div>
            </div>
          }
        >
          <div class="space-y-4">
            <For each={props.subjects}>
              {(subject) => {
                const displayName = () =>
                  resolveLocalizedText(subject.appName, props.locale, subject.appId);
                return (
                  <Show when={subject.entries.length > 0}>
                    <div
                      data-testid={`permissions-subject-${subject.appId}`}
                      class="overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/50"
                    >
                      <div class="flex items-center justify-between gap-3 border-b border-ui-border/60 px-4 py-3">
                        <div class="flex min-w-0 items-center gap-2.5">
                          <Show
                            when={subject.iconDataUrl}
                            fallback={
                              <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-ui-primary-container text-ui-on-primary-container">
                                <LockIcon size={15} />
                              </div>
                            }
                          >
                            {(src) => (
                              <img
                                src={src()}
                                alt=""
                                class="h-8 w-8 shrink-0 rounded-lg object-cover"
                              />
                            )}
                          </Show>
                          <div class="min-w-0">
                            <div class="truncate text-[0.875rem] font-semibold text-ui-ink">
                              {displayName()}
                            </div>
                            <div class="flex items-center gap-1.5 text-[0.71875rem] text-ui-muted">
                              <span class="ns-mono truncate">{subject.appId}</span>
                              <Show when={subject.unitId !== "main"}>
                                <span>· {subject.unitId}</span>
                              </Show>
                            </div>
                          </div>
                        </div>
                        <span class="shrink-0 rounded-full bg-ui-surface-high px-2.5 py-0.5 text-[0.6875rem] font-medium text-ui-muted">
                          {props.dict.permissionsCount(subject.entries.length)}
                        </span>
                      </div>

                      <div class="divide-y divide-ui-border/50">
                        <For each={subject.entries}>
                          {(entry) => {
                            const desc = () => describeGrantItem(props.dict, entry);
                            const currentDecision = () => decisionForState(entry.state);
                            const key = targetUniqueKey(subject, entry.target);
                            const isBusy = () => props.busyKey === key;
                            const mountInfo = () =>
                              entry.target.kind === "capability"
                                ? parseFsMountKey(entry.target.key)
                                : null;
                            const effectiveBinding = (): SpaceBinding =>
                              entry.spaceBinding ??
                              defaultSpaceBindingForMount(
                                mountInfo()?.path ?? "/",
                                props.spaces,
                              );
                            const selectedHexSet = () => {
                              const b = effectiveBinding();
                              return b.kind === "selected"
                                ? new Set(b.spaceHexes.map((h) => h.toLowerCase()))
                                : new Set<string>();
                            };
                            const bindingSummary = () => {
                              const b = effectiveBinding();
                              if (b.kind === "all") return props.dict.permSpaceBindingAll;
                              if (b.spaceHexes.length === 0) return props.dict.permSpaceBindingNone;
                              return props.dict.permSpaceBindingCount(b.spaceHexes.length);
                            };
                            return (
                              <div
                                data-permission-row={
                                  entry.target.kind === "capability"
                                    ? entry.target.key
                                    : entry.target.kind === "handle"
                                      ? entry.target.handleId
                                      : `${entry.target.host}:${entry.target.port}`
                                }
                                class="flex flex-col gap-2.5 px-4 py-3"
                              >
                                <div class="flex flex-wrap items-center justify-between gap-3 max-[640px]:flex-col max-[640px]:items-stretch">
                                  <div class="flex min-w-0 flex-1 items-start gap-2.5">
                                    <Show when={entry.target.kind === "handle" || mountInfo() !== null}>
                                      <FolderIcon
                                        size={15}
                                        class="mt-0.5 shrink-0 text-ui-primary"
                                      />
                                    </Show>
                                    <div class="min-w-0 flex-1">
                                      <div class="flex flex-wrap items-center gap-1.5">
                                        <span class="truncate text-[0.8125rem] font-medium text-ui-ink">
                                          {desc().title}
                                        </span>
                                        <Show when={desc().badge}>
                                          {(b) => (
                                            <span class="rounded bg-ui-surface-high px-1.5 py-px text-[0.65625rem] font-medium text-ui-muted">
                                              {b()}
                                            </span>
                                          )}
                                        </Show>
                                        <Show when={mountInfo() && entry.state === "granted"}>
                                          <span class="rounded bg-ui-primary-container/70 px-1.5 py-px text-[0.65625rem] font-medium text-ui-on-primary-container">
                                            {bindingSummary()}
                                          </span>
                                        </Show>
                                        <Show when={entry.persistence === "session"}>
                                          <span class="rounded bg-ui-primary-container/70 px-1.5 py-px text-[0.65625rem] font-medium text-ui-on-primary-container">
                                            {props.dict.permSessionBadge}
                                          </span>
                                        </Show>
                                      </div>
                                      <Show when={desc().subtitle}>
                                        {(sub) => (
                                          <div class="mt-0.5 text-[0.71875rem] text-ui-muted">
                                            {sub()}
                                          </div>
                                        )}
                                      </Show>
                                    </div>
                                  </div>

                                  <div
                                    role="group"
                                    class="inline-flex shrink-0 overflow-hidden rounded-lg border border-ui-border bg-ui-surface max-[640px]:self-end"
                                  >
                                    {(
                                      [
                                        {
                                          id: "grant_persistent" as const,
                                          label: props.dict.permDecisionAllow,
                                        },
                                        {
                                          id: "prompt" as const,
                                          label: props.dict.permDecisionAsk,
                                        },
                                        {
                                          id: "deny" as const,
                                          label: props.dict.permDecisionDeny,
                                        },
                                      ] as const
                                    ).map((opt) => {
                                      const active = () => currentDecision() === opt.id;
                                      return (
                                        <button
                                          type="button"
                                          disabled={isBusy()}
                                          aria-pressed={active()}
                                          class={cn(
                                            "cursor-pointer border-r border-ui-border/60 px-2.5 py-1 text-[0.71875rem] font-medium transition-colors last:border-r-0 disabled:cursor-not-allowed disabled:opacity-50",
                                            active()
                                              ? opt.id === "deny"
                                                ? "bg-ui-error-container text-ui-error font-semibold"
                                                : opt.id === "grant_persistent"
                                                  ? "bg-ui-primary-container text-ui-on-primary-container font-semibold"
                                                  : "bg-ui-surface-high text-ui-ink font-semibold"
                                              : "bg-transparent text-ui-muted hover:bg-ui-surface-high/60 hover:text-ui-ink",
                                          )}
                                          onClick={() => {
                                            if (active() || isBusy()) return;
                                            props.onUpdateDecision(
                                              subject,
                                              entry.target,
                                              opt.id,
                                              opt.id === "grant_persistent" && mountInfo()
                                                ? effectiveBinding()
                                                : undefined,
                                            );
                                          }}
                                        >
                                          {opt.label}
                                        </button>
                                      );
                                    })}
                                  </div>
                                </div>

                                <Show when={mountInfo() && entry.state === "granted"}>
                                  <div
                                    data-testid={`space-binding-${subject.appId}-${mountInfo()!.path}`}
                                    class="flex flex-col gap-2 rounded-xl border border-ui-border/60 bg-ui-surface/70 px-3 py-2"
                                  >
                                    <div class="flex flex-wrap items-center justify-between gap-2">
                                      <span class="text-[0.71875rem] font-medium text-ui-muted">
                                        {props.dict.permSpaceBindingLabel}
                                      </span>
                                      <div class="inline-flex overflow-hidden rounded-md border border-ui-border bg-ui-surface">
                                        <button
                                          type="button"
                                          disabled={isBusy()}
                                          aria-pressed={effectiveBinding().kind === "all"}
                                          class={cn(
                                            "cursor-pointer border-r border-ui-border/60 px-2 py-0.5 text-[0.6875rem] font-medium transition-colors disabled:opacity-50",
                                            effectiveBinding().kind === "all"
                                              ? "bg-ui-primary-container text-ui-on-primary-container font-semibold"
                                              : "text-ui-muted hover:bg-ui-surface-high/60 hover:text-ui-ink",
                                          )}
                                          onClick={() => {
                                            if (effectiveBinding().kind === "all" || isBusy()) return;
                                            props.onUpdateDecision(
                                              subject,
                                              entry.target,
                                              "grant_persistent",
                                              { kind: "all" },
                                            );
                                          }}
                                        >
                                          {props.dict.permSpaceBindingAll}
                                        </button>
                                        <button
                                          type="button"
                                          disabled={isBusy()}
                                          aria-pressed={effectiveBinding().kind === "selected"}
                                          class={cn(
                                            "cursor-pointer px-2 py-0.5 text-[0.6875rem] font-medium transition-colors disabled:opacity-50",
                                            effectiveBinding().kind === "selected"
                                              ? "bg-ui-primary-container text-ui-on-primary-container font-semibold"
                                              : "text-ui-muted hover:bg-ui-surface-high/60 hover:text-ui-ink",
                                          )}
                                          onClick={() => {
                                            if (effectiveBinding().kind === "selected" || isBusy()) return;
                                            const personal = props.spaces.find((s) => s.isPersonal);
                                            const initial = personal
                                              ? [personal.spaceHex.toLowerCase()]
                                              : props.spaces.slice(0, 1).map((s) => s.spaceHex.toLowerCase());
                                            props.onUpdateDecision(
                                              subject,
                                              entry.target,
                                              "grant_persistent",
                                              { kind: "selected", spaceHexes: initial },
                                            );
                                          }}
                                        >
                                          {props.dict.permSpaceBindingSelected}
                                        </button>
                                      </div>
                                    </div>

                                    <Show when={effectiveBinding().kind === "selected" && props.spaces.length > 0}>
                                      <div class="flex flex-wrap gap-1.5">
                                        <For each={props.spaces}>
                                          {(sp) => {
                                            const hex = sp.spaceHex.toLowerCase();
                                            const checked = () => selectedHexSet().has(hex);
                                            return (
                                              <button
                                                type="button"
                                                disabled={isBusy()}
                                                aria-pressed={checked()}
                                                class={cn(
                                                  "cursor-pointer rounded-full border px-2.5 py-0.5 text-[0.6875rem] font-medium transition-colors disabled:opacity-50",
                                                  checked()
                                                    ? "border-ui-primary/50 bg-ui-primary-container text-ui-on-primary-container"
                                                    : "border-ui-border bg-ui-surface text-ui-muted hover:border-ui-primary/30 hover:text-ui-ink",
                                                )}
                                                onClick={() => {
                                                  if (isBusy()) return;
                                                  const next = new Set(selectedHexSet());
                                                  if (next.has(hex)) next.delete(hex);
                                                  else next.add(hex);
                                                  props.onUpdateDecision(
                                                    subject,
                                                    entry.target,
                                                    "grant_persistent",
                                                    { kind: "selected", spaceHexes: Array.from(next) },
                                                  );
                                                }}
                                              >
                                                {sp.name || sp.spaceHex.slice(0, 8)}
                                              </button>
                                            );
                                          }}
                                        </For>
                                      </div>
                                    </Show>
                                  </div>
                                </Show>
                              </div>
                            );
                          }}
                        </For>
                      </div>
                    </div>
                  </Show>
                );
              }}
            </For>
          </div>
        </Show>
      </Show>
    </section>
  );
}
