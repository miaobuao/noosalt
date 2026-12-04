import { createEffect, createSignal, For, Show } from "solid-js";
import { ChevronDown, ChevronRight, Package, ShieldAlert } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  SpaceBindingInfo,
  SpaceInfo,
  SpaceMountBindingInput,
} from "../transport/types.ts";
import type {
  PackageActionConfirmRequest,
  PackageApprovalRequest,
  PackageApprovalResult,
} from "./modalTypes.ts";
import { describeCapability, resolveLocalizedAppName } from "./permissionLabels.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

function isMountCapability(cap: string): boolean {
  return cap.startsWith("fs:mount:ro:") || cap.startsWith("fs:mount:rw:");
}

function defaultSpaceBindingForMount(
  cap: string,
  sourceSpaceHex: string | null | undefined,
  personalSpaceHex: string | null,
  spaces: SpaceInfo[],
): SpaceBindingInfo {
  const pathPart = cap.replace(/^fs:mount:(?:ro|rw):/, "");
  if (pathPart.startsWith("/data/.config/") && personalSpaceHex) {
    return { kind: "selected", spaceHexes: [personalSpaceHex] };
  }
  if (sourceSpaceHex && spaces.some((s) => s.spaceHex === sourceSpaceHex)) {
    return { kind: "selected", spaceHexes: [sourceSpaceHex] };
  }
  if (personalSpaceHex && spaces.some((s) => s.spaceHex === personalSpaceHex)) {
    return { kind: "selected", spaceHexes: [personalSpaceHex] };
  }
  if (spaces.length > 0) {
    return { kind: "selected", spaceHexes: [spaces[0]!.spaceHex] };
  }
  return { kind: "all" };
}

export interface PackageApprovalDialogProps {
  request: PackageApprovalRequest | null;
  spaces: SpaceInfo[];
  locale: "en" | "zh";
  messages: HostMessageDict;
  onResolve: (result: PackageApprovalResult | null) => void;
}

export function PackageApprovalDialog(props: PackageApprovalDialogProps) {
  const [checkedCaps, setCheckedCaps] = createSignal<Record<string, boolean>>({});
  const [mountBindings, setMountBindings] = createSignal<Record<string, SpaceBindingInfo>>({});
  const [showTech, setShowTech] = createSignal(false);

  createEffect(() => {
    const req = props.request;
    setShowTech(false);
    if (!req) {
      setCheckedCaps({});
      setMountBindings({});
      return;
    }
    const caps: Record<string, boolean> = {};
    const bindings: Record<string, SpaceBindingInfo> = {};
    const existingGrants = new Set(req.summary.grantedCapabilities ?? []);
    for (const c of req.summary.requestedCapabilities) {
      const desc = describeCapability(c, props.locale);
      caps[c] = req.isUpdate ? existingGrants.has(c) || !desc.highRisk : !desc.highRisk;
      if (isMountCapability(c)) {
        bindings[c] = defaultSpaceBindingForMount(
          c,
          req.summary.sourceSpaceHex,
          req.personalSpaceHex,
          props.spaces,
        );
      }
    }
    setCheckedCaps(caps);
    setMountBindings(bindings);
  });

  const appDisplayName = () => {
    const s = props.request?.summary;
    if (!s) return "";
    return resolveLocalizedAppName(s.name, props.locale, s.appId);
  };

  const toggleCap = (cap: string) => {
    setCheckedCaps((cur) => ({ ...cur, [cap]: !cur[cap] }));
  };

  const setBindingMode = (cap: string, mode: "all" | "selected") => {
    setMountBindings((cur) => ({
      ...cur,
      [cap]:
        mode === "all"
          ? { kind: "all" }
          : { kind: "selected", spaceHexes: props.spaces.map((s) => s.spaceHex) },
    }));
  };

  const toggleMountSpace = (cap: string, spaceHex: string) => {
    setMountBindings((cur) => {
      const existing = cur[cap];
      const list = existing?.kind === "selected" ? existing.spaceHexes : [];
      const next = list.includes(spaceHex)
        ? list.length > 1
          ? list.filter((h) => h !== spaceHex)
          : list
        : [...list, spaceHex];
      return { ...cur, [cap]: { kind: "selected", spaceHexes: next } };
    });
  };

  const handleApprove = () => {
    const req = props.request;
    if (!req) return;
    const caps = req.summary.requestedCapabilities.filter((c) => checkedCaps()[c]);
    const spaceBindings: SpaceMountBindingInput[] = caps
      .filter(isMountCapability)
      .map((c) => ({
        capabilityKey: c,
        binding: mountBindings()[c] ?? { kind: "all" },
      }));
    props.onResolve({ capabilities: caps, spaceBindings });
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      wide={true}
      dismissible={false}
      testId="package-approval-dialog"
      title={
        props.request?.isUpdate ? props.messages.updateAppTitle : props.messages.installAppTitle
      }
      footer={
        <>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => props.onResolve(null)}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={handleApprove}
          >
            {props.request?.isUpdate
              ? props.messages.updateAction
              : props.messages.installAction}
          </button>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-4">
            <div
              class="flex items-center gap-3.5 rounded-xl border p-4"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <Show
                when={req().summary.iconDataUrl}
                fallback={
                  <div
                    class="w-11 h-11 rounded-xl flex items-center justify-center shrink-0"
                    style={{
                      background: "var(--ui-primary-container)",
                      color: "var(--ui-on-primary-container)",
                    }}
                  >
                    <Package size={20} />
                  </div>
                }
              >
                {(url) => <img src={url()} alt="" class="w-11 h-11 rounded-xl shrink-0" />}
              </Show>
              <div class="min-w-0">
                <div class="font-semibold text-base truncate">{appDisplayName()}</div>
                <div class="host-mono text-xs truncate" style={{ color: "var(--ui-muted)" }}>
                  {req().summary.appId}
                </div>
              </div>
            </div>

            <Show when={req().summary.requestedCapabilities.length > 0}>
              <div class="space-y-2">
                <For each={req().summary.requestedCapabilities}>
                  {(cap) => {
                    const checked = () => Boolean(checkedCaps()[cap]);
                    const binding = () => mountBindings()[cap] ?? { kind: "all" as const };
                    const capDesc = () => describeCapability(cap, props.locale);
                    return (
                      <div
                        class="rounded-xl border p-3 space-y-2"
                        style={{
                          background: "var(--ui-surface-low)",
                          "border-color": "var(--ui-border)",
                        }}
                      >
                        <label class="flex items-start gap-2.5 cursor-pointer">
                          <input
                            type="checkbox"
                            class="mt-0.5"
                            checked={checked()}
                            onChange={() => toggleCap(cap)}
                          />
                          <div class="min-w-0 flex-1 space-y-0.5">
                            <div class="flex flex-wrap items-center gap-1.5">
                              <span class="text-xs font-medium" style={{ color: "var(--ui-ink)" }}>
                                {capDesc().label}
                              </span>
                              <Show when={capDesc().highRisk}>
                                <span
                                  class="px-1.5 py-0.5 rounded-md text-[10px] font-semibold"
                                  style={{
                                    background: "var(--ui-error-container)",
                                    color: "var(--ui-on-error-container)",
                                  }}
                                >
                                  {props.messages.highRiskOptionalBadge}
                                </span>
                              </Show>
                            </div>
                            <div
                              class="host-mono text-[11px] break-all"
                              style={{ color: "var(--ui-muted)" }}
                            >
                              {cap}
                            </div>
                          </div>
                        </label>

                        <Show when={checked() && isMountCapability(cap) && props.spaces.length > 0}>
                          <div class="pl-6 space-y-1.5">
                            <div class="text-xs font-medium" style={{ color: "var(--ui-muted)" }}>
                              {props.messages.spaceAccessLabel}
                            </div>
                            <div class="flex gap-2">
                              <button
                                type="button"
                                class="px-2.5 h-7 rounded-lg text-xs border cursor-pointer"
                                style={{
                                  background:
                                    binding().kind === "all"
                                      ? "var(--ui-primary-container)"
                                      : "var(--ui-surface)",
                                  "border-color": "var(--ui-border)",
                                }}
                                onClick={() => setBindingMode(cap, "all")}
                              >
                                {props.messages.allSpaces}
                              </button>
                              <button
                                type="button"
                                class="px-2.5 h-7 rounded-lg text-xs border cursor-pointer"
                                style={{
                                  background:
                                    binding().kind === "selected"
                                      ? "var(--ui-primary-container)"
                                      : "var(--ui-surface)",
                                  "border-color": "var(--ui-border)",
                                }}
                                onClick={() => setBindingMode(cap, "selected")}
                              >
                                {props.messages.selectedSpaces}
                              </button>
                            </div>
                            <Show when={binding().kind === "selected"}>
                              <div class="flex flex-wrap gap-1.5 pt-0.5">
                                <For each={props.spaces}>
                                  {(sp) => (
                                    <label
                                      class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-lg border text-xs cursor-pointer"
                                      style={{
                                        "border-color": "var(--ui-border)",
                                        background: "var(--ui-surface)",
                                      }}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={
                                          binding().kind === "selected" &&
                                          (binding() as { kind: "selected"; spaceHexes: string[] }).spaceHexes.includes(
                                            sp.spaceHex,
                                          )
                                        }
                                        onChange={() => toggleMountSpace(cap, sp.spaceHex)}
                                      />
                                      <span>
                                        {sp.name}
                                        {sp.isPersonal ? ` ${props.messages.personalTag}` : ""}
                                      </span>
                                    </label>
                                  )}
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
            </Show>

            <div>
              <button
                type="button"
                class="inline-flex items-center gap-1.5 text-xs font-medium cursor-pointer"
                style={{ color: "var(--ui-muted)" }}
                onClick={() => setShowTech((v) => !v)}
              >
                <Show when={showTech()} fallback={<ChevronRight size={14} />}>
                  <ChevronDown size={14} />
                </Show>
                <span>{props.messages.technicalDetails}</span>
              </button>
              <Show when={showTech()}>
                <div
                  class="mt-2 rounded-xl border p-3 text-xs space-y-1.5 host-mono break-all"
                  style={{
                    background: "var(--ui-surface-low)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-muted)",
                  }}
                >
                  <Show when={req().summary.sourceHashHex}>
                    <div>
                      {props.messages.sourceHashLabel}: {req().summary.sourceHashHex}
                    </div>
                  </Show>
                  <Show when={req().summary.installedHashHex}>
                    <div>
                      {props.messages.installedHashLabel}: {req().summary.installedHashHex}
                    </div>
                  </Show>
                </div>
              </Show>
            </div>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}

export interface PackageActionConfirmDialogProps {
  request: PackageActionConfirmRequest | null;
  messages: HostMessageDict;
  onResolve: (confirmed: boolean) => void;
}

export function PackageActionConfirmDialog(props: PackageActionConfirmDialogProps) {
  const title = () => {
    const req = props.request;
    if (!req) return "";
    if (req.kind === "uninstall") return props.messages.uninstallAppTitle;
    if (req.kind === "bindings_set") return props.messages.setBindingTitle;
    return props.messages.clearBindingTitle;
  };

  const body = () => {
    const req = props.request;
    if (!req) return "";
    if (req.kind === "uninstall") {
      return props.messages.uninstallAppBody
        .replace("{caller}", req.callerAppName)
        .replace("{app}", req.targetAppId ?? "");
    }
    if (req.kind === "bindings_set") {
      return props.messages.setBindingBody
        .replace("{caller}", req.callerAppName)
        .replace("{key}", req.key ?? "")
        .replace("{scope}", req.scope ?? "global")
        .replace("{target}", req.targetPackageId ?? "");
    }
    return props.messages.clearBindingBody
      .replace("{caller}", req.callerAppName)
      .replace("{key}", req.key ?? "")
      .replace("{scope}", req.scope ?? "global");
  };

  const confirmLabel = () => {
    const req = props.request;
    if (!req) return props.messages.confirmBindingAction;
    return req.kind === "uninstall"
      ? props.messages.uninstallAppAction
      : props.messages.confirmBindingAction;
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={false}
      testId="package-action-confirm-dialog"
      title={title()}
      footer={
        <>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => props.onResolve(false)}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background:
                props.request?.kind === "uninstall" || props.request?.isSystemContract
                  ? "var(--ui-error)"
                  : "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => props.onResolve(true)}
          >
            {confirmLabel()}
          </button>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-3 text-sm">
            <p class="leading-relaxed" style={{ color: "var(--ui-ink)" }}>
              {body()}
            </p>
            <Show when={req().isSystemContract}>
              <div
                class="flex items-start gap-2.5 rounded-xl px-3.5 py-2.5 text-xs leading-relaxed"
                style={{
                  background: "var(--ui-error-container)",
                  color: "var(--ui-on-error-container)",
                }}
              >
                <ShieldAlert size={15} class="shrink-0 mt-0.5" />
                <span>{props.messages.systemContractBindingWarning}</span>
              </div>
            </Show>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}
