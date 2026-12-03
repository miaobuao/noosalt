import { createEffect, createSignal, For, Show } from "solid-js";
import { ChevronDown, Globe, KeyRound, ShieldCheck } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  PermissionDecisionKind,
  PermissionTargetInput,
  ServiceProviderCandidateInfo,
  SpaceBindingInfo,
  SpaceInfo,
} from "../transport/types.ts";
import type {
  HostPermissionConfirmRequest,
  PermissionPromptRequest,
  PermissionPromptResult,
} from "./modalTypes.ts";
import { describePermissionTarget, resolveLocalizedAppName } from "./permissionLabels.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

export interface PermissionGrantDialogProps {
  request: PermissionPromptRequest | null;
  spaces: SpaceInfo[];
  locale: "en" | "zh";
  messages: HostMessageDict;
  onDecide: (result: PermissionPromptResult) => void;
}

export function formatPermissionTarget(target: PermissionTargetInput): string {
  if (target.kind === "httpEndpoint") {
    return `${target.scheme}://${target.host}:${target.port}`;
  }
  if (target.kind === "capability") {
    return target.key;
  }
  return `handle:${target.handleId}`;
}

export function PermissionGrantDialog(props: PermissionGrantDialogProps) {
  const [selectedProvider, setSelectedProvider] = createSignal<ServiceProviderCandidateInfo | null>(
    null,
  );
  const [providerMenuOpen, setProviderMenuOpen] = createSignal(false);
  const [spaceScope, setSpaceScope] = createSignal<"all" | "selected">("selected");
  const [selectedSpaceHexes, setSelectedSpaceHexes] = createSignal<string[]>([]);

  createEffect(() => {
    const req = props.request;
    setProviderMenuOpen(false);
    if (!req) {
      setSelectedProvider(null);
      return;
    }
    const providers = req.providers ?? [];
    if (providers.length > 0) {
      const bound = providers.find((p) => p.isBound) ?? providers[0]!;
      setSelectedProvider(bound);
    } else {
      setSelectedProvider(null);
    }
    const personal = props.spaces.find((s) => s.isPersonal);
    const defaultSpace = personal ?? props.spaces[0] ?? null;
    if (defaultSpace) {
      setSpaceScope("selected");
      setSelectedSpaceHexes([defaultSpace.spaceHex]);
    } else {
      setSpaceScope("all");
      setSelectedSpaceHexes([]);
    }
  });

  const isMountTarget = () =>
    props.request?.target.kind === "capability" &&
    props.request.target.key.startsWith("vfs:mount:");

  const toggleSpace = (hex: string) => {
    const cur = selectedSpaceHexes();
    if (cur.includes(hex)) {
      if (cur.length > 1) setSelectedSpaceHexes(cur.filter((h) => h !== hex));
    } else {
      setSelectedSpaceHexes([...cur, hex]);
    }
  };

  const commit = (decision: PermissionDecisionKind) => {
    const spaceBinding: SpaceBindingInfo | null = isMountTarget()
      ? spaceScope() === "selected"
        ? { kind: "selected", spaceHexes: selectedSpaceHexes() }
        : { kind: "all" }
      : null;
    props.onDecide({
      decision,
      selectedProvider: selectedProvider(),
      spaceBinding,
    });
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={false}
      testId="permission-grant-dialog"
      title={props.messages.permissionDialogTitle}
      subtitle={
        props.request
          ? `${props.request.appName} ${props.messages.permissionRequestingAccess}`
          : undefined
      }
      footer={
        <>
          <button
            type="button"
            data-testid="permission-deny"
            class="px-4 h-9 rounded-xl text-sm font-medium border transition-colors cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-surface)",
              color: "var(--ui-ink)",
            }}
            onClick={() => commit("deny")}
          >
            {props.messages.deny}
          </button>
          <button
            type="button"
            data-testid="permission-allow-session"
            class="px-4 h-9 rounded-xl text-sm font-medium border transition-colors cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              background: "var(--ui-primary-container)",
              color: "var(--ui-on-primary-container)",
            }}
            onClick={() => commit("grantSession")}
          >
            {props.messages.allowSession}
          </button>
          <button
            type="button"
            data-testid="permission-allow-always"
            class="px-4 h-9 rounded-xl text-sm font-semibold transition-colors cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => commit("grantPersistent")}
          >
            {props.messages.allowAlways}
          </button>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => (
          <div class="space-y-4">
            <div
              class="flex items-start gap-3 rounded-xl border p-4"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <div
                class="w-9 h-9 rounded-lg flex items-center justify-center shrink-0"
                style={{
                  background: "var(--ui-primary-container)",
                  color: "var(--ui-on-primary-container)",
                }}
              >
                <Show
                  when={req().target.kind === "httpEndpoint"}
                  fallback={
                    req().target.kind === "capability" ? (
                      <ShieldCheck size={18} />
                    ) : (
                      <KeyRound size={18} />
                    )
                  }
                >
                  <Globe size={18} />
                </Show>
              </div>
              <div class="min-w-0 flex-1 space-y-1">
                <div
                  class="text-xs font-medium uppercase tracking-wider"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.messages.permissionTargetLabel}
                </div>
                <div class="text-sm font-medium leading-snug" style={{ color: "var(--ui-ink)" }}>
                  {describePermissionTarget(req().target, props.locale).label}
                </div>
                <div
                  class="host-mono text-xs break-all"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {describePermissionTarget(req().target, props.locale).technical}
                </div>
              </div>
            </div>

            <Show when={req().providers && req().providers!.length > 1}>
              <div class="space-y-1.5 relative">
                <div
                  class="text-xs font-medium uppercase tracking-wider"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.messages.serviceProviderLabel}
                </div>
                <button
                  type="button"
                  data-testid="permission-provider-trigger"
                  class="w-full h-10 px-3 rounded-xl border flex items-center justify-between text-sm font-medium cursor-pointer"
                  style={{
                    background: "var(--ui-surface)",
                    "border-color": "var(--ui-border)",
                    color: "var(--ui-ink)",
                  }}
                  onClick={() => setProviderMenuOpen((v) => !v)}
                >
                  <span>
                    {selectedProvider()
                      ? resolveLocalizedAppName(
                          selectedProvider()!.name,
                          props.locale,
                          selectedProvider()!.appId,
                        )
                      : ""}
                  </span>
                  <ChevronDown size={16} />
                </button>
                <Show when={providerMenuOpen()}>
                  <div
                    role="menu"
                    class="mt-1 rounded-xl border p-1 space-y-0.5"
                    style={{
                      background: "var(--ui-surface-floating)",
                      "border-color": "var(--ui-border)",
                      "box-shadow": "var(--ui-shadow-md)",
                    }}
                  >
                    <For each={req().providers ?? []}>
                      {(provider) => (
                        <button
                          type="button"
                          role="menuitem"
                          class="w-full text-left px-3 py-2 rounded-lg text-sm flex items-center justify-between cursor-pointer"
                          style={{
                            background:
                              selectedProvider()?.packageRefKey === provider.packageRefKey
                                ? "var(--ui-primary-container)"
                                : "transparent",
                            color: "var(--ui-ink)",
                          }}
                          onClick={() => {
                            setSelectedProvider(provider);
                            setProviderMenuOpen(false);
                          }}
                        >
                          <span class="font-medium">
                            {resolveLocalizedAppName(provider.name, props.locale, provider.appId)}
                          </span>
                          <span class="host-mono text-xs" style={{ color: "var(--ui-muted)" }}>
                            {provider.appId}
                          </span>
                        </button>
                      )}
                    </For>
                  </div>
                </Show>
              </div>
            </Show>

            <Show when={isMountTarget() && props.spaces.length > 0}>
              <div class="space-y-2">
                <div
                  class="text-xs font-medium uppercase tracking-wider"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.messages.spaceAccessLabel}
                </div>
                <div class="flex gap-2">
                  <button
                    type="button"
                    class="px-3 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                    style={{
                      background:
                        spaceScope() === "all"
                          ? "var(--ui-primary-container)"
                          : "var(--ui-surface)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                    onClick={() => setSpaceScope("all")}
                  >
                    {props.messages.allSpaces}
                  </button>
                  <button
                    type="button"
                    class="px-3 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                    style={{
                      background:
                        spaceScope() === "selected"
                          ? "var(--ui-primary-container)"
                          : "var(--ui-surface)",
                      "border-color": "var(--ui-border)",
                      color: "var(--ui-ink)",
                    }}
                    onClick={() => setSpaceScope("selected")}
                  >
                    {props.messages.selectedSpaces}
                  </button>
                </div>
                <Show when={spaceScope() === "selected"}>
                  <div class="flex flex-wrap gap-2 pt-1">
                    <For each={props.spaces}>
                      {(sp) => (
                        <label
                          class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs cursor-pointer"
                          style={{
                            "border-color": "var(--ui-border)",
                            background: "var(--ui-surface-low)",
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={selectedSpaceHexes().includes(sp.spaceHex)}
                            onChange={() => toggleSpace(sp.spaceHex)}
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

            <Show when={req().reason}>
              <div class="space-y-1">
                <div
                  class="text-xs font-medium uppercase tracking-wider"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.messages.permissionReasonLabel}
                </div>
                <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                  {req().reason}
                </p>
              </div>
            </Show>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}

export interface HostPermissionConfirmDialogProps {
  request: HostPermissionConfirmRequest | null;
  locale: "en" | "zh";
  messages: HostMessageDict;
  onResolve: (confirmed: boolean) => void;
}

export function HostPermissionConfirmDialog(props: HostPermissionConfirmDialogProps) {
  const decisionLabel = (d: PermissionDecisionKind) => {
    if (d === "grantPersistent") return props.messages.allowAlways;
    if (d === "grantSession") return props.messages.allowSession;
    if (d === "deny") return props.messages.deny;
    return props.messages.askDecision;
  };

  return (
    <TopLayerDialog
      open={props.request !== null}
      dismissible={false}
      testId="host-permission-confirm-dialog"
      title={props.messages.updatePermTitle}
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
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => props.onResolve(true)}
          >
            {props.messages.applyAction}
          </button>
        </>
      }
    >
      <Show when={props.request}>
        {(req) => {
          const targetDesc = () => describePermissionTarget(req().target, props.locale);
          const bodyText = () =>
            props.messages.hostPermConfirmTemplate
              .replace("{target}", targetDesc().label)
              .replace("{app}", req().appName)
              .replace("{decision}", decisionLabel(req().decision));
          return (
            <div class="space-y-2">
              <p class="text-sm leading-relaxed" style={{ color: "var(--ui-ink)" }}>
                {bodyText()}
              </p>
              <div
                class="host-mono text-xs break-all rounded-lg px-2.5 py-1.5 border"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-muted)",
                }}
              >
                {targetDesc().technical}
              </div>
            </div>
          );
        }}
      </Show>
    </TopLayerDialog>
  );
}
