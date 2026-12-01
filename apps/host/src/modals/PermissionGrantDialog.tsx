import { Show } from "solid-js";
import { ShieldCheck } from "lucide-solid";
import { formatMessage } from "../i18n/index.ts";
import type { HostMessageDict } from "../i18n/en.ts";
import type { PermissionPromptRequest } from "../stage/rpcDispatcher.ts";
import type { PermissionDecisionKind, PermissionTargetInput } from "../transport/types.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

export interface PermissionGrantDialogProps {
  request: PermissionPromptRequest | null;
  messages: HostMessageDict;
  onDecide: (decision: PermissionDecisionKind) => void;
}

function describeTarget(target: PermissionTargetInput): string {
  if (target.kind === "capability") return target.key;
  if (target.kind === "httpEndpoint") {
    return `${target.scheme}://${target.host}:${target.port}`;
  }
  return `handle:${target.handleId}`;
}

export function PermissionGrantDialog(props: PermissionGrantDialogProps) {
  return (
    <TopLayerDialog
      open={props.request !== null}
      testId="permission-grant-dialog"
      title={props.messages.permissionDialogTitle}
      subtitle={
        props.request
          ? formatMessage(props.messages, "permissionDialogSubtitle", {
              appName: props.request.appName,
            })
          : undefined
      }
      closeLabel={props.messages.close}
      onClose={() => props.onDecide("deny")}
      footer={
        <>
          <button
            type="button"
            data-testid="permission-deny"
            class="px-4 h-9 rounded-xl text-sm font-medium border cursor-pointer"
            style={{
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
              background: "var(--ui-surface)",
            }}
            onClick={() => props.onDecide("deny")}
          >
            {props.messages.deny}
          </button>
          <button
            type="button"
            data-testid="permission-allow-session"
            class="px-4 h-9 rounded-xl text-sm font-semibold border cursor-pointer"
            style={{
              "border-color": "var(--ui-primary)",
              color: "var(--ui-on-primary-container)",
              background: "var(--ui-primary-container)",
            }}
            onClick={() => props.onDecide("grantSession")}
          >
            {props.messages.allowOnce}
          </button>
          <button
            type="button"
            data-testid="permission-allow-persistent"
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={() => props.onDecide("grantPersistent")}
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
              class="rounded-xl p-4 border flex items-start gap-3"
              style={{
                background: "var(--ui-surface-recessed)",
                "border-color": "var(--ui-border)",
              }}
            >
              <ShieldCheck size={18} style={{ color: "var(--ui-primary)" }} class="mt-0.5 shrink-0" />
              <div class="min-w-0 flex-1 space-y-1">
                <div class="text-xs font-medium uppercase tracking-wide" style={{ color: "var(--ui-muted)" }}>
                  {props.messages.permissionTargetLabel}
                </div>
                <div class="host-mono text-sm break-all font-medium">
                  {describeTarget(req().target)}
                </div>
              </div>
            </div>

            <Show when={req().reason}>
              <div class="space-y-1">
                <div class="text-xs font-medium uppercase tracking-wide" style={{ color: "var(--ui-muted)" }}>
                  {props.messages.permissionReasonLabel}
                </div>
                <p class="text-sm leading-relaxed">{req().reason}</p>
              </div>
            </Show>

            <p class="text-xs leading-relaxed" style={{ color: "var(--ui-muted)" }}>
              {props.messages.permissionScopeHint}
            </p>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}
