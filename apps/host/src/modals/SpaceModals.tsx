import { createEffect, createSignal, For, onCleanup, Show } from "solid-js";
import { Camera } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  GrantableRoleKind,
  InvitationBundlePreview,
  InvitationClaimedInfo,
  PendingInvitationInfo,
} from "../transport/types.ts";
import { isCameraQrScanSupported, QrScannerDialog } from "./QrScannerDialog.tsx";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

export interface CreateSpaceDialogProps {
  open: boolean;
  messages: HostMessageDict;
  onSubmit: (name: string) => Promise<void>;
  onClose: () => void;
}

export function CreateSpaceDialog(props: CreateSpaceDialogProps) {
  const [name, setName] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  createEffect(() => {
    if (props.open) {
      setName("");
      setBusy(false);
      setError(null);
    }
  });

  const handleSubmit = async (ev: Event) => {
    ev.preventDefault();
    const trimmed = name().trim();
    if (!trimmed || busy()) return;
    setBusy(true);
    setError(null);
    try {
      await props.onSubmit(trimmed);
      props.onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <TopLayerDialog
      open={props.open}
      dismissible={true}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="create-space-dialog"
      title={props.messages.newSpaceTitle}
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
            onClick={props.onClose}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            disabled={!name().trim() || busy()}
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={(e) => void handleSubmit(e)}
          >
            {props.messages.create}
          </button>
        </>
      }
    >
      <form id="create-space-form" class="space-y-3" onSubmit={handleSubmit}>
        <input
          type="text"
          autofocus
          aria-label={props.messages.spaceNamePlaceholder}
          placeholder={props.messages.spaceNamePlaceholder}
          value={name()}
          onInput={(e) => setName(e.currentTarget.value)}
          class="w-full h-10 px-3.5 rounded-xl border text-sm"
          style={{
            background: "var(--ui-surface-low)",
            "border-color": "var(--ui-border)",
            color: "var(--ui-ink)",
          }}
        />
        <Show when={error()}>
          <p class="text-xs" style={{ color: "var(--ui-error)" }}>
            {error()}
          </p>
        </Show>
      </form>
    </TopLayerDialog>
  );
}

export interface JoinSpaceDialogProps {
  open: boolean;
  messages: HostMessageDict;
  defaultDisplayName?: string | null;
  pendingInvitations?: PendingInvitationInfo[];
  onInspectInvitation?: (bundleHex: string) => Promise<InvitationBundlePreview | null>;
  onSubmit: (args: {
    bundleHex: string;
    displayName: string | null;
    preview: InvitationBundlePreview | null;
  }) => Promise<InvitationClaimedInfo | null>;
  onDismissPending?: (invitationHex: string, domainHex: string) => Promise<void>;
  onRefreshPending?: () => Promise<void>;
  onClose: () => void;
}

function roleLabel(role: GrantableRoleKind, messages: HostMessageDict): string {
  if (role === "Manager") return messages.roleManager;
  if (role === "Viewer") return messages.roleViewer;
  return messages.roleEditor;
}

export function JoinSpaceDialog(props: JoinSpaceDialogProps) {
  const [bundle, setBundle] = createSignal("");
  const [qrScanOpen, setQrScanOpen] = createSignal(false);
  const [preview, setPreview] = createSignal<InvitationBundlePreview | null>(null);
  const [displayName, setDisplayName] = createSignal("");
  const [nameTouched, setNameTouched] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<string | null>(null);

  createEffect(() => {
    if (props.open) {
      setBundle("");
      setQrScanOpen(false);
      setPreview(null);
      setDisplayName(props.defaultDisplayName ?? "");
      setNameTouched(false);
      setBusy(false);
      setError(null);
      setNotice(null);
      void props.onRefreshPending?.();
    }
  });

  createEffect(() => {
    if (props.open && !nameTouched()) {
      setDisplayName(props.defaultDisplayName ?? "");
    }
  });

  createEffect(() => {
    const raw = bundle().trim();
    const inspect = props.onInspectInvitation;
    if (!props.open || !inspect || raw.length < 16) {
      setPreview(null);
      return;
    }
    let cancelled = false;
    void inspect(raw)
      .then((res) => {
        if (!cancelled) setPreview(res);
      })
      .catch(() => {
        if (!cancelled) setPreview(null);
      });
    onCleanup(() => {
      cancelled = true;
    });
  });

  const isViewerInvite = () => preview()?.role === "Viewer";

  const handleSubmit = async (ev: Event) => {
    ev.preventDefault();
    const clean = bundle().trim();
    if (!clean || busy()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const currentPreview = preview();
      const trimmedName = displayName().trim();
      const res = await props.onSubmit({
        bundleHex: clean,
        displayName:
          currentPreview?.role === "Viewer"
            ? null
            : trimmedName.length > 0
              ? trimmedName
              : null,
        preview: currentPreview,
      });
      if (!res || res.phase === "admitted") {
        props.onClose();
        return;
      }
      if (res.phase === "pendingHost") {
        setBundle("");
        setPreview(null);
        const spaceHint = res.hintSpaceName ? ` (${res.hintSpaceName})` : "";
        setNotice(`${props.messages.joinPendingHost}${spaceHint}`);
        await props.onRefreshPending?.();
      } else {
        setError(props.messages.joinRejected);
        await props.onRefreshPending?.();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <TopLayerDialog
      open={props.open}
      dismissible={true}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="join-space-dialog"
      title={props.messages.joinSpaceTitle}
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
            onClick={props.onClose}
          >
            {notice() ? props.messages.close : props.messages.cancel}
          </button>
          <button
            type="button"
            disabled={!bundle().trim() || busy()}
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
            style={{
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={(e) => void handleSubmit(e)}
          >
            {props.messages.joinSpaceAction}
          </button>
        </>
      }
    >
      <div class="space-y-4">
        <form id="join-space-form" class="space-y-3.5" onSubmit={handleSubmit}>
          <Show when={isCameraQrScanSupported()}>
            <div class="flex justify-end">
              <button
                type="button"
                data-testid="join-space-qr-scan-btn"
                class="inline-flex items-center gap-1.5 px-2.5 h-7 rounded-lg text-xs font-medium border cursor-pointer"
                style={{
                  "border-color": "var(--ui-border)",
                  background: "var(--ui-surface)",
                  color: "var(--ui-ink)",
                }}
                onClick={() => setQrScanOpen(true)}
              >
                <Camera size={13} />
                <span>{props.messages.qrScanAction}</span>
              </button>
            </div>
          </Show>
          <textarea
            rows={4}
            autofocus
            aria-label={props.messages.joinSpacePlaceholder}
            placeholder={props.messages.joinSpacePlaceholder}
            value={bundle()}
            onInput={(e) => setBundle(e.currentTarget.value)}
            class="w-full p-3 rounded-xl border text-xs host-mono resize-none"
            style={{
              background: "var(--ui-surface-low)",
              "border-color": "var(--ui-border)",
              color: "var(--ui-ink)",
            }}
          />

          <Show when={preview()}>
            {(info) => (
              <div
                data-testid="join-space-preview"
                class="rounded-xl border px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <div class="min-w-0 space-y-0.5">
                  <div class="text-[11px]" style={{ color: "var(--ui-muted)" }}>
                    {props.messages.joinSpacePreviewLabel}
                  </div>
                  <div class="font-semibold text-sm truncate" style={{ color: "var(--ui-ink)" }}>
                    {info().hintSpaceName || `${info().domainHex.slice(0, 12)}…`}
                  </div>
                </div>
                <span
                  data-testid="join-space-preview-role"
                  class="px-2.5 py-1 rounded-full text-[11px] font-semibold shrink-0"
                  style={{
                    background:
                      info().role === "Viewer"
                        ? "var(--ui-surface-high)"
                        : "var(--ui-primary-container)",
                    color:
                      info().role === "Viewer"
                        ? "var(--ui-muted)"
                        : "var(--ui-on-primary-container)",
                  }}
                >
                  {roleLabel(info().role, props.messages)}
                </span>
              </div>
            )}
          </Show>

          <Show
            when={!isViewerInvite()}
            fallback={
              <div
                data-testid="join-space-viewer-notice"
                class="rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-muted)",
                }}
              >
                {props.messages.joinSpaceViewerReadonlyHint}
              </div>
            }
          >
            <label class="block space-y-1.5">
              <span class="text-xs font-medium" style={{ color: "var(--ui-ink)" }}>
                {props.messages.joinSpaceDisplayNameLabel}
              </span>
              <input
                type="text"
                maxLength={64}
                data-testid="join-space-display-name"
                aria-label={props.messages.joinSpaceDisplayNameLabel}
                placeholder={props.messages.joinSpaceDisplayNamePlaceholder}
                value={displayName()}
                onInput={(e) => {
                  setNameTouched(true);
                  setDisplayName(e.currentTarget.value);
                }}
                class="w-full h-10 px-3.5 rounded-xl border text-sm"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                  color: "var(--ui-ink)",
                }}
              />
              <span class="block text-[11px] leading-relaxed" style={{ color: "var(--ui-muted)" }}>
                {props.messages.joinSpaceDisplayNameHint}
              </span>
            </label>
          </Show>

          <Show when={notice()}>
            <div
              role="status"
              data-testid="join-space-pending-notice"
              class="rounded-xl px-3.5 py-2.5 text-xs leading-relaxed"
              style={{
                background: "var(--ui-primary-container)",
                color: "var(--ui-on-primary-container)",
              }}
            >
              {notice()}
            </div>
          </Show>
          <Show when={error()}>
            <div
              role="alert"
              data-testid="join-space-error"
              class="rounded-xl px-3.5 py-2.5 text-xs leading-relaxed break-words"
              style={{
                background: "var(--ui-error-container)",
                color: "var(--ui-on-error-container)",
              }}
            >
              {error()}
            </div>
          </Show>
        </form>

        <Show when={(props.pendingInvitations?.length ?? 0) > 0}>
          <div class="space-y-2 pt-1 border-t" style={{ "border-color": "var(--ui-border)" }}>
            <div class="text-xs font-semibold" style={{ color: "var(--ui-muted)" }}>
              {props.messages.pendingInvitationsTitle}
            </div>
            <div class="space-y-2 max-h-48 overflow-y-auto">
              <For each={props.pendingInvitations ?? []}>
                {(item) => (
                  <div
                    data-testid="pending-invitation-item"
                    class="rounded-xl border px-3 py-2.5 flex items-center justify-between gap-3 text-xs"
                    style={{
                      background: "var(--ui-surface-low)",
                      "border-color": "var(--ui-border)",
                    }}
                  >
                    <div class="min-w-0 space-y-0.5">
                      <div class="font-medium truncate">
                        {item.hintSpaceName || `${item.domainHex.slice(0, 12)}…`}
                      </div>
                      <div class="flex items-center gap-2">
                        <span
                          class="px-2 py-0.5 rounded-full text-[11px] font-medium"
                          style={{
                            background:
                              item.phase === "rejected"
                                ? "var(--ui-error-container)"
                                : "var(--ui-primary-container)",
                            color:
                              item.phase === "rejected"
                                ? "var(--ui-on-error-container)"
                                : "var(--ui-on-primary-container)",
                          }}
                        >
                          {item.phase === "rejected"
                            ? props.messages.pendingInvitationRejected
                            : props.messages.pendingInvitationWaiting}
                        </span>
                        <span class="host-mono" style={{ color: "var(--ui-muted)" }}>
                          {item.invitationHex.slice(0, 8)}
                        </span>
                      </div>
                    </div>
                    <Show when={props.onDismissPending}>
                      <button
                        type="button"
                        disabled={busy()}
                        class="px-2.5 h-7 rounded-lg text-xs font-medium border shrink-0 cursor-pointer disabled:opacity-50"
                        style={{
                          "border-color": "var(--ui-border)",
                          background: "var(--ui-surface)",
                          color: "var(--ui-ink)",
                        }}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            await props.onDismissPending?.(item.invitationHex, item.domainHex);
                            await props.onRefreshPending?.();
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        {props.messages.dismissAction}
                      </button>
                    </Show>
                  </div>
                )}
              </For>
            </div>
          </div>
        </Show>
      </div>
      <QrScannerDialog
        open={qrScanOpen()}
        messages={props.messages}
        onDetected={(val) => {
          setBundle(val);
          setQrScanOpen(false);
          setError(null);
        }}
        onClose={() => setQrScanOpen(false)}
      />
    </TopLayerDialog>
  );
}

export interface RemoveSpaceDialogProps {
  spaceName: string | null;
  messages: HostMessageDict;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}

export function RemoveSpaceDialog(props: RemoveSpaceDialogProps) {
  const [busy, setBusy] = createSignal(false);

  return (
    <TopLayerDialog
      open={props.spaceName !== null}
      dismissible={false}
      testId="remove-space-dialog"
      title={props.spaceName ? `${props.messages.removeSpaceTitle} "${props.spaceName}"?` : ""}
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
            onClick={props.onClose}
          >
            {props.messages.cancel}
          </button>
          <button
            type="button"
            disabled={busy()}
            class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-50"
            style={{
              background: "var(--ui-error)",
              color: "var(--ui-on-error)",
            }}
            onClick={async () => {
              setBusy(true);
              try {
                await props.onConfirm();
                props.onClose();
              } finally {
                setBusy(false);
              }
            }}
          >
            {props.messages.removeSpaceAction}
          </button>
        </>
      }
    >
      <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
        {props.messages.removeSpaceBody}
      </p>
    </TopLayerDialog>
  );
}
