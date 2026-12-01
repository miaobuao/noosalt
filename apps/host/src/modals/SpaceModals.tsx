import { createEffect, createSignal, Show } from "solid-js";
import type { HostMessageDict } from "../i18n/en.ts";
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
  onSubmit: (bundleHex: string) => Promise<void>;
  onClose: () => void;
}

export function JoinSpaceDialog(props: JoinSpaceDialogProps) {
  const [bundle, setBundle] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  createEffect(() => {
    if (props.open) {
      setBundle("");
      setBusy(false);
      setError(null);
    }
  });

  const handleSubmit = async (ev: Event) => {
    ev.preventDefault();
    const clean = bundle().trim();
    if (!clean || busy()) return;
    setBusy(true);
    setError(null);
    try {
      await props.onSubmit(clean);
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
            {props.messages.cancel}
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
      <form id="join-space-form" class="space-y-3" onSubmit={handleSubmit}>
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
        <Show when={error()}>
          <p class="text-xs" style={{ color: "var(--ui-error)" }}>
            {error()}
          </p>
        </Show>
      </form>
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
