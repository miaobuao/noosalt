import { createEffect, createSignal, For, Show } from "solid-js";
import { Copy, MoreVertical, Plus } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type { AccountSessionInfo, AccountsWorkspace } from "../transport/types.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

function shortHex(hex: string): string {
  const clean = hex.trim();
  return clean.length <= 12 ? clean : `${clean.slice(0, 6)}…${clean.slice(-6)}`;
}

function accountDisplayLabel(acct: AccountSessionInfo, idx: number): string {
  if (acct.label && acct.label.trim().length > 0) return acct.label.trim();
  if (acct.identity?.userHex) return shortHex(acct.identity.userHex);
  return `Account ${idx + 1}`;
}

export interface AccountSwitcherDialogProps {
  open: boolean;
  workspace: AccountsWorkspace | null;
  activeAccountIsManagementHost?: boolean;
  messages: HostMessageDict;
  onClose: () => void;
  onSwitchAccount: (accountId: string) => Promise<void>;
  onAddAccount: () => Promise<void>;
  onRenameAccount: (accountId: string, label: string | null) => Promise<void>;
  onRemoveAccount: (accountId: string) => Promise<void>;
}

export function AccountSwitcherDialog(props: AccountSwitcherDialogProps) {
  const [openMenuId, setOpenMenuId] = createSignal<string | null>(null);
  const [renamingAcct, setRenamingAcct] = createSignal<AccountSessionInfo | null>(null);
  const [removingAcct, setRemovingAcct] = createSignal<AccountSessionInfo | null>(null);
  const [busy, setBusy] = createSignal(false);

  createEffect(() => {
    if (props.open) {
      setOpenMenuId(null);
      setRenamingAcct(null);
      setRemovingAcct(null);
      setBusy(false);
    }
  });

  const accounts = () => props.workspace?.accounts ?? [];
  const activeId = () => props.workspace?.activeAccountId ?? "";

  return (
    <>
      <TopLayerDialog
        open={props.open && !renamingAcct() && !removingAcct()}
        dismissible={true}
        onClose={props.onClose}
        closeLabel={props.messages.close}
        testId="account-switcher-dialog"
        title={props.messages.accountsTitle}
        footer={
          <div class="w-full flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={busy()}
              class="inline-flex items-center gap-1.5 px-3.5 h-9 rounded-xl text-sm font-medium border cursor-pointer disabled:opacity-50"
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface)",
                color: "var(--ui-ink)",
              }}
              onClick={async () => {
                setBusy(true);
                try {
                  await props.onAddAccount();
                  props.onClose();
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Plus size={15} />
              <span>{props.messages.addAccount}</span>
            </button>
            <button
              type="button"
              class="px-4 h-9 rounded-xl text-sm font-semibold cursor-pointer"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
              onClick={props.onClose}
            >
              {props.messages.close}
            </button>
          </div>
        }
      >
        <div class="space-y-2.5">
          <For each={accounts()}>
            {(acct, idx) => {
              const isActive = () => acct.accountId === activeId();
              const label = () => accountDisplayLabel(acct, idx());
              return (
                <div
                  role="group"
                  aria-label={label()}
                  class="relative rounded-xl border p-3.5 transition-colors cursor-pointer"
                  style={{
                    background: isActive() ? "var(--ui-primary-container)" : "var(--ui-surface-low)",
                    "border-color": isActive() ? "var(--ui-primary)" : "var(--ui-border)",
                  }}
                  onClick={() => {
                    if (busy()) return;
                    if (isActive()) {
                      props.onClose();
                      return;
                    }
                    setBusy(true);
                    void props
                      .onSwitchAccount(acct.accountId)
                      .then(() => props.onClose())
                      .finally(() => setBusy(false));
                  }}
                >
                  <div class="flex items-center justify-between gap-3">
                    <div class="min-w-0 flex-1">
                      <div class="flex items-center gap-2">
                        <span class="font-semibold text-sm truncate" style={{ color: "var(--ui-ink)" }}>
                          {label()}
                        </span>
                        <Show when={isActive()}>
                          <span
                            class="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                            style={{
                              background: "var(--ui-primary)",
                              color: "var(--ui-on-primary)",
                            }}
                          >
                            {props.messages.activeBadge}
                          </span>
                        </Show>
                      </div>
                      <Show when={acct.label?.trim() && acct.identity?.userHex}>
                        <div class="host-mono text-xs mt-0.5" style={{ color: "var(--ui-muted)" }}>
                          {shortHex(acct.identity!.userHex)}
                        </div>
                      </Show>
                    </div>

                    <div
                      class="flex items-center gap-1 shrink-0"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <Show when={acct.identity?.userHex}>
                        {(hex) => (
                          <button
                            type="button"
                            aria-label={props.messages.copyIdentityId}
                            class="w-8 h-8 rounded-lg inline-flex items-center justify-center cursor-pointer"
                            style={{ color: "var(--ui-muted)" }}
                            onClick={() => {
                              void navigator.clipboard.writeText(hex()).catch(() => {});
                            }}
                          >
                            <Copy size={15} />
                          </button>
                        )}
                      </Show>
                      <button
                        type="button"
                        aria-label={props.messages.showMenu}
                        class="w-8 h-8 rounded-lg inline-flex items-center justify-center cursor-pointer"
                        style={{ color: "var(--ui-muted)" }}
                        onClick={() =>
                          setOpenMenuId((cur) => (cur === acct.accountId ? null : acct.accountId))
                        }
                      >
                        <MoreVertical size={16} />
                      </button>
                    </div>
                  </div>

                  <Show when={openMenuId() === acct.accountId}>
                    <div
                      role="menu"
                      class="mt-2 pt-2 border-t flex flex-wrap gap-2"
                      style={{ "border-color": "var(--ui-border)" }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        role="menuitem"
                        class="px-3 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                        style={{
                          "border-color": "var(--ui-border)",
                          background: "var(--ui-surface)",
                          color: "var(--ui-ink)",
                        }}
                        onClick={() => {
                          setOpenMenuId(null);
                          setRenamingAcct(acct);
                        }}
                      >
                        {props.messages.renameAccount}
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        class="px-3 h-8 rounded-lg text-xs font-medium border cursor-pointer"
                        style={{
                          "border-color": "var(--ui-error)",
                          background: "var(--ui-error-container)",
                          color: "var(--ui-error)",
                        }}
                        onClick={() => {
                          setOpenMenuId(null);
                          setRemovingAcct(acct);
                        }}
                      >
                        {props.messages.removeLocalAccount}
                      </button>
                    </div>
                  </Show>
                </div>
              );
            }}
          </For>
        </div>
      </TopLayerDialog>

      <RenameAccountDialog
        open={renamingAcct() !== null}
        initialLabel={renamingAcct()?.label ?? ""}
        messages={props.messages}
        onClose={() => setRenamingAcct(null)}
        onSubmit={async (nextLabel) => {
          const target = renamingAcct();
          if (!target) return;
          await props.onRenameAccount(target.accountId, nextLabel);
          setRenamingAcct(null);
        }}
      />

      <RemoveAccountDialog
        open={removingAcct() !== null}
        account={removingAcct()}
        isManagementHost={
          removingAcct() !== null &&
          removingAcct()?.accountId === props.workspace?.activeAccountId &&
          Boolean(props.activeAccountIsManagementHost)
        }
        messages={props.messages}
        onClose={() => setRemovingAcct(null)}
        onConfirm={async () => {
          const target = removingAcct();
          if (!target) return;
          await props.onRemoveAccount(target.accountId);
          setRemovingAcct(null);
        }}
      />
    </>
  );
}

export interface RenameAccountDialogProps {
  open: boolean;
  initialLabel: string;
  messages: HostMessageDict;
  onClose: () => void;
  onSubmit: (label: string | null) => Promise<void>;
}

export function RenameAccountDialog(props: RenameAccountDialogProps) {
  const [label, setLabel] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  createEffect(() => {
    if (props.open) {
      setLabel(props.initialLabel || "");
      setBusy(false);
    }
  });

  const handleSubmit = async (ev: Event) => {
    ev.preventDefault();
    if (busy()) return;
    setBusy(true);
    try {
      const trimmed = label().trim();
      await props.onSubmit(trimmed.length > 0 ? trimmed : null);
      props.onClose();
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
      testId="rename-account-dialog"
      title={props.messages.renameAccount}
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
              background: "var(--ui-primary)",
              color: "var(--ui-on-primary)",
            }}
            onClick={(e) => void handleSubmit(e)}
          >
            {props.messages.save}
          </button>
        </>
      }
    >
      <form id="rename-account-form" onSubmit={handleSubmit}>
        <input
          type="text"
          autofocus
          aria-label={props.messages.renameAccountPlaceholder}
          placeholder={props.messages.renameAccountPlaceholder}
          value={label()}
          onInput={(e) => setLabel(e.currentTarget.value)}
          class="w-full h-10 px-3.5 rounded-xl border text-sm"
          style={{
            background: "var(--ui-surface-low)",
            "border-color": "var(--ui-border)",
            color: "var(--ui-ink)",
          }}
        />
      </form>
    </TopLayerDialog>
  );
}

export interface RemoveAccountDialogProps {
  open: boolean;
  account?: AccountSessionInfo | null;
  isManagementHost?: boolean;
  messages: HostMessageDict;
  onClose: () => void;
  onConfirm: () => Promise<void>;
}

export function RemoveAccountDialog(props: RemoveAccountDialogProps) {
  const [busy, setBusy] = createSignal(false);

  return (
    <TopLayerDialog
      open={props.open}
      dismissible={false}
      testId="remove-account-dialog"
      title={props.messages.removeAccountTitle}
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
            {props.messages.removeLocalAccount}
          </button>
        </>
      }
    >
      <div class="space-y-3">
        <Show when={props.account}>
          {(acct) => (
            <div
              data-testid="remove-account-target"
              class="rounded-xl border px-3.5 py-2.5 text-sm space-y-0.5"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
              }}
            >
              <div class="font-semibold truncate">{accountDisplayLabel(acct(), 0)}</div>
              <Show when={acct().label?.trim() && acct().identity?.userHex}>
                <div class="host-mono text-xs truncate" style={{ color: "var(--ui-muted)" }}>
                  {shortHex(acct().identity!.userHex)}
                </div>
              </Show>
            </div>
          )}
        </Show>
        <Show when={props.isManagementHost}>
          <div
            role="alert"
            data-testid="remove-account-host-warning"
            class="rounded-xl px-3.5 py-2.5 text-sm font-medium leading-relaxed"
            style={{
              background: "var(--ui-error-container)",
              color: "var(--ui-on-error-container)",
            }}
          >
            {props.messages.removeAccountHostWarning}
          </div>
        </Show>
        <p class="text-sm leading-relaxed" style={{ color: "var(--ui-muted)" }}>
          {props.messages.removeAccountBody}
        </p>
      </div>
    </TopLayerDialog>
  );
}
