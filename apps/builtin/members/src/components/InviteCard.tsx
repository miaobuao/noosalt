import { For, Match, Show, Switch } from "solid-js";
import type { GrantableRole } from "@spacekernel/sdk";
import { NsButton, NsSelect, cn } from "@spacekernel/ui";
import type { MembersDict } from "../locales";

export type ExpiryUnit = "minutes" | "hours" | "days";

export type OpenMaxUsesDraft =
  | { kind: "single" }
  | { kind: "unlimited" }
  | { kind: "custom"; raw: string };

export type InviteAudienceDraft =
  | { kind: "open"; maxUses: OpenMaxUsesDraft }
  | { kind: "targeted"; targetUserHex: string };

export type InviteExpiryDraft =
  | { kind: "never" }
  | { kind: "1h" }
  | { kind: "24h" }
  | { kind: "7d" }
  | { kind: "custom"; raw: string; unit: ExpiryUnit };

export interface InviteCardProps {
  visible: boolean;
  roles: GrantableRole[];
  selectedRole: GrantableRole;
  audience: InviteAudienceDraft;
  expiry: InviteExpiryDraft;
  busy: boolean;
  lastInviteShortId: string | null;
  dict: MembersDict;
  onSelectRole: (role: GrantableRole) => void;
  onChangeAudience: (next: InviteAudienceDraft) => void;
  onChangeExpiry: (next: InviteExpiryDraft) => void;
  onCreateInvite: () => void;
}

const CHIP_BASE =
  "inline-flex cursor-pointer items-center rounded-full border px-[11px] py-[5px] text-[0.7813rem] transition disabled:cursor-not-allowed disabled:opacity-50";
const CHIP_ACTIVE =
  "border-ui-primary bg-ui-primary-container font-semibold text-ui-primary";
const CHIP_IDLE =
  "border-ui-border bg-ui-surface-low font-medium text-ui-ink hover:bg-ui-surface-container";

export function InviteCard(props: InviteCardProps) {
  const canSubmit = () =>
    !props.busy &&
    (props.audience.kind === "open" ||
      props.audience.targetUserHex.trim().length > 0);

  return (
    <section
      class={props.visible ? "ns-card ns-anim-slide-down flex flex-col gap-3" : "hidden"}
      id="inviteCard"
    >
      <div class="text-[0.875rem] font-bold text-ui-ink" id="inviteTitle">
        {props.dict.inviteTitle}
      </div>
      <div class="flex flex-wrap items-center justify-between gap-2.5">
        <div class="ns-segmented" id="roleSegmented" role="radiogroup">
          <For each={props.roles}>
            {(r) => (
              <button
                type="button"
                class={`ns-seg-btn${props.selectedRole === r ? " active" : ""}`}
                role="radio"
                aria-checked={props.selectedRole === r}
                data-invite-role={r}
                disabled={props.busy}
                onClick={() => props.onSelectRole(r)}
              >
                {props.dict.roles[r] || r}
              </button>
            )}
          </For>
        </div>
      </div>

      <div class="flex flex-col gap-2">
        <span class="text-[0.7188rem] font-semibold text-ui-muted">
          {props.dict.audienceLabel}
        </span>
        <div
          class="flex flex-wrap items-center gap-1.5"
          role="radiogroup"
          aria-label={props.dict.audienceLabel}
        >
          <button
            type="button"
            id="audienceOpenBtn"
            role="radio"
            aria-checked={props.audience.kind === "open"}
            class={cn(
              CHIP_BASE,
              props.audience.kind === "open" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => {
              if (props.audience.kind !== "open") {
                props.onChangeAudience({
                  kind: "open",
                  maxUses: { kind: "single" },
                });
              }
            }}
          >
            {props.dict.audienceOpen}
          </button>
          <button
            type="button"
            id="audienceTargetedBtn"
            role="radio"
            aria-checked={props.audience.kind === "targeted"}
            class={cn(
              CHIP_BASE,
              props.audience.kind === "targeted" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => {
              if (props.audience.kind !== "targeted") {
                props.onChangeAudience({ kind: "targeted", targetUserHex: "" });
              }
            }}
          >
            {props.dict.audienceTargeted}
          </button>
        </div>
        <Switch>
          <Match when={props.audience.kind === "targeted" ? props.audience : null}>
            {(targeted) => (
              <input
                type="text"
                class="ns-input ns-mono ns-anim-slide-down"
                id="expectedUserInput"
                placeholder={props.dict.expectedPlaceholder}
                autocomplete="off"
                spellcheck={false}
                value={targeted().targetUserHex}
                onInput={(e) =>
                  props.onChangeAudience({
                    kind: "targeted",
                    targetUserHex: e.currentTarget.value,
                  })
                }
              />
            )}
          </Match>
          <Match when={props.audience.kind === "open" ? props.audience : null}>
            {(openDraft) => (
              <>
                <span class="text-[0.7188rem] font-semibold text-ui-muted">
                  {props.dict.maxUsesLabel}
                </span>
                <div class="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    id="maxUsesSingleBtn"
                    class={cn(
                      CHIP_BASE,
                      openDraft().maxUses.kind === "single"
                        ? CHIP_ACTIVE
                        : CHIP_IDLE,
                    )}
                    disabled={props.busy}
                    onClick={() =>
                      props.onChangeAudience({
                        kind: "open",
                        maxUses: { kind: "single" },
                      })
                    }
                  >
                    {props.dict.maxUsesSingle}
                  </button>
                  <button
                    type="button"
                    id="maxUsesUnlimitedBtn"
                    class={cn(
                      CHIP_BASE,
                      openDraft().maxUses.kind === "unlimited"
                        ? CHIP_ACTIVE
                        : CHIP_IDLE,
                    )}
                    disabled={props.busy}
                    onClick={() =>
                      props.onChangeAudience({
                        kind: "open",
                        maxUses: { kind: "unlimited" },
                      })
                    }
                  >
                    {props.dict.maxUsesUnlimited}
                  </button>
                  <button
                    type="button"
                    id="maxUsesCustomBtn"
                    class={cn(
                      CHIP_BASE,
                      openDraft().maxUses.kind === "custom"
                        ? CHIP_ACTIVE
                        : CHIP_IDLE,
                    )}
                    disabled={props.busy}
                    onClick={() => {
                      const prev = openDraft().maxUses;
                      props.onChangeAudience({
                        kind: "open",
                        maxUses: {
                          kind: "custom",
                          raw: prev.kind === "custom" ? prev.raw : "5",
                        },
                      });
                    }}
                  >
                    {props.dict.maxUsesCustom}
                  </button>
                  <Show
                    when={(() => {
                      const mu = openDraft().maxUses;
                      return mu.kind === "custom" ? mu : null;
                    })()}
                  >
                    {(custom) => (
                      <input
                        type="number"
                        min="1"
                        class="ns-input ns-anim-pop min-h-[30px] w-[84px] px-2.5 py-1 text-[0.7813rem]"
                        id="customMaxUsesInput"
                        placeholder={props.dict.maxUsesPlaceholder}
                        value={custom().raw}
                        onInput={(e) =>
                          props.onChangeAudience({
                            kind: "open",
                            maxUses: {
                              kind: "custom",
                              raw: e.currentTarget.value,
                            },
                          })
                        }
                      />
                    )}
                  </Show>
                </div>
              </>
            )}
          </Match>
        </Switch>
      </div>

      <div class="flex flex-col gap-2">
        <span class="text-[0.7188rem] font-semibold text-ui-muted">
          {props.dict.expiryLabel}
        </span>
        <div class="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            class={cn(
              CHIP_BASE,
              props.expiry.kind === "never" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => props.onChangeExpiry({ kind: "never" })}
          >
            {props.dict.expiryNever}
          </button>
          <button
            type="button"
            class={cn(
              CHIP_BASE,
              props.expiry.kind === "1h" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => props.onChangeExpiry({ kind: "1h" })}
          >
            {props.dict.expiry1h}
          </button>
          <button
            type="button"
            class={cn(
              CHIP_BASE,
              props.expiry.kind === "24h" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => props.onChangeExpiry({ kind: "24h" })}
          >
            {props.dict.expiry24h}
          </button>
          <button
            type="button"
            class={cn(
              CHIP_BASE,
              props.expiry.kind === "7d" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => props.onChangeExpiry({ kind: "7d" })}
          >
            {props.dict.expiry7d}
          </button>
          <button
            type="button"
            class={cn(
              CHIP_BASE,
              props.expiry.kind === "custom" ? CHIP_ACTIVE : CHIP_IDLE,
            )}
            disabled={props.busy}
            onClick={() => {
              const cur = props.expiry;
              props.onChangeExpiry(
                cur.kind === "custom"
                  ? cur
                  : { kind: "custom", raw: "2", unit: "hours" },
              );
            }}
          >
            {props.dict.expiryCustom}
          </button>
          <Show when={props.expiry.kind === "custom" ? props.expiry : null}>
            {(custom) => (
              <>
                <input
                  type="number"
                  min="1"
                  class="ns-input ns-anim-pop min-h-[30px] w-[84px] px-2.5 py-1 text-[0.7813rem]"
                  id="customExpiryInput"
                  placeholder={props.dict.expiryPlaceholder}
                  value={custom().raw}
                  onInput={(e) =>
                    props.onChangeExpiry({
                      kind: "custom",
                      raw: e.currentTarget.value,
                      unit: custom().unit,
                    })
                  }
                />
                <NsSelect<ExpiryUnit>
                  id="expiryUnitSelect"
                  value={custom().unit}
                  onChange={(unit) =>
                    props.onChangeExpiry({
                      kind: "custom",
                      raw: custom().raw,
                      unit,
                    })
                  }
                  options={[
                    { value: "minutes", label: props.dict.unitMinutes },
                    { value: "hours", label: props.dict.unitHours },
                    { value: "days", label: props.dict.unitDays },
                  ]}
                  triggerClass="min-h-[30px] py-1 px-2.5 text-[0.7813rem]"
                />
              </>
            )}
          </Show>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2.5">
        <div
          class={
            props.lastInviteShortId
              ? "ns-banner rounded-ui-md border border-ui-border"
              : "hidden"
          }
          id="inviteStatus"
        >
          <Show when={props.lastInviteShortId}>
            {(shortId) => props.dict.inviteCreated(shortId())}
          </Show>
        </div>
        <span class="flex-1" />
        <NsButton
          variant="primary"
          id="createInviteBtn"
          disabled={!canSubmit()}
          onClick={() => props.onCreateInvite()}
        >
          {props.dict.createInvite}
        </NsButton>
      </div>
    </section>
  );
}
