import { For, Show } from "solid-js";
import type { GrantAudienceKind, MemberRole } from "@noosalt/sdk";
import { NsButton, NsSelect, cn } from "@noosalt/ui";
import type { MembersDict } from "../locales";

export type MaxUsesPreset = "single" | "unlimited" | "custom";
export type ExpiryPreset = "never" | "1h" | "24h" | "7d" | "custom";
export type ExpiryUnit = "minutes" | "hours" | "days";

export interface InviteCardProps {
  visible: boolean;
  roles: MemberRole[];
  selectedRole: MemberRole;
  audience: GrantAudienceKind;
  expectedUserHex: string;
  maxUsesPreset: MaxUsesPreset;
  customMaxUses: string;
  expiryPreset: ExpiryPreset;
  customExpiry: string;
  expiryUnit: ExpiryUnit;
  busy: boolean;
  lastInviteShortId: string | null;
  dict: MembersDict;
  onSelectRole: (role: MemberRole) => void;
  onSelectAudience: (audience: GrantAudienceKind) => void;
  onExpectedInput: (val: string) => void;
  onSelectMaxUsesPreset: (preset: MaxUsesPreset) => void;
  onCustomMaxUsesInput: (val: string) => void;
  onSelectExpiryPreset: (preset: ExpiryPreset) => void;
  onCustomExpiryInput: (val: string) => void;
  onSelectExpiryUnit: (unit: ExpiryUnit) => void;
  onCreateInvite: () => void;
}

const CHIP_BASE =
  "inline-flex cursor-pointer items-center rounded-full border px-[11px] py-[5px] text-[12.5px] transition disabled:cursor-not-allowed disabled:opacity-50";
const CHIP_ACTIVE =
  "border-ns-primary bg-ns-primary-container font-semibold text-ns-primary";
const CHIP_IDLE =
  "border-ns-border bg-ns-surface-low font-medium text-ns-ink hover:bg-ns-surface-container";

export function InviteCard(props: InviteCardProps) {
  return (
    <section
      class={props.visible ? "ns-card flex flex-col gap-3" : "hidden"}
      id="inviteCard"
    >
      <div class="text-[14px] font-bold text-ns-ink" id="inviteTitle">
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
        <span class="text-[11.5px] font-semibold text-ns-muted">
          {props.dict.audienceLabel}
        </span>
        <div class="flex flex-wrap items-center gap-1.5" role="radiogroup">
          <button
            type="button"
            id="audienceOpenBtn"
            class={cn(CHIP_BASE, props.audience === "open" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectAudience("open")}
          >
            {props.dict.audienceOpen}
          </button>
          <button
            type="button"
            id="audienceTargetedBtn"
            class={cn(CHIP_BASE, props.audience === "targeted" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectAudience("targeted")}
          >
            {props.dict.audienceTargeted}
          </button>
        </div>
        <Show
          when={props.audience === "targeted"}
          fallback={
            <>
              <span class="text-[11.5px] font-semibold text-ns-muted">
                {props.dict.maxUsesLabel}
              </span>
              <div class="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  id="maxUsesSingleBtn"
                  class={cn(
                    CHIP_BASE,
                    props.maxUsesPreset === "single" ? CHIP_ACTIVE : CHIP_IDLE,
                  )}
                  disabled={props.busy}
                  onClick={() => props.onSelectMaxUsesPreset("single")}
                >
                  {props.dict.maxUsesSingle}
                </button>
                <button
                  type="button"
                  id="maxUsesUnlimitedBtn"
                  class={cn(
                    CHIP_BASE,
                    props.maxUsesPreset === "unlimited" ? CHIP_ACTIVE : CHIP_IDLE,
                  )}
                  disabled={props.busy}
                  onClick={() => props.onSelectMaxUsesPreset("unlimited")}
                >
                  {props.dict.maxUsesUnlimited}
                </button>
                <button
                  type="button"
                  id="maxUsesCustomBtn"
                  class={cn(
                    CHIP_BASE,
                    props.maxUsesPreset === "custom" ? CHIP_ACTIVE : CHIP_IDLE,
                  )}
                  disabled={props.busy}
                  onClick={() => props.onSelectMaxUsesPreset("custom")}
                >
                  {props.dict.maxUsesCustom}
                </button>
                <Show when={props.maxUsesPreset === "custom"}>
                  <input
                    type="number"
                    min="1"
                    class="ns-input min-h-[30px] w-[84px] px-2.5 py-1 text-[12.5px]"
                    id="customMaxUsesInput"
                    placeholder={props.dict.maxUsesPlaceholder}
                    value={props.customMaxUses}
                    onInput={(e) => props.onCustomMaxUsesInput(e.currentTarget.value)}
                  />
                </Show>
              </div>
            </>
          }
        >
          <input
            type="text"
            class="ns-input ns-mono"
            id="expectedUserInput"
            placeholder={props.dict.expectedPlaceholder}
            autocomplete="off"
            spellcheck={false}
            value={props.expectedUserHex}
            onInput={(e) => props.onExpectedInput(e.currentTarget.value)}
          />
        </Show>
      </div>

      <div class="flex flex-col gap-2">
        <span class="text-[11.5px] font-semibold text-ns-muted">
          {props.dict.expiryLabel}
        </span>
        <div class="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            class={cn(CHIP_BASE, props.expiryPreset === "never" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("never")}
          >
            {props.dict.expiryNever}
          </button>
          <button
            type="button"
            class={cn(CHIP_BASE, props.expiryPreset === "1h" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("1h")}
          >
            {props.dict.expiry1h}
          </button>
          <button
            type="button"
            class={cn(CHIP_BASE, props.expiryPreset === "24h" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("24h")}
          >
            {props.dict.expiry24h}
          </button>
          <button
            type="button"
            class={cn(CHIP_BASE, props.expiryPreset === "7d" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("7d")}
          >
            {props.dict.expiry7d}
          </button>
          <button
            type="button"
            class={cn(CHIP_BASE, props.expiryPreset === "custom" ? CHIP_ACTIVE : CHIP_IDLE)}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("custom")}
          >
            {props.dict.expiryCustom}
          </button>
          <Show when={props.expiryPreset === "custom"}>
            <input
              type="number"
              min="1"
              class="ns-input min-h-[30px] w-[84px] px-2.5 py-1 text-[12.5px]"
              id="customExpiryInput"
              placeholder={props.dict.expiryPlaceholder}
              value={props.customExpiry}
              onInput={(e) => props.onCustomExpiryInput(e.currentTarget.value)}
            />
            <NsSelect<ExpiryUnit>
              id="expiryUnitSelect"
              value={props.expiryUnit}
              onChange={(unit) => props.onSelectExpiryUnit(unit)}
              options={[
                { value: "minutes", label: props.dict.unitMinutes },
                { value: "hours", label: props.dict.unitHours },
                { value: "days", label: props.dict.unitDays },
              ]}
              triggerClass="min-h-[30px] py-1 px-2.5 text-[12.5px]"
            />
          </Show>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2.5">
        <div
          class={
            props.lastInviteShortId
              ? "ns-banner rounded-ns-md border border-ns-border"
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
          disabled={props.busy}
          onClick={() => props.onCreateInvite()}
        >
          {props.dict.createInvite}
        </NsButton>
      </div>
    </section>
  );
}
