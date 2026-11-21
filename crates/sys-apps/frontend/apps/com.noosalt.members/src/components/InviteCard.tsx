import { For, Show } from "solid-js";
import type { GrantAudienceKind, MemberRole } from "@noosalt/sdk";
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

export function InviteCard(props: InviteCardProps) {
  return (
    <section
      class={`ns-card invite-card${props.visible ? "" : " hidden"}`}
      id="inviteCard"
    >
      <div class="card-title" id="inviteTitle">
        {props.dict.inviteTitle}
      </div>
      <div class="invite-controls">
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

      <div class="restrict-row">
        <span class="invite-field-label">{props.dict.audienceLabel}</span>
        <div class="chip-row" role="radiogroup">
          <button
            type="button"
            id="audienceOpenBtn"
            class={`ns-chip${props.audience === "open" ? " active" : ""}`}
            disabled={props.busy}
            onClick={() => props.onSelectAudience("open")}
          >
            {props.dict.audienceOpen}
          </button>
          <button
            type="button"
            id="audienceTargetedBtn"
            class={`ns-chip${props.audience === "targeted" ? " active" : ""}`}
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
              <span class="invite-field-label">{props.dict.maxUsesLabel}</span>
              <div class="chip-row">
                <button
                  type="button"
                  id="maxUsesSingleBtn"
                  class={`ns-chip${props.maxUsesPreset === "single" ? " active" : ""}`}
                  disabled={props.busy}
                  onClick={() => props.onSelectMaxUsesPreset("single")}
                >
                  {props.dict.maxUsesSingle}
                </button>
                <button
                  type="button"
                  id="maxUsesUnlimitedBtn"
                  class={`ns-chip${props.maxUsesPreset === "unlimited" ? " active" : ""}`}
                  disabled={props.busy}
                  onClick={() => props.onSelectMaxUsesPreset("unlimited")}
                >
                  {props.dict.maxUsesUnlimited}
                </button>
                <button
                  type="button"
                  id="maxUsesCustomBtn"
                  class={`ns-chip${props.maxUsesPreset === "custom" ? " active" : ""}`}
                  disabled={props.busy}
                  onClick={() => props.onSelectMaxUsesPreset("custom")}
                >
                  {props.dict.maxUsesCustom}
                </button>
                <Show when={props.maxUsesPreset === "custom"}>
                  <input
                    type="number"
                    min="1"
                    class="ns-input inline-number-input"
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

      <div class="restrict-row">
        <span class="invite-field-label">{props.dict.expiryLabel}</span>
        <div class="chip-row">
          <button
            type="button"
            class={`ns-chip${props.expiryPreset === "never" ? " active" : ""}`}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("never")}
          >
            {props.dict.expiryNever}
          </button>
          <button
            type="button"
            class={`ns-chip${props.expiryPreset === "1h" ? " active" : ""}`}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("1h")}
          >
            {props.dict.expiry1h}
          </button>
          <button
            type="button"
            class={`ns-chip${props.expiryPreset === "24h" ? " active" : ""}`}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("24h")}
          >
            {props.dict.expiry24h}
          </button>
          <button
            type="button"
            class={`ns-chip${props.expiryPreset === "7d" ? " active" : ""}`}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("7d")}
          >
            {props.dict.expiry7d}
          </button>
          <button
            type="button"
            class={`ns-chip${props.expiryPreset === "custom" ? " active" : ""}`}
            disabled={props.busy}
            onClick={() => props.onSelectExpiryPreset("custom")}
          >
            {props.dict.expiryCustom}
          </button>
          <Show when={props.expiryPreset === "custom"}>
            <input
              type="number"
              min="1"
              class="ns-input inline-number-input"
              id="customExpiryInput"
              placeholder={props.dict.expiryPlaceholder}
              value={props.customExpiry}
              onInput={(e) => props.onCustomExpiryInput(e.currentTarget.value)}
            />
            <select
              class="unit-select"
              id="expiryUnitSelect"
              value={props.expiryUnit}
              onChange={(e) =>
                props.onSelectExpiryUnit(e.currentTarget.value as ExpiryUnit)
              }
            >
              <option value="minutes">{props.dict.unitMinutes}</option>
              <option value="hours">{props.dict.unitHours}</option>
              <option value="days">{props.dict.unitDays}</option>
            </select>
          </Show>
        </div>
      </div>

      <div class="invite-controls">
        <div
          class={`ns-banner status-box${props.lastInviteShortId ? "" : " hidden"}`}
          id="inviteStatus"
        >
          <Show when={props.lastInviteShortId}>
            {(shortId) => props.dict.inviteCreated(shortId())}
          </Show>
        </div>
        <span style={{ flex: "1" }} />
        <button
          type="button"
          class="ns-btn ns-btn-primary"
          id="createInviteBtn"
          disabled={props.busy}
          onClick={() => props.onCreateInvite()}
        >
          {props.dict.createInvite}
        </button>
      </div>
    </section>
  );
}
