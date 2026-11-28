import { Show } from "solid-js";
import { formatMemberDisplayParts, type MemberInfo } from "@spacekernel/sdk";
import { CheckIcon, CopyIcon, EditIcon, NsIconButton } from "@spacekernel/ui";
import type { MembersDict } from "../locales";

function formatHexGroups(hex: string): string {
  const clean = String(hex || "").trim();
  if (!clean) return "";
  const parts: string[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    parts.push(clean.slice(i, i + 4));
  }
  return parts.join(" ");
}

export interface MemberRowProps {
  member: MemberInfo;
  isSelf: boolean;
  canEditIdentity: boolean;
  copied: boolean;
  dict: MembersDict;
  onCopy: (userHex: string) => void;
  onEditSpaceNickname?: (member: MemberInfo) => void;
  onEditAlias?: (member: MemberInfo) => void;
}

export function MemberRow(props: MemberRowProps) {
  const isOwner = () => props.member.role === "Owner";
  const parts = () => formatMemberDisplayParts(props.member.userHex, props.member);
  const canEditSelfSpaceName = () =>
    props.isSelf && props.canEditIdentity && props.member.role !== "Viewer";
  const canEditMemberAlias = () => !props.isSelf && props.canEditIdentity;
  const secondarySubtitle = () => {
    if (props.member.localAlias && props.member.profileName) {
      return props.dict.aliasFromProfile(props.member.profileName);
    }
    if (props.isSelf && props.member.hasSpaceOverride) {
      return props.dict.spaceNicknameTag;
    }
    return null;
  };

  return (
    <div
      class="box-border flex h-16 flex-nowrap items-center justify-between gap-3 rounded-ui-md border border-ui-border bg-ui-surface-low px-3.5 py-2.5"
      data-member-id={props.member.userHex}
    >
      <div class="flex min-w-0 flex-1 flex-col justify-center gap-0.5" title={props.member.userHex}>
        <Show
          when={parts().name}
          fallback={
            <div class="ns-mono ns-truncate text-[0.7813rem] font-semibold text-ui-ink">
              {formatHexGroups(props.member.userHex)}
            </div>
          }
        >
          <div class="flex min-w-0 items-baseline gap-1.5">
            <bdi class="truncate text-[0.875rem] font-semibold text-ui-ink">
              {parts().name}
            </bdi>
            <span class="ns-mono shrink-0 text-[0.75rem] font-medium text-ui-muted">
              · {parts().fingerprint}
            </span>
          </div>
          <Show when={secondarySubtitle()}>
            {(sub) => (
              <div class="truncate text-[0.72rem] text-ui-muted">{sub()}</div>
            )}
          </Show>
        </Show>
      </div>
      <div class="inline-flex shrink-0 flex-nowrap items-center justify-end gap-1.5">
        <Show when={props.isSelf}>
          <span class="ns-pill">{props.dict.you}</span>
        </Show>
        <span
          class={`ns-pill ${isOwner() ? "ns-pill-success" : "ns-pill-primary"}`}
        >
          {props.dict.roles[props.member.role] || props.member.role}
        </span>
        <Show when={canEditSelfSpaceName()}>
          <NsIconButton
            size="sm"
            data-testid="edit-space-nickname-btn"
            title={props.dict.editSpaceNickname}
            aria-label={props.dict.editSpaceNickname}
            onClick={() => props.onEditSpaceNickname?.(props.member)}
          >
            <EditIcon size={15} strokeWidth={2} />
          </NsIconButton>
        </Show>
        <Show when={canEditMemberAlias()}>
          <NsIconButton
            size="sm"
            data-testid={`edit-alias-btn-${props.member.userHex.slice(0, 8)}`}
            title={props.dict.editAlias}
            aria-label={props.dict.editAlias}
            onClick={() => props.onEditAlias?.(props.member)}
          >
            <EditIcon size={15} strokeWidth={2} />
          </NsIconButton>
        </Show>
        <NsIconButton
          size="sm"
          title={props.copied ? props.dict.copied : props.dict.copyId}
          aria-label={props.copied ? props.dict.copied : props.dict.copyId}
          onClick={() => props.onCopy(props.member.userHex)}
        >
          <Show
            when={props.copied}
            fallback={<CopyIcon size={15} strokeWidth={2} />}
          >
            <span class="ns-anim-pop inline-flex text-ui-success">
              <CheckIcon size={15} strokeWidth={2.2} />
            </span>
          </Show>
        </NsIconButton>
      </div>
    </div>
  );
}
