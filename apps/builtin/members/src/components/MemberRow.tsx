import { For, Show, createMemo } from "solid-js";
import {
  formatMemberDisplayParts,
  type GrantableRole,
  type MemberInfo,
  type MemberRole,
} from "@spacekernel/sdk";
import {
  CheckIcon,
  CopyIcon,
  CrownIcon,
  EditIcon,
  EllipsisIcon,
  MemberAvatar,
  NsDropdownMenu,
  NsDropdownMenuContent,
  NsDropdownMenuItem,
  NsDropdownMenuSeparator,
  NsDropdownMenuTrigger,
  NsIconButton,
  UserCogIcon,
  UserMinusIcon,
} from "@spacekernel/ui";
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
  avatarUrl?: string | null;
  isSelf: boolean;
  canEditSpaceProfile: boolean;
  canEditAlias: boolean;
  canGovern: boolean;
  callerRole?: MemberRole;
  governanceBusy?: boolean;
  copied: boolean;
  dict: MembersDict;
  onCopy: (userHex: string) => void;
  onEditSpaceProfile?: (member: MemberInfo) => void;
  onEditAlias?: (member: MemberInfo) => void;
  onSetRole?: (member: MemberInfo, role: GrantableRole) => void;
  onRemoveMember?: (member: MemberInfo) => void;
  onTransferOwnership?: (member: MemberInfo) => void;
}

export function MemberRow(props: MemberRowProps) {
  const isOwner = () => props.member.role === "Owner";
  const parts = () => formatMemberDisplayParts(props.member.userHex, props.member);
  const canEditSelfSpaceProfile = () =>
    props.isSelf && props.canEditSpaceProfile && props.member.role !== "Viewer";
  const canEditMemberAlias = () => !props.isSelf && props.canEditAlias;

  const assignableRoles = createMemo<GrantableRole[]>(() => {
    if (!props.canGovern || props.isSelf || props.member.role === "Owner") {
      return [];
    }
    if (props.callerRole === "Owner") {
      return (["Manager", "Editor", "Viewer"] as GrantableRole[]).filter(
        (r) => r !== props.member.role,
      );
    }
    if (
      props.callerRole === "Manager" &&
      (props.member.role === "Editor" || props.member.role === "Viewer")
    ) {
      return (["Editor", "Viewer"] as GrantableRole[]).filter(
        (r) => r !== props.member.role,
      );
    }
    return [];
  });

  const canTransfer = createMemo(
    () =>
      props.canGovern &&
      !props.isSelf &&
      props.callerRole === "Owner" &&
      props.member.role !== "Owner",
  );

  const canRemove = createMemo(() => {
    if (!props.canGovern || props.isSelf || props.member.role === "Owner") {
      return false;
    }
    if (props.callerRole === "Owner") return true;
    return (
      props.callerRole === "Manager" &&
      (props.member.role === "Editor" || props.member.role === "Viewer")
    );
  });

  const hasGovernanceActions = createMemo(
    () => assignableRoles().length > 0 || canTransfer() || canRemove(),
  );

  const secondarySubtitle = () => {
    if (props.member.localAlias && props.member.profileName) {
      return props.dict.aliasFromProfile(props.member.profileName);
    }
    if (
      props.isSelf &&
      (props.member.hasSpaceNameOverride || props.member.hasSpaceAvatarOverride)
    ) {
      return props.dict.spaceNicknameTag;
    }
    return null;
  };

  return (
    <div
      class="box-border flex min-h-16 flex-row items-center justify-between gap-3 rounded-ui-md border border-ui-border bg-ui-surface-low px-3.5 py-2.5 max-[540px]:min-h-0 max-[540px]:flex-col max-[540px]:items-stretch max-[540px]:gap-2.5 max-[540px]:py-3"
      data-member-id={props.member.userHex}
    >
      <div
        class="flex min-w-0 flex-1 items-center gap-3"
        title={props.member.userHex}
      >
        <MemberAvatar
          userHex={props.member.userHex}
          name={parts().name}
          src={props.avatarUrl}
          size={36}
        />
        <div class="flex min-w-0 flex-1 flex-col justify-center gap-0.5">
          <Show
            when={parts().name}
            fallback={
              <div class="ns-mono ns-truncate text-[0.7813rem] font-semibold text-ui-ink">
                {formatHexGroups(props.member.userHex)}
              </div>
            }
          >
            <div class="flex min-w-0 items-baseline gap-1.5">
              <bdi class="min-w-0 truncate text-[0.875rem] font-semibold text-ui-ink">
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
      </div>

      <div class="inline-flex shrink-0 flex-nowrap items-center justify-end gap-1.5 max-[540px]:flex max-[540px]:w-full max-[540px]:justify-between max-[540px]:border-t max-[540px]:border-ui-border/45 max-[540px]:pt-2">
        <div class="inline-flex flex-wrap items-center gap-1.5">
          <Show when={props.isSelf}>
            <span class="ns-pill">{props.dict.you}</span>
          </Show>
          <span
            class={`ns-pill ${isOwner() ? "ns-pill-success" : "ns-pill-primary"}`}
          >
            {props.dict.roles[props.member.role] || props.member.role}
          </span>
        </div>
        <div class="inline-flex shrink-0 items-center gap-1">
          <Show when={canEditSelfSpaceProfile()}>
            <NsIconButton
              size="sm"
              data-testid="edit-space-nickname-btn"
              title={props.dict.editSpaceNickname}
              aria-label={props.dict.editSpaceNickname}
              onClick={() => props.onEditSpaceProfile?.(props.member)}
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

          <Show when={hasGovernanceActions()}>
            <NsDropdownMenu placement="bottom-end" gutter={4}>
              <NsDropdownMenuTrigger
                type="button"
                disabled={props.governanceBusy}
                data-testid={`member-governance-btn-${props.member.userHex.slice(0, 8)}`}
                title={props.dict.memberActions}
                aria-label={props.dict.memberActions}
                class="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ui-control border border-transparent bg-transparent text-ui-muted transition duration-140 hover:bg-ui-surface-high hover:text-ui-ink disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary"
              >
                <EllipsisIcon size={15} strokeWidth={2} />
              </NsDropdownMenuTrigger>
              <NsDropdownMenuContent>
                <For each={assignableRoles()}>
                  {(nextRole) => (
                    <NsDropdownMenuItem
                      data-testid={`member-set-role-${nextRole.toLowerCase()}`}
                      onSelect={() => props.onSetRole?.(props.member, nextRole)}
                    >
                      <UserCogIcon size={14} class="shrink-0 text-ui-muted" />
                      <span>
                        {props.dict.changeRoleTo(props.dict.roles[nextRole] || nextRole)}
                      </span>
                    </NsDropdownMenuItem>
                  )}
                </For>
                <Show when={canTransfer()}>
                  <Show when={assignableRoles().length > 0}>
                    <NsDropdownMenuSeparator />
                  </Show>
                  <NsDropdownMenuItem
                    data-testid="member-transfer-ownership-item"
                    onSelect={() => props.onTransferOwnership?.(props.member)}
                  >
                    <CrownIcon size={14} class="shrink-0 text-ui-primary" />
                    <span>{props.dict.transferOwnership}</span>
                  </NsDropdownMenuItem>
                </Show>
                <Show when={canRemove()}>
                  <Show when={assignableRoles().length > 0 || canTransfer()}>
                    <NsDropdownMenuSeparator />
                  </Show>
                  <NsDropdownMenuItem
                    data-testid="member-remove-item"
                    class="text-ui-error data-[highlighted]:bg-ui-error-container data-[highlighted]:text-ui-on-error-container"
                    onSelect={() => props.onRemoveMember?.(props.member)}
                  >
                    <UserMinusIcon size={14} class="shrink-0" />
                    <span>{props.dict.removeMember}</span>
                  </NsDropdownMenuItem>
                </Show>
              </NsDropdownMenuContent>
            </NsDropdownMenu>
          </Show>
        </div>
      </div>
    </div>
  );
}
