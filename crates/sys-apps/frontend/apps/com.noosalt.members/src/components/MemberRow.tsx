import { Show } from "solid-js";
import type { MemberInfo } from "@noosalt/sdk";
import { CheckIcon, CopyIcon, NsIconButton } from "@noosalt/ui";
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
  copied: boolean;
  dict: MembersDict;
  onCopy: (userHex: string) => void;
}

export function MemberRow(props: MemberRowProps) {
  const isOwner = () => !!props.member.isOwner || props.member.role === "Owner";

  return (
    <div
      class="box-border flex h-16 flex-nowrap items-center justify-between gap-3 rounded-ns-md border border-ns-border bg-ns-surface-low px-3.5 py-3"
      data-member-id={props.member.userHex}
    >
      <div
        class="ns-mono ns-truncate min-w-0 flex-1 text-[12.5px] font-semibold break-all text-ns-ink"
        title={props.member.userHex}
      >
        {formatHexGroups(props.member.userHex)}
      </div>
      <div class="inline-flex shrink-0 flex-wrap items-center justify-end gap-1.5">
        <Show when={props.isSelf}>
          <span class="ns-pill">{props.dict.you}</span>
        </Show>
        <span
          class={`ns-pill ${isOwner() ? "ns-pill-success" : "ns-pill-primary"}`}
        >
          {props.dict.roles[props.member.role] || props.member.role}
        </span>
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
            <CheckIcon size={15} strokeWidth={2.2} />
          </Show>
        </NsIconButton>
      </div>
    </div>
  );
}
