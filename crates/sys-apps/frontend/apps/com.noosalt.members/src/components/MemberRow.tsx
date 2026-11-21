import { Show } from "solid-js";
import type { MemberInfo } from "@noosalt/sdk";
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
    <div class="member-row member-row-virtual" data-member-id={props.member.userHex}>
      <div class="member-id ns-mono ns-truncate" title={props.member.userHex}>
        {formatHexGroups(props.member.userHex)}
      </div>
      <div class="member-badges">
        <Show when={props.isSelf}>
          <span class="ns-pill">{props.dict.you}</span>
        </Show>
        <span
          class={`ns-pill ${isOwner() ? "ns-pill-success" : "ns-pill-primary"}`}
        >
          {props.dict.roles[props.member.role] || props.member.role}
        </span>
        <button
          type="button"
          class="ns-icon-btn"
          title={props.copied ? props.dict.copied : props.dict.copyId}
          aria-label={props.copied ? props.dict.copied : props.dict.copyId}
          onClick={() => props.onCopy(props.member.userHex)}
        >
          <Show
            when={props.copied}
            fallback={
              <svg
                width="15"
                height="15"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <rect x="9" y="9" width="13" height="13" rx="2" />
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
              </svg>
            }
          >
            <svg
              width="15"
              height="15"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2.2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <polyline points="20 6 9 17 4 12" />
            </svg>
          </Show>
        </button>
      </div>
    </div>
  );
}
