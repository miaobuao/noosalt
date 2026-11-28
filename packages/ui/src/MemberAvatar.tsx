import { Show, createEffect, createMemo, createSignal } from "solid-js";
import {
  resolveMemberAvatarInitials,
  resolveMemberAvatarTone,
} from "./avatar";
import { cn } from "./cn";

export interface MemberAvatarProps {
  /** Stable member identity hex used to derive the deterministic color tone. */
  userHex: string;
  /** Optional member display name (used for initials when no custom image is set). */
  name?: string | null;
  /** Optional custom avatar image URL; falls back seamlessly to hash monogram on error. */
  src?: string | null;
  /** Diameter in CSS pixels (default 28). */
  size?: number;
  class?: string;
  title?: string;
}

export function MemberAvatar(props: MemberAvatarProps) {
  const [imgFailed, setImgFailed] = createSignal(false);

  createEffect(() => {
    props.src;
    setImgFailed(false);
  });

  const tone = createMemo(() => resolveMemberAvatarTone(props.userHex));
  const initials = createMemo(() =>
    resolveMemberAvatarInitials(props.name, props.userHex),
  );
  const size = () => Math.max(16, Math.round(props.size ?? 28));
  const fontSize = () => {
    const s = size();
    const info = initials();
    if (info.isHexFallback) return Math.max(9, Math.round(s * 0.36));
    if (info.text.length >= 2) return Math.max(10, Math.round(s * 0.38));
    return Math.max(11, Math.round(s * 0.45));
  };

  const showImage = () => Boolean(props.src) && !imgFailed();

  return (
    <span
      class={cn("ns-member-avatar", props.class)}
      data-avatar-tone={tone()}
      data-testid="member-avatar"
      title={props.title}
      aria-hidden="true"
      style={{
        width: `${size()}px`,
        height: `${size()}px`,
        "font-size": `${fontSize()}px`,
      }}
    >
      <Show
        when={showImage()}
        fallback={
          <span
            class={
              initials().isHexFallback
                ? "ns-member-avatar-text ns-mono"
                : "ns-member-avatar-text"
            }
          >
            {initials().text}
          </span>
        }
      >
        <img
          src={props.src!}
          alt=""
          class="ns-member-avatar-img"
          decoding="async"
          loading="lazy"
          onError={() => setImgFailed(true)}
        />
      </Show>
    </span>
  );
}
