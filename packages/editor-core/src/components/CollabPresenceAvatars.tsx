import { For, Show, createMemo } from "solid-js";
import type { CollabPeer } from "../collab";

export interface CollabPresenceAvatarsProps {
  peers: CollabPeer[];
  label: (count: number) => string;
  compact?: boolean;
  class?: string;
  testId?: string;
}

function peerInitials(name: string): string {
  const clean = name.trim();
  if (!clean) return "?";
  const parts = clean.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0]![0] ?? ""}${parts[1]![0] ?? ""}`.toUpperCase();
  }
  return Array.from(clean).slice(0, 2).join("").toUpperCase();
}

export function CollabPresenceAvatars(props: CollabPresenceAvatarsProps) {
  const maxVisible = () => (props.compact ? 2 : 3);
  const visiblePeers = createMemo(() => props.peers.slice(0, maxVisible()));
  const overflowCount = createMemo(() => Math.max(0, props.peers.length - maxVisible()));
  const tooltipText = createMemo(() => {
    const names = props.peers.map((p) => p.name).join(", ");
    return names ? `${props.label(props.peers.length)} · ${names}` : props.label(props.peers.length);
  });

  return (
    <Show when={props.peers.length > 0}>
      <div
        class={`shrink-0 items-center rounded-full bg-ui-surface-high/75 font-medium text-ui-ink-subtle ${
          props.compact ? "gap-1 px-1 py-px text-[10px]" : "gap-1.5 px-1.5 py-0.5 text-[11px]"
        } ${props.class ?? "inline-flex"}`}
        title={tooltipText()}
        aria-label={tooltipText()}
        data-testid={props.testId ?? "collab-presence-avatars"}
      >
        <span class={`relative flex shrink-0 ${props.compact ? "h-1.5 w-1.5" : "h-2 w-2"}`}>
          <span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-500/60" />
          <span
            class={`relative inline-flex rounded-full bg-emerald-500 ${
              props.compact ? "h-1.5 w-1.5" : "h-2 w-2"
            }`}
          />
        </span>
        <div class="flex items-center -space-x-1.5">
          <For each={visiblePeers()}>
            {(peer) => (
              <span
                class={`inline-flex items-center justify-center rounded-full font-bold text-white ring-1.5 ring-ui-surface ${
                  props.compact ? "h-4 w-4 text-[8px]" : "h-5 w-5 text-[9px]"
                }`}
                style={{ "background-color": peer.color }}
                title={peer.name}
              >
                {peerInitials(peer.name)}
              </span>
            )}
          </For>
          <Show when={overflowCount() > 0}>
            <span
              class={`inline-flex items-center justify-center rounded-full bg-ui-surface-highest px-1 font-semibold text-ui-ink ring-1.5 ring-ui-surface ${
                props.compact ? "h-4 min-w-4 text-[8px]" : "h-5 min-w-5 text-[9px]"
              }`}
            >
              +{overflowCount()}
            </span>
          </Show>
        </div>
      </div>
    </Show>
  );
}
