import type { JSX } from "solid-js";
import { Show } from "solid-js";

export interface EmptyStateProps {
  id?: string;
  icon?: JSX.Element;
  title?: string;
  titleId?: string;
  actions?: JSX.Element;
}

export function EmptyState(props: EmptyStateProps) {
  return (
    <div class="ns-empty" id={props.id}>
      <Show when={props.icon}>
        <div class="ns-empty-icon">{props.icon}</div>
      </Show>
      <Show when={props.title}>
        <div class="ns-empty-title" id={props.titleId}>
          {props.title}
        </div>
      </Show>
      <Show when={props.actions}>
        <div class="ns-empty-actions">{props.actions}</div>
      </Show>
    </div>
  );
}
