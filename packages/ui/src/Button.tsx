import { splitProps, type JSX } from "solid-js";
import { cn } from "./cn";

export type NsButtonVariant = "primary" | "tonal" | "outlined" | "text" | "danger";
export type NsButtonSize = "xs" | "sm" | "md";

export interface NsButtonProps extends JSX.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: NsButtonVariant;
  size?: NsButtonSize;
}

const BUTTON_VARIANT_CLASS: Record<NsButtonVariant, string> = {
  primary:
    "border-transparent bg-ui-primary text-ui-on-primary shadow-[var(--ui-shadow-xs)] hover:brightness-106",
  tonal:
    "border-ui-border/70 bg-ui-secondary-container text-ui-on-secondary-container hover:border-ui-outline-variant hover:bg-ui-primary-container hover:text-ui-on-primary-container",
  outlined:
    "border-ui-outline-variant bg-ui-surface-elevated/70 text-ui-ink shadow-[var(--ui-shadow-xs)] hover:border-ui-outline hover:bg-ui-surface-low",
  text: "border-transparent bg-transparent text-ui-primary hover:bg-ui-surface-container px-2.5",
  danger:
    "border-transparent bg-ui-error text-ui-on-error shadow-[var(--ui-shadow-xs)] hover:brightness-105",
};

const BUTTON_SIZE_CLASS: Record<NsButtonSize, string> = {
  xs: "min-h-7 px-2.5 text-[0.75rem]",
  sm: "min-h-8 px-3 text-[0.8125rem]",
  md: "min-h-9 px-4 text-[0.8125rem]",
};

export function NsButton(props: NsButtonProps) {
  const [local, rest] = splitProps(props, ["variant", "size", "class", "type", "children"]);
  return (
    <button
      type={local.type ?? "button"}
      class={cn(
        "ns-touch-btn inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-ui-control border font-semibold whitespace-nowrap no-underline transition duration-140 active:not-disabled:scale-[0.985] disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary",
        BUTTON_SIZE_CLASS[local.size ?? "md"],
        BUTTON_VARIANT_CLASS[local.variant ?? "primary"],
        local.class,
      )}
      {...rest}
    >
      {local.children}
    </button>
  );
}

export type NsIconButtonVariant = "ghost" | "tonal" | "danger";

export interface NsIconButtonProps extends JSX.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: NsIconButtonVariant;
  size?: NsButtonSize;
}

const ICON_BTN_VARIANT_CLASS: Record<NsIconButtonVariant, string> = {
  ghost:
    "border-transparent bg-transparent text-ui-muted hover:bg-ui-surface-high hover:text-ui-ink",
  tonal:
    "border-ui-border/70 bg-ui-secondary-container text-ui-on-secondary-container hover:border-ui-outline-variant hover:bg-ui-primary-container hover:text-ui-on-primary-container",
  danger:
    "border-transparent bg-transparent text-ui-muted hover:bg-ui-error-container hover:text-ui-on-error-container",
};

const ICON_BTN_SIZE_CLASS: Record<NsButtonSize, string> = {
  xs: "h-7 w-7",
  sm: "h-8 w-8",
  md: "h-9 w-9",
};

export function NsIconButton(props: NsIconButtonProps) {
  const [local, rest] = splitProps(props, ["variant", "size", "class", "type", "children"]);
  return (
    <button
      type={local.type ?? "button"}
      class={cn(
        "ns-touch-icon-btn inline-flex shrink-0 cursor-pointer items-center justify-center rounded-ui-control border p-0 transition duration-140 disabled:cursor-not-allowed disabled:opacity-42 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary",
        ICON_BTN_SIZE_CLASS[local.size ?? "md"],
        ICON_BTN_VARIANT_CLASS[local.variant ?? "ghost"],
        local.class,
      )}
      {...rest}
    >
      {local.children}
    </button>
  );
}
