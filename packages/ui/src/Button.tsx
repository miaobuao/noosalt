import { splitProps, type JSX } from "solid-js";
import { cn } from "./cn";

export type NsButtonVariant = "primary" | "tonal" | "outlined" | "text" | "danger";
export type NsButtonSize = "sm" | "md";

export interface NsButtonProps extends JSX.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: NsButtonVariant;
  size?: NsButtonSize;
}

const BUTTON_VARIANT_CLASS: Record<NsButtonVariant, string> = {
  primary: "bg-ns-primary text-ns-on-primary hover:brightness-106",
  tonal:
    "bg-ns-secondary-container text-ns-on-secondary-container hover:bg-ns-primary-container hover:text-ns-on-primary-container",
  outlined:
    "border border-ns-outline-variant bg-transparent text-ns-ink hover:border-ns-outline hover:bg-ns-surface-low",
  text: "bg-transparent text-ns-primary hover:bg-ns-surface-container px-3",
  danger: "bg-ns-error text-ns-on-error hover:brightness-105",
};

const BUTTON_SIZE_CLASS: Record<NsButtonSize, string> = {
  sm: "min-h-8 px-3.5 text-[12.5px]",
  md: "min-h-9 px-4 text-[12.5px]",
};

export function NsButton(props: NsButtonProps) {
  const [local, rest] = splitProps(props, ["variant", "size", "class", "type", "children"]);
  return (
    <button
      type={local.type ?? "button"}
      class={cn(
        "inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-ns-pill font-semibold whitespace-nowrap no-underline transition duration-140 active:not-disabled:scale-[0.985] disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ns-primary",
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
  ghost: "bg-transparent text-ns-muted hover:bg-ns-surface-high hover:text-ns-ink",
  tonal:
    "bg-ns-secondary-container text-ns-on-secondary-container hover:bg-ns-primary-container hover:text-ns-on-primary-container",
  danger:
    "bg-transparent text-ns-muted hover:bg-ns-error-container hover:text-ns-on-error-container",
};

export function NsIconButton(props: NsIconButtonProps) {
  const [local, rest] = splitProps(props, ["variant", "size", "class", "type", "children"]);
  return (
    <button
      type={local.type ?? "button"}
      class={cn(
        "inline-flex shrink-0 cursor-pointer items-center justify-center rounded-ns-pill p-0 transition duration-140 disabled:cursor-not-allowed disabled:opacity-42 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ns-primary",
        local.size === "sm" ? "h-8 w-8" : "h-9 w-9",
        ICON_BTN_VARIANT_CLASS[local.variant ?? "ghost"],
        local.class,
      )}
      {...rest}
    >
      {local.children}
    </button>
  );
}
