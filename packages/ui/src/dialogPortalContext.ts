import { createContext, useContext, type Accessor } from "solid-js";

/**
 * Provides the enclosing modal dialog content element as the portal mount target
 * for nested floating primitives (`NsSelect`, `NsPopover`, `NsDropdownMenu`, `NsTooltip`)
 * so dialog `aria-hidden` and focus/pointer traps never hide or block nested overlays.
 */
export const DialogPortalContext = createContext<
  Accessor<Node | undefined> | undefined
>(undefined);

export function useDialogPortalMount(): Accessor<Node | undefined> {
  const ctx = useContext(DialogPortalContext);
  return () => ctx?.();
}
