import { resolveLocalizedText, type InstanceRecord } from "@spacekernel/sdk";

/**
 * Resolves the canonical window title for an application instance.
 *
 * Priority:
 * 1. Live window title reported by the app via `window.setMeta`
 * 2. Initial launch/open target filename (`activeTarget.name`)
 * 3. Localized manifest display name
 */
export function resolveInstanceTitle(
  inst: InstanceRecord,
  locale: string,
): string {
  const custom = inst.windowTitle?.trim();
  if (custom) return custom;
  const targetName = inst.activeTarget?.name?.trim();
  if (targetName) return targetName;
  return resolveLocalizedText(inst.name, locale, inst.appId);
}
