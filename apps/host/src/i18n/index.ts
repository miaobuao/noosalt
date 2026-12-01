import type { ClientLocale } from "../transport/types.ts";
import { enMessages, type HostMessageDict, type HostMessageKey } from "./en.ts";
import { zhMessages } from "./zh.ts";

export type ResolvedLocale = "en" | "zh";

export function resolveLocale(pref: ClientLocale): ResolvedLocale {
  if (pref === "zhCn") return "zh";
  if (pref === "enUs") return "en";
  try {
    const navLang = (navigator.language || "en").toLowerCase();
    return navLang.startsWith("zh") ? "zh" : "en";
  } catch {
    return "en";
  }
}

export function getMessages(locale: ResolvedLocale): HostMessageDict {
  return locale === "zh" ? zhMessages : enMessages;
}

export function formatMessage(
  dict: HostMessageDict,
  key: HostMessageKey,
  vars?: Record<string, string>,
): string {
  let out = dict[key];
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      out = out.replaceAll(`{${k}}`, v);
    }
  }
  return out;
}
