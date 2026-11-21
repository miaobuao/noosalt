import { desktopEn } from "./en";
import { desktopZh } from "./zh";

export type { DesktopDict } from "./en";

export function getDesktopDict(locale: "zh" | "en") {
  return locale === "zh" ? desktopZh : desktopEn;
}
