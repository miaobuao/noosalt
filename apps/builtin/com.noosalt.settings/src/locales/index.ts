import { settingsEn, type SettingsDict } from "./en";
import { settingsZh } from "./zh";

export function getSettingsDict(locale: string): SettingsDict {
  return locale.toLowerCase().startsWith("zh") ? settingsZh : settingsEn;
}

export type { SettingsDict };
