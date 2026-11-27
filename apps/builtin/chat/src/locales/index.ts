import { chatEn } from "./en";
import { chatZh } from "./zh";

export type { ChatDict } from "./en";

export function getChatDict(locale: "zh" | "en") {
  return locale === "zh" ? chatZh : chatEn;
}
