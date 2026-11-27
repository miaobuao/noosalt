import { textEditorEn } from "./en";
import { textEditorZh } from "./zh";

export type { TextEditorDict } from "./en";

export function getTextEditorDict(locale: "zh" | "en") {
  return locale === "zh" ? textEditorZh : textEditorEn;
}
