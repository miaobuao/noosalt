import { filesEn } from "./en";
import { filesZh } from "./zh";

export type { FilesDict } from "./en";

export function getFilesDict(locale: "zh" | "en") {
  return locale === "zh" ? filesZh : filesEn;
}
