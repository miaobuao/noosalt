import { storeEn } from "./en";
import { storeZh } from "./zh";

export type { StoreDict } from "./en";

export function getStoreDict(locale: "zh" | "en") {
  return locale === "zh" ? storeZh : storeEn;
}
