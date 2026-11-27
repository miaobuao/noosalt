import { membersEn } from "./en";
import { membersZh } from "./zh";

export type { MembersDict } from "./en";

export function getMembersDict(locale: "zh" | "en") {
  return locale === "zh" ? membersZh : membersEn;
}
