import { terminalEn, type TerminalDict } from "./en";
import { terminalZh } from "./zh";

export type { TerminalDict };

export function getTerminalDict(locale: "zh" | "en"): TerminalDict {
  return locale === "zh" ? terminalZh : terminalEn;
}
