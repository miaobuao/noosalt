import { en, type WorkbenchDict } from "./en";
import { zh } from "./zh";

export type { WorkbenchDict };

export function getWorkbenchDict(locale: string): WorkbenchDict {
  return locale.toLowerCase().startsWith("zh") ? zh : en;
}
