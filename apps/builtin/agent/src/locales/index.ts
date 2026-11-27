import { useLocale } from "@spacekernel/sdk-solid";
import { en, type AgentMessages } from "./en";
import { zh } from "./zh";

export type { AgentMessages };

export function useMessages(): () => AgentMessages {
  const locale = useLocale();
  return () => (locale() === "zh" ? zh : en);
}
