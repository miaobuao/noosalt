import { createSignal, onCleanup, type Accessor } from "solid-js";
import { getNoosalt, type AppEnv, type SessionMeta } from "@noosalt/sdk";

export function useNoosaltMeta(): Accessor<SessionMeta> {
  const api = getNoosalt();
  const [meta, setMeta] = createSignal<SessionMeta>(api.info());
  const off = api.onEnvChange((next) => {
    setMeta(next);
  });
  onCleanup(off);
  return meta;
}

export function useNoosaltEnv(): Accessor<AppEnv> {
  const meta = useNoosaltMeta();
  return () => meta().env || getNoosalt().env();
}

export function useLocale(): Accessor<"zh" | "en"> {
  const env = useNoosaltEnv();
  return () => (String(env().locale || "en").startsWith("zh") ? "zh" : "en");
}
