import { createSignal, onCleanup, type Accessor } from "solid-js";
import { getSpaceKernel, type AppEnv, type SessionMeta } from "@spacekernel/sdk";

export function useSpaceKernelMeta(): Accessor<SessionMeta> {
  const api = getSpaceKernel();
  const [meta, setMeta] = createSignal<SessionMeta>(api.info());
  const off = api.onEnvChange((next) => {
    setMeta(next);
  });
  onCleanup(off);
  return meta;
}

export function useSpaceKernelEnv(): Accessor<AppEnv> {
  const meta = useSpaceKernelMeta();
  return () => meta().env;
}

export function useLocale(): Accessor<"zh" | "en"> {
  const env = useSpaceKernelEnv();
  return () => (String(env().locale || "en").startsWith("zh") ? "zh" : "en");
}
