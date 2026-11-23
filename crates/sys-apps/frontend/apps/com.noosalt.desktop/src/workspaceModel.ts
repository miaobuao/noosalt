import { createSignal, type Accessor, type Setter } from "solid-js";
import type { LaunchedProcess, OpenTarget } from "@noosalt/sdk";
import type { NoosaltAppElement } from "./rpc/childHost";

export type LayoutMode = "single" | "split";

export interface WorkspacePaneModel {
  pid: number;
  appId: string;
  builtIn: boolean;
  el: NoosaltAppElement;
  launch: Accessor<LaunchedProcess>;
  setLaunch: Setter<LaunchedProcess>;
  target: Accessor<OpenTarget | null>;
  setTarget: Setter<OpenTarget | null>;
}

export function createPaneModel(
  initialLaunch: LaunchedProcess,
  initialTarget: OpenTarget | null,
  el: NoosaltAppElement,
): WorkspacePaneModel {
  const [launch, setLaunch] = createSignal<LaunchedProcess>(initialLaunch);
  const [target, setTarget] = createSignal<OpenTarget | null>(initialTarget);

  return {
    pid: initialLaunch.pid,
    appId: initialLaunch.appId,
    builtIn: !!initialLaunch.builtIn,
    el,
    launch,
    setLaunch,
    target,
    setTarget,
  };
}
