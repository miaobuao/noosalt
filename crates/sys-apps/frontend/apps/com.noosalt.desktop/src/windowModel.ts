import { createSignal, type Accessor, type Setter } from "solid-js";
import type { LaunchedProcess, OpenTarget } from "@noosalt/sdk";
import type { NoosaltAppElement } from "./rpc/childHost";

export type LayoutMode = "single" | "split" | "float";

export interface WindowRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface DesktopWindowModel {
  pid: number;
  appId: string;
  builtIn: boolean;
  el: NoosaltAppElement;
  launch: Accessor<LaunchedProcess>;
  setLaunch: Setter<LaunchedProcess>;
  target: Accessor<OpenTarget | null>;
  setTarget: Setter<OpenTarget | null>;
  rect: Accessor<WindowRect>;
  setRect: Setter<WindowRect>;
  zIndex: Accessor<number>;
  setZIndex: Setter<number>;
  minimized: Accessor<boolean>;
  setMinimized: Setter<boolean>;
}

export function computeCascadeRect(
  index: number,
  hostWidth: number,
  hostHeight: number,
): WindowRect {
  const usableW = Math.max(380, hostWidth || 960);
  const usableH = Math.max(280, hostHeight || 620);
  const w = Math.min(Math.max(520, Math.round(usableW * 0.68)), usableW - 36);
  const h = Math.min(Math.max(380, Math.round(usableH * 0.74)), usableH - 36);
  const step = index % 6;
  const maxX = Math.max(16, usableW - w - 16);
  const maxY = Math.max(12, usableH - h - 16);
  const x = Math.min(24 + step * 28, maxX);
  const y = Math.min(18 + step * 24, maxY);
  return { x, y, w, h };
}

export function clampWindowRect(
  rect: WindowRect,
  hostWidth: number,
  hostHeight: number,
): WindowRect {
  const minW = 340;
  const minH = 240;
  const w = Math.min(Math.max(minW, rect.w), Math.max(minW, hostWidth));
  const h = Math.min(Math.max(minH, rect.h), Math.max(minH, hostHeight));
  const maxX = Math.max(0, hostWidth - w);
  const maxY = Math.max(0, hostHeight - h);
  const x = Math.min(Math.max(0, rect.x), maxX);
  const y = Math.min(Math.max(0, rect.y), maxY);
  return { x, y, w, h };
}

export function createWindowModel(
  initialLaunch: LaunchedProcess,
  initialTarget: OpenTarget | null,
  el: NoosaltAppElement,
  initialRect: WindowRect,
  initialZ: number,
): DesktopWindowModel {
  const [launch, setLaunch] = createSignal<LaunchedProcess>(initialLaunch);
  const [target, setTarget] = createSignal<OpenTarget | null>(initialTarget);
  const [rect, setRect] = createSignal<WindowRect>(initialRect);
  const [zIndex, setZIndex] = createSignal<number>(initialZ);
  const [minimized, setMinimized] = createSignal<boolean>(false);

  return {
    pid: initialLaunch.pid,
    appId: initialLaunch.appId,
    builtIn: !!initialLaunch.builtIn,
    el,
    launch,
    setLaunch,
    target,
    setTarget,
    rect,
    setRect,
    zIndex,
    setZIndex,
    minimized,
    setMinimized,
  };
}
