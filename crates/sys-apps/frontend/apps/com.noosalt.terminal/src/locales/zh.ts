import type { TerminalDict } from "./en";

export const terminalZh: TerminalDict = {
  title: "终端",
  connecting: "正在启动终端会话…",
  exited: (code: number | null) =>
    code === null ? "会话已结束" : `会话已结束（退出码 ${code}）`,
  restart: "重启会话",
  unsupportedError: "当前环境暂不支持终端运行时。",
  openError: "启动终端会话失败",
};
