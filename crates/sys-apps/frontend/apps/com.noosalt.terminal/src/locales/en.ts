export const terminalEn = {
  title: "Terminal",
  connecting: "Starting shell session…",
  exited: (code: number | null) =>
    code === null ? "Session exited" : `Session exited (${code})`,
  restart: "Restart",
  unsupportedError: "Shell runtime is unavailable in this environment.",
  openError: "Failed to start shell session",
};

export type TerminalDict = typeof terminalEn;
