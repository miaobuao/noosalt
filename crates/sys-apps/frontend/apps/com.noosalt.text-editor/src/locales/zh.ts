import type { TextEditorDict } from "./en";

export const textEditorZh: TextEditorDict = {
  untitled: "未命名",
  content: "内容",
  history: "历史",
  save: "保存",
  saveAs: "另存为…",
  reload: "重新加载",
  retry: "重试",
  unsaved: "未保存",
  startWriting: "开始输入…",
  noHistory: "暂无历史版本",
  latest: "当前",
  you: "我",
  merged: (n: number) => `合并自 ${n} 个分支`,
  binaryLabel: (sz: number) => `二进制（${sz} 字节）`,
  bytesExact: (sz: number) => `${sz} B`,
  remoteUpdated: "检测到同步后的新版本。",
  remoteConflict: "文件在保存前已被外部修改。请先备份当前内容再重新加载。",
  remoteRemoved: "该文件已在远端移除，当前未保存的修改已保留。",
  syncingBlocks: "文件密文块仍在同步中…",
};
