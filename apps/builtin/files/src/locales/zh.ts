import type { FilesDict } from "./en";

export const filesZh: FilesDict = {
  root: "根目录",
  places: "位置",
  spacesSection: "空间卷",
  systemSection: "系统位置",
  systemRootLabel: "系统根目录",
  localDeviceLabel: "本机系统",
  allSpacesLabel: "全部空间",
  newSpace: "新建空间",
  joinSpace: "加入空间",
  removeSpace: "移除空间",
  pinnedSection: "已固定",
  personalBadge: "个人",
  readOnlyBadge: "只读",
  volumesCount: (n: number) => `${n} 个空间`,
  membersCount: (n: number) => `${n} 位成员`,
  togglePlaces: "展开/收起位置栏",
  noVolumes: "暂无可用空间卷",
  pinToPlaces: "固定到位置栏",
  unpinFromPlaces: "取消固定",
  newFile: "新建文件",
  newFolder: "新建文件夹",
  importFile: "导入文件",
  importFolder: "导入文件夹",
  exportToDevice: "导出到本机…",
  exportCurrentFolder: "导出当前目录到本机…",
  exportDone: (name: string) => `已导出「${name}」`,
  open: "打开",
  openFolder: "打开文件夹",
  openWith: "打开方式…",
  inspectItem: "预览内容",
  appendLogBadge: "追加日志",
  previewBinarySummary: (sizeText: string) =>
    `二进制文件（${sizeText}），暂不支持文本预览。`,
  previewEmptyFile: "空文件 (0 B)",
  previewEmptyLog: "暂无日志记录。",
  previewLoading: "正在读取内容…",
  previewRecordsCount: (n: number) => `共 ${n} 条日志记录`,
  previewLoadOlder: "加载更早记录",
  previewTruncated: (shownText: string, totalText: string) =>
    `仅显示前 ${shownText}（共 ${totalText}）。`,
  partitionHint: (name: string): string | null => {
    switch (name) {
      case "data":
        return "空间数据与文件";
      case ".meta":
        return "空间元信息与成员";
      default:
        return null;
    }
  },
  copyPath: "复制路径",
  pathCopied: "已复制路径",
  setAsWallpaper: "设为桌面壁纸",
  wallpaperUpdated: "桌面壁纸已更新",
  moreActions: "更多操作",
  copyItem: "复制",
  cutItem: "剪切",
  pasteHere: (name: string, mode: "copy" | "move") =>
    mode === "move" ? `移动「${name}」到此处` : `粘贴「${name}」到此处`,
  pasteShort: "粘贴",
  clearClipboard: "清除",
  transferringTitle: (name: string) => `正在传输「${name}」…`,
  trustBoundaryTitle: "确认将个人私密文件放入共享空间？",
  trustBoundaryBody: (
    itemName: string,
    sourceName: string,
    targetName: string,
    memberCount: number,
    mode: "copy" | "move",
  ) =>
    `你正准备将「${itemName}」从个人私密卷「${sourceName}」${mode === "move" ? "移动" : "复制"}到共享空间「${targetName}」（共 ${memberCount} 位成员）。操作完成后，该空间成员均可访问此内容。`,
  trustBoundaryConfirm: (mode: "copy" | "move") =>
    mode === "move" ? "确认移动到共享空间" : "确认复制到共享空间",
  conflictBadge: (count: number) => `${count} 个冲突版本`,
  resolveConflict: "解决版本冲突…",
  conflictModalTitle: (name: string) => `解决冲突 — ${name}`,
  conflictModalSubtitle: (count: number) =>
    `检测到 ${count} 个并发修改版本，请选择保留、双份保存或手动合并。`,
  conflictLoading: "正在加载冲突版本…",
  conflictVersionLabel: (idx: number, shortHex: string) => `版本 ${idx + 1} (${shortHex})`,
  conflictKeepVersion: (idx: number) => `保留版本 ${idx + 1}`,
  conflictSaveBoth: "保留双份",
  conflictEditMerge: "编辑合并",
  conflictSaveMerged: "保存合并结果",
  conflictBinaryPreview: (sizeText: string) => `二进制文件（${sizeText}），暂不支持行级对比。`,
  conflictDiffTab: "差异对比",
  conflictMergeTab: "手动合并",
  conflictResolved: "冲突已解决",
  rename: "重命名",
  delete: "删除",
  create: "创建",
  save: "保存",
  ok: "确定",
  cancel: "取消",
  close: "关闭",
  replace: "覆盖",
  skip: "跳过",
  applyToAllConflicts: "对后续冲突应用此操作",
  cancelUpload: "取消",
  dropToUpload: "释放以上传",
  dropIntoFolder: (name: string) => `释放以上传到「${name}」`,
  dropHintSub: "支持文件与文件夹",
  uploadScanning: "正在扫描文件…",
  uploadScanningCount: (files: number, dirs: number) =>
    `已发现 ${files} 个文件、${dirs} 个文件夹`,
  uploadingTitle: (done: number, total: number) => `正在上传 ${done} / ${total}`,
  uploadingFoldersOnly: (done: number, total: number) =>
    `正在创建文件夹 ${done} / ${total}`,
  uploadDoneTitle: (files: number, dirs: number) => {
    if (files > 0 && dirs > 0) {
      return `已上传 ${files} 个文件（${dirs} 个文件夹）`;
    }
    if (files > 0) {
      return `已上传 ${files} 个文件`;
    }
    return `已创建 ${dirs} 个文件夹`;
  },
  uploadCancelledTitle: (done: number, total: number) =>
    `已取消上传（${done}/${total}）`,
  uploadFinishedWithIssues: (done: number, failed: number, skipped: number) => {
    const parts = [`已上传 ${done}`];
    if (skipped > 0) parts.push(`跳过 ${skipped}`);
    if (failed > 0) parts.push(`失败 ${failed}`);
    return parts.join(" · ");
  },
  uploadExpand: "展开任务详情",
  uploadCollapse: "收起任务详情",
  uploadTaskQueued: "等待中",
  uploadTaskSkipped: "已跳过",
  uploadTaskFailed: "失败",
  uploadTaskCancelled: "已取消",
  uploadExpandForFiles: "展开查看文件",
  uploadNoReadableFiles: "未找到可读取的文件或文件夹。",
  uploadDirConflictWithFile: "存在同名文件，无法创建文件夹。",
  uploadFileConflictWithDir: "存在同名文件夹，无法覆盖为文件。",
  breadcrumbLabel: "路径导航",
  viewGrid: "网格视图",
  viewList: "列表视图",
  searchPlaceholder: "筛选当前目录…",
  emptyFolder: "此目录为空",
  noMatches: "没有匹配的文件或文件夹",
  folderLabel: "文件夹",
  appPackageLabel: "空间应用",
  itemsCount: (n: number) => `${n} 项`,
  bytesExact: (sz: number) => `${sz} B`,
  formatSize: (sz: number) => {
    if (sz < 1024) return `${sz} B`;
    if (sz < 1024 * 1024) return `${(sz / 1024).toFixed(1)} KB`;
    return `${(sz / (1024 * 1024)).toFixed(1)} MB`;
  },
  fileNamePlaceholder: "文件名称",
  folderNamePlaceholder: "文件夹名称",
  deleteFileTitle: (n: string) => `删除“${n}”？`,
  deleteFileBody: "该文件将从当前空间中移除。",
  deleteFolderTitle: (n: string) => `删除文件夹“${n}”？`,
  deleteFolderBody: "请先清空此文件夹后再删除。",
  overwriteTitle: (n: string) => `覆盖“${n}”？`,
  overwriteBody: "当前目录已存在同名文件。",
  noHandlerTitle: "无法打开文件",
  noHandlerBody: (mime?: string | null) =>
    `暂无已安装应用可处理「${mime || "未知类型"}」文件，请先从应用商店安装对应应用。`,
  opFailed: "操作失败",
  transferInvalidPath: "源路径或目标路径无效。",
  transferVolumeRoot: "无法复制或移动空间根目录。",
  transferInvalidName: "目标名称无效。",
  transferIntoSelf: "无法将项目复制或移动到自身内部。",
  transferAlreadyExists: (name: string) => `目标位置已存在同名项目：${name}`,
  transferUnresolvedConflict: "请先解决文件冲突后再跨空间移动，以免丢失并发版本。",
  transferPartialMove: (detail: string) =>
    `已复制到目标位置，但部分源项目未能移除（${detail}）。`,
  folderAccessLabel: "编辑权限",
  policyEditors: "所有成员（默认）",
  policyAuthor: "仅创建者本人",
  policyManagers: "仅管理员",
  policyBadgeManagers: "仅管理员",
  policyBadgeAuthor: "仅作者本人",
};
