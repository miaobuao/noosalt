import type { FilesDict } from "./en";

export const filesZh: FilesDict = {
  root: "根目录",
  newFile: "新建文件",
  newFolder: "新建文件夹",
  importFile: "导入文件",
  open: "打开",
  openFolder: "打开文件夹",
  quickLook: "快速预览",
  openWith: "打开方式…",
  moreActions: "更多操作",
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
  loadingPreview: "正在加载预览…",
  previewTooLarge: "文件过大，暂不支持快速预览。",
  previewUnavailable: "此文件类型暂不支持行内预览。",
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
  folderAccessLabel: "编辑权限",
  policyEditors: "所有成员（默认）",
  policyAuthor: "仅创建者本人",
  policyManagers: "仅管理员",
  policyBadgeManagers: "仅管理员",
  policyBadgeAuthor: "仅作者本人",
};
