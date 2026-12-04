export const filesEn = {
  root: "Root",
  places: "Places",
  spacesSection: "Spaces",
  systemSection: "System",
  systemRootLabel: "System Root",
  localDeviceLabel: "Local Device",
  allSpacesLabel: "All Spaces",
  newSpace: "New Space",
  joinSpace: "Join Space",
  removeSpace: "Remove Space",
  pinnedSection: "Pinned",
  personalBadge: "Personal",
  readOnlyBadge: "Read-only",
  volumesCount: (n: number) => (n === 1 ? "1 Space" : `${n} Spaces`),
  membersCount: (n: number) => (n === 1 ? "1 member" : `${n} members`),
  togglePlaces: "Toggle Places",
  noVolumes: "No Space volumes available",
  pinToPlaces: "Pin to Places",
  unpinFromPlaces: "Unpin from Places",
  newFile: "New File",
  newFolder: "New Folder",
  importFile: "Import Files",
  importFolder: "Import Folder",
  exportToDevice: "Export to Device…",
  exportCurrentFolder: "Export Folder to Device…",
  exportDone: (name: string) => `Exported "${name}"`,
  open: "Open",
  openFolder: "Open Folder",
  openWith: "Open with…",
  inspectItem: "Inspect Content",
  appendLogBadge: "Append Log",
  previewBinarySummary: (sizeText: string) =>
    `Binary file (${sizeText}) — text preview unavailable.`,
  previewEmptyFile: "Empty file (0 B)",
  previewEmptyLog: "No log records yet.",
  previewLoading: "Loading content…",
  previewRecordsCount: (n: number) =>
    n === 1 ? "1 log record" : `${n} log records`,
  previewLoadOlder: "Load older records",
  previewTruncated: (shownText: string, totalText: string) =>
    `Showing first ${shownText} of ${totalText}.`,
  partitionHint: (name: string): string | null => {
    switch (name) {
      case "data":
        return "Workspace files & folders";
      case ".meta":
        return "Space metadata & members";
      default:
        return null;
    }
  },
  copyPath: "Copy path",
  pathCopied: "Path copied",
  setAsWallpaper: "Set as Wallpaper",
  wallpaperUpdated: "Desktop wallpaper updated",
  moreActions: "More actions",
  copyItem: "Copy",
  cutItem: "Cut",
  pasteHere: (name: string, mode: "copy" | "move") =>
    mode === "move" ? `Move "${name}" here` : `Paste "${name}" here`,
  pasteCountHere: (count: number, mode: "copy" | "move") =>
    mode === "move"
      ? `Move ${count} items here`
      : `Paste ${count} items here`,
  pasteShort: "Paste",
  pasteCountShort: (count: number) => `${count} items`,
  clearClipboard: "Clear",
  transferringTitle: (name: string) => `Transferring "${name}"…`,
  transferringBatchTitle: (done: number, total: number, name: string) =>
    `Transferring (${done}/${total}): ${name}…`,
  deletingProgress: (removed: number): string =>
    removed > 0 ? `Deleting… (${removed})` : "Deleting…",
  movingTitle: (count: number): string =>
    count === 1 ? "Moving item…" : `Moving ${count} items…`,
  trustBoundaryTitle: "Move or copy private files into a shared Space?",
  trustBoundaryBody: (
    itemName: string,
    sourceName: string,
    targetName: string,
    memberCount: number,
    mode: "copy" | "move",
  ) =>
    `You are about to ${mode === "move" ? "move" : "copy"} "${itemName}" from your private "${sourceName}" volume into shared Space "${targetName}" (${memberCount} ${memberCount === 1 ? "member" : "members"}). Members of "${targetName}" will be able to access it.`,
  trustBoundaryBatchBody: (
    count: number,
    sourceName: string,
    targetName: string,
    memberCount: number,
    mode: "copy" | "move",
  ) =>
    `You are about to ${mode === "move" ? "move" : "copy"} ${count} items from your private "${sourceName}" volume into shared Space "${targetName}" (${memberCount} ${memberCount === 1 ? "member" : "members"}). Members of "${targetName}" will be able to access them.`,
  trustBoundaryConfirm: (mode: "copy" | "move"): string =>
    mode === "move" ? "Move to Shared Space" : "Copy to Shared Space",
  conflictBadge: (count: number) => `${count} versions`,
  resolveConflict: "Resolve Conflict…",
  conflictModalTitle: (name: string) => `Resolve Conflict — ${name}`,
  conflictModalSubtitle: (count: number) =>
    `${count} concurrent versions detected from multiple devices or members.`,
  conflictLoading: "Loading conflicting versions…",
  conflictVersionLabel: (idx: number, shortHex: string) => `Version ${idx + 1} (${shortHex})`,
  conflictKeepVersion: (idx: number) => `Keep Version ${idx + 1}`,
  conflictSaveBoth: "Save Both",
  conflictEditMerge: "Edit & Merge",
  conflictSaveMerged: "Save Merged File",
  conflictAutoMergeReady: "Changes do not overlap — ready to auto-merge cleanly.",
  conflictAutoMergeAction: "Auto-Merge & Resolve",
  conflictBinaryPreview: (sizeText: string) => `Binary file (${sizeText}) — inline diff unavailable.`,
  conflictDiffTab: "Diff",
  conflictMergeTab: "Manual Merge",
  conflictResolved: "Conflict resolved",
  rename: "Rename",
  delete: "Delete",
  create: "Create",
  save: "Save",
  ok: "OK",
  cancel: "Cancel",
  close: "Close",
  replace: "Replace",
  skip: "Skip",
  applyToAllConflicts: "Apply to remaining conflicts",
  cancelUpload: "Cancel",
  dropToUpload: "Drop to upload",
  dropIntoFolder: (name: string) => `Drop to upload into "${name}"`,
  dropHintSub: "Files and folders are supported",
  uploadScanning: "Scanning dropped items…",
  uploadScanningCount: (files: number, dirs: number) =>
    `${files} ${files === 1 ? "file" : "files"}, ${dirs} ${dirs === 1 ? "folder" : "folders"}`,
  uploadingTitle: (done: number, total: number) =>
    `Uploading ${done} / ${total}`,
  uploadingFoldersOnly: (done: number, total: number) =>
    `Creating folders ${done} / ${total}`,
  uploadDoneTitle: (files: number, dirs: number) => {
    if (files > 0 && dirs > 0) {
      return `Uploaded ${files} ${files === 1 ? "file" : "files"} in ${dirs} ${dirs === 1 ? "folder" : "folders"}`;
    }
    if (files > 0) {
      return `Uploaded ${files} ${files === 1 ? "file" : "files"}`;
    }
    return `Created ${dirs} ${dirs === 1 ? "folder" : "folders"}`;
  },
  uploadCancelledTitle: (done: number, total: number) =>
    `Upload cancelled (${done}/${total})`,
  uploadFinishedWithIssues: (done: number, failed: number, skipped: number) => {
    const parts = [`${done} uploaded`];
    if (skipped > 0) parts.push(`${skipped} skipped`);
    if (failed > 0) parts.push(`${failed} failed`);
    return parts.join(" · ");
  },
  exportScanning: "Scanning items to export…",
  exportingTitle: (done: number, total: number) => `Exporting ${done} / ${total}`,
  exportDoneTitle: (files: number, dirs: number) => {
    if (files > 0 && dirs > 0) {
      return `Exported ${files} ${files === 1 ? "file" : "files"} in ${dirs} ${dirs === 1 ? "folder" : "folders"}`;
    }
    if (files > 0) {
      return `Exported ${files} ${files === 1 ? "file" : "files"}`;
    }
    return `Exported ${dirs} ${dirs === 1 ? "folder" : "folders"}`;
  },
  exportCancelledTitle: (done: number, total: number) =>
    `Export cancelled (${done}/${total})`,
  exportFinishedWithIssues: (done: number, failed: number, skipped: number) => {
    const parts = [`${done} exported`];
    if (skipped > 0) parts.push(`${skipped} skipped`);
    if (failed > 0) parts.push(`${failed} failed`);
    return parts.join(" · ");
  },
  uploadExpand: "Show tasks",
  uploadCollapse: "Hide tasks",
  uploadTaskQueued: "Waiting",
  uploadTaskSkipped: "Skipped",
  uploadTaskFailed: "Failed",
  uploadTaskCancelled: "Cancelled",
  uploadExpandForFiles: "Expand to see files",
  uploadNoReadableFiles: "No readable files or folders found.",
  uploadDirConflictWithFile: "A file with the same name already exists.",
  uploadFileConflictWithDir: "A folder with the same name already exists.",
  breadcrumbLabel: "Breadcrumb",
  viewGrid: "Grid view",
  viewList: "List view",
  searchPlaceholder: "Filter files…",
  searchRecursivePlaceholder: "Search subfolders…",
  searchScopeCurrent: "This folder",
  searchScopeRecursive: "Subfolders",
  searchRecursiveToggle: "Include subfolders in search",
  searchClear: "Clear search",
  searchingSubfolders: (scanned: number) =>
    scanned > 0 ? `Searching… (${scanned} checked)` : "Searching subfolders…",
  searchTruncatedHint: (scanned: number) => `Search limit reached (${scanned} checked)`,
  sortByLabel: "Sort by",
  sortName: "Name",
  sortSize: "Size",
  sortKind: "Type",
  sortAsc: "Sort ascending",
  sortDesc: "Sort descending",
  columnName: "Name",
  columnType: "Type",
  columnSize: "Size",
  fileLabel: "File",
  selectedCount: (n: number) => (n === 1 ? "1 selected" : `${n} selected`),
  selectAll: "Select All",
  clearSelection: "Clear",
  selectItem: (name: string) => `Select ${name}`,
  copySelectedCount: (n: number) => `Copy ${n} items`,
  cutSelectedCount: (n: number) => `Cut ${n} items`,
  exportSelectedCount: (n: number) => `Export ${n} items to Device…`,
  deleteSelectedCount: (n: number) => `Delete ${n} items`,
  exportBatchDone: (n: number) => `Exported ${n} items`,
  emptyFolder: "This folder is empty",
  noMatches: "No matching items",
  folderLabel: "Folder",
  appPackageLabel: "Space App",
  itemsCount: (n: number) => (n === 1 ? "1 item" : `${n} items`),
  bytesExact: (sz: number) => `${sz} B`,
  formatSize: (sz: number) => {
    if (sz < 1024) return `${sz} B`;
    if (sz < 1024 * 1024) return `${(sz / 1024).toFixed(1)} KB`;
    if (sz < 1024 * 1024 * 1024) return `${(sz / (1024 * 1024)).toFixed(1)} MB`;
    return `${(sz / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  },
  fileNamePlaceholder: "File name",
  folderNamePlaceholder: "Folder name",
  deleteFileTitle: (n: string) => `Delete "${n}"?`,
  deleteFileBody: "This file will be removed from the Space.",
  deleteFolderTitle: (n: string) => `Delete folder "${n}"?`,
  deleteFolderBody:
    "This folder and all nested files and subfolders inside it will be permanently removed from the Space.",
  deleteBatchTitle: (count: number) => `Delete ${count} selected items?`,
  deleteBatchBody: (hasDir: boolean): string =>
    hasDir
      ? "All selected items, including folders and all nested contents inside them, will be permanently removed from the Space."
      : "All selected items will be permanently removed from the Space.",
  removeProtectedRoot: "Cannot delete a protected system or Space root folder.",
  removeDepthLimit: "Folder nesting exceeds the safe deletion depth limit.",
  removeEntryLimit:
    "Selection contains too many nested items to delete in one operation.",
  overwriteTitle: (n: string) => `Replace "${n}"?`,
  overwriteBody: "A file with this name already exists in this folder.",
  noHandlerTitle: "Cannot open file",
  noHandlerBody: (mime?: string | null) =>
    `No installed app handles "${mime || "unknown"}" files. Install a compatible app from the App Store.`,
  opFailed: "Operation failed",
  transferInvalidPath: "Invalid source or destination path.",
  transferVolumeRoot: "Cannot copy or move a Space volume root.",
  transferInvalidName: "Invalid destination name.",
  transferIntoSelf: "Cannot copy or move an item into itself.",
  transferAlreadyExists: (name: string) => `Destination already exists: ${name}`,
  transferUnresolvedConflict:
    "Resolve file conflicts before moving this file across Spaces so sibling versions are not lost.",
  transferPartialMove: (detail: string) =>
    `Copied to destination, but could not remove all source items (${detail}).`,
  folderAccessLabel: "Edit permission",
  policyEditors: "All members (default)",
  policyAuthor: "Author only",
  policyManagers: "Managers only",
  policyBadgeManagers: "Managers only",
  policyBadgeAuthor: "Author only",
};

export type FilesDict = typeof filesEn;
