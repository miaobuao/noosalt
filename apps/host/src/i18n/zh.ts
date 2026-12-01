import type { HostMessageDict } from "./en.ts";

export const zhMessages: HostMessageDict = {
  appTitle: "空间",
  bootLoading: "正在启动本地工作区…",
  bootErrorTitle: "无法启动工作区",
  retry: "重试",
  cancel: "取消",
  close: "关闭",
  confirm: "确认",
  save: "保存",
  allowOnce: "本次会话允许",
  allowAlways: "始终允许",
  deny: "拒绝",
  copy: "复制",
  copied: "已复制",
  back: "返回",

  // Onboarding
  onboardingEyebrow: "默认端到端加密",
  onboardingTitle: "你的私有可塑性协作空间",
  onboardingSubtitle:
    "文件、消息、应用与密钥全部掌握在你的设备中，设备间直接加密同步，无需中心账号。",
  createIdentity: "创建身份",
  createIdentityDesc: "生成新的设备密钥和加密恢复卡。",
  joinDevice: "加入已有设备",
  joinDeviceDesc: "与你已登录的另一台设备配对同步。",
  recoverIdentity: "恢复身份",
  recoverIdentityDesc: "使用加密恢复卡还原账号与空间。",
  openSafeMode: "安全模式",
  switchTheme: "切换外观",
  switchLanguage: "语言",

  // Create identity flow
  createIdentityTitle: "创建身份",
  createIdentityStep1Hint:
    "设置一个恢复密码用于加密离线恢复卡。密码仅保存在本地，绝不会上传到任何服务器。",
  recoveryPasswordLabel: "恢复密码",
  recoveryPasswordPlaceholder: "至少 10 个字符",
  confirmRecoveryPasswordLabel: "确认恢复密码",
  confirmRecoveryPasswordPlaceholder: "再次输入恢复密码",
  passwordHintLabel: "密码提示",
  passwordHintPlaceholder: "可选，只有你能看懂的提示语",
  generateEncryptedCard: "生成加密恢复卡",
  generatingCard: "正在加密生成恢复卡…",
  passwordsMismatch: "两次输入的密码不一致。",
  passwordTooShort: "密码长度至少需要 10 个字符。",
  cardReadyTitle: "妥善保存恢复卡",
  cardReadySubtitle:
    "进入空间前请将这段恢复文本离线保存。如果所有设备丢失，只有恢复卡可以找回身份。",
  copyRecoveryText: "复制恢复文本",
  downloadRecoveryCard: "下载恢复卡文件",
  iHaveSavedIt: "我已妥善保存",
  finishingIdentity: "正在初始化空间…",

  // Join device flow
  joinDeviceTitle: "加入已有设备",
  pairingBundleLabel: "配对码",
  pairingBundlePlaceholder: "粘贴来自已有设备的配对信息",
  startPairing: "连接设备",
  pairingWaiting: "等待已有设备确认授权…",

  // Recover identity flow
  recoverIdentityTitle: "恢复身份",
  recoveryCardArmorLabel: "加密恢复卡文本",
  recoveryCardArmorPlaceholder: "粘贴加密恢复卡内容",
  recoverAssistLabel: "恢复辅助包（可选）",
  recoverAssistPlaceholder: "可选的对端同步地址包",
  restoreIdentityAction: "恢复身份",

  // Permission dialog
  permissionDialogTitle: "权限请求",
  permissionDialogSubtitle: "{appName} 正在请求访问受保护的资源。",
  permissionTargetLabel: "请求访问",
  permissionReasonLabel: "说明",
  permissionScopeHint: "你可以随时在设置中修改或撤销此授权。",

  // Safe Mode
  safeModeBadge: "安全模式",
  safeModeTitle: "工作区恢复控制台",
  safeModeSubtitle: "应用界面已暂停加载。你可以在此检查本地存储、修复异常状态或返回正常会话。",
  safeModeExit: "返回正常会话",
  safeModeReclaim: "清理本地缓存",
  safeModeRepair: "修复本地存储",
  safeModeStorageUsed: "本地占用",
  safeModeReclaimable: "可回收缓存",
  safeModeSpacesCount: "空间数",
  safeModeDeviceId: "当前设备",
  safeModeUserId: "当前账号",
  safeModeActionDone: "操作已完成。",

  // Version mismatch banner
  updateAvailableTitle: "发现新版本",
  updateAvailableAction: "刷新",

  // Storage & Account Recovery Errors
  storageCorruptTitle: "本地存储需要修复",
  storageBusyTitle: "工作区已在另一个窗口打开",
  storageVersionNewerTitle: "本地数据由更新版本写入",
};
