// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Chinese (`zh`).
class AppLocalizationsZh extends AppLocalizations {
  AppLocalizationsZh([String locale = 'zh']) : super(locale);

  @override
  String get appTitle => 'Noosalt';

  @override
  String get spaces => '空间';

  @override
  String get newSpace => '新建空间';

  @override
  String get joinSpace => '加入空间';

  @override
  String get createIdentity => '创建身份';

  @override
  String get pairDevice => '配对设备';

  @override
  String get offerCode => '配对码';

  @override
  String get joinOffer => '加入配对';

  @override
  String get pastePairingBundle => '粘贴设备配对码';

  @override
  String get pasteInviteBundle => '粘贴空间邀请码';

  @override
  String get optionalUserHexPlaceholder => '指定成员身份 ID（可选）';

  @override
  String get approve => '批准';

  @override
  String get reject => '拒绝';

  @override
  String get approved => '已批准';

  @override
  String get rejected => '已拒绝';

  @override
  String get verified => '已验签';

  @override
  String get unverified => '待确认';

  @override
  String get createInvite => '生成邀请';

  @override
  String get generateOffer => '生成配对码';

  @override
  String get copyCode => '复制';

  @override
  String get copied => '已复制';

  @override
  String get syncNow => '同步';

  @override
  String get awaitingApproval => '等待批准';

  @override
  String get pairingConnecting => '正在连接并验证设备…';

  @override
  String get deviceIdLabel => '设备标识';

  @override
  String get ceremonyIdLabel => '配对标识';

  @override
  String get pairingRejectedStatus => '配对请求已被拒绝';

  @override
  String get resetPairing => '重置配对';

  @override
  String get retry => '重试';

  @override
  String get startupFailed => '无法打开工作区存储。';

  @override
  String get recoveryCardTitle => '备份身份恢复卡';

  @override
  String get recoveryCardBody => '请立即妥善保存密码加密后的恢复卡片。恢复身份时需要同时提供此恢复卡片与你设置的恢复密码。';

  @override
  String get recoveryCardUserId => '身份标识';

  @override
  String get recoveryCardExportRequired => '创建身份前，请先保存恢复卡片文件或复制恢复密文。';

  @override
  String get recoveryCardSaveInsideDataDir => '请选择工作区数据目录以外的位置保存恢复卡。';

  @override
  String get recoveryCardSaveFailed => '无法保存恢复卡文件。';

  @override
  String get saveRecoveryFile => '保存恢复卡文件';

  @override
  String get copyRecoveryText => '复制恢复密文';

  @override
  String get recoverySavedConfirm => '我已妥善保存';

  @override
  String get recoveryFileSaved => '已保存';

  @override
  String get reload => '重新加载';

  @override
  String get root => '根目录';

  @override
  String get newFolder => '新建文件夹';

  @override
  String get newFile => '新建文件';

  @override
  String get importFile => '导入文件';

  @override
  String get rename => '重命名';

  @override
  String get delete => '删除';

  @override
  String get save => '保存';

  @override
  String get create => '创建';

  @override
  String get cancel => '取消';

  @override
  String get close => '关闭';

  @override
  String get namePlaceholder => '名称';

  @override
  String get fileNamePlaceholder => '文件名称';

  @override
  String get roleOwner => '所有者';

  @override
  String get roleManager => '管理员';

  @override
  String get roleEditor => '编辑者';

  @override
  String get roleViewer => '只读';

  @override
  String get tabContent => '内容';

  @override
  String get tabHistory => '历史';

  @override
  String get members => '成员';

  @override
  String bytesCount(int count) {
    return '$count 字节';
  }

  @override
  String memberCount(int count) {
    return '$count 位成员';
  }

  @override
  String get noSpaces => '暂无空间';

  @override
  String get emptyFolder => '空目录';

  @override
  String get noHistoryYet => '暂无历史版本';

  @override
  String binaryFile(int count) {
    return '二进制（$count 字节）';
  }

  @override
  String get preview => '预览';

  @override
  String get bundleReady => '邀请码';

  @override
  String get noPendingRequests => '暂无待审批请求';

  @override
  String get pairingHistory => '配对记录';

  @override
  String get offerWaiting => '待连接';

  @override
  String get deletePairingOfferTitle => '删除该配对码？';

  @override
  String get deletePairingOfferBody => '该配对码将立即作废并从列表中移除。';

  @override
  String get deletePairingRecordTitle => '删除该配对记录？';

  @override
  String get deletePairingRecordBody => '将该记录从本地配对记录中移除。';

  @override
  String deleteFileTitle(String name) {
    return '删除“$name”？';
  }

  @override
  String get deleteFileBody => '该文件将从当前空间中移除。';

  @override
  String deleteFolderTitle(String name) {
    return '删除文件夹“$name”？';
  }

  @override
  String get deleteFolderBody => '该文件夹及其内部内容将从当前空间中移除。';

  @override
  String get approvePairingTitle => '批准新设备加入当前身份？';

  @override
  String get approvePairingBody => '批准后，该设备将共享你的身份并访问全部空间。';

  @override
  String get rejectPairingTitle => '拒绝该配对请求？';

  @override
  String get rejectPairingBody => '拒绝后该配对请求将立即失效。';

  @override
  String get editorPlaceholder => '开始输入…';

  @override
  String versionTag(String code) {
    return '#$code';
  }

  @override
  String get errInvalidInput => '输入格式无效。';

  @override
  String get errNotFound => '未找到目标项目。';

  @override
  String get errAlreadyExists => '同名项目已存在。';

  @override
  String get errPermissionDenied => '没有执行该操作的权限。';

  @override
  String get errKeyHostUnavailable => '系统密钥存储不可用或未解锁。';

  @override
  String get errStorageBusy => '工作区存储正在被其他窗口或进程占用。';

  @override
  String get errStorageCorrupt => '本地存储完整性校验失败。';

  @override
  String get errStorageVersionTooNew => '本地工作区数据由更新版本创建，请升级应用后再试。';

  @override
  String get errStorageError => '本地存储操作失败。';

  @override
  String get errMissingObject => '文件密文块仍在同步中，请稍候。';

  @override
  String get errNetworkError => '对等网络连接或传输失败。';

  @override
  String get errDeviceRetired => '当前设备已被注销。';

  @override
  String get errConflict => '检测到并发冲突，请刷新后重试。';

  @override
  String get errWrongPassword => '恢复密码不正确。';

  @override
  String get errUnsupportedCardType => '当前版本不支持该恢复卡片类型。';

  @override
  String get errInternal => '工作区发生内部错误。';

  @override
  String get systemApps => '系统应用';

  @override
  String get installedApps => '已安装应用';

  @override
  String get noInstalledApps => '暂未安装空间应用';

  @override
  String get selectAppPrompt => '选择一个应用开始使用。';

  @override
  String get grantDirectory => '授权目录';

  @override
  String get refreshApps => '刷新';

  @override
  String get mountsLabel => '挂载点';

  @override
  String get installStatusBuiltIn => '内置';

  @override
  String get installStatusNotInstalled => '未安装';

  @override
  String get installStatusInstalled => '已安装';

  @override
  String get installStatusUpdateAvailable => '有可用更新';

  @override
  String get installPackageTitle => '安装应用';

  @override
  String get updatePackageTitle => '更新应用';

  @override
  String get installPackageSubtitle => '安装前请核对应用可访问的空间目录与功能权限。';

  @override
  String get updatePackageSubtitle => '空间中的此应用已有新版本，请核对权限变更后更新。';

  @override
  String get installPackageAction => '安装';

  @override
  String get updatePackageAction => '更新';

  @override
  String get sourceHashLabel => '源码哈希 (BLAKE3)';

  @override
  String get installedHashLabel => '已安装快照哈希';

  @override
  String get requestedMountsLabel => '请求的目录权限';

  @override
  String get requestedCapabilitiesLabel => '请求的高级权限';

  @override
  String get declaredFileHandlersLabel => '文件打开声明';

  @override
  String get declaredServicesLabel => '后台服务声明';

  @override
  String get capProcManage => '管理桌面窗口与进程';

  @override
  String get capPkgRead => '查看已安装应用';

  @override
  String get capPkgManage => '安装、更新与卸载应用';

  @override
  String get capSysOpen => '调用系统关联应用打开文件';

  @override
  String get capSysSaveAs => '通过系统保存弹窗另存文件';

  @override
  String get capHostPickFiles => '从本机选择导入文件';

  @override
  String get capShellExec => '执行虚拟终端命令';

  @override
  String get capServiceBackground => '运行后台服务';

  @override
  String get useBuiltInDesktop => '使用内置桌面';

  @override
  String get writableMount => '读写';

  @override
  String get readOnlyMount => '只读';

  @override
  String get openWithTitle => '打开方式';

  @override
  String get openWithScopeSpace => '当前空间';

  @override
  String get openWithScopeGlobal => '全局默认';

  @override
  String get openWithJustOnce => '仅此一次';

  @override
  String get openWithAlways => '始终使用';

  @override
  String get openWithNoHandlerTitle => '无可用应用';

  @override
  String openWithNoHandlerBody(String mime) {
    return '已安装的应用中暂无可处理“$mime”的应用，请在应用商店安装对应应用。';
  }

  @override
  String get saveAsTitle => '另存为';

  @override
  String get saveAsDirectoryLabel => '空间目录';

  @override
  String get saveAsFileNameLabel => '文件名';

  @override
  String get saveAsAction => '保存';

  @override
  String get grantMountTitle => '授予目录访问权限';

  @override
  String get grantMountBody => '允许正在运行的应用访问当前空间中的指定目录？';

  @override
  String get mountPointLabel => '挂载路径';

  @override
  String get spaceSubpathLabel => '空间目录';

  @override
  String get allowWriteLabel => '允许写入此目录';

  @override
  String get grantAccess => '确认授权';

  @override
  String get onlineStatus => '在线';

  @override
  String get syncingStatus => '同步中…';

  @override
  String get offlineStatus => '离线';

  @override
  String get copyIdentityTooltip => '复制身份 ID';

  @override
  String get youLabel => '我';

  @override
  String versionNumber(int number) {
    return 'v$number';
  }

  @override
  String get appNameFiles => '文件';

  @override
  String get appNameTextEditor => '文本编辑器';

  @override
  String get appNameMembers => '成员';

  @override
  String get appNameAppStore => '应用商店';

  @override
  String get capMembersRead => '查看空间成员与角色';

  @override
  String get capMembersManage => '发起空间邀请与成员变更请求';

  @override
  String get confirmInviteTitle => '确认生成空间邀请';

  @override
  String get confirmInviteSubtitle => '签发一次性空间邀请码前，请核对以下权限范围。';

  @override
  String get inviteSpaceLabel => '空间';

  @override
  String get inviteRoleLabel => '授予角色';

  @override
  String get inviteRecipientLabel => '领取限制';

  @override
  String get inviteRecipientAnyone => '持有邀请码的任意用户';

  @override
  String get inviteHistoryLabel => '历史访问';

  @override
  String get inviteHistoryIncluded => '包含已有文件与历史版本';

  @override
  String get inviteSecretNotice => '请直接在此复制一次性邀请码，该密钥不会暴露给沙箱应用。';

  @override
  String get done => '完成';

  @override
  String get searchMembersPlaceholder => '搜索成员…';

  @override
  String get openInSafeMode => '安全模式（内置桌面）';

  @override
  String get exitSafeMode => '退出安全模式';

  @override
  String get safeModeBanner => '安全模式 · 正在运行系统内置应用';

  @override
  String get openWithAction => '打开方式…';

  @override
  String get packagesTab => '应用列表';

  @override
  String get defaultAppsTab => '默认打开方式';

  @override
  String get spacePackagesLabel => '空间应用';

  @override
  String get systemPackagesLabel => '系统内置';

  @override
  String get noSpacePackages => '当前空间的 /space/apps 目录暂无可安装应用。';

  @override
  String get noDefaultApps => '暂无已保存的默认打开方式。';

  @override
  String get uninstallAction => '卸载';

  @override
  String get resetAction => '重置';

  @override
  String get untitledFile => '未命名';

  @override
  String get saveAsEllipsis => '另存为…';

  @override
  String get closeTabTooltip => '关闭窗口';

  @override
  String get setRecoveryPasswordTitle => '设置恢复密码';

  @override
  String get setRecoveryPasswordBody =>
      '为恢复卡片设置加密密码。该密码不会保存在本地设备，请妥善记忆或存入密码管理器。';

  @override
  String get identityDisplayNameLabel => '显示名称（可选）';

  @override
  String get identityDisplayNameHelper => '在协作空间中向成员展示，并加密保存在恢复卡片内。';

  @override
  String get recoveryPasswordLabel => '恢复密码';

  @override
  String get recoveryPasswordConfirmLabel => '确认恢复密码';

  @override
  String get recoveryPasswordMinHint => '至少 8 位字符';

  @override
  String get recoveryPasswordMismatch => '两次输入的密码不一致';

  @override
  String get recoveryHintLabel => '密码提示（可选）';

  @override
  String get recoveryHintHelper => '提示语将以明文保存在卡片头部，切勿写入密码本身。';

  @override
  String recoveryHintDisplay(String hint) {
    return '密码提示：$hint';
  }

  @override
  String get generateEncryptedCard => '生成加密恢复卡';

  @override
  String get generatingEncryptedCard => '正在加密生成…';

  @override
  String get recoverIdentity => '恢复身份';

  @override
  String get chooseRecoveryCardFile => '选择卡片文件';

  @override
  String get pasteRecoveryCardText => '或粘贴加密恢复密文（space-recovery-v1:...）';

  @override
  String recoveryCardLoaded(String name) {
    return '已载入卡片：$name';
  }

  @override
  String get recoveryAssistCodeLabel => '辅助恢复连接码';

  @override
  String get pasteRecoveryAssistBundle => '粘贴已在线设备生成的辅助恢复连接码';

  @override
  String get recoveryAssistHint => '请在另一台已登录设备的「设备与配对」中获取辅助恢复连接码。';

  @override
  String get recoverIdentityAction => '验证并恢复';

  @override
  String get recoveringIdentity => '正在验证并恢复…';

  @override
  String get devicesAndPairing => '设备与配对';

  @override
  String devicesAndPairingWithCount(int count) {
    return '设备与配对 ($count)';
  }

  @override
  String get pairingTab => '配对';

  @override
  String get devicesTab => '设备';

  @override
  String get recoveryAssistSectionTitle => '辅助恢复连接码';

  @override
  String get recoveryAssistSectionBody => '生成连接码，帮助新设备配合加密恢复卡找回此身份与空间。';

  @override
  String get copyRecoveryAssistCode => '生成并复制辅助恢复码';

  @override
  String get thisDeviceBadge => '当前设备';

  @override
  String get managementHostBadge => '管理节点';

  @override
  String get retiredBadge => '已停用';

  @override
  String get handoverManagementAction => '设为此设备管理';

  @override
  String get handoverManagementTitle => '确认接管身份管理权？';

  @override
  String get handoverManagementBody => '当前设备将成为身份控制链的管理主机，用于审批后续成员与设备变更。';

  @override
  String get handoverQueuedNotice => '接管请求已加入队列，将在同步当前管理节点后生效。';

  @override
  String get retireDeviceAction => '移除设备';

  @override
  String get retireDeviceTitle => '确认移除该设备？';

  @override
  String get retireDeviceBody => '移除后该设备将永久失去此身份与所有空间的访问权限。';

  @override
  String get deviceRetirementQueuedNotice => '移除请求已加入队列，将在同步后生效。';

  @override
  String get noDevices => '暂无设备记录';

  @override
  String get joiningSpaceWaitingHost => '等待管理节点确认…';

  @override
  String get joiningSpaceSyncing => '正在同步空间数据…';

  @override
  String get technicalDetails => '技术详情';

  @override
  String get advancedOptions => '高级选项';

  @override
  String get allSpaceFiles => '当前空间全部文件';

  @override
  String spaceFolderPath(String path) {
    return '文件夹：$path';
  }

  @override
  String get expandSidebar => '展开侧边栏';

  @override
  String get collapseSidebar => '收起侧边栏';

  @override
  String get joiningSpaceApplying => '申请中…';

  @override
  String get joiningSpaceCancelTooltip => '取消申请';

  @override
  String get joiningSpaceProgressMeta => '正在同步目录';

  @override
  String get joiningSpaceProgressBodies => '正在同步文件';

  @override
  String get inviteAudienceLabel => '邀请方式';

  @override
  String get inviteAudienceOpen => '开放邀请';

  @override
  String get inviteAudienceTargeted => '指定成员';

  @override
  String get inviteMaxUsesLabel => '使用次数';

  @override
  String get inviteMaxUsesSingle => '单次';

  @override
  String get inviteMaxUsesUnlimited => '不限次数';

  @override
  String get inviteMaxUsesCustom => '自定义';

  @override
  String get inviteMaxUsesInputHint => '次数';

  @override
  String inviteMaxUsesCount(int count) {
    return '最多 $count 次';
  }

  @override
  String get inviteExpiryLabel => '有效期';

  @override
  String get inviteExpiryNever => '永不过期';

  @override
  String get inviteExpiry1h => '1 小时';

  @override
  String get inviteExpiry24h => '24 小时';

  @override
  String get inviteExpiry7d => '7 天';

  @override
  String get inviteExpiryCustom => '自定义';

  @override
  String get inviteExpiryDurationHint => '时长';

  @override
  String get inviteExpiryUnitMinutes => '分钟';

  @override
  String get inviteExpiryUnitHours => '小时';

  @override
  String get inviteExpiryUnitDays => '天';

  @override
  String inviteExpiryAt(String timestamp) {
    return '至 $timestamp';
  }

  @override
  String get activeInvitesTitle => '已签发邀请';

  @override
  String get noActiveInvites => '暂无已签发邀请。';

  @override
  String get revokeInviteAction => '撤销';

  @override
  String get grantStatusActive => '有效';

  @override
  String get grantStatusRevoked => '已撤销';

  @override
  String get grantStatusExpired => '已过期';

  @override
  String get grantStatusExhausted => '已耗尽';

  @override
  String grantUsesSummary(int uses, int limit) {
    return '$uses / $limit 次';
  }

  @override
  String grantUsesUnlimitedSummary(int uses) {
    return '已用 $uses 次';
  }

  @override
  String get errDuplicateAccount => '该身份已添加到此设备上的其他账号。';

  @override
  String get accountsTitle => '账号';

  @override
  String get switchAccount => '切换账号';

  @override
  String get addAccount => '添加账号';

  @override
  String get renameAccount => '重命名账号';

  @override
  String get accountAliasPlaceholder => '账号备注名称（可选）';

  @override
  String get removeAccount => '移除本地账号';

  @override
  String get removeAccountTitle => '永久移除此本地账号？';

  @override
  String get removeAccountBody =>
      'Noosalt 是去中心化应用，没有云端服务器副本。移除该账号将永久删除其本地存储、身份密钥及该设备上已缓存的同步数据。';

  @override
  String get removeAccountSoleDeviceWarning =>
      '警告：这是该身份唯一未停用的设备。移除后，除非使用恢复卡或离线助记词，否则无法再访问此身份及所属空间。';

  @override
  String get removeAccountManagementHostWarning =>
      '提示：该设备当前是此身份的管理主机。如有其他关联设备，请先确认是否已转移管理权或持有有效恢复材料。';

  @override
  String get activeAccountBadge => '当前';

  @override
  String get newAccountSlot => '待初始化账号';

  @override
  String get pairingInProgress => '设备配对中';

  @override
  String get duplicateIdentityNotice => '该身份已在本设备上使用';

  @override
  String get switchToExistingAccount => '切换到该账号';

  @override
  String get copyIdentityId => '复制身份 ID';

  @override
  String get appNameTerminal => '终端';

  @override
  String get capBindingsManage => '管理默认契约与文件打开绑定';

  @override
  String get errReadOnly => '该位置为只读，无法写入。';

  @override
  String get errNotADirectory => '目标路径不是目录。';

  @override
  String get errIsADirectory => '目标路径是目录。';

  @override
  String get errSessionInvalidated => '应用会话已关闭或失效。';

  @override
  String get errCancelled => '操作已取消。';

  @override
  String get errUnsupported => '当前环境暂不支持此操作。';

  @override
  String get bindingKindContract => '接口契约';

  @override
  String get bindingKindExtension => '扩展名';

  @override
  String get bindingKindMime => '类型';

  @override
  String get bindingKindMimeFamily => '类型大类';

  @override
  String get useAsDesktopAction => '设为默认桌面';

  @override
  String get activeDesktopBadge => '当前桌面';

  @override
  String get resetDesktopAction => '还原默认桌面';

  @override
  String get terminalPromptPlaceholder => '输入终端命令…';

  @override
  String get terminalRunAction => '执行';

  @override
  String get terminalRestartAction => '重启会话';

  @override
  String get terminalConnecting => '正在启动终端会话…';

  @override
  String terminalExited(String code) {
    return '会话已结束（退出码 $code）';
  }

  @override
  String get setSpaceIcon => '设置空间图标';

  @override
  String get resetSpaceIcon => '恢复默认图标';

  @override
  String get spaceActions => '空间操作';

  @override
  String get settingsTitle => '设置';

  @override
  String get settingsAccountSection => '账号';

  @override
  String get settingsAppearanceSection => '外观与语言';

  @override
  String get settingsStorageSection => '存储与关于';

  @override
  String get themeLabel => '主题';

  @override
  String get themeSystem => '跟随系统';

  @override
  String get themeLight => '浅色';

  @override
  String get themeDark => '深色';

  @override
  String get languageLabel => '语言';

  @override
  String get languageSystem => '跟随系统';

  @override
  String get languageEnglish => 'English';

  @override
  String get languageChinese => '简体中文';

  @override
  String get unnamedAccount => '未命名账号';

  @override
  String get identityIdLabel => '身份 ID';

  @override
  String localAccountsCount(int count) {
    return '$count 个本地账号';
  }

  @override
  String get workspaceStorageLabel => '数据目录';

  @override
  String get nodeEndpointLabel => '节点端点';

  @override
  String get listeningAddressesLabel => '监听地址';

  @override
  String get aboutClientSummary => '去中心化端到端加密协作空间';

  @override
  String devicesCountSummary(int count) {
    return '$count 台设备';
  }

  @override
  String get appNameDesktop => '桌面';

  @override
  String get defaultUntitledFileName => '未命名.txt';

  @override
  String get recoveryCardFileTypeLabel => '空间恢复卡';

  @override
  String get serviceTriggerManual => '手动';

  @override
  String get personalSpaceBadge => '个人';

  @override
  String get packageAvailabilityLabel => '应用可用范围';

  @override
  String get packageAvailabilitySpaceScoped => '仅当前空间';

  @override
  String get packageAvailabilityGlobal => '我的全部空间';

  @override
  String get packageCrossSpaceOrigin => '来自其他空间';

  @override
  String openWithSourceSpaceBadge(String space) {
    return '来自 $space';
  }

  @override
  String get openWithCrossSpaceWarning => '此应用来自其他空间，仅可访问当前打开的这一个文件。';

  @override
  String standaloneExpandDrawer(String app) {
    return '全屏展开$app';
  }

  @override
  String get standaloneCollapseDrawer => '恢复侧栏';

  @override
  String standaloneCloseDrawer(String app) {
    return '收起$app';
  }

  @override
  String standaloneDetachMountTooltip(String mount) {
    return '卸载 $mount';
  }

  @override
  String standaloneMountDialogTitle(String app) {
    return '挂载空间到$app';
  }

  @override
  String get standaloneMountDialogSubtitle => '选择需要授权的协作空间与读写权限。个人空间数据始终保持隔离。';

  @override
  String get standaloneSelectSpaceLabel => '目标空间';

  @override
  String get standaloneNoMountableSpaces => '请先创建或加入一个协作空间。';

  @override
  String get capNetHttp => '通过宿主代理发起外部 HTTP 请求';

  @override
  String get capHostPreferencesRead => '读取客户端外观与语言偏好';

  @override
  String get capHostPreferencesWrite => '修改客户端外观与语言偏好';

  @override
  String get capHostAssetRead => '读取本机宿主媒体资源（如桌面背景）';

  @override
  String get capHostAssetWrite => '更新或清除本机宿主媒体资源';

  @override
  String get capHostNodeRead => '读取本地账号概览、已配对设备与节点信息';

  @override
  String get capHostStorageManage => '管理本机存储上限与清理临时缓存';

  @override
  String get capHostSecuritySpaceLifecycle => '唤起创建、加入或移除空间的受信任宿主弹窗';

  @override
  String get capHostSecurityAccountAndDevice => '唤起账号、设备配对与锁屏的受信任宿主弹窗';

  @override
  String get capSpacesRead => '查看你所属的空间列表';

  @override
  String get capActionsInvoke => '调用其他应用声明的动作接口';

  @override
  String get capVfsMountOwnDataCurrent => '访问该应用在当前空间中的私有数据';

  @override
  String get capVfsMountOwnDataAll => '跨空间访问该应用自身的加密数据（禁止联网）';

  @override
  String get capVfsMountFilesCurrent => '访问当前空间中的文件';

  @override
  String get capVfsMountFilesAll => '跨空间访问协作文件（禁止联网）';

  @override
  String get capVfsMountAppsAll => '跨空间访问应用包目录';

  @override
  String get capVfsMountMembersRead => '查看成员资料与头像';

  @override
  String get capVfsMountMembersWrite => '修改你的成员资料与头像';

  @override
  String get capVfsMountAliasesRead => '查看你的私密成员备注';

  @override
  String get capVfsMountAliasesWrite => '编辑你的私密成员备注';

  @override
  String get capMediaMicrophone => '使用麦克风录制语音';

  @override
  String get httpHostApprovalTitle => '允许访问网络地址？';

  @override
  String httpHostApprovalSubtitle(String app, String endpoint) {
    return '$app 请求连接至 $endpoint。';
  }

  @override
  String get httpHostApprovalAllowOnce => '仅本次允许';

  @override
  String get httpHostApprovalAlwaysAllow => '始终允许';

  @override
  String get httpHostApprovalDeny => '拒绝';

  @override
  String standaloneContextCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count 个空间',
      zero: '上下文',
    );
    return '$_temp0';
  }

  @override
  String get standaloneContextPopoverTitle => '工作区上下文';

  @override
  String get standaloneContextPopoverSubtitle => '挂载至 /ctx/* · 个人空间始终隔离';

  @override
  String get standaloneMountCustomFolder => '挂载自定义子目录…';

  @override
  String get standaloneSpaceCurrentBadge => '当前';

  @override
  String get capDomainsRead => '读取当前空间下的加密子域';

  @override
  String get capDomainsReadAll => '跨空间读取加密子域（禁止联网）';

  @override
  String get capDomainsManage => '创建并管理该应用的加密子域';

  @override
  String get capDomainsManageGovernance => '管理根空间邀请、角色、成员与所有权';

  @override
  String get capPubsubWatch => '订阅空间与文件的实时变更通知';

  @override
  String get capPubsubEphemeral => '收发实时端到端加密在线状态与协作信令';

  @override
  String get removeSpaceAction => '移除空间';

  @override
  String removeSpaceConfirmTitle(String name) {
    return '移除空间「$name」？';
  }

  @override
  String get removeSpaceConfirmBody =>
      '此操作会将该空间从你的列表中移除，清除本设备上该空间的本地缓存与数据，并断开与空间其他成员的同步连接（不再接收该空间消息）。这不会影响空间中的其他成员或触发密钥轮换；如需再次加入，需要通过新的邀请或另一台已登录设备重新加入。';

  @override
  String get capSysSetHostAsset => '请求将媒体文件设为本机宿主资源';

  @override
  String get setHostAssetConfirmTitle => '设为本机媒体资源？';

  @override
  String setHostAssetConfirmBody(
    String app,
    String fileName,
    String kind,
    String size,
    String slot,
  ) {
    return '「$app」请求将「$fileName」（$kind，$size）设为当前设备槽位「$slot」的媒体资源。';
  }

  @override
  String get setWallpaperConfirmTitle => '设为桌面壁纸？';

  @override
  String setWallpaperConfirmBody(
    String app,
    String fileName,
    String kind,
    String size,
  ) {
    return '「$app」请求将「$fileName」（$kind，$size）设为当前设备的桌面壁纸。';
  }

  @override
  String get setWallpaperKindImage => '图片';

  @override
  String get setWallpaperKindVideo => '视频';

  @override
  String get setWallpaperConfirmAction => '设为壁纸';

  @override
  String get setHostAssetConfirmAction => '确认应用';

  @override
  String get confirmRevokeGrantTitle => '撤销空间邀请？';

  @override
  String confirmRevokeGrantBody(String grantShort, String spaceName) {
    return '确定要撤销空间「$spaceName」中的邀请 #$grantShort 吗？撤销后未领取该邀请码的用户将无法加入。';
  }

  @override
  String get confirmSetMemberRoleTitle => '变更成员角色？';

  @override
  String confirmSetMemberRoleBody(
    String member,
    String spaceName,
    String role,
  ) {
    return '确定将空间「$spaceName」中的成员 $member 的角色调整为「$role」吗？';
  }

  @override
  String get confirmSetMemberRoleAction => '确认调整';

  @override
  String get confirmRemoveMemberTitle => '移出空间成员？';

  @override
  String confirmRemoveMemberBody(String member, String spaceName) {
    return '确定将 $member 移出空间「$spaceName」吗？移出后对方将失去该空间后续加密更新的访问权限。';
  }

  @override
  String get confirmRemoveMemberAction => '确认移出';

  @override
  String get confirmTransferOwnershipTitle => '转让空间所有权？';

  @override
  String confirmTransferOwnershipBody(String spaceName, String member) {
    return '确定将空间「$spaceName」的所有权转让给 $member 吗？转让后你将变为管理员，且未经新所有者同意无法撤销。';
  }

  @override
  String get confirmTransferOwnershipAction => '确认转让';

  @override
  String get onboardingCreateIdentityHint => '在当前设备本地生成端到端加密身份，无需注册云端账号。';

  @override
  String get showPasswordTooltip => '显示密码';

  @override
  String get hidePasswordTooltip => '隐藏密码';

  @override
  String get pasteAction => '粘贴';

  @override
  String get saveAsInvalidDirError => '目录路径必须以 / 开头，且不能包含 .. 或 \\';

  @override
  String get saveAsInvalidFileNameError => '请输入有效的文件名，且不能包含 / 或 \\';
}
