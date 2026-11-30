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
  String get root => '根目录';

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
  String get roleManager => '管理员';

  @override
  String get roleEditor => '编辑者';

  @override
  String get roleViewer => '只读';

  @override
  String get members => '成员';

  @override
  String memberCount(int count) {
    return '$count 位成员';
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
  String get approvePairingTitle => '批准新设备加入当前身份？';

  @override
  String get approvePairingBody => '批准后，该设备将共享你的身份并访问全部空间。';

  @override
  String get rejectPairingTitle => '拒绝该配对请求？';

  @override
  String get rejectPairingBody => '拒绝后该配对请求将立即失效。';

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
  String get exitSafeMode => '退出安全模式';

  @override
  String get safeModeBanner => '安全模式 · 正在运行系统内置应用';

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
  String get retireDeviceAction => '移除设备';

  @override
  String get retireDeviceTitle => '确认移除该设备？';

  @override
  String get retireDeviceBody => '移除后该设备将永久失去此身份与所有空间的访问权限。';

  @override
  String get noDevices => '暂无设备记录';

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
  String get inviteMaxUsesLabel => '使用次数';

  @override
  String get inviteMaxUsesUnlimited => '不限次数';

  @override
  String inviteMaxUsesCount(int count) {
    return '最多 $count 次';
  }

  @override
  String get inviteExpiryLabel => '有效期';

  @override
  String get inviteExpiryNever => '永不过期';

  @override
  String inviteExpiryAt(String timestamp) {
    return '至 $timestamp';
  }

  @override
  String get revokeInviteAction => '撤销';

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
  String get setSpaceIcon => '设置空间图标';

  @override
  String get recoveryCardFileTypeLabel => '空间恢复卡';

  @override
  String get serviceTriggerManual => '手动';

  @override
  String get packageAvailabilityLabel => '应用可用范围';

  @override
  String get packageAvailabilitySpaceScoped => '仅当前空间';

  @override
  String get packageAvailabilityGlobal => '我的全部空间';

  @override
  String openWithSourceSpaceBadge(String space) {
    return '来自 $space';
  }

  @override
  String get openWithCrossSpaceWarning => '此应用来自其他空间，仅可访问当前打开的这一个文件。';

  @override
  String get standaloneSelectSpaceLabel => '目标空间';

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
  String get capVfsMountDomainRootCurrent => '浏览当前空间的完整底层分区（禁止联网）';

  @override
  String get capVfsMountDomainRootAll => '跨空间浏览所有底层分区（禁止联网）';

  @override
  String get capVfsMountLocalRootRo => '只读浏览本机系统元数据与已装应用状态';

  @override
  String get capVfsMountAppsAll => '跨空间访问应用包目录';

  @override
  String get capVfsMountMembersRead => '查看成员资料与头像';

  @override
  String get capVfsMountMembersWrite => '修改你的成员资料与头像';

  @override
  String get capVfsMountSpaceRootRo => '只读访问空间全部文件与元信息';

  @override
  String get capVfsMountSpaceRootRw => '读写空间全部文件与元信息';

  @override
  String get capVfsMountSpaceDataRo => '只读访问空间文件与应用数据';

  @override
  String get capVfsMountSpaceDataRw => '读写空间文件与应用数据';

  @override
  String get capVfsMountSpaceMetaRo => '只读查看空间信息与成员资料';

  @override
  String get capVfsMountSpaceMetaRw => '编辑空间信息与成员资料';

  @override
  String capVfsMountPathRo(String path) {
    return '只读访问目录 $path';
  }

  @override
  String capVfsMountPathRw(String path) {
    return '读写目录 $path';
  }

  @override
  String get spaceBindingLabel => '授权空间范围';

  @override
  String get spaceBindingAll => '全部空间';

  @override
  String get spaceBindingSelected => '指定空间';

  @override
  String get spaceBindingPersonalTag => '个人';

  @override
  String spaceBindingSummarySelected(int count) {
    return '已选 $count 个空间';
  }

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

  @override
  String get permissionSheetTitle => '权限请求';

  @override
  String permissionSheetSubtitle(String appName) {
    return '$appName 正在请求以下访问权限：';
  }

  @override
  String permissionTargetHttpEndpoint(String endpoint) {
    return '连接到 $endpoint';
  }

  @override
  String permissionTargetHandle(String displayName) {
    return '读取「$displayName」';
  }

  @override
  String permissionTargetHandleWritable(String displayName) {
    return '读写「$displayName」';
  }

  @override
  String get permissionSheetProviderLabel => '服务提供方';

  @override
  String get permissionSheetDeny => '拒绝';

  @override
  String get permissionSheetAllowSession => '仅本次允许';

  @override
  String get permissionSheetAllowAlways => '始终允许';

  @override
  String get permissionHostConfirmTitle => '修改应用权限？';

  @override
  String permissionHostConfirmBody(
    String permission,
    String appName,
    String decision,
  ) {
    return '确定将「$appName」的「$permission」权限调整为「$decision」吗？';
  }

  @override
  String get permissionDecisionAllowAlways => '始终允许';

  @override
  String get permissionDecisionAsk => '每次询问';

  @override
  String get permissionDecisionDeny => '拒绝';

  @override
  String get permissionHostConfirmAction => '确认应用';

  @override
  String portalPickerDirTitle(String appName) {
    return '为 $appName 选择文件夹';
  }

  @override
  String portalPickerFileTitle(String appName) {
    return '为 $appName 选择文件';
  }

  @override
  String get portalPickerSourceSpace => '空间';

  @override
  String get portalPickerSourceDevice => '本机文件';

  @override
  String get portalPickerSelectSpaceLabel => '所属空间';

  @override
  String get portalPickerCurrentFolder => '当前目录';

  @override
  String get portalPickerRootFolder => '全部文件';

  @override
  String get portalPickerEmptyFolder => '此文件夹为空';

  @override
  String get portalPickerAllowWrite => '允许写入与修改';

  @override
  String get portalPickerRememberAccess => '记住授权（重启后保持可用）';

  @override
  String get portalPickerChooseDeviceFiles => '浏览本机文件…';

  @override
  String get portalPickerChooseThisFolder => '选择当前文件夹';

  @override
  String get portalPickerChooseFile => '选择文件';

  @override
  String get portalPickerNoSpaces => '当前没有可访问的空间。';

  @override
  String get portalPickerReadOnlyRoleNote => '你在此空间仅具只读权限';

  @override
  String get capSrvConnectAny => '按需连接已授权的应用服务';

  @override
  String capSrvConnectContract(String contract) {
    return '连接应用服务：$contract';
  }
}
