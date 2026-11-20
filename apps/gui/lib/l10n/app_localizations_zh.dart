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
  String get membersAndInvite => '成员与邀请';

  @override
  String get createIdentity => '创建身份';

  @override
  String get pairDevice => '配对设备';

  @override
  String get pairing => '设备配对';

  @override
  String pairingWithCount(int count) {
    return '设备配对 ($count)';
  }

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
  String get pendingRequests => '待审批';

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
  String get locked => '已锁定';

  @override
  String get awaitingApproval => '等待批准';

  @override
  String get pairingConnecting => '正在连接并验证设备…';

  @override
  String get deviceIdLabel => '设备标识';

  @override
  String get ceremonyIdLabel => '配对标识';

  @override
  String awaitingApprovalFor(String code) {
    return '等待批准 · $code';
  }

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
  String get recoveryCardBody => '请立即妥善保存身份恢复卡。该恢复卡仅在创建时显示一次，遗失后将无法再次导出。';

  @override
  String get recoveryCardUserId => '身份标识';

  @override
  String get recoveryCardExportRequired => '创建身份前，请先保存恢复卡文件或复制恢复密钥。';

  @override
  String get recoveryCardSaveInsideDataDir => '请选择工作区数据目录以外的位置保存恢复卡。';

  @override
  String get recoveryCardSaveFailed => '无法保存恢复卡文件。';

  @override
  String get saveRecoveryFile => '保存恢复卡文件';

  @override
  String get copyRecoveryHex => '复制密钥';

  @override
  String get recoverySavedConfirm => '我已妥善保存';

  @override
  String get recoveryFileSaved => '已保存';

  @override
  String get remoteFileUpdated => '检测到同步后的新版本。';

  @override
  String get remoteFileRemoved => '该文件已在远端移除，当前未保存的修改已保留。';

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
  String parentsCount(int count) {
    return '$count 个父版本';
  }

  @override
  String get noSpaces => '暂无空间';

  @override
  String get emptyFolder => '空目录';

  @override
  String get selectFile => '未选择文件';

  @override
  String get noHistoryYet => '暂无历史版本';

  @override
  String binaryFile(int count) {
    return '二进制（$count 字节）';
  }

  @override
  String get dropFilesHere => '拖放至此上传';

  @override
  String get back => '返回';

  @override
  String get inspector => '编辑器';

  @override
  String get preview => '预览';

  @override
  String get emptyFile => '空文档';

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
  String overwriteFileTitle(String name) {
    return '覆盖“$name”？';
  }

  @override
  String get overwriteFileBody => '当前目录已存在同名文件，继续将写入新版本覆盖当前内容。';

  @override
  String get discardChangesTitle => '放弃未保存的修改？';

  @override
  String discardChangesBody(String name) {
    return '对“$name”的修改尚未保存。';
  }

  @override
  String get discard => '放弃';

  @override
  String get replace => '覆盖';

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
  String get installPackageSubtitle =>
      '安装前请核对应用请求的目录、权限与文件关联能力，系统将在本地生成只读固定快照。';

  @override
  String get updatePackageSubtitle => '空间中的应用源码已变更，请在更新本地快照前核对新哈希与权限。';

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
  String get capPrefsManage => '管理默认应用打开方式';

  @override
  String get capHostPickFiles => '从本机选择导入文件';

  @override
  String get capShellExec => '执行虚拟终端命令';

  @override
  String get capServiceBackground => '运行后台服务';

  @override
  String get useBuiltInDesktop => '使用内置桌面';

  @override
  String get overridesBuiltInNotice => '将替换本空间中该应用的内置版本。';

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
  String get grantMountBody => '允许此运行中的应用进程挂载当前空间的指定目录？';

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
  String get latestVersion => '当前';

  @override
  String versionNumber(int number) {
    return 'v$number';
  }

  @override
  String mergedBranches(int count) {
    return '合并自 $count 个分支';
  }

  @override
  String get unsavedLabel => '未保存';

  @override
  String get restrictRecipientLabel => '仅限指定成员领取';

  @override
  String get appNameFiles => '文件';

  @override
  String get appNameTextEditor => '文本编辑器';

  @override
  String get appNameAppStore => '应用商店';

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
  String get restoreBuiltInAction => '恢复内置版';

  @override
  String get resetAction => '重置';

  @override
  String get untitledFile => '未命名';

  @override
  String get saveAsEllipsis => '另存为…';

  @override
  String get closeTabTooltip => '关闭窗口';
}
