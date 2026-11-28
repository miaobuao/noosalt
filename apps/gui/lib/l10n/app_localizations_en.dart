// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'Noosalt';

  @override
  String get spaces => 'Spaces';

  @override
  String get newSpace => 'New Space';

  @override
  String get joinSpace => 'Join Space';

  @override
  String get createIdentity => 'Create Identity';

  @override
  String get pairDevice => 'Pair Device';

  @override
  String get offerCode => 'Pairing Offer';

  @override
  String get joinOffer => 'Join Pairing';

  @override
  String get pastePairingBundle => 'Paste pairing code';

  @override
  String get pasteInviteBundle => 'Paste invitation code';

  @override
  String get optionalUserHexPlaceholder => 'Specific member ID (optional)';

  @override
  String get approve => 'Approve';

  @override
  String get reject => 'Reject';

  @override
  String get approved => 'Approved';

  @override
  String get rejected => 'Rejected';

  @override
  String get verified => 'Verified';

  @override
  String get unverified => 'Pending';

  @override
  String get createInvite => 'Create Invite';

  @override
  String get generateOffer => 'Generate Offer';

  @override
  String get copyCode => 'Copy';

  @override
  String get copied => 'Copied';

  @override
  String get syncNow => 'Sync';

  @override
  String get awaitingApproval => 'Awaiting Approval';

  @override
  String get pairingConnecting => 'Connecting & verifying device…';

  @override
  String get deviceIdLabel => 'Device ID';

  @override
  String get ceremonyIdLabel => 'Pairing ID';

  @override
  String get pairingRejectedStatus => 'Pairing was rejected';

  @override
  String get resetPairing => 'Reset';

  @override
  String get retry => 'Retry';

  @override
  String get startupFailed => 'Unable to open workspace storage.';

  @override
  String get recoveryCardTitle => 'Save Recovery Card';

  @override
  String get recoveryCardBody =>
      'Save your password-encrypted recovery card now. Keep both this card and your recovery password safe to restore your identity later.';

  @override
  String get recoveryCardUserId => 'Identity ID';

  @override
  String get recoveryCardExportRequired =>
      'Save the encrypted card file or copy the recovery text before creating your identity.';

  @override
  String get recoveryCardSaveInsideDataDir =>
      'Choose a location outside the workspace data directory.';

  @override
  String get recoveryCardSaveFailed => 'Unable to save recovery card file.';

  @override
  String get saveRecoveryFile => 'Save Card File';

  @override
  String get copyRecoveryText => 'Copy Recovery Text';

  @override
  String get recoverySavedConfirm => 'I Have Saved It';

  @override
  String get recoveryFileSaved => 'Saved';

  @override
  String get reload => 'Reload';

  @override
  String get root => 'Root';

  @override
  String get newFolder => 'New Folder';

  @override
  String get newFile => 'New File';

  @override
  String get importFile => 'Import';

  @override
  String get rename => 'Rename';

  @override
  String get delete => 'Delete';

  @override
  String get save => 'Save';

  @override
  String get create => 'Create';

  @override
  String get cancel => 'Cancel';

  @override
  String get close => 'Close';

  @override
  String get namePlaceholder => 'Name';

  @override
  String get fileNamePlaceholder => 'File name';

  @override
  String get roleOwner => 'Owner';

  @override
  String get roleManager => 'Manager';

  @override
  String get roleEditor => 'Editor';

  @override
  String get roleViewer => 'Viewer';

  @override
  String get tabContent => 'Content';

  @override
  String get tabHistory => 'History';

  @override
  String get members => 'Members';

  @override
  String bytesCount(int count) {
    return '$count B';
  }

  @override
  String memberCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count members',
      one: '1 member',
    );
    return '$_temp0';
  }

  @override
  String get noSpaces => 'No Spaces';

  @override
  String get emptyFolder => 'Empty';

  @override
  String get noHistoryYet => 'No history';

  @override
  String binaryFile(int count) {
    return 'Binary ($count B)';
  }

  @override
  String get preview => 'Preview';

  @override
  String get bundleReady => 'Invitation Code';

  @override
  String get noPendingRequests => 'No pending requests';

  @override
  String get pairingHistory => 'Records';

  @override
  String get offerWaiting => 'Waiting';

  @override
  String get deletePairingOfferTitle => 'Delete pairing offer?';

  @override
  String get deletePairingOfferBody =>
      'This pairing code will be invalidated immediately.';

  @override
  String get deletePairingRecordTitle => 'Delete pairing record?';

  @override
  String get deletePairingRecordBody =>
      'Remove this record from local pairing history.';

  @override
  String deleteFileTitle(String name) {
    return 'Delete \"$name\"?';
  }

  @override
  String get deleteFileBody => 'This file will be removed from the Space.';

  @override
  String deleteFolderTitle(String name) {
    return 'Delete folder \"$name\"?';
  }

  @override
  String get deleteFolderBody =>
      'This folder and its contents will be removed from the Space.';

  @override
  String get approvePairingTitle => 'Approve new device?';

  @override
  String get approvePairingBody =>
      'This device will share your identity and access all Spaces.';

  @override
  String get rejectPairingTitle => 'Reject pairing request?';

  @override
  String get rejectPairingBody =>
      'This pairing request will be permanently rejected.';

  @override
  String get editorPlaceholder => 'Start writing…';

  @override
  String versionTag(String code) {
    return '#$code';
  }

  @override
  String get errInvalidInput => 'Invalid input.';

  @override
  String get errNotFound => 'Target item was not found.';

  @override
  String get errAlreadyExists => 'An item with that name already exists.';

  @override
  String get errPermissionDenied => 'Permission denied.';

  @override
  String get errKeyHostUnavailable =>
      'System key storage is unavailable or locked.';

  @override
  String get errStorageBusy =>
      'Workspace storage is already open in another window.';

  @override
  String get errStorageCorrupt => 'Local storage integrity check failed.';

  @override
  String get errStorageVersionTooNew =>
      'Local workspace data was created by a newer version. Please update the app.';

  @override
  String get errStorageError => 'Local storage operation failed.';

  @override
  String get errMissingObject => 'Encrypted file blocks are still syncing.';

  @override
  String get errNetworkError => 'Peer connection or transfer failed.';

  @override
  String get errDeviceRetired => 'This device has been retired.';

  @override
  String get errConflict =>
      'A conflicting change occurred. Refresh and try again.';

  @override
  String get errWrongPassword => 'Incorrect recovery password.';

  @override
  String get errUnsupportedCardType =>
      'This recovery card format is not supported by this version.';

  @override
  String get errInternal => 'Unexpected workspace error.';

  @override
  String get systemApps => 'System';

  @override
  String get installedApps => 'Installed';

  @override
  String get noInstalledApps => 'No custom apps installed';

  @override
  String get selectAppPrompt => 'Choose an app to get started.';

  @override
  String get grantDirectory => 'Grant Directory';

  @override
  String get refreshApps => 'Refresh';

  @override
  String get mountsLabel => 'Mounts';

  @override
  String get installStatusBuiltIn => 'Built-in';

  @override
  String get installStatusNotInstalled => 'Not Installed';

  @override
  String get installStatusInstalled => 'Installed';

  @override
  String get installStatusUpdateAvailable => 'Update Available';

  @override
  String get installPackageTitle => 'Install App';

  @override
  String get updatePackageTitle => 'Update App';

  @override
  String get installPackageSubtitle =>
      'Review the folders and capabilities this app can access before installing it in your Space.';

  @override
  String get updatePackageSubtitle =>
      'A newer version of this app is ready. Review its permissions before updating.';

  @override
  String get installPackageAction => 'Install';

  @override
  String get updatePackageAction => 'Update';

  @override
  String get sourceHashLabel => 'Source Hash (BLAKE3)';

  @override
  String get installedHashLabel => 'Installed Snapshot Hash';

  @override
  String get requestedMountsLabel => 'Requested Folder Access';

  @override
  String get requestedCapabilitiesLabel => 'Requested Capabilities';

  @override
  String get declaredFileHandlersLabel => 'File Handlers';

  @override
  String get declaredServicesLabel => 'Background Services';

  @override
  String get capProcManage => 'Manage desktop windows & processes';

  @override
  String get capPkgRead => 'List installed apps';

  @override
  String get capPkgManage => 'Install, update & uninstall apps';

  @override
  String get capSysOpen => 'Open files with system apps';

  @override
  String get capSysSaveAs => 'Save files via system chooser';

  @override
  String get capHostPickFiles => 'Import files from this device';

  @override
  String get capShellExec => 'Run virtual shell commands';

  @override
  String get capServiceBackground => 'Run background services';

  @override
  String get useBuiltInDesktop => 'Use Built-in Desktop';

  @override
  String get writableMount => 'Read & Write';

  @override
  String get readOnlyMount => 'Read Only';

  @override
  String get openWithTitle => 'Open with';

  @override
  String get openWithScopeSpace => 'This Space';

  @override
  String get openWithScopeGlobal => 'All Spaces';

  @override
  String get openWithJustOnce => 'Just once';

  @override
  String get openWithAlways => 'Always';

  @override
  String get openWithNoHandlerTitle => 'No installed app';

  @override
  String openWithNoHandlerBody(String mime) {
    return 'No installed app handles \"$mime\". Install one from App Store.';
  }

  @override
  String get saveAsTitle => 'Save As';

  @override
  String get saveAsDirectoryLabel => 'Space Folder';

  @override
  String get saveAsFileNameLabel => 'File Name';

  @override
  String get saveAsAction => 'Save';

  @override
  String get grantMountTitle => 'Grant Directory Access';

  @override
  String get grantMountBody =>
      'Allow this running app to access a folder in this Space?';

  @override
  String get mountPointLabel => 'Mount Path';

  @override
  String get spaceSubpathLabel => 'Space Directory';

  @override
  String get allowWriteLabel => 'Allow writing to this directory';

  @override
  String get grantAccess => 'Grant Access';

  @override
  String get onlineStatus => 'Online';

  @override
  String get syncingStatus => 'Syncing…';

  @override
  String get offlineStatus => 'Offline';

  @override
  String get copyIdentityTooltip => 'Copy identity ID';

  @override
  String get youLabel => 'You';

  @override
  String versionNumber(int number) {
    return 'v$number';
  }

  @override
  String get appNameFiles => 'Files';

  @override
  String get appNameTextEditor => 'Text Editor';

  @override
  String get appNameMembers => 'Members';

  @override
  String get appNameAppStore => 'App Store';

  @override
  String get capMembersRead => 'View space members and roles';

  @override
  String get capMembersManage => 'Request space invitations and member changes';

  @override
  String get confirmInviteTitle => 'Confirm Space Invitation';

  @override
  String get confirmInviteSubtitle =>
      'Review the exact invitation scope before signing a one-time invitation code.';

  @override
  String get inviteSpaceLabel => 'Space';

  @override
  String get inviteRoleLabel => 'Assigned Role';

  @override
  String get inviteRecipientLabel => 'Recipient';

  @override
  String get inviteRecipientAnyone => 'Anyone with this code';

  @override
  String get inviteHistoryLabel => 'History Access';

  @override
  String get inviteHistoryIncluded => 'Include existing files & history';

  @override
  String get inviteSecretNotice =>
      'Copy this one-time code directly here. It is not shared with sandboxed apps.';

  @override
  String get done => 'Done';

  @override
  String get searchMembersPlaceholder => 'Filter members…';

  @override
  String get openInSafeMode => 'Safe Mode (Built-in Desktop)';

  @override
  String get exitSafeMode => 'Exit Safe Mode';

  @override
  String get safeModeBanner => 'Safe Mode · Running built-in system apps';

  @override
  String get openWithAction => 'Open with…';

  @override
  String get packagesTab => 'Packages';

  @override
  String get defaultAppsTab => 'Default Apps';

  @override
  String get spacePackagesLabel => 'Space Apps';

  @override
  String get systemPackagesLabel => 'System Built-in';

  @override
  String get noSpacePackages => 'No custom apps published in /space/apps yet.';

  @override
  String get noDefaultApps => 'No saved file-type defaults yet.';

  @override
  String get uninstallAction => 'Uninstall';

  @override
  String get resetAction => 'Reset';

  @override
  String get untitledFile => 'Untitled';

  @override
  String get saveAsEllipsis => 'Save As…';

  @override
  String get closeTabTooltip => 'Close window';

  @override
  String get setRecoveryPasswordTitle => 'Protect Your Recovery Card';

  @override
  String get setRecoveryPasswordBody =>
      'Set a password to encrypt your recovery card. It is never stored on this device.';

  @override
  String get identityDisplayNameLabel => 'Display Name (Optional)';

  @override
  String get identityDisplayNameHelper =>
      'Shown to members in Spaces and encrypted inside your recovery card.';

  @override
  String get recoveryPasswordLabel => 'Recovery Password';

  @override
  String get recoveryPasswordConfirmLabel => 'Confirm Recovery Password';

  @override
  String get recoveryPasswordMinHint => 'At least 8 characters';

  @override
  String get recoveryPasswordMismatch => 'Passwords do not match';

  @override
  String get recoveryHintLabel => 'Password Hint (Optional)';

  @override
  String get recoveryHintHelper =>
      'Stored unencrypted on the card — never include your password.';

  @override
  String recoveryHintDisplay(String hint) {
    return 'Hint: $hint';
  }

  @override
  String get generateEncryptedCard => 'Generate Encrypted Card';

  @override
  String get generatingEncryptedCard => 'Encrypting…';

  @override
  String get recoverIdentity => 'Recover';

  @override
  String get chooseRecoveryCardFile => 'Choose Card File';

  @override
  String get pasteRecoveryCardText =>
      'Or paste encrypted recovery text (space-recovery-v1:...)';

  @override
  String recoveryCardLoaded(String name) {
    return 'Loaded: $name';
  }

  @override
  String get recoveryAssistCodeLabel => 'Recovery Assist Code';

  @override
  String get pasteRecoveryAssistBundle =>
      'Paste recovery assist code from an active device';

  @override
  String get recoveryAssistHint =>
      'Open Devices on another online device to copy its Recovery Assist Code.';

  @override
  String get recoverIdentityAction => 'Verify & Recover';

  @override
  String get recoveringIdentity => 'Recovering…';

  @override
  String get devicesAndPairing => 'Devices & Pairing';

  @override
  String devicesAndPairingWithCount(int count) {
    return 'Devices ($count)';
  }

  @override
  String get pairingTab => 'Pairing';

  @override
  String get devicesTab => 'Devices';

  @override
  String get recoveryAssistSectionTitle => 'Recovery Assist';

  @override
  String get recoveryAssistSectionBody =>
      'Generate a connection code so another device can sync your identity with your recovery card.';

  @override
  String get copyRecoveryAssistCode => 'Copy Recovery Assist Code';

  @override
  String get thisDeviceBadge => 'This device';

  @override
  String get managementHostBadge => 'Management host';

  @override
  String get retiredBadge => 'Retired';

  @override
  String get handoverManagementAction => 'Make Host';

  @override
  String get handoverManagementTitle => 'Take over management?';

  @override
  String get handoverManagementBody =>
      'This device will become the primary management host for your identity.';

  @override
  String get handoverQueuedNotice =>
      'Handover queued and will apply when the current host syncs.';

  @override
  String get retireDeviceAction => 'Retire';

  @override
  String get retireDeviceTitle => 'Retire this device?';

  @override
  String get retireDeviceBody =>
      'This device will lose access to your identity and Spaces permanently.';

  @override
  String get deviceRetirementQueuedNotice =>
      'Device retirement queued and will apply on sync.';

  @override
  String get noDevices => 'No devices recorded';

  @override
  String get joiningSpaceWaitingHost => 'Waiting for host approval…';

  @override
  String get joiningSpaceSyncing => 'Syncing space data…';

  @override
  String get technicalDetails => 'Technical details';

  @override
  String get advancedOptions => 'Advanced options';

  @override
  String get allSpaceFiles => 'All files in this Space';

  @override
  String spaceFolderPath(String path) {
    return 'Folder: $path';
  }

  @override
  String get expandSidebar => 'Expand sidebar';

  @override
  String get collapseSidebar => 'Collapse sidebar';

  @override
  String get joiningSpaceApplying => 'Applying…';

  @override
  String get joiningSpaceCancelTooltip => 'Cancel invitation';

  @override
  String get joiningSpaceProgressMeta => 'Syncing metadata';

  @override
  String get joiningSpaceProgressBodies => 'Syncing files';

  @override
  String get inviteAudienceLabel => 'Invite type';

  @override
  String get inviteAudienceOpen => 'Open invite';

  @override
  String get inviteAudienceTargeted => 'Specific member';

  @override
  String get inviteMaxUsesLabel => 'Use limit';

  @override
  String get inviteMaxUsesSingle => '1 use';

  @override
  String get inviteMaxUsesUnlimited => 'Unlimited';

  @override
  String get inviteMaxUsesCustom => 'Custom';

  @override
  String get inviteMaxUsesInputHint => 'Uses';

  @override
  String inviteMaxUsesCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count uses',
      one: '1 use',
    );
    return '$_temp0';
  }

  @override
  String get inviteExpiryLabel => 'Expires';

  @override
  String get inviteExpiryNever => 'Never';

  @override
  String get inviteExpiry1h => '1 hour';

  @override
  String get inviteExpiry24h => '24 hours';

  @override
  String get inviteExpiry7d => '7 days';

  @override
  String get inviteExpiryCustom => 'Custom';

  @override
  String get inviteExpiryDurationHint => 'Duration';

  @override
  String get inviteExpiryUnitMinutes => 'min';

  @override
  String get inviteExpiryUnitHours => 'hr';

  @override
  String get inviteExpiryUnitDays => 'days';

  @override
  String inviteExpiryAt(String timestamp) {
    return 'Until $timestamp';
  }

  @override
  String get activeInvitesTitle => 'Issued Invitations';

  @override
  String get noActiveInvites => 'No active invitations yet.';

  @override
  String get revokeInviteAction => 'Revoke';

  @override
  String get grantStatusActive => 'Active';

  @override
  String get grantStatusRevoked => 'Revoked';

  @override
  String get grantStatusExpired => 'Expired';

  @override
  String get grantStatusExhausted => 'Used up';

  @override
  String grantUsesSummary(int uses, int limit) {
    return '$uses / $limit';
  }

  @override
  String grantUsesUnlimitedSummary(int uses) {
    return '$uses uses';
  }

  @override
  String get errDuplicateAccount =>
      'This identity is already registered in another account on this device.';

  @override
  String get accountsTitle => 'Accounts';

  @override
  String get switchAccount => 'Switch account';

  @override
  String get addAccount => 'Add account';

  @override
  String get renameAccount => 'Rename account';

  @override
  String get accountAliasPlaceholder => 'Account display label (optional)';

  @override
  String get removeAccount => 'Remove local account';

  @override
  String get removeAccountTitle => 'Permanently remove local account?';

  @override
  String get removeAccountBody =>
      'Noosalt is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.';

  @override
  String get removeAccountSoleDeviceWarning =>
      'Warning: This is the only active device for this identity. Without your encrypted recovery card or recovery phrase, access to this identity and its spaces cannot be restored.';

  @override
  String get removeAccountManagementHostWarning =>
      'Note: This device is currently the management host for this identity. Ensure another device holds management rights or that you have recovery credentials.';

  @override
  String get activeAccountBadge => 'Active';

  @override
  String get newAccountSlot => 'Pending setup';

  @override
  String get pairingInProgress => 'Pairing in progress';

  @override
  String get duplicateIdentityNotice =>
      'This identity is already present on this device';

  @override
  String get switchToExistingAccount => 'Switch to this account';

  @override
  String get copyIdentityId => 'Copy identity ID';

  @override
  String get appNameTerminal => 'Terminal';

  @override
  String get capBindingsManage => 'Manage default contract & file bindings';

  @override
  String get errReadOnly => 'This location is read-only.';

  @override
  String get errNotADirectory => 'Path is not a directory.';

  @override
  String get errIsADirectory => 'Path is a directory.';

  @override
  String get errSessionInvalidated => 'App session was closed or invalidated.';

  @override
  String get errCancelled => 'Operation was cancelled.';

  @override
  String get errUnsupported =>
      'This operation is not supported in this environment.';

  @override
  String get bindingKindContract => 'Contract';

  @override
  String get bindingKindExtension => 'Extension';

  @override
  String get bindingKindMime => 'MIME';

  @override
  String get bindingKindMimeFamily => 'MIME Family';

  @override
  String get useAsDesktopAction => 'Use as Desktop';

  @override
  String get activeDesktopBadge => 'Active Desktop';

  @override
  String get resetDesktopAction => 'Reset Desktop';

  @override
  String get terminalPromptPlaceholder => 'Enter shell command…';

  @override
  String get terminalRunAction => 'Run';

  @override
  String get terminalRestartAction => 'Restart';

  @override
  String get terminalConnecting => 'Starting shell session…';

  @override
  String terminalExited(String code) {
    return 'Session exited ($code)';
  }

  @override
  String get setSpaceIcon => 'Set Space icon';

  @override
  String get resetSpaceIcon => 'Reset to default icon';

  @override
  String get spaceActions => 'Space actions';

  @override
  String get settingsTitle => 'Settings';

  @override
  String get settingsAccountSection => 'Account';

  @override
  String get settingsAppearanceSection => 'Appearance & Language';

  @override
  String get settingsStorageSection => 'Storage & About';

  @override
  String get themeLabel => 'Theme';

  @override
  String get themeSystem => 'System';

  @override
  String get themeLight => 'Light';

  @override
  String get themeDark => 'Dark';

  @override
  String get languageLabel => 'Language';

  @override
  String get languageSystem => 'System';

  @override
  String get languageEnglish => 'English';

  @override
  String get languageChinese => '简体中文';

  @override
  String get unnamedAccount => 'Unnamed account';

  @override
  String get identityIdLabel => 'Identity ID';

  @override
  String localAccountsCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count local accounts',
      one: '1 local account',
    );
    return '$_temp0';
  }

  @override
  String get workspaceStorageLabel => 'Data directory';

  @override
  String get nodeEndpointLabel => 'Node endpoint';

  @override
  String get listeningAddressesLabel => 'Listening addresses';

  @override
  String get aboutClientSummary =>
      'Decentralized end-to-end encrypted workspace';

  @override
  String devicesCountSummary(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count devices',
      one: '1 device',
    );
    return '$_temp0';
  }

  @override
  String get appNameDesktop => 'Desktop';

  @override
  String get defaultUntitledFileName => 'untitled.txt';

  @override
  String get recoveryCardFileTypeLabel => 'Space Recovery Card';

  @override
  String get serviceTriggerManual => 'manual';

  @override
  String get personalSpaceBadge => 'Personal';

  @override
  String get packageAvailabilityLabel => 'App Availability';

  @override
  String get packageAvailabilitySpaceScoped => 'This Space only';

  @override
  String get packageAvailabilityGlobal => 'All my Spaces';

  @override
  String get packageCrossSpaceOrigin => 'From another Space';

  @override
  String openWithSourceSpaceBadge(String space) {
    return 'From $space';
  }

  @override
  String get openWithCrossSpaceWarning =>
      'This app belongs to another Space and can only access this single file.';

  @override
  String standaloneExpandDrawer(String app) {
    return 'Expand $app';
  }

  @override
  String get standaloneCollapseDrawer => 'Restore side panel';

  @override
  String standaloneCloseDrawer(String app) {
    return 'Hide $app';
  }

  @override
  String standaloneDetachMountTooltip(String mount) {
    return 'Detach $mount';
  }

  @override
  String standaloneMountDialogTitle(String app) {
    return 'Mount Space into $app';
  }

  @override
  String get standaloneMountDialogSubtitle =>
      'Choose a collaborative Space and access mode. Personal Space data always remains isolated.';

  @override
  String get standaloneSelectSpaceLabel => 'Space';

  @override
  String get standaloneNoMountableSpaces =>
      'Create or join a collaborative Space first.';

  @override
  String get capNetHttp => 'Send outbound HTTP requests via Host proxy';

  @override
  String get capHostPreferencesRead =>
      'Read client appearance and language preferences';

  @override
  String get capHostPreferencesWrite =>
      'Update client appearance and language preferences';

  @override
  String get capHostAssetRead =>
      'Read device-local host media assets (such as backdrop)';

  @override
  String get capHostAssetWrite =>
      'Update or clear device-local host media assets';

  @override
  String get capHostNodeRead =>
      'Read local account summary, paired devices, and node details';

  @override
  String get capHostStorageManage =>
      'Manage local storage limit and clear temporary cache';

  @override
  String get capHostSecuritySpaceLifecycle =>
      'Open trusted host dialogs to create, join, or remove Spaces';

  @override
  String get capHostSecurityAccountAndDevice =>
      'Open trusted host dialogs for accounts, devices, and locking';

  @override
  String get capSpacesRead => 'List Spaces you belong to';

  @override
  String get capActionsInvoke => 'Invoke declared actions in other apps';

  @override
  String get capVfsMountOwnDataCurrent =>
      'Access this app\'s own data in the current Space';

  @override
  String get capVfsMountOwnDataAll =>
      'Access this app\'s own data across your Spaces (offline only)';

  @override
  String get capVfsMountFilesCurrent => 'Access files in the current Space';

  @override
  String get capVfsMountFilesAll =>
      'Access files across your Spaces (offline only)';

  @override
  String get capVfsMountAppsAll => 'Access app packages across your Spaces';

  @override
  String get capVfsMountMembersRead => 'View member profiles and avatars';

  @override
  String get capVfsMountMembersWrite => 'Edit your member profile and avatar';

  @override
  String get capVfsMountAliasesRead => 'View your private member aliases';

  @override
  String get capVfsMountAliasesWrite => 'Edit your private member aliases';

  @override
  String get capMediaMicrophone => 'Record audio using your microphone';

  @override
  String get httpHostApprovalTitle => 'Allow network access?';

  @override
  String httpHostApprovalSubtitle(String app, String endpoint) {
    return '$app wants to connect to $endpoint.';
  }

  @override
  String get httpHostApprovalAllowOnce => 'Allow for session';

  @override
  String get httpHostApprovalAlwaysAllow => 'Always allow';

  @override
  String get httpHostApprovalDeny => 'Deny';

  @override
  String standaloneContextCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count Spaces',
      one: '1 Space',
      zero: 'Context',
    );
    return '$_temp0';
  }

  @override
  String get standaloneContextPopoverTitle => 'Workspace Context';

  @override
  String get standaloneContextPopoverSubtitle =>
      'Mounted under /ctx/* · Personal Space stays isolated';

  @override
  String get standaloneMountCustomFolder => 'Custom folder subpath…';

  @override
  String get standaloneSpaceCurrentBadge => 'Current';

  @override
  String get capDomainsRead => 'Read encrypted sub-domains in this Space';

  @override
  String get capDomainsReadAll =>
      'Read encrypted sub-domains across your Spaces (offline only)';

  @override
  String get capDomainsManage =>
      'Create and manage this app\'s encrypted sub-domains';

  @override
  String get capDomainsManageGovernance =>
      'Manage root Space invitations, roles, members, and ownership';

  @override
  String get capPubsubWatch => 'Watch live Space and file change notifications';

  @override
  String get capPubsubEphemeral =>
      'Exchange real-time encrypted presence and edit signals';

  @override
  String get removeSpaceAction => 'Remove Space';

  @override
  String removeSpaceConfirmTitle(String name) {
    return 'Remove Space \"$name\"?';
  }

  @override
  String get removeSpaceConfirmBody =>
      'This removes the Space from your list, deletes all local Space data and cache on this device, and disconnects from other members so you will no longer receive updates. It does not affect other members or rotate Space keys. To rejoin later, you will need a new invitation or another signed-in device.';

  @override
  String get capSysSetHostAsset =>
      'Request setting a media file as a device-local host asset';

  @override
  String get setHostAssetConfirmTitle => 'Set device media asset?';

  @override
  String setHostAssetConfirmBody(
    String app,
    String fileName,
    String kind,
    String size,
    String slot,
  ) {
    return '$app wants to set \"$fileName\" ($kind, $size) for slot \"$slot\" on this device.';
  }

  @override
  String get setWallpaperConfirmTitle => 'Set as desktop wallpaper?';

  @override
  String setWallpaperConfirmBody(
    String app,
    String fileName,
    String kind,
    String size,
  ) {
    return '$app wants to set \"$fileName\" ($kind, $size) as the desktop wallpaper on this device.';
  }

  @override
  String get setWallpaperKindImage => 'Image';

  @override
  String get setWallpaperKindVideo => 'Video';

  @override
  String get setWallpaperConfirmAction => 'Set wallpaper';

  @override
  String get setHostAssetConfirmAction => 'Apply asset';

  @override
  String get confirmRevokeGrantTitle => 'Revoke invitation?';

  @override
  String confirmRevokeGrantBody(String grantShort, String spaceName) {
    return 'Revoke invitation #$grantShort in \"$spaceName\"? Anyone who has not yet redeemed it will no longer be able to join.';
  }

  @override
  String get confirmSetMemberRoleTitle => 'Change member role?';

  @override
  String confirmSetMemberRoleBody(
    String member,
    String spaceName,
    String role,
  ) {
    return 'Change $member in \"$spaceName\" to $role?';
  }

  @override
  String get confirmSetMemberRoleAction => 'Update role';

  @override
  String get confirmRemoveMemberTitle => 'Remove member from Space?';

  @override
  String confirmRemoveMemberBody(String member, String spaceName) {
    return 'Remove $member from \"$spaceName\"? They will lose access to future encrypted updates in this Space.';
  }

  @override
  String get confirmRemoveMemberAction => 'Remove member';

  @override
  String get confirmTransferOwnershipTitle => 'Transfer Space ownership?';

  @override
  String confirmTransferOwnershipBody(String spaceName, String member) {
    return 'Transfer ownership of \"$spaceName\" to $member? You will become a Manager and this action cannot be undone without the new Owner\'s approval.';
  }

  @override
  String get confirmTransferOwnershipAction => 'Transfer ownership';

  @override
  String get onboardingCreateIdentityHint =>
      'Generate an end-to-end encrypted identity stored locally on this device.';

  @override
  String get showPasswordTooltip => 'Show password';

  @override
  String get hidePasswordTooltip => 'Hide password';

  @override
  String get pasteAction => 'Paste';

  @override
  String get saveAsInvalidDirError =>
      'Directory must start with / and cannot contain .. or \\';

  @override
  String get saveAsInvalidFileNameError =>
      'Enter a valid file name without / or \\';
}
