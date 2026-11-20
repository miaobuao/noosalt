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
  String get membersAndInvite => 'Members & Invite';

  @override
  String get createIdentity => 'Create Identity';

  @override
  String get pairDevice => 'Pair Device';

  @override
  String get pairing => 'Pairing';

  @override
  String pairingWithCount(int count) {
    return 'Pairing ($count)';
  }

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
  String get pendingRequests => 'Pending';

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
  String get locked => 'Locked';

  @override
  String get awaitingApproval => 'Awaiting Approval';

  @override
  String get pairingConnecting => 'Connecting & verifying device…';

  @override
  String get deviceIdLabel => 'Device ID';

  @override
  String get ceremonyIdLabel => 'Pairing ID';

  @override
  String awaitingApprovalFor(String code) {
    return 'Awaiting Approval · $code';
  }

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
      'Save your identity recovery card now. It is only shown once during setup and cannot be recovered later.';

  @override
  String get recoveryCardUserId => 'Identity ID';

  @override
  String get recoveryCardExportRequired =>
      'Save the file or copy the recovery hex before creating your identity.';

  @override
  String get recoveryCardSaveInsideDataDir =>
      'Choose a location outside the workspace data directory.';

  @override
  String get recoveryCardSaveFailed => 'Unable to save recovery card file.';

  @override
  String get saveRecoveryFile => 'Save Card File';

  @override
  String get copyRecoveryHex => 'Copy Hex';

  @override
  String get recoverySavedConfirm => 'I Have Saved It';

  @override
  String get recoveryFileSaved => 'Saved';

  @override
  String get remoteFileUpdated => 'A newer synced version is available.';

  @override
  String get remoteFileRemoved =>
      'This file was removed remotely. Your unsaved edits are preserved.';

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
  String parentsCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count parents',
      one: '1 parent',
    );
    return '$_temp0';
  }

  @override
  String get noSpaces => 'No Spaces';

  @override
  String get emptyFolder => 'Empty';

  @override
  String get selectFile => 'No Selection';

  @override
  String get noHistoryYet => 'No history';

  @override
  String binaryFile(int count) {
    return 'Binary ($count B)';
  }

  @override
  String get dropFilesHere => 'Drop to upload';

  @override
  String get back => 'Back';

  @override
  String get inspector => 'Editor';

  @override
  String get preview => 'Preview';

  @override
  String get emptyFile => 'Empty document';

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
  String overwriteFileTitle(String name) {
    return 'Replace \"$name\"?';
  }

  @override
  String get overwriteFileBody =>
      'A file with this name already exists in this folder.';

  @override
  String get discardChangesTitle => 'Discard unsaved changes?';

  @override
  String discardChangesBody(String name) {
    return 'Your edits to \"$name\" have not been saved.';
  }

  @override
  String get discard => 'Discard';

  @override
  String get replace => 'Replace';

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
      'Review the folders, capabilities, and handlers this app requests before installing an immutable snapshot locally.';

  @override
  String get updatePackageSubtitle =>
      'This app\'s source files in the Space changed. Review the new hash and permissions before updating your local snapshot.';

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
  String get capPrefsManage => 'Manage default app associations';

  @override
  String get capHostPickFiles => 'Import files from this device';

  @override
  String get capShellExec => 'Run virtual shell commands';

  @override
  String get capServiceBackground => 'Run background services';

  @override
  String get useBuiltInDesktop => 'Use Built-in Desktop';

  @override
  String get overridesBuiltInNotice =>
      'Replaces the built-in version of this app for this Space.';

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
      'Allow this running app process to mount a directory from the current space?';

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
  String get latestVersion => 'Latest';

  @override
  String versionNumber(int number) {
    return 'v$number';
  }

  @override
  String mergedBranches(int count) {
    return 'Merged ($count)';
  }

  @override
  String get unsavedLabel => 'Unsaved';

  @override
  String get restrictRecipientLabel => 'Restrict to specific member';

  @override
  String get appNameFiles => 'Files';

  @override
  String get appNameTextEditor => 'Text Editor';

  @override
  String get appNameAppStore => 'App Store';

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
  String get restoreBuiltInAction => 'Restore Built-in';

  @override
  String get resetAction => 'Reset';

  @override
  String get untitledFile => 'Untitled';

  @override
  String get saveAsEllipsis => 'Save As…';

  @override
  String get closeTabTooltip => 'Close window';
}
