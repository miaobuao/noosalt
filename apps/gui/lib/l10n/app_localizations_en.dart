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
  String get root => 'Root';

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
  String get roleManager => 'Manager';

  @override
  String get roleEditor => 'Editor';

  @override
  String get roleViewer => 'Viewer';

  @override
  String get members => 'Members';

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
  String get exitSafeMode => 'Exit Safe Mode';

  @override
  String get safeModeBanner => 'Safe Mode · Running built-in system apps';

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
  String get retireDeviceAction => 'Retire';

  @override
  String get retireDeviceTitle => 'Retire this device?';

  @override
  String get retireDeviceBody =>
      'This device will lose access to your identity and Spaces permanently.';

  @override
  String get noDevices => 'No devices recorded';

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
  String get inviteMaxUsesLabel => 'Use limit';

  @override
  String get inviteMaxUsesUnlimited => 'Unlimited';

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
  String inviteExpiryAt(String timestamp) {
    return 'Until $timestamp';
  }

  @override
  String get revokeInviteAction => 'Revoke';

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
  String get setSpaceIcon => 'Set Space icon';

  @override
  String get recoveryCardFileTypeLabel => 'Space Recovery Card';

  @override
  String get serviceTriggerManual => 'manual';

  @override
  String get packageAvailabilityLabel => 'App Availability';

  @override
  String get packageAvailabilitySpaceScoped => 'This Space only';

  @override
  String get packageAvailabilityGlobal => 'All my Spaces';

  @override
  String openWithSourceSpaceBadge(String space) {
    return 'From $space';
  }

  @override
  String get openWithCrossSpaceWarning =>
      'This app belongs to another Space and can only access this single file.';

  @override
  String get standaloneSelectSpaceLabel => 'Space';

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
  String get capVfsMountDomainRootCurrent =>
      'Explore all partitions of the current Space (offline only)';

  @override
  String get capVfsMountDomainRootAll =>
      'Explore all partitions across your Spaces (offline only)';

  @override
  String get capVfsMountLocalRootRo =>
      'Inspect read-only device local configuration';

  @override
  String get capVfsMountAppsAll => 'Access app packages across your Spaces';

  @override
  String get capVfsMountMembersRead => 'View member profiles and avatars';

  @override
  String get capVfsMountMembersWrite => 'Edit your member profile and avatar';

  @override
  String get capVfsMountSpaceRootRo => 'View all Space files and metadata';

  @override
  String get capVfsMountSpaceRootRw =>
      'Access and modify all Space files and metadata';

  @override
  String get capVfsMountSpaceDataRo => 'View Space files and app data';

  @override
  String get capVfsMountSpaceDataRw =>
      'Access and modify Space files and app data';

  @override
  String get capVfsMountSpaceMetaRo =>
      'View Space settings and member profiles';

  @override
  String get capVfsMountSpaceMetaRw =>
      'Edit Space settings and member profiles';

  @override
  String capVfsMountPathRo(String path) {
    return 'View folder $path';
  }

  @override
  String capVfsMountPathRw(String path) {
    return 'Access and modify folder $path';
  }

  @override
  String get spaceBindingLabel => 'Space access';

  @override
  String get spaceBindingAll => 'All Spaces';

  @override
  String get spaceBindingSelected => 'Selected Spaces';

  @override
  String get spaceBindingPersonalTag => 'Personal';

  @override
  String spaceBindingSummarySelected(int count) {
    return '$count selected Spaces';
  }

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

  @override
  String get permissionSheetTitle => 'Permission request';

  @override
  String permissionSheetSubtitle(String appName) {
    return '$appName is requesting access:';
  }

  @override
  String permissionTargetHttpEndpoint(String endpoint) {
    return 'Connect to $endpoint';
  }

  @override
  String permissionTargetHandle(String displayName) {
    return 'Read \"$displayName\"';
  }

  @override
  String permissionTargetHandleWritable(String displayName) {
    return 'Read & write \"$displayName\"';
  }

  @override
  String get permissionSheetProviderLabel => 'Service provider';

  @override
  String get permissionSheetDeny => 'Deny';

  @override
  String get permissionSheetAllowSession => 'Allow this session';

  @override
  String get permissionSheetAllowAlways => 'Always allow';

  @override
  String get permissionHostConfirmTitle => 'Update app permission?';

  @override
  String permissionHostConfirmBody(
    String permission,
    String appName,
    String decision,
  ) {
    return 'Change \"$permission\" for $appName to \"$decision\"?';
  }

  @override
  String get permissionDecisionAllowAlways => 'Always allow';

  @override
  String get permissionDecisionAsk => 'Ask every time';

  @override
  String get permissionDecisionDeny => 'Deny';

  @override
  String get permissionHostConfirmAction => 'Apply';

  @override
  String portalPickerDirTitle(String appName) {
    return 'Choose folder for $appName';
  }

  @override
  String portalPickerFileTitle(String appName) {
    return 'Choose file for $appName';
  }

  @override
  String get portalPickerSourceSpace => 'Space';

  @override
  String get portalPickerSourceDevice => 'This device';

  @override
  String get portalPickerSelectSpaceLabel => 'Space';

  @override
  String get portalPickerCurrentFolder => 'Folder';

  @override
  String get portalPickerRootFolder => 'All files';

  @override
  String get portalPickerEmptyFolder => 'This folder is empty';

  @override
  String get portalPickerAllowWrite => 'Allow editing';

  @override
  String get portalPickerRememberAccess => 'Remember across restarts';

  @override
  String get portalPickerChooseDeviceFiles => 'Browse files on this device…';

  @override
  String get portalPickerChooseThisFolder => 'Select this folder';

  @override
  String get portalPickerChooseFile => 'Select file';

  @override
  String get portalPickerNoSpaces => 'No accessible Spaces available.';

  @override
  String get portalPickerReadOnlyRoleNote =>
      'You have read-only access in this Space';

  @override
  String get capSrvConnectAny => 'Connect to approved app services';

  @override
  String capSrvConnectContract(String contract) {
    return 'Connect to $contract';
  }
}
