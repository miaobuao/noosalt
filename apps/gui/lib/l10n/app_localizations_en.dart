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
  String get optionalUserHexPlaceholder => 'Recipient public key (optional)';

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
  String get bundleReady => 'Bundle Ready';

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
}
