import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_zh.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations? of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations);
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('zh'),
  ];

  /// No description provided for @appTitle.
  ///
  /// In en, this message translates to:
  /// **'Noosalt'**
  String get appTitle;

  /// No description provided for @spaces.
  ///
  /// In en, this message translates to:
  /// **'Spaces'**
  String get spaces;

  /// No description provided for @newSpace.
  ///
  /// In en, this message translates to:
  /// **'New Space'**
  String get newSpace;

  /// No description provided for @joinSpace.
  ///
  /// In en, this message translates to:
  /// **'Join Space'**
  String get joinSpace;

  /// No description provided for @membersAndInvite.
  ///
  /// In en, this message translates to:
  /// **'Members & Invite'**
  String get membersAndInvite;

  /// No description provided for @createIdentity.
  ///
  /// In en, this message translates to:
  /// **'Create Identity'**
  String get createIdentity;

  /// No description provided for @pairDevice.
  ///
  /// In en, this message translates to:
  /// **'Pair Device'**
  String get pairDevice;

  /// No description provided for @pairing.
  ///
  /// In en, this message translates to:
  /// **'Pairing'**
  String get pairing;

  /// No description provided for @pairingWithCount.
  ///
  /// In en, this message translates to:
  /// **'Pairing ({count})'**
  String pairingWithCount(int count);

  /// No description provided for @offerCode.
  ///
  /// In en, this message translates to:
  /// **'Pairing Offer'**
  String get offerCode;

  /// No description provided for @joinOffer.
  ///
  /// In en, this message translates to:
  /// **'Join Pairing'**
  String get joinOffer;

  /// No description provided for @pastePairingBundle.
  ///
  /// In en, this message translates to:
  /// **'Paste pairing code'**
  String get pastePairingBundle;

  /// No description provided for @pasteInviteBundle.
  ///
  /// In en, this message translates to:
  /// **'Paste invitation code'**
  String get pasteInviteBundle;

  /// No description provided for @optionalUserHexPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Specific member ID (optional)'**
  String get optionalUserHexPlaceholder;

  /// No description provided for @pendingRequests.
  ///
  /// In en, this message translates to:
  /// **'Pending'**
  String get pendingRequests;

  /// No description provided for @approve.
  ///
  /// In en, this message translates to:
  /// **'Approve'**
  String get approve;

  /// No description provided for @reject.
  ///
  /// In en, this message translates to:
  /// **'Reject'**
  String get reject;

  /// No description provided for @approved.
  ///
  /// In en, this message translates to:
  /// **'Approved'**
  String get approved;

  /// No description provided for @rejected.
  ///
  /// In en, this message translates to:
  /// **'Rejected'**
  String get rejected;

  /// No description provided for @verified.
  ///
  /// In en, this message translates to:
  /// **'Verified'**
  String get verified;

  /// No description provided for @unverified.
  ///
  /// In en, this message translates to:
  /// **'Pending'**
  String get unverified;

  /// No description provided for @createInvite.
  ///
  /// In en, this message translates to:
  /// **'Create Invite'**
  String get createInvite;

  /// No description provided for @generateOffer.
  ///
  /// In en, this message translates to:
  /// **'Generate Offer'**
  String get generateOffer;

  /// No description provided for @copyCode.
  ///
  /// In en, this message translates to:
  /// **'Copy'**
  String get copyCode;

  /// No description provided for @copied.
  ///
  /// In en, this message translates to:
  /// **'Copied'**
  String get copied;

  /// No description provided for @syncNow.
  ///
  /// In en, this message translates to:
  /// **'Sync'**
  String get syncNow;

  /// No description provided for @locked.
  ///
  /// In en, this message translates to:
  /// **'Locked'**
  String get locked;

  /// No description provided for @awaitingApproval.
  ///
  /// In en, this message translates to:
  /// **'Awaiting Approval'**
  String get awaitingApproval;

  /// No description provided for @pairingConnecting.
  ///
  /// In en, this message translates to:
  /// **'Connecting & verifying device…'**
  String get pairingConnecting;

  /// No description provided for @deviceIdLabel.
  ///
  /// In en, this message translates to:
  /// **'Device ID'**
  String get deviceIdLabel;

  /// No description provided for @ceremonyIdLabel.
  ///
  /// In en, this message translates to:
  /// **'Pairing ID'**
  String get ceremonyIdLabel;

  /// No description provided for @awaitingApprovalFor.
  ///
  /// In en, this message translates to:
  /// **'Awaiting Approval · {code}'**
  String awaitingApprovalFor(String code);

  /// No description provided for @pairingRejectedStatus.
  ///
  /// In en, this message translates to:
  /// **'Pairing was rejected'**
  String get pairingRejectedStatus;

  /// No description provided for @resetPairing.
  ///
  /// In en, this message translates to:
  /// **'Reset'**
  String get resetPairing;

  /// No description provided for @retry.
  ///
  /// In en, this message translates to:
  /// **'Retry'**
  String get retry;

  /// No description provided for @startupFailed.
  ///
  /// In en, this message translates to:
  /// **'Unable to open workspace storage.'**
  String get startupFailed;

  /// No description provided for @recoveryCardTitle.
  ///
  /// In en, this message translates to:
  /// **'Save Recovery Card'**
  String get recoveryCardTitle;

  /// No description provided for @recoveryCardBody.
  ///
  /// In en, this message translates to:
  /// **'Save your identity recovery card now. It is only shown once during setup and cannot be recovered later.'**
  String get recoveryCardBody;

  /// No description provided for @recoveryCardUserId.
  ///
  /// In en, this message translates to:
  /// **'Identity ID'**
  String get recoveryCardUserId;

  /// No description provided for @recoveryCardExportRequired.
  ///
  /// In en, this message translates to:
  /// **'Save the file or copy the recovery hex before creating your identity.'**
  String get recoveryCardExportRequired;

  /// No description provided for @recoveryCardSaveInsideDataDir.
  ///
  /// In en, this message translates to:
  /// **'Choose a location outside the workspace data directory.'**
  String get recoveryCardSaveInsideDataDir;

  /// No description provided for @recoveryCardSaveFailed.
  ///
  /// In en, this message translates to:
  /// **'Unable to save recovery card file.'**
  String get recoveryCardSaveFailed;

  /// No description provided for @saveRecoveryFile.
  ///
  /// In en, this message translates to:
  /// **'Save Card File'**
  String get saveRecoveryFile;

  /// No description provided for @copyRecoveryHex.
  ///
  /// In en, this message translates to:
  /// **'Copy Hex'**
  String get copyRecoveryHex;

  /// No description provided for @recoverySavedConfirm.
  ///
  /// In en, this message translates to:
  /// **'I Have Saved It'**
  String get recoverySavedConfirm;

  /// No description provided for @recoveryFileSaved.
  ///
  /// In en, this message translates to:
  /// **'Saved'**
  String get recoveryFileSaved;

  /// No description provided for @remoteFileUpdated.
  ///
  /// In en, this message translates to:
  /// **'A newer synced version is available.'**
  String get remoteFileUpdated;

  /// No description provided for @remoteFileRemoved.
  ///
  /// In en, this message translates to:
  /// **'This file was removed remotely. Your unsaved edits are preserved.'**
  String get remoteFileRemoved;

  /// No description provided for @reload.
  ///
  /// In en, this message translates to:
  /// **'Reload'**
  String get reload;

  /// No description provided for @root.
  ///
  /// In en, this message translates to:
  /// **'Root'**
  String get root;

  /// No description provided for @newFolder.
  ///
  /// In en, this message translates to:
  /// **'New Folder'**
  String get newFolder;

  /// No description provided for @newFile.
  ///
  /// In en, this message translates to:
  /// **'New File'**
  String get newFile;

  /// No description provided for @importFile.
  ///
  /// In en, this message translates to:
  /// **'Import'**
  String get importFile;

  /// No description provided for @rename.
  ///
  /// In en, this message translates to:
  /// **'Rename'**
  String get rename;

  /// No description provided for @delete.
  ///
  /// In en, this message translates to:
  /// **'Delete'**
  String get delete;

  /// No description provided for @save.
  ///
  /// In en, this message translates to:
  /// **'Save'**
  String get save;

  /// No description provided for @create.
  ///
  /// In en, this message translates to:
  /// **'Create'**
  String get create;

  /// No description provided for @cancel.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancel;

  /// No description provided for @close.
  ///
  /// In en, this message translates to:
  /// **'Close'**
  String get close;

  /// No description provided for @namePlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Name'**
  String get namePlaceholder;

  /// No description provided for @fileNamePlaceholder.
  ///
  /// In en, this message translates to:
  /// **'File name'**
  String get fileNamePlaceholder;

  /// No description provided for @roleOwner.
  ///
  /// In en, this message translates to:
  /// **'Owner'**
  String get roleOwner;

  /// No description provided for @roleManager.
  ///
  /// In en, this message translates to:
  /// **'Manager'**
  String get roleManager;

  /// No description provided for @roleEditor.
  ///
  /// In en, this message translates to:
  /// **'Editor'**
  String get roleEditor;

  /// No description provided for @roleViewer.
  ///
  /// In en, this message translates to:
  /// **'Viewer'**
  String get roleViewer;

  /// No description provided for @tabContent.
  ///
  /// In en, this message translates to:
  /// **'Content'**
  String get tabContent;

  /// No description provided for @tabHistory.
  ///
  /// In en, this message translates to:
  /// **'History'**
  String get tabHistory;

  /// No description provided for @members.
  ///
  /// In en, this message translates to:
  /// **'Members'**
  String get members;

  /// No description provided for @bytesCount.
  ///
  /// In en, this message translates to:
  /// **'{count} B'**
  String bytesCount(int count);

  /// No description provided for @memberCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 member} other{{count} members}}'**
  String memberCount(int count);

  /// No description provided for @parentsCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 parent} other{{count} parents}}'**
  String parentsCount(int count);

  /// No description provided for @noSpaces.
  ///
  /// In en, this message translates to:
  /// **'No Spaces'**
  String get noSpaces;

  /// No description provided for @emptyFolder.
  ///
  /// In en, this message translates to:
  /// **'Empty'**
  String get emptyFolder;

  /// No description provided for @selectFile.
  ///
  /// In en, this message translates to:
  /// **'No Selection'**
  String get selectFile;

  /// No description provided for @noHistoryYet.
  ///
  /// In en, this message translates to:
  /// **'No history'**
  String get noHistoryYet;

  /// No description provided for @binaryFile.
  ///
  /// In en, this message translates to:
  /// **'Binary ({count} B)'**
  String binaryFile(int count);

  /// No description provided for @dropFilesHere.
  ///
  /// In en, this message translates to:
  /// **'Drop to upload'**
  String get dropFilesHere;

  /// No description provided for @back.
  ///
  /// In en, this message translates to:
  /// **'Back'**
  String get back;

  /// No description provided for @inspector.
  ///
  /// In en, this message translates to:
  /// **'Editor'**
  String get inspector;

  /// No description provided for @preview.
  ///
  /// In en, this message translates to:
  /// **'Preview'**
  String get preview;

  /// No description provided for @emptyFile.
  ///
  /// In en, this message translates to:
  /// **'Empty document'**
  String get emptyFile;

  /// No description provided for @bundleReady.
  ///
  /// In en, this message translates to:
  /// **'Invitation Code'**
  String get bundleReady;

  /// No description provided for @noPendingRequests.
  ///
  /// In en, this message translates to:
  /// **'No pending requests'**
  String get noPendingRequests;

  /// No description provided for @pairingHistory.
  ///
  /// In en, this message translates to:
  /// **'Records'**
  String get pairingHistory;

  /// No description provided for @offerWaiting.
  ///
  /// In en, this message translates to:
  /// **'Waiting'**
  String get offerWaiting;

  /// No description provided for @deletePairingOfferTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete pairing offer?'**
  String get deletePairingOfferTitle;

  /// No description provided for @deletePairingOfferBody.
  ///
  /// In en, this message translates to:
  /// **'This pairing code will be invalidated immediately.'**
  String get deletePairingOfferBody;

  /// No description provided for @deletePairingRecordTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete pairing record?'**
  String get deletePairingRecordTitle;

  /// No description provided for @deletePairingRecordBody.
  ///
  /// In en, this message translates to:
  /// **'Remove this record from local pairing history.'**
  String get deletePairingRecordBody;

  /// No description provided for @deleteFileTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete \"{name}\"?'**
  String deleteFileTitle(String name);

  /// No description provided for @deleteFileBody.
  ///
  /// In en, this message translates to:
  /// **'This file will be removed from the Space.'**
  String get deleteFileBody;

  /// No description provided for @deleteFolderTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete folder \"{name}\"?'**
  String deleteFolderTitle(String name);

  /// No description provided for @deleteFolderBody.
  ///
  /// In en, this message translates to:
  /// **'This folder and its contents will be removed from the Space.'**
  String get deleteFolderBody;

  /// No description provided for @approvePairingTitle.
  ///
  /// In en, this message translates to:
  /// **'Approve new device?'**
  String get approvePairingTitle;

  /// No description provided for @approvePairingBody.
  ///
  /// In en, this message translates to:
  /// **'This device will share your identity and access all Spaces.'**
  String get approvePairingBody;

  /// No description provided for @rejectPairingTitle.
  ///
  /// In en, this message translates to:
  /// **'Reject pairing request?'**
  String get rejectPairingTitle;

  /// No description provided for @rejectPairingBody.
  ///
  /// In en, this message translates to:
  /// **'This pairing request will be permanently rejected.'**
  String get rejectPairingBody;

  /// No description provided for @overwriteFileTitle.
  ///
  /// In en, this message translates to:
  /// **'Replace \"{name}\"?'**
  String overwriteFileTitle(String name);

  /// No description provided for @overwriteFileBody.
  ///
  /// In en, this message translates to:
  /// **'A file with this name already exists in this folder.'**
  String get overwriteFileBody;

  /// No description provided for @discardChangesTitle.
  ///
  /// In en, this message translates to:
  /// **'Discard unsaved changes?'**
  String get discardChangesTitle;

  /// No description provided for @discardChangesBody.
  ///
  /// In en, this message translates to:
  /// **'Your edits to \"{name}\" have not been saved.'**
  String discardChangesBody(String name);

  /// No description provided for @discard.
  ///
  /// In en, this message translates to:
  /// **'Discard'**
  String get discard;

  /// No description provided for @replace.
  ///
  /// In en, this message translates to:
  /// **'Replace'**
  String get replace;

  /// No description provided for @editorPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Start writing…'**
  String get editorPlaceholder;

  /// No description provided for @versionTag.
  ///
  /// In en, this message translates to:
  /// **'#{code}'**
  String versionTag(String code);

  /// No description provided for @errInvalidInput.
  ///
  /// In en, this message translates to:
  /// **'Invalid input.'**
  String get errInvalidInput;

  /// No description provided for @errNotFound.
  ///
  /// In en, this message translates to:
  /// **'Target item was not found.'**
  String get errNotFound;

  /// No description provided for @errAlreadyExists.
  ///
  /// In en, this message translates to:
  /// **'An item with that name already exists.'**
  String get errAlreadyExists;

  /// No description provided for @errPermissionDenied.
  ///
  /// In en, this message translates to:
  /// **'Permission denied.'**
  String get errPermissionDenied;

  /// No description provided for @errKeyHostUnavailable.
  ///
  /// In en, this message translates to:
  /// **'System key storage is unavailable or locked.'**
  String get errKeyHostUnavailable;

  /// No description provided for @errStorageBusy.
  ///
  /// In en, this message translates to:
  /// **'Workspace storage is already open in another window.'**
  String get errStorageBusy;

  /// No description provided for @errStorageCorrupt.
  ///
  /// In en, this message translates to:
  /// **'Local storage integrity check failed.'**
  String get errStorageCorrupt;

  /// No description provided for @errStorageError.
  ///
  /// In en, this message translates to:
  /// **'Local storage operation failed.'**
  String get errStorageError;

  /// No description provided for @errMissingObject.
  ///
  /// In en, this message translates to:
  /// **'Encrypted file blocks are still syncing.'**
  String get errMissingObject;

  /// No description provided for @errNetworkError.
  ///
  /// In en, this message translates to:
  /// **'Peer connection or transfer failed.'**
  String get errNetworkError;

  /// No description provided for @errDeviceRetired.
  ///
  /// In en, this message translates to:
  /// **'This device has been retired.'**
  String get errDeviceRetired;

  /// No description provided for @errConflict.
  ///
  /// In en, this message translates to:
  /// **'A conflicting change occurred. Refresh and try again.'**
  String get errConflict;

  /// No description provided for @errInternal.
  ///
  /// In en, this message translates to:
  /// **'Unexpected workspace error.'**
  String get errInternal;

  /// No description provided for @systemApps.
  ///
  /// In en, this message translates to:
  /// **'System'**
  String get systemApps;

  /// No description provided for @installedApps.
  ///
  /// In en, this message translates to:
  /// **'Installed'**
  String get installedApps;

  /// No description provided for @noInstalledApps.
  ///
  /// In en, this message translates to:
  /// **'No custom apps installed'**
  String get noInstalledApps;

  /// No description provided for @selectAppPrompt.
  ///
  /// In en, this message translates to:
  /// **'Choose an app to get started.'**
  String get selectAppPrompt;

  /// No description provided for @grantDirectory.
  ///
  /// In en, this message translates to:
  /// **'Grant Directory'**
  String get grantDirectory;

  /// No description provided for @refreshApps.
  ///
  /// In en, this message translates to:
  /// **'Refresh'**
  String get refreshApps;

  /// No description provided for @mountsLabel.
  ///
  /// In en, this message translates to:
  /// **'Mounts'**
  String get mountsLabel;

  /// No description provided for @installStatusBuiltIn.
  ///
  /// In en, this message translates to:
  /// **'Built-in'**
  String get installStatusBuiltIn;

  /// No description provided for @installStatusNotInstalled.
  ///
  /// In en, this message translates to:
  /// **'Not Installed'**
  String get installStatusNotInstalled;

  /// No description provided for @installStatusInstalled.
  ///
  /// In en, this message translates to:
  /// **'Installed'**
  String get installStatusInstalled;

  /// No description provided for @installStatusUpdateAvailable.
  ///
  /// In en, this message translates to:
  /// **'Update Available'**
  String get installStatusUpdateAvailable;

  /// No description provided for @installPackageTitle.
  ///
  /// In en, this message translates to:
  /// **'Install App'**
  String get installPackageTitle;

  /// No description provided for @updatePackageTitle.
  ///
  /// In en, this message translates to:
  /// **'Update App'**
  String get updatePackageTitle;

  /// No description provided for @installPackageSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Review the folders, capabilities, and handlers this app requests before installing an immutable snapshot locally.'**
  String get installPackageSubtitle;

  /// No description provided for @updatePackageSubtitle.
  ///
  /// In en, this message translates to:
  /// **'This app\'s source files in the Space changed. Review the new hash and permissions before updating your local snapshot.'**
  String get updatePackageSubtitle;

  /// No description provided for @installPackageAction.
  ///
  /// In en, this message translates to:
  /// **'Install'**
  String get installPackageAction;

  /// No description provided for @updatePackageAction.
  ///
  /// In en, this message translates to:
  /// **'Update'**
  String get updatePackageAction;

  /// No description provided for @sourceHashLabel.
  ///
  /// In en, this message translates to:
  /// **'Source Hash (BLAKE3)'**
  String get sourceHashLabel;

  /// No description provided for @installedHashLabel.
  ///
  /// In en, this message translates to:
  /// **'Installed Snapshot Hash'**
  String get installedHashLabel;

  /// No description provided for @requestedMountsLabel.
  ///
  /// In en, this message translates to:
  /// **'Requested Folder Access'**
  String get requestedMountsLabel;

  /// No description provided for @requestedCapabilitiesLabel.
  ///
  /// In en, this message translates to:
  /// **'Requested Capabilities'**
  String get requestedCapabilitiesLabel;

  /// No description provided for @declaredFileHandlersLabel.
  ///
  /// In en, this message translates to:
  /// **'File Handlers'**
  String get declaredFileHandlersLabel;

  /// No description provided for @declaredServicesLabel.
  ///
  /// In en, this message translates to:
  /// **'Background Services'**
  String get declaredServicesLabel;

  /// No description provided for @capProcManage.
  ///
  /// In en, this message translates to:
  /// **'Manage desktop windows & processes'**
  String get capProcManage;

  /// No description provided for @capPkgRead.
  ///
  /// In en, this message translates to:
  /// **'List installed apps'**
  String get capPkgRead;

  /// No description provided for @capPkgManage.
  ///
  /// In en, this message translates to:
  /// **'Install, update & uninstall apps'**
  String get capPkgManage;

  /// No description provided for @capSysOpen.
  ///
  /// In en, this message translates to:
  /// **'Open files with system apps'**
  String get capSysOpen;

  /// No description provided for @capSysSaveAs.
  ///
  /// In en, this message translates to:
  /// **'Save files via system chooser'**
  String get capSysSaveAs;

  /// No description provided for @capPrefsManage.
  ///
  /// In en, this message translates to:
  /// **'Manage default app associations'**
  String get capPrefsManage;

  /// No description provided for @capHostPickFiles.
  ///
  /// In en, this message translates to:
  /// **'Import files from this device'**
  String get capHostPickFiles;

  /// No description provided for @capShellExec.
  ///
  /// In en, this message translates to:
  /// **'Run virtual shell commands'**
  String get capShellExec;

  /// No description provided for @capServiceBackground.
  ///
  /// In en, this message translates to:
  /// **'Run background services'**
  String get capServiceBackground;

  /// No description provided for @useBuiltInDesktop.
  ///
  /// In en, this message translates to:
  /// **'Use Built-in Desktop'**
  String get useBuiltInDesktop;

  /// No description provided for @overridesBuiltInNotice.
  ///
  /// In en, this message translates to:
  /// **'Replaces the built-in version of this app for this Space.'**
  String get overridesBuiltInNotice;

  /// No description provided for @writableMount.
  ///
  /// In en, this message translates to:
  /// **'Read & Write'**
  String get writableMount;

  /// No description provided for @readOnlyMount.
  ///
  /// In en, this message translates to:
  /// **'Read Only'**
  String get readOnlyMount;

  /// No description provided for @openWithTitle.
  ///
  /// In en, this message translates to:
  /// **'Open with'**
  String get openWithTitle;

  /// No description provided for @openWithScopeSpace.
  ///
  /// In en, this message translates to:
  /// **'This Space'**
  String get openWithScopeSpace;

  /// No description provided for @openWithScopeGlobal.
  ///
  /// In en, this message translates to:
  /// **'All Spaces'**
  String get openWithScopeGlobal;

  /// No description provided for @openWithJustOnce.
  ///
  /// In en, this message translates to:
  /// **'Just once'**
  String get openWithJustOnce;

  /// No description provided for @openWithAlways.
  ///
  /// In en, this message translates to:
  /// **'Always'**
  String get openWithAlways;

  /// No description provided for @openWithNoHandlerTitle.
  ///
  /// In en, this message translates to:
  /// **'No installed app'**
  String get openWithNoHandlerTitle;

  /// No description provided for @openWithNoHandlerBody.
  ///
  /// In en, this message translates to:
  /// **'No installed app handles \"{mime}\". Install one from App Store.'**
  String openWithNoHandlerBody(String mime);

  /// No description provided for @saveAsTitle.
  ///
  /// In en, this message translates to:
  /// **'Save As'**
  String get saveAsTitle;

  /// No description provided for @saveAsDirectoryLabel.
  ///
  /// In en, this message translates to:
  /// **'Space Folder'**
  String get saveAsDirectoryLabel;

  /// No description provided for @saveAsFileNameLabel.
  ///
  /// In en, this message translates to:
  /// **'File Name'**
  String get saveAsFileNameLabel;

  /// No description provided for @saveAsAction.
  ///
  /// In en, this message translates to:
  /// **'Save'**
  String get saveAsAction;

  /// No description provided for @grantMountTitle.
  ///
  /// In en, this message translates to:
  /// **'Grant Directory Access'**
  String get grantMountTitle;

  /// No description provided for @grantMountBody.
  ///
  /// In en, this message translates to:
  /// **'Allow this running app process to mount a directory from the current space?'**
  String get grantMountBody;

  /// No description provided for @mountPointLabel.
  ///
  /// In en, this message translates to:
  /// **'Mount Path'**
  String get mountPointLabel;

  /// No description provided for @spaceSubpathLabel.
  ///
  /// In en, this message translates to:
  /// **'Space Directory'**
  String get spaceSubpathLabel;

  /// No description provided for @allowWriteLabel.
  ///
  /// In en, this message translates to:
  /// **'Allow writing to this directory'**
  String get allowWriteLabel;

  /// No description provided for @grantAccess.
  ///
  /// In en, this message translates to:
  /// **'Grant Access'**
  String get grantAccess;

  /// No description provided for @onlineStatus.
  ///
  /// In en, this message translates to:
  /// **'Online'**
  String get onlineStatus;

  /// No description provided for @syncingStatus.
  ///
  /// In en, this message translates to:
  /// **'Syncing…'**
  String get syncingStatus;

  /// No description provided for @offlineStatus.
  ///
  /// In en, this message translates to:
  /// **'Offline'**
  String get offlineStatus;

  /// No description provided for @copyIdentityTooltip.
  ///
  /// In en, this message translates to:
  /// **'Copy identity ID'**
  String get copyIdentityTooltip;

  /// No description provided for @youLabel.
  ///
  /// In en, this message translates to:
  /// **'You'**
  String get youLabel;

  /// No description provided for @latestVersion.
  ///
  /// In en, this message translates to:
  /// **'Latest'**
  String get latestVersion;

  /// No description provided for @versionNumber.
  ///
  /// In en, this message translates to:
  /// **'v{number}'**
  String versionNumber(int number);

  /// No description provided for @mergedBranches.
  ///
  /// In en, this message translates to:
  /// **'Merged ({count})'**
  String mergedBranches(int count);

  /// No description provided for @unsavedLabel.
  ///
  /// In en, this message translates to:
  /// **'Unsaved'**
  String get unsavedLabel;

  /// No description provided for @restrictRecipientLabel.
  ///
  /// In en, this message translates to:
  /// **'Restrict to specific member'**
  String get restrictRecipientLabel;

  /// No description provided for @appNameFiles.
  ///
  /// In en, this message translates to:
  /// **'Files'**
  String get appNameFiles;

  /// No description provided for @appNameTextEditor.
  ///
  /// In en, this message translates to:
  /// **'Text Editor'**
  String get appNameTextEditor;

  /// No description provided for @appNameAppStore.
  ///
  /// In en, this message translates to:
  /// **'App Store'**
  String get appNameAppStore;

  /// No description provided for @openWithAction.
  ///
  /// In en, this message translates to:
  /// **'Open with…'**
  String get openWithAction;

  /// No description provided for @packagesTab.
  ///
  /// In en, this message translates to:
  /// **'Packages'**
  String get packagesTab;

  /// No description provided for @defaultAppsTab.
  ///
  /// In en, this message translates to:
  /// **'Default Apps'**
  String get defaultAppsTab;

  /// No description provided for @spacePackagesLabel.
  ///
  /// In en, this message translates to:
  /// **'Space Apps'**
  String get spacePackagesLabel;

  /// No description provided for @systemPackagesLabel.
  ///
  /// In en, this message translates to:
  /// **'System Built-in'**
  String get systemPackagesLabel;

  /// No description provided for @noSpacePackages.
  ///
  /// In en, this message translates to:
  /// **'No custom apps published in /space/apps yet.'**
  String get noSpacePackages;

  /// No description provided for @noDefaultApps.
  ///
  /// In en, this message translates to:
  /// **'No saved file-type defaults yet.'**
  String get noDefaultApps;

  /// No description provided for @uninstallAction.
  ///
  /// In en, this message translates to:
  /// **'Uninstall'**
  String get uninstallAction;

  /// No description provided for @restoreBuiltInAction.
  ///
  /// In en, this message translates to:
  /// **'Restore Built-in'**
  String get restoreBuiltInAction;

  /// No description provided for @resetAction.
  ///
  /// In en, this message translates to:
  /// **'Reset'**
  String get resetAction;

  /// No description provided for @untitledFile.
  ///
  /// In en, this message translates to:
  /// **'Untitled'**
  String get untitledFile;

  /// No description provided for @saveAsEllipsis.
  ///
  /// In en, this message translates to:
  /// **'Save As…'**
  String get saveAsEllipsis;

  /// No description provided for @closeTabTooltip.
  ///
  /// In en, this message translates to:
  /// **'Close window'**
  String get closeTabTooltip;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'zh'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'zh':
      return AppLocalizationsZh();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
