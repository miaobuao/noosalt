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
  /// **'Save your password-encrypted recovery card now. Keep both this card and your recovery password safe to restore your identity later.'**
  String get recoveryCardBody;

  /// No description provided for @recoveryCardUserId.
  ///
  /// In en, this message translates to:
  /// **'Identity ID'**
  String get recoveryCardUserId;

  /// No description provided for @recoveryCardExportRequired.
  ///
  /// In en, this message translates to:
  /// **'Save the encrypted card file or copy the recovery text before creating your identity.'**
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

  /// No description provided for @copyRecoveryText.
  ///
  /// In en, this message translates to:
  /// **'Copy Recovery Text'**
  String get copyRecoveryText;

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

  /// No description provided for @preview.
  ///
  /// In en, this message translates to:
  /// **'Preview'**
  String get preview;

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

  /// No description provided for @errStorageVersionTooNew.
  ///
  /// In en, this message translates to:
  /// **'Local workspace data was created by a newer version. Please update the app.'**
  String get errStorageVersionTooNew;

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

  /// No description provided for @errWrongPassword.
  ///
  /// In en, this message translates to:
  /// **'Incorrect recovery password.'**
  String get errWrongPassword;

  /// No description provided for @errUnsupportedCardType.
  ///
  /// In en, this message translates to:
  /// **'This recovery card format is not supported by this version.'**
  String get errUnsupportedCardType;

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
  /// **'Review the folders and capabilities this app can access before installing it in your Space.'**
  String get installPackageSubtitle;

  /// No description provided for @updatePackageSubtitle.
  ///
  /// In en, this message translates to:
  /// **'A newer version of this app is ready. Review its permissions before updating.'**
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
  /// **'Allow this running app to access a folder in this Space?'**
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

  /// No description provided for @versionNumber.
  ///
  /// In en, this message translates to:
  /// **'v{number}'**
  String versionNumber(int number);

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

  /// No description provided for @appNameMembers.
  ///
  /// In en, this message translates to:
  /// **'Members'**
  String get appNameMembers;

  /// No description provided for @appNameAppStore.
  ///
  /// In en, this message translates to:
  /// **'App Store'**
  String get appNameAppStore;

  /// No description provided for @capMembersRead.
  ///
  /// In en, this message translates to:
  /// **'View space members and roles'**
  String get capMembersRead;

  /// No description provided for @capMembersManage.
  ///
  /// In en, this message translates to:
  /// **'Request space invitations and member changes'**
  String get capMembersManage;

  /// No description provided for @confirmInviteTitle.
  ///
  /// In en, this message translates to:
  /// **'Confirm Space Invitation'**
  String get confirmInviteTitle;

  /// No description provided for @confirmInviteSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Review the exact invitation scope before signing a one-time invitation code.'**
  String get confirmInviteSubtitle;

  /// No description provided for @inviteSpaceLabel.
  ///
  /// In en, this message translates to:
  /// **'Space'**
  String get inviteSpaceLabel;

  /// No description provided for @inviteRoleLabel.
  ///
  /// In en, this message translates to:
  /// **'Assigned Role'**
  String get inviteRoleLabel;

  /// No description provided for @inviteRecipientLabel.
  ///
  /// In en, this message translates to:
  /// **'Recipient'**
  String get inviteRecipientLabel;

  /// No description provided for @inviteRecipientAnyone.
  ///
  /// In en, this message translates to:
  /// **'Anyone with this code'**
  String get inviteRecipientAnyone;

  /// No description provided for @inviteHistoryLabel.
  ///
  /// In en, this message translates to:
  /// **'History Access'**
  String get inviteHistoryLabel;

  /// No description provided for @inviteHistoryIncluded.
  ///
  /// In en, this message translates to:
  /// **'Include existing files & history'**
  String get inviteHistoryIncluded;

  /// No description provided for @inviteSecretNotice.
  ///
  /// In en, this message translates to:
  /// **'Copy this one-time code directly here. It is not shared with sandboxed apps.'**
  String get inviteSecretNotice;

  /// No description provided for @done.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get done;

  /// No description provided for @searchMembersPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Filter members…'**
  String get searchMembersPlaceholder;

  /// No description provided for @openInSafeMode.
  ///
  /// In en, this message translates to:
  /// **'Safe Mode (Built-in Desktop)'**
  String get openInSafeMode;

  /// No description provided for @exitSafeMode.
  ///
  /// In en, this message translates to:
  /// **'Exit Safe Mode'**
  String get exitSafeMode;

  /// No description provided for @safeModeBanner.
  ///
  /// In en, this message translates to:
  /// **'Safe Mode · Running built-in system apps'**
  String get safeModeBanner;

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

  /// No description provided for @setRecoveryPasswordTitle.
  ///
  /// In en, this message translates to:
  /// **'Protect Your Recovery Card'**
  String get setRecoveryPasswordTitle;

  /// No description provided for @setRecoveryPasswordBody.
  ///
  /// In en, this message translates to:
  /// **'Set a password to encrypt your recovery card. It is never stored on this device.'**
  String get setRecoveryPasswordBody;

  /// No description provided for @identityDisplayNameLabel.
  ///
  /// In en, this message translates to:
  /// **'Display Name (Optional)'**
  String get identityDisplayNameLabel;

  /// No description provided for @identityDisplayNameHelper.
  ///
  /// In en, this message translates to:
  /// **'Shown to members in Spaces and encrypted inside your recovery card.'**
  String get identityDisplayNameHelper;

  /// No description provided for @recoveryPasswordLabel.
  ///
  /// In en, this message translates to:
  /// **'Recovery Password'**
  String get recoveryPasswordLabel;

  /// No description provided for @recoveryPasswordConfirmLabel.
  ///
  /// In en, this message translates to:
  /// **'Confirm Recovery Password'**
  String get recoveryPasswordConfirmLabel;

  /// No description provided for @recoveryPasswordMinHint.
  ///
  /// In en, this message translates to:
  /// **'At least 8 characters'**
  String get recoveryPasswordMinHint;

  /// No description provided for @recoveryPasswordMismatch.
  ///
  /// In en, this message translates to:
  /// **'Passwords do not match'**
  String get recoveryPasswordMismatch;

  /// No description provided for @recoveryHintLabel.
  ///
  /// In en, this message translates to:
  /// **'Password Hint (Optional)'**
  String get recoveryHintLabel;

  /// No description provided for @recoveryHintHelper.
  ///
  /// In en, this message translates to:
  /// **'Stored unencrypted on the card — never include your password.'**
  String get recoveryHintHelper;

  /// No description provided for @recoveryHintDisplay.
  ///
  /// In en, this message translates to:
  /// **'Hint: {hint}'**
  String recoveryHintDisplay(String hint);

  /// No description provided for @generateEncryptedCard.
  ///
  /// In en, this message translates to:
  /// **'Generate Encrypted Card'**
  String get generateEncryptedCard;

  /// No description provided for @generatingEncryptedCard.
  ///
  /// In en, this message translates to:
  /// **'Encrypting…'**
  String get generatingEncryptedCard;

  /// No description provided for @recoverIdentity.
  ///
  /// In en, this message translates to:
  /// **'Recover'**
  String get recoverIdentity;

  /// No description provided for @chooseRecoveryCardFile.
  ///
  /// In en, this message translates to:
  /// **'Choose Card File'**
  String get chooseRecoveryCardFile;

  /// No description provided for @pasteRecoveryCardText.
  ///
  /// In en, this message translates to:
  /// **'Or paste encrypted recovery text (space-recovery-v1:...)'**
  String get pasteRecoveryCardText;

  /// No description provided for @recoveryCardLoaded.
  ///
  /// In en, this message translates to:
  /// **'Loaded: {name}'**
  String recoveryCardLoaded(String name);

  /// No description provided for @recoveryAssistCodeLabel.
  ///
  /// In en, this message translates to:
  /// **'Recovery Assist Code'**
  String get recoveryAssistCodeLabel;

  /// No description provided for @pasteRecoveryAssistBundle.
  ///
  /// In en, this message translates to:
  /// **'Paste recovery assist code from an active device'**
  String get pasteRecoveryAssistBundle;

  /// No description provided for @recoveryAssistHint.
  ///
  /// In en, this message translates to:
  /// **'Open Devices on another online device to copy its Recovery Assist Code.'**
  String get recoveryAssistHint;

  /// No description provided for @recoverIdentityAction.
  ///
  /// In en, this message translates to:
  /// **'Verify & Recover'**
  String get recoverIdentityAction;

  /// No description provided for @recoveringIdentity.
  ///
  /// In en, this message translates to:
  /// **'Recovering…'**
  String get recoveringIdentity;

  /// No description provided for @devicesAndPairing.
  ///
  /// In en, this message translates to:
  /// **'Devices & Pairing'**
  String get devicesAndPairing;

  /// No description provided for @devicesAndPairingWithCount.
  ///
  /// In en, this message translates to:
  /// **'Devices ({count})'**
  String devicesAndPairingWithCount(int count);

  /// No description provided for @pairingTab.
  ///
  /// In en, this message translates to:
  /// **'Pairing'**
  String get pairingTab;

  /// No description provided for @devicesTab.
  ///
  /// In en, this message translates to:
  /// **'Devices'**
  String get devicesTab;

  /// No description provided for @recoveryAssistSectionTitle.
  ///
  /// In en, this message translates to:
  /// **'Recovery Assist'**
  String get recoveryAssistSectionTitle;

  /// No description provided for @recoveryAssistSectionBody.
  ///
  /// In en, this message translates to:
  /// **'Generate a connection code so another device can sync your identity with your recovery card.'**
  String get recoveryAssistSectionBody;

  /// No description provided for @copyRecoveryAssistCode.
  ///
  /// In en, this message translates to:
  /// **'Copy Recovery Assist Code'**
  String get copyRecoveryAssistCode;

  /// No description provided for @thisDeviceBadge.
  ///
  /// In en, this message translates to:
  /// **'This device'**
  String get thisDeviceBadge;

  /// No description provided for @managementHostBadge.
  ///
  /// In en, this message translates to:
  /// **'Management host'**
  String get managementHostBadge;

  /// No description provided for @retiredBadge.
  ///
  /// In en, this message translates to:
  /// **'Retired'**
  String get retiredBadge;

  /// No description provided for @handoverManagementAction.
  ///
  /// In en, this message translates to:
  /// **'Make Host'**
  String get handoverManagementAction;

  /// No description provided for @handoverManagementTitle.
  ///
  /// In en, this message translates to:
  /// **'Take over management?'**
  String get handoverManagementTitle;

  /// No description provided for @handoverManagementBody.
  ///
  /// In en, this message translates to:
  /// **'This device will become the primary management host for your identity.'**
  String get handoverManagementBody;

  /// No description provided for @handoverQueuedNotice.
  ///
  /// In en, this message translates to:
  /// **'Handover queued and will apply when the current host syncs.'**
  String get handoverQueuedNotice;

  /// No description provided for @retireDeviceAction.
  ///
  /// In en, this message translates to:
  /// **'Retire'**
  String get retireDeviceAction;

  /// No description provided for @retireDeviceTitle.
  ///
  /// In en, this message translates to:
  /// **'Retire this device?'**
  String get retireDeviceTitle;

  /// No description provided for @retireDeviceBody.
  ///
  /// In en, this message translates to:
  /// **'This device will lose access to your identity and Spaces permanently.'**
  String get retireDeviceBody;

  /// No description provided for @deviceRetirementQueuedNotice.
  ///
  /// In en, this message translates to:
  /// **'Device retirement queued and will apply on sync.'**
  String get deviceRetirementQueuedNotice;

  /// No description provided for @noDevices.
  ///
  /// In en, this message translates to:
  /// **'No devices recorded'**
  String get noDevices;

  /// No description provided for @joiningSpaceWaitingHost.
  ///
  /// In en, this message translates to:
  /// **'Waiting for host approval…'**
  String get joiningSpaceWaitingHost;

  /// No description provided for @joiningSpaceSyncing.
  ///
  /// In en, this message translates to:
  /// **'Syncing space data…'**
  String get joiningSpaceSyncing;

  /// No description provided for @technicalDetails.
  ///
  /// In en, this message translates to:
  /// **'Technical details'**
  String get technicalDetails;

  /// No description provided for @advancedOptions.
  ///
  /// In en, this message translates to:
  /// **'Advanced options'**
  String get advancedOptions;

  /// No description provided for @allSpaceFiles.
  ///
  /// In en, this message translates to:
  /// **'All files in this Space'**
  String get allSpaceFiles;

  /// No description provided for @spaceFolderPath.
  ///
  /// In en, this message translates to:
  /// **'Folder: {path}'**
  String spaceFolderPath(String path);

  /// No description provided for @expandSidebar.
  ///
  /// In en, this message translates to:
  /// **'Expand sidebar'**
  String get expandSidebar;

  /// No description provided for @collapseSidebar.
  ///
  /// In en, this message translates to:
  /// **'Collapse sidebar'**
  String get collapseSidebar;

  /// No description provided for @joiningSpaceApplying.
  ///
  /// In en, this message translates to:
  /// **'Applying…'**
  String get joiningSpaceApplying;

  /// No description provided for @joiningSpaceCancelTooltip.
  ///
  /// In en, this message translates to:
  /// **'Cancel invitation'**
  String get joiningSpaceCancelTooltip;

  /// No description provided for @joiningSpaceProgressMeta.
  ///
  /// In en, this message translates to:
  /// **'Syncing metadata'**
  String get joiningSpaceProgressMeta;

  /// No description provided for @joiningSpaceProgressBodies.
  ///
  /// In en, this message translates to:
  /// **'Syncing files'**
  String get joiningSpaceProgressBodies;

  /// No description provided for @inviteAudienceLabel.
  ///
  /// In en, this message translates to:
  /// **'Invite type'**
  String get inviteAudienceLabel;

  /// No description provided for @inviteAudienceOpen.
  ///
  /// In en, this message translates to:
  /// **'Open invite'**
  String get inviteAudienceOpen;

  /// No description provided for @inviteAudienceTargeted.
  ///
  /// In en, this message translates to:
  /// **'Specific member'**
  String get inviteAudienceTargeted;

  /// No description provided for @inviteMaxUsesLabel.
  ///
  /// In en, this message translates to:
  /// **'Use limit'**
  String get inviteMaxUsesLabel;

  /// No description provided for @inviteMaxUsesSingle.
  ///
  /// In en, this message translates to:
  /// **'1 use'**
  String get inviteMaxUsesSingle;

  /// No description provided for @inviteMaxUsesUnlimited.
  ///
  /// In en, this message translates to:
  /// **'Unlimited'**
  String get inviteMaxUsesUnlimited;

  /// No description provided for @inviteMaxUsesCustom.
  ///
  /// In en, this message translates to:
  /// **'Custom'**
  String get inviteMaxUsesCustom;

  /// No description provided for @inviteMaxUsesInputHint.
  ///
  /// In en, this message translates to:
  /// **'Uses'**
  String get inviteMaxUsesInputHint;

  /// No description provided for @inviteMaxUsesCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 use} other{{count} uses}}'**
  String inviteMaxUsesCount(int count);

  /// No description provided for @inviteExpiryLabel.
  ///
  /// In en, this message translates to:
  /// **'Expires'**
  String get inviteExpiryLabel;

  /// No description provided for @inviteExpiryNever.
  ///
  /// In en, this message translates to:
  /// **'Never'**
  String get inviteExpiryNever;

  /// No description provided for @inviteExpiry1h.
  ///
  /// In en, this message translates to:
  /// **'1 hour'**
  String get inviteExpiry1h;

  /// No description provided for @inviteExpiry24h.
  ///
  /// In en, this message translates to:
  /// **'24 hours'**
  String get inviteExpiry24h;

  /// No description provided for @inviteExpiry7d.
  ///
  /// In en, this message translates to:
  /// **'7 days'**
  String get inviteExpiry7d;

  /// No description provided for @inviteExpiryCustom.
  ///
  /// In en, this message translates to:
  /// **'Custom'**
  String get inviteExpiryCustom;

  /// No description provided for @inviteExpiryDurationHint.
  ///
  /// In en, this message translates to:
  /// **'Duration'**
  String get inviteExpiryDurationHint;

  /// No description provided for @inviteExpiryUnitMinutes.
  ///
  /// In en, this message translates to:
  /// **'min'**
  String get inviteExpiryUnitMinutes;

  /// No description provided for @inviteExpiryUnitHours.
  ///
  /// In en, this message translates to:
  /// **'hr'**
  String get inviteExpiryUnitHours;

  /// No description provided for @inviteExpiryUnitDays.
  ///
  /// In en, this message translates to:
  /// **'days'**
  String get inviteExpiryUnitDays;

  /// No description provided for @inviteExpiryAt.
  ///
  /// In en, this message translates to:
  /// **'Until {timestamp}'**
  String inviteExpiryAt(String timestamp);

  /// No description provided for @activeInvitesTitle.
  ///
  /// In en, this message translates to:
  /// **'Issued Invitations'**
  String get activeInvitesTitle;

  /// No description provided for @noActiveInvites.
  ///
  /// In en, this message translates to:
  /// **'No active invitations yet.'**
  String get noActiveInvites;

  /// No description provided for @revokeInviteAction.
  ///
  /// In en, this message translates to:
  /// **'Revoke'**
  String get revokeInviteAction;

  /// No description provided for @grantStatusActive.
  ///
  /// In en, this message translates to:
  /// **'Active'**
  String get grantStatusActive;

  /// No description provided for @grantStatusRevoked.
  ///
  /// In en, this message translates to:
  /// **'Revoked'**
  String get grantStatusRevoked;

  /// No description provided for @grantStatusExpired.
  ///
  /// In en, this message translates to:
  /// **'Expired'**
  String get grantStatusExpired;

  /// No description provided for @grantStatusExhausted.
  ///
  /// In en, this message translates to:
  /// **'Used up'**
  String get grantStatusExhausted;

  /// No description provided for @grantUsesSummary.
  ///
  /// In en, this message translates to:
  /// **'{uses} / {limit}'**
  String grantUsesSummary(int uses, int limit);

  /// No description provided for @grantUsesUnlimitedSummary.
  ///
  /// In en, this message translates to:
  /// **'{uses} uses'**
  String grantUsesUnlimitedSummary(int uses);

  /// No description provided for @errDuplicateAccount.
  ///
  /// In en, this message translates to:
  /// **'This identity is already registered in another account on this device.'**
  String get errDuplicateAccount;

  /// No description provided for @accountsTitle.
  ///
  /// In en, this message translates to:
  /// **'Accounts'**
  String get accountsTitle;

  /// No description provided for @switchAccount.
  ///
  /// In en, this message translates to:
  /// **'Switch account'**
  String get switchAccount;

  /// No description provided for @addAccount.
  ///
  /// In en, this message translates to:
  /// **'Add account'**
  String get addAccount;

  /// No description provided for @renameAccount.
  ///
  /// In en, this message translates to:
  /// **'Rename account'**
  String get renameAccount;

  /// No description provided for @accountAliasPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Account display label (optional)'**
  String get accountAliasPlaceholder;

  /// No description provided for @removeAccount.
  ///
  /// In en, this message translates to:
  /// **'Remove local account'**
  String get removeAccount;

  /// No description provided for @removeAccountTitle.
  ///
  /// In en, this message translates to:
  /// **'Permanently remove local account?'**
  String get removeAccountTitle;

  /// No description provided for @removeAccountBody.
  ///
  /// In en, this message translates to:
  /// **'Noosalt is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.'**
  String get removeAccountBody;

  /// No description provided for @removeAccountSoleDeviceWarning.
  ///
  /// In en, this message translates to:
  /// **'Warning: This is the only active device for this identity. Without your encrypted recovery card or recovery phrase, access to this identity and its spaces cannot be restored.'**
  String get removeAccountSoleDeviceWarning;

  /// No description provided for @removeAccountManagementHostWarning.
  ///
  /// In en, this message translates to:
  /// **'Note: This device is currently the management host for this identity. Ensure another device holds management rights or that you have recovery credentials.'**
  String get removeAccountManagementHostWarning;

  /// No description provided for @activeAccountBadge.
  ///
  /// In en, this message translates to:
  /// **'Active'**
  String get activeAccountBadge;

  /// No description provided for @newAccountSlot.
  ///
  /// In en, this message translates to:
  /// **'Pending setup'**
  String get newAccountSlot;

  /// No description provided for @pairingInProgress.
  ///
  /// In en, this message translates to:
  /// **'Pairing in progress'**
  String get pairingInProgress;

  /// No description provided for @duplicateIdentityNotice.
  ///
  /// In en, this message translates to:
  /// **'This identity is already present on this device'**
  String get duplicateIdentityNotice;

  /// No description provided for @switchToExistingAccount.
  ///
  /// In en, this message translates to:
  /// **'Switch to this account'**
  String get switchToExistingAccount;

  /// No description provided for @copyIdentityId.
  ///
  /// In en, this message translates to:
  /// **'Copy identity ID'**
  String get copyIdentityId;

  /// No description provided for @appNameTerminal.
  ///
  /// In en, this message translates to:
  /// **'Terminal'**
  String get appNameTerminal;

  /// No description provided for @capBindingsManage.
  ///
  /// In en, this message translates to:
  /// **'Manage default contract & file bindings'**
  String get capBindingsManage;

  /// No description provided for @errReadOnly.
  ///
  /// In en, this message translates to:
  /// **'This location is read-only.'**
  String get errReadOnly;

  /// No description provided for @errNotADirectory.
  ///
  /// In en, this message translates to:
  /// **'Path is not a directory.'**
  String get errNotADirectory;

  /// No description provided for @errIsADirectory.
  ///
  /// In en, this message translates to:
  /// **'Path is a directory.'**
  String get errIsADirectory;

  /// No description provided for @errSessionInvalidated.
  ///
  /// In en, this message translates to:
  /// **'App session was closed or invalidated.'**
  String get errSessionInvalidated;

  /// No description provided for @errCancelled.
  ///
  /// In en, this message translates to:
  /// **'Operation was cancelled.'**
  String get errCancelled;

  /// No description provided for @errUnsupported.
  ///
  /// In en, this message translates to:
  /// **'This operation is not supported in this environment.'**
  String get errUnsupported;

  /// No description provided for @bindingKindContract.
  ///
  /// In en, this message translates to:
  /// **'Contract'**
  String get bindingKindContract;

  /// No description provided for @bindingKindExtension.
  ///
  /// In en, this message translates to:
  /// **'Extension'**
  String get bindingKindExtension;

  /// No description provided for @bindingKindMime.
  ///
  /// In en, this message translates to:
  /// **'MIME'**
  String get bindingKindMime;

  /// No description provided for @bindingKindMimeFamily.
  ///
  /// In en, this message translates to:
  /// **'MIME Family'**
  String get bindingKindMimeFamily;

  /// No description provided for @useAsDesktopAction.
  ///
  /// In en, this message translates to:
  /// **'Use as Desktop'**
  String get useAsDesktopAction;

  /// No description provided for @activeDesktopBadge.
  ///
  /// In en, this message translates to:
  /// **'Active Desktop'**
  String get activeDesktopBadge;

  /// No description provided for @resetDesktopAction.
  ///
  /// In en, this message translates to:
  /// **'Reset Desktop'**
  String get resetDesktopAction;

  /// No description provided for @terminalPromptPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Enter shell command…'**
  String get terminalPromptPlaceholder;

  /// No description provided for @terminalRunAction.
  ///
  /// In en, this message translates to:
  /// **'Run'**
  String get terminalRunAction;

  /// No description provided for @terminalRestartAction.
  ///
  /// In en, this message translates to:
  /// **'Restart'**
  String get terminalRestartAction;

  /// No description provided for @terminalConnecting.
  ///
  /// In en, this message translates to:
  /// **'Starting shell session…'**
  String get terminalConnecting;

  /// No description provided for @terminalExited.
  ///
  /// In en, this message translates to:
  /// **'Session exited ({code})'**
  String terminalExited(String code);

  /// No description provided for @setSpaceIcon.
  ///
  /// In en, this message translates to:
  /// **'Set Space icon'**
  String get setSpaceIcon;

  /// No description provided for @resetSpaceIcon.
  ///
  /// In en, this message translates to:
  /// **'Reset to default icon'**
  String get resetSpaceIcon;

  /// No description provided for @spaceActions.
  ///
  /// In en, this message translates to:
  /// **'Space actions'**
  String get spaceActions;

  /// No description provided for @settingsTitle.
  ///
  /// In en, this message translates to:
  /// **'Settings'**
  String get settingsTitle;

  /// No description provided for @settingsAccountSection.
  ///
  /// In en, this message translates to:
  /// **'Account'**
  String get settingsAccountSection;

  /// No description provided for @settingsAppearanceSection.
  ///
  /// In en, this message translates to:
  /// **'Appearance & Language'**
  String get settingsAppearanceSection;

  /// No description provided for @settingsStorageSection.
  ///
  /// In en, this message translates to:
  /// **'Storage & About'**
  String get settingsStorageSection;

  /// No description provided for @themeLabel.
  ///
  /// In en, this message translates to:
  /// **'Theme'**
  String get themeLabel;

  /// No description provided for @themeSystem.
  ///
  /// In en, this message translates to:
  /// **'System'**
  String get themeSystem;

  /// No description provided for @themeLight.
  ///
  /// In en, this message translates to:
  /// **'Light'**
  String get themeLight;

  /// No description provided for @themeDark.
  ///
  /// In en, this message translates to:
  /// **'Dark'**
  String get themeDark;

  /// No description provided for @languageLabel.
  ///
  /// In en, this message translates to:
  /// **'Language'**
  String get languageLabel;

  /// No description provided for @languageSystem.
  ///
  /// In en, this message translates to:
  /// **'System'**
  String get languageSystem;

  /// No description provided for @languageEnglish.
  ///
  /// In en, this message translates to:
  /// **'English'**
  String get languageEnglish;

  /// No description provided for @languageChinese.
  ///
  /// In en, this message translates to:
  /// **'简体中文'**
  String get languageChinese;

  /// No description provided for @unnamedAccount.
  ///
  /// In en, this message translates to:
  /// **'Unnamed account'**
  String get unnamedAccount;

  /// No description provided for @identityIdLabel.
  ///
  /// In en, this message translates to:
  /// **'Identity ID'**
  String get identityIdLabel;

  /// No description provided for @localAccountsCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 local account} other{{count} local accounts}}'**
  String localAccountsCount(int count);

  /// No description provided for @workspaceStorageLabel.
  ///
  /// In en, this message translates to:
  /// **'Data directory'**
  String get workspaceStorageLabel;

  /// No description provided for @nodeEndpointLabel.
  ///
  /// In en, this message translates to:
  /// **'Node endpoint'**
  String get nodeEndpointLabel;

  /// No description provided for @listeningAddressesLabel.
  ///
  /// In en, this message translates to:
  /// **'Listening addresses'**
  String get listeningAddressesLabel;

  /// No description provided for @aboutClientSummary.
  ///
  /// In en, this message translates to:
  /// **'Decentralized end-to-end encrypted workspace'**
  String get aboutClientSummary;

  /// No description provided for @devicesCountSummary.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 device} other{{count} devices}}'**
  String devicesCountSummary(int count);

  /// No description provided for @appNameDesktop.
  ///
  /// In en, this message translates to:
  /// **'Desktop'**
  String get appNameDesktop;

  /// No description provided for @defaultUntitledFileName.
  ///
  /// In en, this message translates to:
  /// **'untitled.txt'**
  String get defaultUntitledFileName;

  /// No description provided for @recoveryCardFileTypeLabel.
  ///
  /// In en, this message translates to:
  /// **'Space Recovery Card'**
  String get recoveryCardFileTypeLabel;

  /// No description provided for @serviceTriggerManual.
  ///
  /// In en, this message translates to:
  /// **'manual'**
  String get serviceTriggerManual;

  /// No description provided for @personalSpaceBadge.
  ///
  /// In en, this message translates to:
  /// **'Personal'**
  String get personalSpaceBadge;

  /// No description provided for @packageAvailabilityLabel.
  ///
  /// In en, this message translates to:
  /// **'App Availability'**
  String get packageAvailabilityLabel;

  /// No description provided for @packageAvailabilitySpaceScoped.
  ///
  /// In en, this message translates to:
  /// **'This Space only'**
  String get packageAvailabilitySpaceScoped;

  /// No description provided for @packageAvailabilityGlobal.
  ///
  /// In en, this message translates to:
  /// **'All my Spaces'**
  String get packageAvailabilityGlobal;

  /// No description provided for @packageCrossSpaceOrigin.
  ///
  /// In en, this message translates to:
  /// **'From another Space'**
  String get packageCrossSpaceOrigin;

  /// No description provided for @openWithSourceSpaceBadge.
  ///
  /// In en, this message translates to:
  /// **'From {space}'**
  String openWithSourceSpaceBadge(String space);

  /// No description provided for @openWithCrossSpaceWarning.
  ///
  /// In en, this message translates to:
  /// **'This app belongs to another Space and can only access this single file.'**
  String get openWithCrossSpaceWarning;

  /// No description provided for @standaloneExpandDrawer.
  ///
  /// In en, this message translates to:
  /// **'Expand {app}'**
  String standaloneExpandDrawer(String app);

  /// No description provided for @standaloneCollapseDrawer.
  ///
  /// In en, this message translates to:
  /// **'Restore side panel'**
  String get standaloneCollapseDrawer;

  /// No description provided for @standaloneCloseDrawer.
  ///
  /// In en, this message translates to:
  /// **'Hide {app}'**
  String standaloneCloseDrawer(String app);

  /// No description provided for @standaloneDetachMountTooltip.
  ///
  /// In en, this message translates to:
  /// **'Detach {mount}'**
  String standaloneDetachMountTooltip(String mount);

  /// No description provided for @standaloneMountDialogTitle.
  ///
  /// In en, this message translates to:
  /// **'Mount Space into {app}'**
  String standaloneMountDialogTitle(String app);

  /// No description provided for @standaloneMountDialogSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Choose a collaborative Space and access mode. Personal Space data always remains isolated.'**
  String get standaloneMountDialogSubtitle;

  /// No description provided for @standaloneSelectSpaceLabel.
  ///
  /// In en, this message translates to:
  /// **'Space'**
  String get standaloneSelectSpaceLabel;

  /// No description provided for @standaloneNoMountableSpaces.
  ///
  /// In en, this message translates to:
  /// **'Create or join a collaborative Space first.'**
  String get standaloneNoMountableSpaces;

  /// No description provided for @capNetHttp.
  ///
  /// In en, this message translates to:
  /// **'Send outbound HTTP requests via Host proxy'**
  String get capNetHttp;

  /// No description provided for @capHostPreferencesRead.
  ///
  /// In en, this message translates to:
  /// **'Read client appearance and language preferences'**
  String get capHostPreferencesRead;

  /// No description provided for @capHostPreferencesWrite.
  ///
  /// In en, this message translates to:
  /// **'Update client appearance and language preferences'**
  String get capHostPreferencesWrite;

  /// No description provided for @capHostAssetRead.
  ///
  /// In en, this message translates to:
  /// **'Read device-local host media assets (such as backdrop)'**
  String get capHostAssetRead;

  /// No description provided for @capHostAssetWrite.
  ///
  /// In en, this message translates to:
  /// **'Update or clear device-local host media assets'**
  String get capHostAssetWrite;

  /// No description provided for @capHostNodeRead.
  ///
  /// In en, this message translates to:
  /// **'Read local account summary, paired devices, and node details'**
  String get capHostNodeRead;

  /// No description provided for @capHostStorageManage.
  ///
  /// In en, this message translates to:
  /// **'Manage local storage limit and clear temporary cache'**
  String get capHostStorageManage;

  /// No description provided for @capHostSecuritySpaceLifecycle.
  ///
  /// In en, this message translates to:
  /// **'Open trusted host dialogs to create, join, or remove Spaces'**
  String get capHostSecuritySpaceLifecycle;

  /// No description provided for @capHostSecurityAccountAndDevice.
  ///
  /// In en, this message translates to:
  /// **'Open trusted host dialogs for accounts, devices, and locking'**
  String get capHostSecurityAccountAndDevice;

  /// No description provided for @capSpacesRead.
  ///
  /// In en, this message translates to:
  /// **'List Spaces you belong to'**
  String get capSpacesRead;

  /// No description provided for @capActionsInvoke.
  ///
  /// In en, this message translates to:
  /// **'Invoke declared actions in other apps'**
  String get capActionsInvoke;

  /// No description provided for @capVfsMountOwnDataCurrent.
  ///
  /// In en, this message translates to:
  /// **'Access this app\'s own data in the current Space'**
  String get capVfsMountOwnDataCurrent;

  /// No description provided for @capVfsMountOwnDataAll.
  ///
  /// In en, this message translates to:
  /// **'Access this app\'s own data across your Spaces (offline only)'**
  String get capVfsMountOwnDataAll;

  /// No description provided for @capVfsMountFilesCurrent.
  ///
  /// In en, this message translates to:
  /// **'Access files in the current Space'**
  String get capVfsMountFilesCurrent;

  /// No description provided for @capVfsMountFilesAll.
  ///
  /// In en, this message translates to:
  /// **'Access files across your Spaces (offline only)'**
  String get capVfsMountFilesAll;

  /// No description provided for @capVfsMountAppsAll.
  ///
  /// In en, this message translates to:
  /// **'Access app packages across your Spaces'**
  String get capVfsMountAppsAll;

  /// No description provided for @capVfsMountMembersRead.
  ///
  /// In en, this message translates to:
  /// **'View member profiles and avatars'**
  String get capVfsMountMembersRead;

  /// No description provided for @capVfsMountMembersWrite.
  ///
  /// In en, this message translates to:
  /// **'Edit your member profile and avatar'**
  String get capVfsMountMembersWrite;

  /// No description provided for @capVfsMountAliasesRead.
  ///
  /// In en, this message translates to:
  /// **'View your private member aliases'**
  String get capVfsMountAliasesRead;

  /// No description provided for @capVfsMountAliasesWrite.
  ///
  /// In en, this message translates to:
  /// **'Edit your private member aliases'**
  String get capVfsMountAliasesWrite;

  /// No description provided for @capMediaMicrophone.
  ///
  /// In en, this message translates to:
  /// **'Record audio using your microphone'**
  String get capMediaMicrophone;

  /// No description provided for @httpHostApprovalTitle.
  ///
  /// In en, this message translates to:
  /// **'Allow network access?'**
  String get httpHostApprovalTitle;

  /// No description provided for @httpHostApprovalSubtitle.
  ///
  /// In en, this message translates to:
  /// **'{app} wants to connect to {endpoint}.'**
  String httpHostApprovalSubtitle(String app, String endpoint);

  /// No description provided for @httpHostApprovalAllowOnce.
  ///
  /// In en, this message translates to:
  /// **'Allow for session'**
  String get httpHostApprovalAllowOnce;

  /// No description provided for @httpHostApprovalAlwaysAllow.
  ///
  /// In en, this message translates to:
  /// **'Always allow'**
  String get httpHostApprovalAlwaysAllow;

  /// No description provided for @httpHostApprovalDeny.
  ///
  /// In en, this message translates to:
  /// **'Deny'**
  String get httpHostApprovalDeny;

  /// No description provided for @standaloneContextCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{Context} =1{1 Space} other{{count} Spaces}}'**
  String standaloneContextCount(int count);

  /// No description provided for @standaloneContextPopoverTitle.
  ///
  /// In en, this message translates to:
  /// **'Workspace Context'**
  String get standaloneContextPopoverTitle;

  /// No description provided for @standaloneContextPopoverSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Mounted under /ctx/* · Personal Space stays isolated'**
  String get standaloneContextPopoverSubtitle;

  /// No description provided for @standaloneMountCustomFolder.
  ///
  /// In en, this message translates to:
  /// **'Custom folder subpath…'**
  String get standaloneMountCustomFolder;

  /// No description provided for @standaloneSpaceCurrentBadge.
  ///
  /// In en, this message translates to:
  /// **'Current'**
  String get standaloneSpaceCurrentBadge;

  /// No description provided for @capDomainsRead.
  ///
  /// In en, this message translates to:
  /// **'Read encrypted sub-domains in this Space'**
  String get capDomainsRead;

  /// No description provided for @capDomainsReadAll.
  ///
  /// In en, this message translates to:
  /// **'Read encrypted sub-domains across your Spaces (offline only)'**
  String get capDomainsReadAll;

  /// No description provided for @capDomainsManage.
  ///
  /// In en, this message translates to:
  /// **'Create and manage this app\'s encrypted sub-domains'**
  String get capDomainsManage;

  /// No description provided for @capDomainsManageGovernance.
  ///
  /// In en, this message translates to:
  /// **'Manage root Space invitations, roles, members, and ownership'**
  String get capDomainsManageGovernance;

  /// No description provided for @capPubsubWatch.
  ///
  /// In en, this message translates to:
  /// **'Watch live Space and file change notifications'**
  String get capPubsubWatch;

  /// No description provided for @capPubsubEphemeral.
  ///
  /// In en, this message translates to:
  /// **'Exchange real-time encrypted presence and edit signals'**
  String get capPubsubEphemeral;

  /// No description provided for @removeSpaceAction.
  ///
  /// In en, this message translates to:
  /// **'Remove Space'**
  String get removeSpaceAction;

  /// No description provided for @removeSpaceConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Remove Space \"{name}\"?'**
  String removeSpaceConfirmTitle(String name);

  /// No description provided for @removeSpaceConfirmBody.
  ///
  /// In en, this message translates to:
  /// **'This removes the Space from your list, deletes all local Space data and cache on this device, and disconnects from other members so you will no longer receive updates. It does not affect other members or rotate Space keys. To rejoin later, you will need a new invitation or another signed-in device.'**
  String get removeSpaceConfirmBody;

  /// No description provided for @capSysSetHostAsset.
  ///
  /// In en, this message translates to:
  /// **'Request setting a media file as a device-local host asset'**
  String get capSysSetHostAsset;

  /// No description provided for @setHostAssetConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Set device media asset?'**
  String get setHostAssetConfirmTitle;

  /// No description provided for @setHostAssetConfirmBody.
  ///
  /// In en, this message translates to:
  /// **'{app} wants to set \"{fileName}\" ({kind}, {size}) for slot \"{slot}\" on this device.'**
  String setHostAssetConfirmBody(
    String app,
    String fileName,
    String kind,
    String size,
    String slot,
  );

  /// No description provided for @setWallpaperConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Set as desktop wallpaper?'**
  String get setWallpaperConfirmTitle;

  /// No description provided for @setWallpaperConfirmBody.
  ///
  /// In en, this message translates to:
  /// **'{app} wants to set \"{fileName}\" ({kind}, {size}) as the desktop wallpaper on this device.'**
  String setWallpaperConfirmBody(
    String app,
    String fileName,
    String kind,
    String size,
  );

  /// No description provided for @setWallpaperKindImage.
  ///
  /// In en, this message translates to:
  /// **'Image'**
  String get setWallpaperKindImage;

  /// No description provided for @setWallpaperKindVideo.
  ///
  /// In en, this message translates to:
  /// **'Video'**
  String get setWallpaperKindVideo;

  /// No description provided for @setWallpaperConfirmAction.
  ///
  /// In en, this message translates to:
  /// **'Set wallpaper'**
  String get setWallpaperConfirmAction;

  /// No description provided for @setHostAssetConfirmAction.
  ///
  /// In en, this message translates to:
  /// **'Apply asset'**
  String get setHostAssetConfirmAction;

  /// No description provided for @confirmRevokeGrantTitle.
  ///
  /// In en, this message translates to:
  /// **'Revoke invitation?'**
  String get confirmRevokeGrantTitle;

  /// No description provided for @confirmRevokeGrantBody.
  ///
  /// In en, this message translates to:
  /// **'Revoke invitation #{grantShort} in \"{spaceName}\"? Anyone who has not yet redeemed it will no longer be able to join.'**
  String confirmRevokeGrantBody(String grantShort, String spaceName);

  /// No description provided for @confirmSetMemberRoleTitle.
  ///
  /// In en, this message translates to:
  /// **'Change member role?'**
  String get confirmSetMemberRoleTitle;

  /// No description provided for @confirmSetMemberRoleBody.
  ///
  /// In en, this message translates to:
  /// **'Change {member} in \"{spaceName}\" to {role}?'**
  String confirmSetMemberRoleBody(String member, String spaceName, String role);

  /// No description provided for @confirmSetMemberRoleAction.
  ///
  /// In en, this message translates to:
  /// **'Update role'**
  String get confirmSetMemberRoleAction;

  /// No description provided for @confirmRemoveMemberTitle.
  ///
  /// In en, this message translates to:
  /// **'Remove member from Space?'**
  String get confirmRemoveMemberTitle;

  /// No description provided for @confirmRemoveMemberBody.
  ///
  /// In en, this message translates to:
  /// **'Remove {member} from \"{spaceName}\"? They will lose access to future encrypted updates in this Space.'**
  String confirmRemoveMemberBody(String member, String spaceName);

  /// No description provided for @confirmRemoveMemberAction.
  ///
  /// In en, this message translates to:
  /// **'Remove member'**
  String get confirmRemoveMemberAction;

  /// No description provided for @confirmTransferOwnershipTitle.
  ///
  /// In en, this message translates to:
  /// **'Transfer Space ownership?'**
  String get confirmTransferOwnershipTitle;

  /// No description provided for @confirmTransferOwnershipBody.
  ///
  /// In en, this message translates to:
  /// **'Transfer ownership of \"{spaceName}\" to {member}? You will become a Manager and this action cannot be undone without the new Owner\'s approval.'**
  String confirmTransferOwnershipBody(String spaceName, String member);

  /// No description provided for @confirmTransferOwnershipAction.
  ///
  /// In en, this message translates to:
  /// **'Transfer ownership'**
  String get confirmTransferOwnershipAction;

  /// No description provided for @onboardingCreateIdentityHint.
  ///
  /// In en, this message translates to:
  /// **'Generate an end-to-end encrypted identity stored locally on this device.'**
  String get onboardingCreateIdentityHint;

  /// No description provided for @showPasswordTooltip.
  ///
  /// In en, this message translates to:
  /// **'Show password'**
  String get showPasswordTooltip;

  /// No description provided for @hidePasswordTooltip.
  ///
  /// In en, this message translates to:
  /// **'Hide password'**
  String get hidePasswordTooltip;

  /// No description provided for @pasteAction.
  ///
  /// In en, this message translates to:
  /// **'Paste'**
  String get pasteAction;

  /// No description provided for @saveAsInvalidDirError.
  ///
  /// In en, this message translates to:
  /// **'Directory must start with / and cannot contain .. or \\'**
  String get saveAsInvalidDirError;

  /// No description provided for @saveAsInvalidFileNameError.
  ///
  /// In en, this message translates to:
  /// **'Enter a valid file name without / or \\'**
  String get saveAsInvalidFileNameError;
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
