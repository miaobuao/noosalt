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

  /// No description provided for @root.
  ///
  /// In en, this message translates to:
  /// **'Root'**
  String get root;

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

  /// No description provided for @members.
  ///
  /// In en, this message translates to:
  /// **'Members'**
  String get members;

  /// No description provided for @memberCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 member} other{{count} members}}'**
  String memberCount(int count);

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

  /// No description provided for @noDevices.
  ///
  /// In en, this message translates to:
  /// **'No devices recorded'**
  String get noDevices;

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

  /// No description provided for @inviteMaxUsesLabel.
  ///
  /// In en, this message translates to:
  /// **'Use limit'**
  String get inviteMaxUsesLabel;

  /// No description provided for @inviteMaxUsesUnlimited.
  ///
  /// In en, this message translates to:
  /// **'Unlimited'**
  String get inviteMaxUsesUnlimited;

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

  /// No description provided for @inviteExpiryAt.
  ///
  /// In en, this message translates to:
  /// **'Until {timestamp}'**
  String inviteExpiryAt(String timestamp);

  /// No description provided for @revokeInviteAction.
  ///
  /// In en, this message translates to:
  /// **'Revoke'**
  String get revokeInviteAction;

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

  /// No description provided for @setSpaceIcon.
  ///
  /// In en, this message translates to:
  /// **'Set Space icon'**
  String get setSpaceIcon;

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

  /// No description provided for @standaloneSelectSpaceLabel.
  ///
  /// In en, this message translates to:
  /// **'Space'**
  String get standaloneSelectSpaceLabel;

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

  /// No description provided for @capVfsMountDomainRootCurrent.
  ///
  /// In en, this message translates to:
  /// **'Explore all partitions of the current Space (offline only)'**
  String get capVfsMountDomainRootCurrent;

  /// No description provided for @capVfsMountDomainRootAll.
  ///
  /// In en, this message translates to:
  /// **'Explore all partitions across your Spaces (offline only)'**
  String get capVfsMountDomainRootAll;

  /// No description provided for @capVfsMountLocalRootRo.
  ///
  /// In en, this message translates to:
  /// **'Inspect read-only device local configuration'**
  String get capVfsMountLocalRootRo;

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

  /// No description provided for @capVfsMountSpaceRootRo.
  ///
  /// In en, this message translates to:
  /// **'View all Space files and metadata'**
  String get capVfsMountSpaceRootRo;

  /// No description provided for @capVfsMountSpaceRootRw.
  ///
  /// In en, this message translates to:
  /// **'Access and modify all Space files and metadata'**
  String get capVfsMountSpaceRootRw;

  /// No description provided for @capVfsMountSpaceDataRo.
  ///
  /// In en, this message translates to:
  /// **'View Space files and app data'**
  String get capVfsMountSpaceDataRo;

  /// No description provided for @capVfsMountSpaceDataRw.
  ///
  /// In en, this message translates to:
  /// **'Access and modify Space files and app data'**
  String get capVfsMountSpaceDataRw;

  /// No description provided for @capVfsMountSpaceMetaRo.
  ///
  /// In en, this message translates to:
  /// **'View Space settings and member profiles'**
  String get capVfsMountSpaceMetaRo;

  /// No description provided for @capVfsMountSpaceMetaRw.
  ///
  /// In en, this message translates to:
  /// **'Edit Space settings and member profiles'**
  String get capVfsMountSpaceMetaRw;

  /// No description provided for @capVfsMountPathRo.
  ///
  /// In en, this message translates to:
  /// **'View folder {path}'**
  String capVfsMountPathRo(String path);

  /// No description provided for @capVfsMountPathRw.
  ///
  /// In en, this message translates to:
  /// **'Access and modify folder {path}'**
  String capVfsMountPathRw(String path);

  /// No description provided for @spaceBindingLabel.
  ///
  /// In en, this message translates to:
  /// **'Space access'**
  String get spaceBindingLabel;

  /// No description provided for @spaceBindingAll.
  ///
  /// In en, this message translates to:
  /// **'All Spaces'**
  String get spaceBindingAll;

  /// No description provided for @spaceBindingSelected.
  ///
  /// In en, this message translates to:
  /// **'Selected Spaces'**
  String get spaceBindingSelected;

  /// No description provided for @spaceBindingPersonalTag.
  ///
  /// In en, this message translates to:
  /// **'Personal'**
  String get spaceBindingPersonalTag;

  /// No description provided for @spaceBindingSummarySelected.
  ///
  /// In en, this message translates to:
  /// **'{count} selected Spaces'**
  String spaceBindingSummarySelected(int count);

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

  /// No description provided for @permissionSheetTitle.
  ///
  /// In en, this message translates to:
  /// **'Permission request'**
  String get permissionSheetTitle;

  /// No description provided for @permissionSheetSubtitle.
  ///
  /// In en, this message translates to:
  /// **'{appName} is requesting access:'**
  String permissionSheetSubtitle(String appName);

  /// No description provided for @permissionTargetHttpEndpoint.
  ///
  /// In en, this message translates to:
  /// **'Connect to {endpoint}'**
  String permissionTargetHttpEndpoint(String endpoint);

  /// No description provided for @permissionTargetHandle.
  ///
  /// In en, this message translates to:
  /// **'Read \"{displayName}\"'**
  String permissionTargetHandle(String displayName);

  /// No description provided for @permissionTargetHandleWritable.
  ///
  /// In en, this message translates to:
  /// **'Read & write \"{displayName}\"'**
  String permissionTargetHandleWritable(String displayName);

  /// No description provided for @permissionSheetProviderLabel.
  ///
  /// In en, this message translates to:
  /// **'Service provider'**
  String get permissionSheetProviderLabel;

  /// No description provided for @permissionSheetDeny.
  ///
  /// In en, this message translates to:
  /// **'Deny'**
  String get permissionSheetDeny;

  /// No description provided for @permissionSheetAllowSession.
  ///
  /// In en, this message translates to:
  /// **'Allow this session'**
  String get permissionSheetAllowSession;

  /// No description provided for @permissionSheetAllowAlways.
  ///
  /// In en, this message translates to:
  /// **'Always allow'**
  String get permissionSheetAllowAlways;

  /// No description provided for @permissionHostConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Update app permission?'**
  String get permissionHostConfirmTitle;

  /// No description provided for @permissionHostConfirmBody.
  ///
  /// In en, this message translates to:
  /// **'Change \"{permission}\" for {appName} to \"{decision}\"?'**
  String permissionHostConfirmBody(
    String permission,
    String appName,
    String decision,
  );

  /// No description provided for @permissionDecisionAllowAlways.
  ///
  /// In en, this message translates to:
  /// **'Always allow'**
  String get permissionDecisionAllowAlways;

  /// No description provided for @permissionDecisionAsk.
  ///
  /// In en, this message translates to:
  /// **'Ask every time'**
  String get permissionDecisionAsk;

  /// No description provided for @permissionDecisionDeny.
  ///
  /// In en, this message translates to:
  /// **'Deny'**
  String get permissionDecisionDeny;

  /// No description provided for @permissionHostConfirmAction.
  ///
  /// In en, this message translates to:
  /// **'Apply'**
  String get permissionHostConfirmAction;

  /// No description provided for @portalPickerDirTitle.
  ///
  /// In en, this message translates to:
  /// **'Choose folder for {appName}'**
  String portalPickerDirTitle(String appName);

  /// No description provided for @portalPickerFileTitle.
  ///
  /// In en, this message translates to:
  /// **'Choose file for {appName}'**
  String portalPickerFileTitle(String appName);

  /// No description provided for @portalPickerSourceSpace.
  ///
  /// In en, this message translates to:
  /// **'Space'**
  String get portalPickerSourceSpace;

  /// No description provided for @portalPickerSourceDevice.
  ///
  /// In en, this message translates to:
  /// **'This device'**
  String get portalPickerSourceDevice;

  /// No description provided for @portalPickerSelectSpaceLabel.
  ///
  /// In en, this message translates to:
  /// **'Space'**
  String get portalPickerSelectSpaceLabel;

  /// No description provided for @portalPickerCurrentFolder.
  ///
  /// In en, this message translates to:
  /// **'Folder'**
  String get portalPickerCurrentFolder;

  /// No description provided for @portalPickerRootFolder.
  ///
  /// In en, this message translates to:
  /// **'All files'**
  String get portalPickerRootFolder;

  /// No description provided for @portalPickerEmptyFolder.
  ///
  /// In en, this message translates to:
  /// **'This folder is empty'**
  String get portalPickerEmptyFolder;

  /// No description provided for @portalPickerAllowWrite.
  ///
  /// In en, this message translates to:
  /// **'Allow editing'**
  String get portalPickerAllowWrite;

  /// No description provided for @portalPickerRememberAccess.
  ///
  /// In en, this message translates to:
  /// **'Remember across restarts'**
  String get portalPickerRememberAccess;

  /// No description provided for @portalPickerChooseDeviceFiles.
  ///
  /// In en, this message translates to:
  /// **'Browse files on this device…'**
  String get portalPickerChooseDeviceFiles;

  /// No description provided for @portalPickerChooseThisFolder.
  ///
  /// In en, this message translates to:
  /// **'Select this folder'**
  String get portalPickerChooseThisFolder;

  /// No description provided for @portalPickerChooseFile.
  ///
  /// In en, this message translates to:
  /// **'Select file'**
  String get portalPickerChooseFile;

  /// No description provided for @portalPickerNoSpaces.
  ///
  /// In en, this message translates to:
  /// **'No accessible Spaces available.'**
  String get portalPickerNoSpaces;

  /// No description provided for @portalPickerReadOnlyRoleNote.
  ///
  /// In en, this message translates to:
  /// **'You have read-only access in this Space'**
  String get portalPickerReadOnlyRoleNote;

  /// No description provided for @capSrvConnectAny.
  ///
  /// In en, this message translates to:
  /// **'Connect to approved app services'**
  String get capSrvConnectAny;

  /// No description provided for @capSrvConnectContract.
  ///
  /// In en, this message translates to:
  /// **'Connect to {contract}'**
  String capSrvConnectContract(String contract);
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
