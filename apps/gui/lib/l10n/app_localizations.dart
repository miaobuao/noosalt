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
  /// **'Recipient public key (optional)'**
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
  /// **'Bundle Ready'**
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
