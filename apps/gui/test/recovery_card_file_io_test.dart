import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart'
    show TargetPlatform, debugDefaultTargetPlatformOverride;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/l10n/app_localizations.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/modals.dart';
import 'package:gui/src/ui/screens/onboarding_view.dart';
import 'package:gui/src/ui/utils/download_helper.dart';

final class _FakePlatformFile extends PlatformFile {
  @override
  final String name;
  @override
  final Uri uri;
  final Uint8List bytes;

  _FakePlatformFile({
    required this.name,
    required this.uri,
    required this.bytes,
  });

  @override
  Never get xFile => throw UnimplementedError();

  @override
  int? lengthSync() => bytes.length;

  @override
  Future<int?> length() async => bytes.length;

  @override
  Future<Uint8List> readAsBytes() async => Uint8List.fromList(bytes);

  @override
  Stream<Uint8List> readAsByteStream() =>
      Stream.value(Uint8List.fromList(bytes));
}

class _FakeFilePickerPlatform extends FilePickerPlatform {
  Uri? Function({
    required String fileName,
    required Uint8List bytes,
    required String mimeType,
    String? dialogTitle,
  })? onSaveFile;

  PlatformFile? Function({
    String? dialogTitle,
    required FileType type,
    List<String>? allowedExtensions,
  })? onPickFile;

  @override
  Future<Uri?> saveFile({
    required String fileName,
    required Uint8List bytes,
    required String mimeType,
    String? dialogTitle,
    String? initialDirectory,
    void Function(FilePickerStatus)? onFileSaving,
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    return onSaveFile?.call(
      fileName: fileName,
      bytes: bytes,
      mimeType: mimeType,
      dialogTitle: dialogTitle,
    );
  }

  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    void Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    return onPickFile?.call(
      dialogTitle: dialogTitle,
      type: type,
      allowedExtensions: allowedExtensions,
    );
  }
}

class _RecoveryFakeGateway extends Fake implements ClientGateway {
  final List<({String targetPath, String disallowedDataDir, List<int> cardBytes})>
      exportedFiles = [];
  final List<List<int>> inspectedCards = [];
  ClientErrorDto? exportError;

  @override
  Future<PreparedEncryptedRecoveryCardDto> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
    String? displayName,
  }) async {
    return PreparedEncryptedRecoveryCardDto(
      preparationId: 'prep-001',
      userHex: 'abcdef0123456789abcdef0123456789',
      cardIdHex: '11223344',
      cardType: 'space-recovery-v1',
      hint: hint,
      cardBytes: Uint8List.fromList([1, 2, 3, 4, 5]),
      cardArmor: 'space-recovery-v1:armored-test-payload',
    );
  }

  @override
  Future<void> discardPreparedRecoveryCard({
    required String preparationId,
  }) async {}

  @override
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<void> exportRecoveryCardFile({
    required String targetPath,
    required String disallowedDataDir,
    required List<int> cardBytes,
  }) async {
    exportedFiles.add((
      targetPath: targetPath,
      disallowedDataDir: disallowedDataDir,
      cardBytes: List<int>.from(cardBytes),
    ));
    if (exportError != null) {
      throw exportError!;
    }
  }

  @override
  Future<RecoveryCardPreviewDto> inspectRecoveryCard({
    required List<int> cardInput,
  }) async {
    inspectedCards.add(List<int>.from(cardInput));
    return const RecoveryCardPreviewDto(
      cardType: 'space-recovery-v1',
      userHex: 'abcdef0123456789abcdef0123456789',
      hint: 'my hint',
    );
  }
}

Future<void> _openHandoverExportPhase(
  WidgetTester tester,
  WorkspaceController controller,
) async {
  await tester.pumpWidget(
    MaterialApp(
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      locale: const Locale('en'),
      home: Builder(
        builder: (context) => Scaffold(
          body: TextButton(
            onPressed: () => showRecoveryCardHandoverDialog(context, controller),
            child: const Text('open'),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('open'));
  await tester.pumpAndSettle();

  await tester.enterText(
    find.byKey(const ValueKey('setup_recovery_password_field')),
    'correct-horse-battery',
  );
  await tester.enterText(
    find.byKey(const ValueKey('setup_recovery_password_confirm_field')),
    'correct-horse-battery',
  );
  await tester.pump();
  final generateButton = find.byKey(
    const ValueKey('generate_encrypted_card_button'),
  );
  await tester.ensureVisible(generateButton);
  await tester.pumpAndSettle();
  await tester.tap(generateButton);
  await tester.pumpAndSettle();
}

void main() {
  late FilePickerPlatform originalPlatform;

  setUp(() {
    originalPlatform = FilePickerPlatform.instance;
  });

  tearDown(() {
    FilePickerPlatform.instance = originalPlatform;
  });

  testWidgets(
    'Android recovery card save uses FilePicker.saveFile directly without Rust path write',
    variant: TargetPlatformVariant.only(TargetPlatform.android),
    (tester) async {
      expect(supportsRecoveryCardFileSave, isTrue);

      final fakePicker = _FakeFilePickerPlatform();
      String? capturedFileName;
      String? capturedMimeType;
      Uint8List? capturedBytes;
      fakePicker.onSaveFile = ({
        required fileName,
        required bytes,
        required mimeType,
        dialogTitle,
      }) {
        capturedFileName = fileName;
        capturedMimeType = mimeType;
        capturedBytes = Uint8List.fromList(bytes);
        return Uri.parse(
          'content://com.android.externalstorage.documents/document/space-recovery-abcdef01.space-card',
        );
      };
      FilePickerPlatform.instance = fakePicker;

      final gateway = _RecoveryFakeGateway();
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/data/user/0/com.noosalt.app/files',
      );
      addTearDown(controller.dispose);

      await _openHandoverExportPhase(tester, controller);

      expect(
        find.byKey(const ValueKey('save_recovery_file_button')),
        findsOneWidget,
      );
      final confirmBefore = tester.widget<FilledButton>(
        find.byKey(const ValueKey('confirm_recovery_saved_button')),
      );
      expect(confirmBefore.onPressed, isNull);

      await tester.tap(find.byKey(const ValueKey('save_recovery_file_button')));
      await tester.pumpAndSettle();

      expect(capturedFileName, 'space-recovery-abcdef01.space-card');
      expect(capturedMimeType, 'application/octet-stream');
      expect(capturedBytes, Uint8List.fromList([1, 2, 3, 4, 5]));
      expect(gateway.exportedFiles, isEmpty);

      final confirmAfter = tester.widget<FilledButton>(
        find.byKey(const ValueKey('confirm_recovery_saved_button')),
      );
      expect(confirmAfter.onPressed, isNotNull);
    },
  );

  testWidgets(
    'iOS recovery card save ignores returned sandbox URL for Rust write and keeps cancel silent',
    variant: TargetPlatformVariant.only(TargetPlatform.iOS),
    (tester) async {
      final fakePicker = _FakeFilePickerPlatform();
      Uri? nextResult;
      fakePicker.onSaveFile = ({
        required fileName,
        required bytes,
        required mimeType,
        dialogTitle,
      }) => nextResult;
      FilePickerPlatform.instance = fakePicker;

      final gateway = _RecoveryFakeGateway();
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/var/mobile/Containers/Data/Application/test',
      );
      addTearDown(controller.dispose);

      await _openHandoverExportPhase(tester, controller);

      // Cancelled save leaves confirm disabled and shows no error.
      await tester.tap(find.byKey(const ValueKey('save_recovery_file_button')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<FilledButton>(
              find.byKey(const ValueKey('confirm_recovery_saved_button')),
            )
            .onPressed,
        isNull,
      );
      expect(find.text('Unable to save recovery card file.'), findsNothing);

      // Completed iOS export returns a file:// URI outside sandbox; must not invoke Rust path write.
      nextResult = Uri.file('/private/var/mobile/Library/Mobile Documents/space-recovery-abcdef01.space-card');
      await tester.tap(find.byKey(const ValueKey('save_recovery_file_button')));
      await tester.pumpAndSettle();

      expect(gateway.exportedFiles, isEmpty);
      expect(
        tester
            .widget<FilledButton>(
              find.byKey(const ValueKey('confirm_recovery_saved_button')),
            )
            .onPressed,
        isNotNull,
      );
    },
  );

  testWidgets(
    'Linux desktop recovery card save still enforces Rust exportRecoveryCardFile invariants',
    variant: TargetPlatformVariant.only(TargetPlatform.linux),
    (tester) async {
      final fakePicker = _FakeFilePickerPlatform();
      fakePicker.onSaveFile = ({
        required fileName,
        required bytes,
        required mimeType,
        dialogTitle,
      }) => Uri.file('/tmp/backups/$fileName');
      FilePickerPlatform.instance = fakePicker;

      final gateway = _RecoveryFakeGateway()
        ..exportError = const ClientErrorDto(
          code: ClientErrorCodeDto.invalidInput,
          message: 'inside data dir',
        );
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/backups',
      );
      addTearDown(controller.dispose);

      await _openHandoverExportPhase(tester, controller);

      await tester.tap(find.byKey(const ValueKey('save_recovery_file_button')));
      await tester.pumpAndSettle();

      expect(gateway.exportedFiles, hasLength(1));
      expect(
        gateway.exportedFiles.single.targetPath,
        '/tmp/backups/space-recovery-abcdef01.space-card',
      );
      expect(
        find.text('Choose a location outside the workspace data directory.'),
        findsOneWidget,
      );
      expect(
        tester
            .widget<FilledButton>(
              find.byKey(const ValueKey('confirm_recovery_saved_button')),
            )
            .onPressed,
        isNull,
      );

      // Once Rust accepts the destination, confirm unlocks.
      gateway.exportError = null;
      await tester.tap(find.byKey(const ValueKey('save_recovery_file_button')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<FilledButton>(
              find.byKey(const ValueKey('confirm_recovery_saved_button')),
            )
            .onPressed,
        isNotNull,
      );
    },
  );

  testWidgets(
    'Onboarding recovery file picker uses FileType.any on mobile and custom extensions on desktop',
    (tester) async {
      final pickedTypes = <(FileType, List<String>?)>[];
      final fakePicker = _FakeFilePickerPlatform()
        ..onPickFile = ({dialogTitle, required type, allowedExtensions}) {
          pickedTypes.add((type, allowedExtensions));
          return _FakePlatformFile(
            name: 'space-recovery-abcdef01.space-card',
            uri: Uri.parse('content://example/space-recovery-abcdef01.space-card'),
            bytes: Uint8List.fromList([9, 8, 7]),
          );
        };
      FilePickerPlatform.instance = fakePicker;

      final gateway = _RecoveryFakeGateway();
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/data',
      );
      addTearDown(controller.dispose);

      try {
        for (final platform in [TargetPlatform.android, TargetPlatform.linux]) {
          debugDefaultTargetPlatformOverride = platform;
          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: AppLocalizations.localizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              locale: const Locale('en'),
              home: OnboardingView(controller: controller),
            ),
          );
          await tester.pumpAndSettle();

          await tester.tap(find.byKey(const ValueKey('tab_recover_identity')));
          await tester.pumpAndSettle();
          final pickBtn = find.byKey(
            const ValueKey('pick_recovery_card_file_button'),
          );
          await tester.ensureVisible(pickBtn);
          await tester.pumpAndSettle();
          await tester.tap(pickBtn);
          await tester.pumpAndSettle();
        }
      } finally {
        debugDefaultTargetPlatformOverride = null;
      }

      expect(pickedTypes, hasLength(2));
      expect(pickedTypes[0].$1, FileType.any);
      expect(pickedTypes[0].$2, isNull);
      expect(pickedTypes[1].$1, FileType.custom);
      expect(pickedTypes[1].$2, ['space-card', 'card']);
      expect(gateway.inspectedCards, hasLength(2));
    },
  );
}
