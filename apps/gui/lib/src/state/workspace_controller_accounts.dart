part of 'workspace_controller.dart';

mixin _WorkspaceControllerAccounts on _WorkspaceControllerBase {
  Future<void> bootstrap() => openAccountsWorkspace();

  Future<void> openAccountsWorkspace() async {
    initializing = true;
    _globalError = null;
    _safeNotify();

    try {
      final workspace = await gateway.openAccountsWorkspace(
        rootDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        unawaited(gateway.closeAccountsWorkspace(rootDir: dataDir));
        return;
      }
      _syncSessionsFromWorkspace(workspace);
      await Future.wait([
        for (final session in _sessions)
          if (session.nodeId != null) _refreshSession(session),
      ]);
      if (_disposed) {
        return;
      }
      await Future.wait([
        for (final session in _sessions)
          if (session.nodeId != null) _attachSessionWatch(session),
      ]);
    } catch (e) {
      _captureError(e);
    } finally {
      initializing = false;
      _safeNotify();
    }
  }

  void _syncSessionsFromWorkspace(
    AccountsWorkspaceDto workspace, {
    bool preserveExistingOpenErrors = false,
  }) {
    final existingById = {for (final s in _sessions) s.accountId: s};
    final nextList = <AccountSession>[];
    for (final dto in workspace.accounts) {
      final existing = existingById.remove(dto.accountId);
      if (existing != null) {
        existing.mergeDto(
          dto,
          preserveExistingOpenError: preserveExistingOpenErrors,
        );
        nextList.add(existing);
      } else {
        nextList.add(AccountSession.fromDto(dto));
      }
    }
    for (final stale in existingById.values) {
      stale.dispose();
    }
    _sessions
      ..clear()
      ..addAll(nextList);
    _activeAccountId = workspace.activeAccountId;
    _preferences = workspace.preferences;
  }

  bool _stringMapEquals(Map<String, String> a, Map<String, String> b) {
    if (identical(a, b)) return true;
    if (a.length != b.length) return false;
    for (final entry in a.entries) {
      if (b[entry.key] != entry.value) return false;
    }
    return true;
  }

  bool _prefsEqual(ClientPreferencesDto a, ClientPreferencesDto b) =>
      a.themeMode == b.themeMode &&
      a.locale == b.locale &&
      a.uiScaleMode == b.uiScaleMode &&
      a.uiScalePct == b.uiScalePct &&
      _stringMapEquals(a.surfacePrefs, b.surfacePrefs);

  Future<void> updateClientPreferences({
    ClientThemeModeDto? themeMode,
    ClientLocaleDto? locale,
    ClientUiScaleModeDto? uiScaleMode,
    int? uiScalePct,
    Map<String, String?>? surfacePrefsPatch,
  }) async {
    final nextPct = (uiScalePct ?? _preferences.uiScalePct).clamp(75, 160);
    final nextSurfacePrefs = Map<String, String>.of(_preferences.surfacePrefs);
    if (surfacePrefsPatch != null) {
      for (final entry in surfacePrefsPatch.entries) {
        if (entry.value == null) {
          nextSurfacePrefs.remove(entry.key);
        } else {
          nextSurfacePrefs[entry.key] = entry.value!;
        }
      }
    }
    final next = ClientPreferencesDto(
      themeMode: themeMode ?? _preferences.themeMode,
      locale: locale ?? _preferences.locale,
      uiScaleMode: uiScaleMode ?? _preferences.uiScaleMode,
      uiScalePct: nextPct,
      surfacePrefs: nextSurfacePrefs,
    );
    if (_disposed || _prefsEqual(next, _preferences)) {
      return;
    }
    final previous = _preferences;
    final epoch = ++_prefsEpoch;
    _preferences = next;
    _globalError = null;
    _safeNotify();

    final prevWrite = _prefsWriteQueue;
    final writeDone = Completer<void>();
    _prefsWriteQueue = writeDone.future;
    try {
      await prevWrite;
      if (_disposed || epoch != _prefsEpoch) {
        return;
      }
      final saved = await gateway.updateClientPreferences(
        rootDir: dataDir,
        preferences: next,
      );
      if (!_disposed &&
          epoch == _prefsEpoch &&
          !_prefsEqual(saved, _preferences)) {
        _preferences = saved;
        _safeNotify();
      }
    } catch (e) {
      if (!_disposed && epoch == _prefsEpoch) {
        _preferences = previous;
        _captureError(e);
        _safeNotify();
      }
    } finally {
      writeDone.complete();
    }
  }

  Future<void> switchAccount(String targetAccountId) async {
    if (_disposed || _activeAccountId == targetAccountId) {
      return;
    }
    AccountSession? target;
    for (final s in _sessions) {
      if (s.accountId == targetAccountId) {
        target = s;
        break;
      }
    }
    if (target == null) {
      return;
    }
    final previous = activeAccount;
    _activeAccountId = targetAccountId;
    _globalError = null;
    target.error = null;
    _safeNotify();

    var persisted = true;
    try {
      await gateway.setActiveAccount(
        rootDir: dataDir,
        accountId: targetAccountId,
      );
    } catch (e) {
      persisted = false;
      _captureError(e, session: target);
      _safeNotify();
    }

    if (persisted &&
        previous != null &&
        previous.accountId != targetAccountId &&
        previous.isBlankUnused &&
        _sessions.length > 1) {
      await removeAccount(previous.accountId);
    } else if (target.nodeId != null && !_disposed && !target.disposed) {
      unawaited(() async {
        try {
          await _refreshSession(target!, background: true);
          _safeNotify();
        } catch (_) {}
      }());
    }
  }

  Future<AccountSession?> startAddAccount({String? label}) async {
    return _runBusyResult<AccountSession>(() async {
      final dto = await gateway.createAccountSlot(
        rootDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
        label: label,
      );
      if (_disposed) {
        return AccountSession.fromDto(dto);
      }
      final existingIdx =
          _sessions.indexWhere((s) => s.accountId == dto.accountId);
      final AccountSession created;
      if (existingIdx != -1) {
        created = _sessions[existingIdx]..mergeDto(dto);
      } else {
        created = AccountSession.fromDto(dto);
        _sessions.add(created);
      }
      if (created.nodeId != null) {
        await _refreshSession(created);
        await _attachSessionWatch(created);
      }
      await switchAccount(created.accountId);
      return created;
    });
  }

  Future<String?> renameAccount(String accountId, String? label) async {
    return _runBusyResult<String?>(() async {
      final normalized = await gateway.renameAccount(
        rootDir: dataDir,
        accountId: accountId,
        label: label,
      );
      AccountSession? target;
      for (final s in _sessions) {
        if (s.accountId == accountId) {
          s.label = normalized;
          target = s;
          break;
        }
      }
      final targetNodeId = target?.nodeId;
      if (target != null &&
          targetNodeId != null &&
          target.status?.identityState == NodeIdentityStateDto.unlocked) {
        try {
          await gateway.setSelfProfile(
            nodeId: targetNodeId,
            nameUpdate: normalized == null
                ? const ProfileTextUpdateDto(kind: ProfileTextUpdateKindDto.clear)
                : ProfileTextUpdateDto(
                    kind: ProfileTextUpdateKindDto.set_,
                    value: normalized,
                  ),
            avatarUpdate: const ProfileAvatarUpdateDto(
              kind: ProfileAvatarUpdateKindDto.keep,
            ),
          );
          target.spaceEventSeq++;
        } catch (_) {}
      }
      return normalized;
    });
  }

  Future<void> retryOpenAccount(String accountId) async {
    await _runBusy(() async {
      final dto = await gateway.reopenAccount(
        rootDir: dataDir,
        accountId: accountId,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        return;
      }
      AccountSession? target;
      for (final s in _sessions) {
        if (s.accountId == accountId) {
          target = s;
          break;
        }
      }
      if (target == null) {
        target = AccountSession.fromDto(dto);
        _sessions.add(target);
      } else {
        target.mergeDto(dto);
      }
      if (target.nodeId != null) {
        await _refreshSession(target);
        await _attachSessionWatch(target);
      }
    });
  }

  Future<void> removeAccount(String accountId) async {
    AccountSession? target;
    for (final s in _sessions) {
      if (s.accountId == accountId) {
        target = s;
        break;
      }
    }
    target?.cancelTimersAndWatch();

    await _runBusy(() async {
      final workspace = await gateway.removeAccount(
        rootDir: dataDir,
        accountId: accountId,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        return;
      }
      final prevIds = _sessions.map((s) => s.accountId).toSet();
      _syncSessionsFromWorkspace(
        workspace,
        preserveExistingOpenErrors: true,
      );
      final newOpened = [
        for (final s in _sessions)
          if (!prevIds.contains(s.accountId) && s.nodeId != null) s,
      ];
      if (newOpened.isNotEmpty) {
        await Future.wait([
          for (final s in newOpened) _refreshSession(s),
        ]);
        if (!_disposed) {
          await Future.wait([
            for (final s in newOpened) _attachSessionWatch(s),
          ]);
        }
      }
    });
  }

  Future<void> closeAccountsWorkspace() async {
    for (final session in _sessions) {
      session.dispose();
    }
    _sessions.clear();
    _activeAccountId = null;
    try {
      await gateway.closeAccountsWorkspace(rootDir: dataDir);
    } catch (_) {}
  }

  Future<void> disposeNode() async {
    await closeAccountsWorkspace();
  }

  Future<PreparedEncryptedRecoveryCardDto?> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
    String? displayName,
  }) async {
    final session = activeAccount;
    session?.error = null;
    _globalError = null;
    _safeNotify();
    try {
      return await gateway.prepareEncryptedRecoveryCard(
        password: password,
        hint: hint,
        displayName: displayName,
      );
    } catch (e) {
      _captureError(e, session: session);
      _safeNotify();
      return null;
    }
  }

  Future<void> discardPreparedRecoveryCard(String preparationId) async {
    if (preparationId.isEmpty) {
      return;
    }
    try {
      await gateway.discardPreparedRecoveryCard(preparationId: preparationId);
    } catch (_) {}
  }

  Future<bool> exportRecoveryCardFile(
    String targetPath,
    Uint8List cardBytes,
  ) async {
    await gateway.exportRecoveryCardFile(
      targetPath: targetPath,
      disallowedDataDir: dataDir,
      cardBytes: cardBytes,
    );
    return true;
  }

  Future<bool> initializeIdentityFromPrepared(String preparationId) async {
    final session = activeAccount;
    final activeNodeId = session?.nodeId;
    if (session == null || activeNodeId == null) {
      return false;
    }
    var created = false;
    await _runSessionBusy(session, () async {
      final init = await gateway.initializeNodeIdentityFromPrepared(
        nodeId: activeNodeId,
        preparationId: preparationId,
      );
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      final initName = init.displayName?.trim();
      if (initName != null && initName.isNotEmpty) {
        try {
          final normalized = await gateway.renameAccount(
            rootDir: dataDir,
            accountId: session.accountId,
            label: initName,
          );
          session.label = normalized;
        } catch (_) {}
      }
      await _refreshSession(session);
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      created = true;
    });
    return created;
  }

  Future<RecoveryCardPreviewDto> inspectRecoveryCard(List<int> cardInput) {
    return gateway.inspectRecoveryCard(cardInput: cardInput);
  }

  Future<BundlePreviewDto> inspectRecoveryAssistBundle(String bundleHex) {
    return gateway.inspectRecoveryAssistBundle(bundleHex: bundleHex);
  }

  Future<BundlePreviewDto> inspectPairingBundle(String bundleHex) {
    return gateway.inspectPairingBundle(bundleHex: bundleHex);
  }

  Future<bool> recoverIdentity({
    required List<int> cardInput,
    required String password,
    required String assistBundleHex,
  }) async {
    final session = activeAccount;
    final activeNodeId = session?.nodeId;
    if (session == null || activeNodeId == null) {
      return false;
    }
    var recovered = false;
    await _runSessionBusy(session, () async {
      final init = await gateway.recoverNodeIdentity(
        nodeId: activeNodeId,
        cardInput: cardInput,
        password: password,
        assistBundleHex: assistBundleHex,
      );
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      final initName = init.displayName?.trim();
      if (initName != null && initName.isNotEmpty) {
        try {
          final normalized = await gateway.renameAccount(
            rootDir: dataDir,
            accountId: session.accountId,
            label: initName,
          );
          session.label = normalized;
        } catch (_) {}
      }
      await _refreshSession(session);
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      recovered = true;
    });
    return recovered;
  }

  Future<String?> createRecoveryAssistBundle() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(
      () => gateway.createRecoveryAssistBundle(nodeId: id),
      session: session,
    );
  }

  Future<void> refreshDevices() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      final list = await gateway.listDevices(nodeId: id);
      if (_disposed || session.disposed || session.nodeId != id) {
        return;
      }
      session.devices = list;
    });
  }

  Future<ManagementActionResultDto?> requestManagementHandover() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final result = await gateway.requestManagementHandover(nodeId: id);
      await _refreshSession(session);
      return result;
    }, session: session);
  }

  Future<ManagementActionResultDto?> retireDevice(String deviceHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final result = await gateway.retireDevice(
        nodeId: id,
        deviceHex: deviceHex,
      );
      await _refreshSession(session);
      return result;
    }, session: session);
  }

  Future<void> pairAsEnrollee(String bundleHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      session.enrolleePairing = await gateway.joinPairing(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      await _refreshSession(session);
    });
  }

  Future<void> resetEnrolleePairing() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.resetEnrolleePairing(nodeId: id);
      await _refreshSession(session);
    });
  }

  Future<PairingOfferDto?> createPairingOffer() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final offer = await gateway.createPairingOffer(nodeId: id);
      session.pairings = await gateway.listPairings(nodeId: id);
      return offer;
    }, session: session);
  }

  Future<void> approvePairing(String ceremonyHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.approvePairing(nodeId: id, ceremonyHex: ceremonyHex);
      await _refreshSession(session);
    });
  }

  Future<void> rejectPairing(String ceremonyHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.rejectPairing(nodeId: id, ceremonyHex: ceremonyHex);
      await _refreshSession(session);
    });
  }

  Future<void> dismissPairing(String ceremonyHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.dismissPairing(nodeId: id, ceremonyHex: ceremonyHex);
      session.pairings = await gateway.listPairings(nodeId: id);
    });
  }
}
