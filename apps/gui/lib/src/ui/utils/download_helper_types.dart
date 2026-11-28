sealed class RecoveryCardSaveOutcome {
  const RecoveryCardSaveOutcome();
}

final class RecoveryCardSaved extends RecoveryCardSaveOutcome {
  /// Non-null on desktop native platforms where the Rust kernel should also
  /// enforce containment outside the data directory and restrictive file mode.
  final String? localPath;

  const RecoveryCardSaved({this.localPath});
}

final class RecoveryCardSaveCancelled extends RecoveryCardSaveOutcome {
  const RecoveryCardSaveCancelled();
}

final class RecoveryCardSaveFailed extends RecoveryCardSaveOutcome {
  const RecoveryCardSaveFailed();
}
