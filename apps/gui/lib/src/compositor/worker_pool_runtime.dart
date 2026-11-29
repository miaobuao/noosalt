import 'dart:async';

import '../host/trusted_host_gateway.dart';

/// Hard concurrency and lifecycle limits for the isolated headless Worker pool.
const int kMaxWorkersPerDomain = 2;
const int kMaxWorkersGlobal = 4;
const Duration kServiceWorkerIdleTimeout = Duration(seconds: 300);
const Duration kOneshotWorkerMaxLifetime = Duration(seconds: 120);
const Duration kWorkerReadyTimeout = Duration(seconds: 5);

/// Execution model of a headless Worker unit.
enum HeadlessWorkerKind { service, oneshot }

/// Thrown when the Worker pool reaches its per-Domain or global concurrency
/// ceiling and every active Worker currently has in-flight calls (zero idle
/// candidates available for eviction). Fails fast to prevent circular deadlock.
class WorkerPoolExhaustedException implements Exception {
  final String message;

  const WorkerPoolExhaustedException(this.message);

  @override
  String toString() => 'ResourceExhausted: $message';
}

/// Platform backend hook implemented by Native (`compositor_stage_io.dart`) and
/// Web (`compositor_stage_web.dart`) stages to spawn and hard-kill isolated
/// headless Workers via `worker.terminate()`.
abstract interface class WorkerPoolBackend {
  Future<void> mountWorker({
    required String workerId,
    required HostLaunchedProcess process,
  });

  Future<void> terminateWorker({
    required String workerId,
    required int pid,
  });

  void pushWorkerEvent(int pid, String eventName, Map<String, Object?> payload);
}

/// Live accounting record for a single mounted headless Worker.
class HeadlessWorkerSlot {
  final int pid;
  final String workerId;
  final String domainKey;
  final HeadlessWorkerKind kind;
  final String appId;
  final String unitId;
  final DateTime spawnedAt;
  DateTime lastActiveAt;
  int inFlightCalls = 0;
  bool ready = false;
  Timer? _readyTimer;
  Timer? _lifetimeTimer;

  HeadlessWorkerSlot({
    required this.pid,
    required this.workerId,
    required this.domainKey,
    required this.kind,
    required this.appId,
    required this.unitId,
    required this.spawnedAt,
  }) : lastActiveAt = spawnedAt;

  bool get isIdle => inFlightCalls <= 0;

  void _cancelTimers() {
    _readyTimer?.cancel();
    _readyTimer = null;
    _lifetimeTimer?.cancel();
    _lifetimeTimer = null;
  }
}

/// Deterministic headless Worker sandbox pool coordinator.
///
/// Enforces:
/// - Per-Domain cap (`<= 2`) and global cap (`<= 4`);
/// - LRU eviction ONLY of idle (`inFlightCalls == 0`) workers; fail-fast
///   [WorkerPoolExhaustedException] when all slots are busy;
/// - Cold-start `srv.ready` timeout (`<= 5s`), `oneshot` hard lifetime kill
///   (`<= 120s`), and `service` idle TTL sweep (`<= 300s`).
class WorkerPoolRuntime {
  final WorkerPoolBackend backend;
  final int maxPerDomain;
  final int maxGlobal;
  final Duration serviceIdleTimeout;
  final Duration oneshotMaxLifetime;
  final Duration defaultReadyTimeout;
  final DateTime Function() _now;
  final Duration _idleSweepInterval;
  final void Function(int pid, String reason)? onWorkerTerminated;

  final Map<int, HeadlessWorkerSlot> _slotsByPid = <int, HeadlessWorkerSlot>{};
  Timer? _idleSweepTimer;
  bool _disposed = false;

  WorkerPoolRuntime({
    required this.backend,
    this.maxPerDomain = kMaxWorkersPerDomain,
    this.maxGlobal = kMaxWorkersGlobal,
    this.serviceIdleTimeout = kServiceWorkerIdleTimeout,
    this.oneshotMaxLifetime = kOneshotWorkerMaxLifetime,
    this.defaultReadyTimeout = kWorkerReadyTimeout,
    DateTime Function()? clock,
    this.onWorkerTerminated,
    Duration? idleSweepInterval,
  }) : _now = clock ?? DateTime.now,
       _idleSweepInterval = idleSweepInterval ?? const Duration(seconds: 15);

  void _ensureIdleSweepTimer() {
    if (_disposed ||
        _idleSweepTimer != null ||
        _idleSweepInterval <= Duration.zero ||
        _slotsByPid.isEmpty) {
      return;
    }
    _idleSweepTimer = Timer.periodic(_idleSweepInterval, (_) {
      unawaited(sweepIdleServices());
    });
  }

  void _maybeStopIdleSweepTimer() {
    if (_slotsByPid.isEmpty) {
      _idleSweepTimer?.cancel();
      _idleSweepTimer = null;
    }
  }

  List<HeadlessWorkerSlot> get activeSlots =>
      List<HeadlessWorkerSlot>.unmodifiable(_slotsByPid.values);

  HeadlessWorkerSlot? slotForPid(int pid) => _slotsByPid[pid];

  int countForDomain(String domainKey) =>
      _slotsByPid.values.where((s) => s.domainKey == domainKey).length;

  HeadlessWorkerSlot? _findLruIdle({String? domainKey}) {
    HeadlessWorkerSlot? victim;
    for (final slot in _slotsByPid.values) {
      if (domainKey != null && slot.domainKey != domainKey) continue;
      if (!slot.isIdle) continue;
      if (victim == null || slot.lastActiveAt.isBefore(victim.lastActiveAt)) {
        victim = slot;
      }
    }
    return victim;
  }

  /// Admits a new headless Worker into the pool, evicting an idle LRU worker if
  /// at capacity or failing fast with [WorkerPoolExhaustedException] if all
  /// slots currently carry in-flight calls.
  Future<HeadlessWorkerSlot> spawnWorker({
    required HostLaunchedProcess process,
    required String domainKey,
    required HeadlessWorkerKind kind,
    required String unitId,
    Duration? readyTimeout,
    Duration? lifetimeOverride,
  }) async {
    if (_disposed) {
      throw const WorkerPoolExhaustedException('worker pool is disposed');
    }
    final existing = _slotsByPid[process.pid];
    if (existing != null) {
      await terminateWorker(process.pid, reason: 'respawn');
    }

    // 1. Enforce per-Domain concurrency ceiling (<= 2).
    while (countForDomain(domainKey) >= maxPerDomain) {
      final victim = _findLruIdle(domainKey: domainKey);
      if (victim == null) {
        throw WorkerPoolExhaustedException(
          'domain worker pool exhausted (max $maxPerDomain active workers in domain)',
        );
      }
      await terminateWorker(victim.pid, reason: 'domain_pool_evicted');
    }

    // 2. Enforce global concurrency ceiling (<= 4).
    while (_slotsByPid.length >= maxGlobal) {
      final victim = _findLruIdle();
      if (victim == null) {
        throw WorkerPoolExhaustedException(
          'global worker pool exhausted (max $maxGlobal active workers)',
        );
      }
      await terminateWorker(victim.pid, reason: 'global_pool_evicted');
    }

    final now = _now();
    final workerId = 'wrk_${process.pid}';
    final slot = HeadlessWorkerSlot(
      pid: process.pid,
      workerId: workerId,
      domainKey: domainKey,
      kind: kind,
      appId: process.appId,
      unitId: unitId,
      spawnedAt: now,
    );
    _slotsByPid[process.pid] = slot;

    try {
      await backend.mountWorker(workerId: workerId, process: process);
    } catch (_) {
      slot._cancelTimers();
      _slotsByPid.remove(process.pid);
      rethrow;
    }

    if (_disposed || _slotsByPid[process.pid] != slot) {
      return slot;
    }

    final effectiveReady = readyTimeout ?? defaultReadyTimeout;
    if (effectiveReady > Duration.zero) {
      slot._readyTimer = Timer(effectiveReady, () {
        if (!_disposed && _slotsByPid[process.pid] == slot && !slot.ready) {
          unawaited(terminateWorker(process.pid, reason: 'ready_timeout'));
        }
      });
    }

    if (kind == HeadlessWorkerKind.oneshot) {
      final effectiveLifetime = lifetimeOverride ?? oneshotMaxLifetime;
      if (effectiveLifetime > Duration.zero) {
        slot._lifetimeTimer = Timer(effectiveLifetime, () {
          if (!_disposed && _slotsByPid[process.pid] == slot) {
            unawaited(terminateWorker(process.pid, reason: 'oneshot_timeout'));
          }
        });
      }
    }

    _ensureIdleSweepTimer();
    return slot;
  }

  /// Marks a cold-started Worker ready (`srv.ready`), disarming its startup
  /// timeout watchdog.
  bool markReady(int pid) {
    final slot = _slotsByPid[pid];
    if (slot == null) return false;
    slot.ready = true;
    slot.lastActiveAt = _now();
    slot._readyTimer?.cancel();
    slot._readyTimer = null;
    return true;
  }

  /// Records an in-flight call on `pid`, shielding it from idle LRU eviction.
  void beginCall(int pid) {
    final slot = _slotsByPid[pid];
    if (slot == null) return;
    slot.inFlightCalls++;
    slot.lastActiveAt = _now();
  }

  /// Records completion of an in-flight call on `pid`.
  void endCall(int pid) {
    final slot = _slotsByPid[pid];
    if (slot == null) return;
    if (slot.inFlightCalls > 0) {
      slot.inFlightCalls--;
    }
    slot.lastActiveAt = _now();
  }

  /// Sweeps any idle `service` workers whose idle age exceeds
  /// [serviceIdleTimeout].
  Future<List<int>> sweepIdleServices() async {
    if (_disposed) return const <int>[];
    final now = _now();
    final expiredPids = <int>[];
    for (final slot in _slotsByPid.values) {
      if (slot.kind != HeadlessWorkerKind.service || !slot.isIdle) continue;
      if (now.difference(slot.lastActiveAt) >= serviceIdleTimeout) {
        expiredPids.add(slot.pid);
      }
    }
    for (final pid in expiredPids) {
      await terminateWorker(pid, reason: 'idle_timeout');
    }
    return expiredPids;
  }

  /// Hard-terminates the Worker (`worker.terminate()`), tears down its isolated
  /// bootstrap container, and invokes [onWorkerTerminated].
  Future<bool> terminateWorker(int pid, {required String reason}) async {
    final slot = _slotsByPid.remove(pid);
    if (slot == null) return false;
    slot._cancelTimers();
    _maybeStopIdleSweepTimer();
    try {
      await backend.terminateWorker(workerId: slot.workerId, pid: pid);
    } finally {
      onWorkerTerminated?.call(pid, reason);
    }
    return true;
  }

  Future<void> dispose() async {
    _disposed = true;
    _idleSweepTimer?.cancel();
    _idleSweepTimer = null;
    final pids = List<int>.of(_slotsByPid.keys);
    for (final pid in pids) {
      await terminateWorker(pid, reason: 'pool_disposed');
    }
  }
}
