/**
 * Focused, genuinely concurrent/distributed TLA+ protocol models.
 *
 * Formal verification scope:
 * TLA+ is strictly reserved for asynchronous distributed protocols and concurrent
 * state-machine interleavings where model checking actually searches for counterexamples:
 *   1. ManagedSubdomainRevocation  — parent/child control chain history, child local revocation,
 *      interval revocation, pre-rotation fail-closed barrier, terminal FreezeEpoch certified base,
 *      and unified parent single-seat takeover.
 *   2. CausalDagAndConcurrentGC    — arbitrary-order DAG admission, exact Genesis retained_refs
 *      equality, same-scope supersession, IndeterminateCommit latch,
 *      and concurrent step-bounded Mark/Lease/Pin/Crash/Sweep interleavings.
 *   3. SyncObligationAndDrop       — 4-party asynchronous Gossip/PeerLink/Drop obligation
 *      safety & liveness under silent drops, TTL expiry, and out-of-order cursors.
 *
 * Single-threaded pipelines (e.g. compression), pagination, and trivial RBAC matrices
 * are intentionally NOT modeled in TLA+; they live in Rust tests, Kani, DST, and code mutations.
 */
export const FORMAL_MODELS = [
  {
    id: 'managed-subdomain-revocation',
    module: 'ManagedSubdomainRevocation',
    assertions: ['interval-revocation', 'pre-rotation-barrier', 'certified-freeze-takeover'],
    witnesses: [
      'childFrozen = TRUE',
      'owner |-> "Cand"',
      'isFreezeBase |-> TRUE',
      'childRevokedUsers = {"Member"}',
    ],
    mutations: [
      {
        name: 'drop-anti-hijack-child-member-guard',
        before: '          /\\ candUser \\in base.members',
        after: '          /\\ TRUE',
        violation: /Invariant NoOutsiderHijack is violated/,
      },
      {
        name: 'endpoint-only-interval-membership-check',
        before: '    /\\ LET survivors == { u \\in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }',
        after: '    /\\ LET survivors == { u \\in childMembers : u \\in parentLog[targetAnchor] }',
        violation: /Invariant IntervalRevocationNeverResurrects is violated/,
      },
      {
        name: 'drop-parent-single-seat-uniqueness',
        before: '    /\\ e \\notin DOMAIN parentGrants\n    /\\ parentGrants\' = (e :> [base |-> baseIdx, user |-> u, dev |-> d]) @@ parentGrants',
        after: '    /\\ parentGrants\' = (e :> [base |-> baseIdx, user |-> u, dev |-> d]) @@ parentGrants',
        violation: /Invariant (UniqueSuccessorPerEpoch|AuthorizedDeviceOnly) is violated/,
      },
      {
        name: 'drop-exact-device-ref-guard',
        before: '          /\\ nextEpoch \\in DOMAIN parentGrants /\\ parentGrants[nextEpoch] = [base |-> baseIdx, user |-> candUser, dev |-> candDev]',
        after: '          /\\ nextEpoch \\in DOMAIN parentGrants /\\ parentGrants[nextEpoch].base = baseIdx /\\ parentGrants[nextEpoch].user = candUser',
        violation: /Invariant AuthorizedDeviceOnly is violated/,
      },
      {
        name: 'drop-pre-rotation-fail-closed-barrier',
        before: '    /\\ ~HasPendingRevocationAt(childMembers, childAnchor, obsParent[n])',
        after: '    /\\ TRUE',
        violation: /Invariant PreRotationBarrierNeverLeaks is violated/,
      },
      {
        name: 'allow-historical-base-control-rollback',
        before: '          /\\ baseIdx = Len(childLog) /\\ base.isFreezeBase',
        after: '          /\\ TRUE',
        violation: /Invariant RevokedChildMemberNeverTakeover is violated/,
      },
      {
        name: 'allow-unilateral-designated-path-a',
        before: '          /\\ nextEpoch \\in DOMAIN parentGrants /\\ parentGrants[nextEpoch] = [base |-> baseIdx, user |-> candUser, dev |-> candDev]',
        after: '          /\\ ((nextEpoch \\in DOMAIN parentGrants /\\ parentGrants[nextEpoch] = [base |-> baseIdx, user |-> candUser, dev |-> candDev]) \\/ (base.designated = <<candUser, candDev>>))',
        violation: /Invariant (AuthorizedDeviceOnly|UniqueSuccessorPerEpoch) is violated/,
      },
    ],
  },
  {
    id: 'causal-dag-concurrent-gc',
    module: 'CausalDagAndConcurrentGC',
    assertions: ['exact-genesis-refs', 'same-scope-supersession', 'conservative-gc', 'indeterminate-commit-latch'],
    witnesses: [
      'admitted = {"gA", "gB", "o1", "s1a", "s2a", "s1b"}',
      'commitIndeterminate = TRUE',
      'wallClockJumped = TRUE',
      'gcPhase = "MarkedComplete"',
    ],
    mutations: [
      {
        name: 'allow-extra-genesis-retained-refs',
        before: '    /\\ GenesisRefsExact(r)',
        after: '    /\\ TRUE',
        violation: /Invariant GenesisRefsOrderIndependent is violated/,
      },
      {
        name: 'allow-sweep-while-commit-indeterminate',
        before: `GcSweep ==
    /\\ ~commitIndeterminate
    /\\ gcPhase = "MarkedComplete"
    /\\ pending = {}`,
        after: `GcSweep ==
    /\\ gcPhase = "MarkedComplete"
    /\\ pending = {}`,
        violation: /Invariant NoDiskCommittedBlobDeleted is violated/,
      },
      {
        name: 'gc-sweep-ignores-rootgen-advance',
        before: `    /\\ LET effectiveProtected ==
             IF rootGen # gcStartGen THEN gcVisited \\cup AllProtectedBlobs
             ELSE gcVisited`,
        after: `    /\\ LET effectiveProtected == gcVisited`,
        violation: /Invariant (NoLiveCausalBlobDeleted|NoLeasedBlobDeleted|NoActivePinnedBlobDeleted) is violated/,
      },
      {
        name: 'gc-sweep-allows-pending-deps',
        before: `GcSweep ==
    /\\ ~commitIndeterminate
    /\\ gcPhase = "MarkedComplete"
    /\\ pending = {}`,
        after: `GcSweep ==
    /\\ ~commitIndeterminate
    /\\ gcPhase \\in {"Marking", "MarkedComplete"}`,
        violation: /Invariant (NoLiveCausalBlobDeleted|NoLeasedBlobDeleted|NoActivePinnedBlobDeleted) is violated/,
      },
      {
        name: 'genesis-replay-resurrects-initial-blob',
        before: `          /\\ admitted' = admitted \\cup {r}
          /\\ pending' = pending \\ {r}
          /\\ UNCHANGED <<genesisApplied, activeRefs, storedBlobs, rootGen>>`,
        after: `          /\\ admitted' = admitted \\cup {r}
          /\\ pending' = pending \\ {r}
          /\\ activeRefs' = [activeRefs EXCEPT ![r] = BlobOf(r)]
          /\\ UNCHANGED <<genesisApplied, storedBlobs, rootGen>>`,
        violation: /Invariant GenesisReplayNeverResurrectsSupersededRef is violated/,
      },
      {
        name: 'cross-subkey-supersession-drops-sibling',
        before: `                                ScopeOf(p) = ScopeOf(r) /\\`,
        after: `                                TRUE /\\`,
        violation: /Invariant (DistinctSubkeysIndependent|GenesisReplayNeverResurrectsSupersededRef) is violated/,
      },
      {
        name: 'wall-clock-jump-expires-monotonic-pin',
        before: `    /\\ wallClockJumped' = TRUE
    \\* Untrusted wall clock jump MUST NEVER expire a monotonic RetentionPin!
    /\\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, rootGen,
                   gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>`,
        after: `    /\\ wallClockJumped' = TRUE
    /\\ pinActive' = FALSE
    /\\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   monoTickExpired, rootGen,
                   gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>`,
        violation: /Invariant WallClockJumpNeverExpiresPin is violated/,
      },
    ],
  },
  {
    id: 'sync-obligation-and-drop',
    module: 'SyncObligationAndDrop',
    assertions: ['durable-ack-closure', 'drop-ttl-coverage', 'cursor-liveness'],
    witnesses: [
      'gossipDropped = TRUE',
      'offlineState = "WindowExpired"',
      'offlineState = "CustodianCovered"',
      'offlineState = "RecipientDelivered"',
      'recipientPending = {1}',
    ],
    mutations: [
      {
        name: 'records-only-ack-discharges-blob-obligation',
        before: 'LET replicaOk == (ack.src = "DurablePeer" /\\ ack.ver = authorVersion /\\ ack.fullBlobs)',
        after: 'LET replicaOk == (ack.src = "DurablePeer" /\\ ack.ver = authorVersion)',
        violation: /Invariant ReplicaObligationRequiresFullBlobClosure is violated/,
      },
      {
        name: 'durable-peer-satisfies-offline-custodian',
        before: 'custodianOk == (ack.src = "DropCustodian" /\\ ack.ver = authorVersion /\\ dropValid /\\ offlineState \\in {"Pending", "WindowExpired"})',
        after: 'custodianOk == (ack.src \\in {"DropCustodian", "DurablePeer"} /\\ ack.ver = authorVersion /\\ offlineState \\in {"Pending", "WindowExpired"})',
        violation: /Invariant CustodianCoverageRequiresUnexpiredDrop is violated/,
      },
      {
        name: 'expired-drop-keeps-custodian-covered',
        before: '    /\\ offlineState\' = IF offlineState = "CustodianCovered" THEN "WindowExpired" ELSE offlineState',
        after: '    /\\ UNCHANGED offlineState',
        violation: /Invariant CustodianCoverageRequiresUnexpiredDrop is violated/,
      },
      {
        name: 'drop-cursor-hol-deadlock-on-pending',
        before: `RecipientReceiveDepAndDrain ==
    /\\ dropValid
    /\\ dropVersion = authorVersion
    /\\ recipientCursor = 1
    /\\ 1 \\in recipientPending`,
        after: `RecipientReceiveDepAndDrain ==
    /\\ dropValid
    /\\ dropVersion = authorVersion
    /\\ recipientCursor = 1
    /\\ recipientPending = {}`,
        violation: /Temporal properties were violated/,
      },
    ],
  },
];
