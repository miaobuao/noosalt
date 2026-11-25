export const FORMAL_MODELS = [
  {
    id: 'causal-admission-gc',
    module: 'CausalAdmissionAndGC',
    assertions: ['#2', '#10', '#11', '#12', '#14', 'INV-19', 'INV-22', 'INV-23'],
    witnesses: [
      'gA |-> "Admitted"',
      'gB |-> "Admitted"',
      'gBad |-> "DeterministicallyRejected"',
      '"PendingDependency"',
      'lSpoof |-> "DeterministicallyRejected"',
      'budgetAbortSeen = TRUE',
      'newCommitRejected = TRUE',
      'wallClockJumped = TRUE',
      'dynamicLiveRefs = {5}',
      'gcPhase = "Swept"',
    ],
    mutations: [
      {
        name: 'skip-genesis-binding-check',
        before: 'IF IsGenesis(r) /\\ ~ValidGenesisBinding(r) THEN',
        after: 'IF FALSE THEN',
        violation: /Invariant GenesisSpecImmutable is violated/,
      },
      {
        name: 'genesis-replay-resurrects-ref',
        before: `       ELSE IF IsGenesis(r) /\\ genesisInitialized THEN
          \\* Assertion #14: Delayed alternate legal encapsulation of same ObjectGenesisV1
          \\* Admitted idempotently; NEVER resurrects initial retained_refs!
          /\\ recState' = [recState EXCEPT ![r] = "Admitted"]
          /\\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>`,
        after: `       ELSE IF IsGenesis(r) /\\ genesisInitialized THEN
          /\\ recState' = [recState EXCEPT ![r] = "Admitted"]
          /\\ activeByRec' = [activeByRec EXCEPT ![r] = DeclaredRefs(r)]
          /\\ UNCHANGED <<genesisInitialized, superseded>>`,
        violation: /Invariant GenesisReplayNeverResurrectsSupersededRef is violated/,
      },
      {
        name: 'skip-subkey-auth',
        before: 'ELSE IF ~SubkeyAuthOK(r) THEN',
        after: 'ELSE IF FALSE THEN',
        violation: /Invariant SubkeyAuthStrictlyEnforced is violated/,
      },
      {
        name: 'cross-scope-supersede',
        before: 'LET toSupersede == { p \\in AdmittedSet : ScopeOf(p) = ScopeOf(r) /\\ (p \\in ParentsOf(r) \\/ (IsGenesis(p) /\\ ~IsGenesis(r) /\\ ScopeOf(r) = "Obj")) }',
        after: 'LET toSupersede == { p \\in AdmittedSet : (p \\in ParentsOf(r) \\/ (IsGenesis(p) /\\ ~IsGenesis(r) /\\ ScopeOf(r) = "Obj")) }',
        violation: /Invariant (DistinctLogSubkeysIndependent|LiveCausalRefRootExact) is violated/,
      },
      {
        name: 'skip-canonical-genesis-supersede',
        before: 'LET toSupersede == { p \\in AdmittedSet : ScopeOf(p) = ScopeOf(r) /\\ (p \\in ParentsOf(r) \\/ (IsGenesis(p) /\\ ~IsGenesis(r) /\\ ScopeOf(r) = "Obj")) }',
        after: 'LET toSupersede == { p \\in AdmittedSet : ScopeOf(p) = ScopeOf(r) /\\ p \\in ParentsOf(r) }',
        violation: /Invariant GenesisReplayNeverResurrectsSupersededRef is violated/,
      },
      {
        name: 'gc-sweep-on-budget-abort',
        before: `GcSweep ==
    /\\ scenario = 3
    /\\ gcPhase = "MarkedComplete"
    /\\ ~gcMissingDep
    /\\ LET effectiveProtected ==
             IF rootGen # gcStartGen THEN gcVisited \\cup ProtectedRefsS3
             ELSE gcVisited \\cup ProtectedRefsS3
           unvisited == storedRefs \\ effectiveProtected`,
        after: `GcSweep ==
    /\\ scenario = 3
    /\\ gcPhase \\in {"AbortedBudget", "MarkedComplete"}
    /\\ LET unvisited == storedRefs \\ gcVisited`,
        violation: /Invariant (ConservativeBudgetAbortNeverDeletesLive|CommittedAckRootSurvivesPressureAndCrash|ConcurrentCommitDuringMarkNeverDeleted|LeasedBlobNeverDeleted) is violated/,
      },
      {
        name: 'sweep-skips-generation-recheck',
        before: `    /\\ LET effectiveProtected ==
             IF rootGen # gcStartGen THEN gcVisited \\cup ProtectedRefsS3
             ELSE gcVisited \\cup ProtectedRefsS3
           unvisited == storedRefs \\ effectiveProtected`,
        after: `    /\\ LET unvisited == storedRefs \\ gcVisited`,
        violation: /Invariant (ConcurrentCommitDuringMarkNeverDeleted|LeasedBlobNeverDeleted) is violated/,
      },
      {
        name: 'wall-clock-jump-expires-pin',
        before: `WallClockJump ==
    /\\ scenario = 3
    /\\ ~wallClockJumped
    /\\ wallClockJumped' = TRUE
    /\\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, monoTtlReached, pinExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>`,
        after: `WallClockJump ==
    /\\ scenario = 3
    /\\ ~wallClockJumped
    /\\ wallClockJumped' = TRUE
    /\\ pinExpired' = TRUE
    /\\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, monoTtlReached, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>`,
        violation: /Invariant WallClockJumpNeverExpiresRetentionPin is violated/,
      },
      {
        name: 'quota-evicts-committed-ack',
        before: `AttemptNewCommitUnderQuota ==
    /\\ scenario = 3
    /\\ quotaFull
    /\\ ~pinExpired
    /\\ ~newCommitRejected
    /\\ newCommitRejected' = TRUE
    /\\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired, quotaFull,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>`,
        after: `AttemptNewCommitUnderQuota ==
    /\\ scenario = 3
    /\\ quotaFull
    /\\ ~pinExpired
    /\\ ~newCommitRejected
    /\\ newCommitRejected' = TRUE
    /\\ storedRefs' = storedRefs \\ {3}
    /\\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired, quotaFull,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>`,
        violation: /Invariant (CommittedAckRootSurvivesPressureAndCrash|WallClockJumpNeverExpiresRetentionPin) is violated/,
      },
    ],
  },
  {
    id: 'managed-subdomain-revocation',
    module: 'ManagedSubdomainRevocation',
    assertions: ['#1', '#9', 'INV-20', 'INV-21', 'INV-26'],
    witnesses: [
      'childFrozen = TRUE',
      'childAnchor = 2',
      'historySealedPhase = 0',
      'uDevicesActive = {"D2"}',
      'childControlSuccs = {"C1_ParentArb"}',
      'childControlSuccs = {"C1_Designated"}',
      'doubleGrantAttempted = TRUE',
      'hijackAttempted = TRUE',
      'wrongDeviceAttempted = TRUE',
    ],
    mutations: [
      {
        name: 'allow-uncertified-takeover',
        before: `    /\\ childFrozen' = TRUE
    /\\ childOwner' = "NONE"
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,`,
        after: `    /\\ childFrozen' = FALSE
    /\\ childOwner' = "Cand"
    /\\ childControlSuccs' = childControlSuccs \\cup {tag}
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, designatedSuccessor, parentGrant,
                   historySealedPhase,`,
        violation: /Invariant (NoUncertifiedTakeover|UniqueControlSuccessor|SingleSeatParentArbitrationUnique) is violated/,
      },
      {
        name: 'endpoint-only-membership-check',
        before: 'LET survivors == { u \\in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }',
        after: 'LET survivors == { u \\in childMembers : u \\in parentMembersAt[targetAnchor] }',
        violation: /Invariant IntervalMembershipExcludesReinvitedRevokee is violated/,
      },
      {
        name: 'publish-under-old-phase-after-revoke',
        before: `          \\* Must route to LocalWorkHandle; NEVER publish under old PhaseSecret!
          /\\ localWorkCount' = localWorkCount + 1
          /\\ UNCHANGED publishedUnderOldAfterObsRevoke`,
        after: `          \\* Mutated: erroneously publishes under old PhaseSecret!
          /\\ localWorkCount' = localWorkCount + 1
          /\\ publishedUnderOldAfterObsRevoke' = TRUE`,
        violation: /Invariant PreRotationFailClosedBarrier is violated/,
      },
      {
        name: 'revoke-domain-a-tears-down-domain-b',
        before: `    /\\ domainAAuthActive' = IF scenario = 2 /\\ parentHead' = 1 THEN FALSE ELSE domainAAuthActive
    \\* INV-26: Domain A revocation NEVER tears down unrelated Domain B auth or PeerLink!
    /\\ UNCHANGED <<scenario, parentMembersAt, childAnchor, childPhase, ownerEpoch, childMembers,
                   childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp>>`,
        after: `    /\\ domainAAuthActive' = IF scenario = 2 /\\ parentHead' = 1 THEN FALSE ELSE domainAAuthActive
    /\\ domainBPeerLinkUp' = IF scenario = 2 /\\ parentHead' = 1 THEN FALSE ELSE domainBPeerLinkUp
    /\\ UNCHANGED <<scenario, parentMembersAt, childAnchor, childPhase, ownerEpoch, childMembers,
                   childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive>>`,
        violation: /Invariant ScopedRevocationIsolation is violated/,
      },
      {
        name: 'double-parent-arbitration-grant',
        before: `    \\* Single-seat uniqueness on parent chain refuses second grant!
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAccepted,`,
        after: `    /\\ doubleGrantAccepted' = TRUE
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,`,
        violation: /Invariant SingleSeatParentArbitrationUnique is violated/,
      },
      {
        name: 'parent-hijack-outsider-allowed',
        before: `    \\* L1 kernel enforces successor.user \\in childMembers -> Outsider is NOT in childMembers -> rejected!
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAccepted,`,
        after: `    /\\ hijackAccepted' = TRUE
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted,`,
        violation: /Invariant ParentCannotHijackForOutsider is violated/,
      },
      {
        name: 'wrong-device-claims-takeover',
        before: `    \\* L1 kernel requires exact DeviceRef match ("Cand_D1") -> "Cand_D2" deterministically rejected!
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAccepted,`,
        after: `    /\\ wrongDeviceAccepted' = TRUE
    /\\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,`,
        violation: /Invariant WrongDeviceCannotClaimTakeover is violated/,
      },
    ],
  },
  {
    id: 'sync-obligation-convergence',
    module: 'SyncObligationAndConvergence',
    assertions: ['#3', '#4', '#5', '#13', '#16a', 'INV-17', 'INV-18', 'INV-24'],
    witnesses: [
      'gossipDroppedSilently = TRUE',
      'offlineOblState = "DeliveryWindowExpired"',
      'offlineOblState = "RecipientDelivered"',
      'replicaOblSatisfied = TRUE',
    ],
    mutations: [
      {
        name: 'digest-discharges-blob-obligation',
        before: `          /\\ ackCoverage' = "RecordsOnly"
          /\\ ackSource' = "DurablePeer"
          /\\ UNCHANGED <<peerHasBlobs, replicaOblSatisfied>>`,
        after: `          /\\ ackCoverage' = "RecordsOnly"
          /\\ ackSource' = "DurablePeer"
          /\\ replicaOblSatisfied' = TRUE
          /\\ UNCHANGED peerHasBlobs`,
        violation: /Invariant BlobObligationRequiresFullClosureAck is violated/,
      },
      {
        name: 'durable-peer-satisfies-offline-delivery',
        before: `    /\\ replicaOblSatisfied' = TRUE
    \\* offlineOblState stays Pending because DurablePeer is NOT an AlwaysOn/Drop custodian!
    /\\ UNCHANGED <<scenario, localVersion, obligationRegistered, offlineOblState,`,
        after: `    /\\ replicaOblSatisfied' = TRUE
    /\\ offlineOblState' = "CustodianCovered"
    /\\ UNCHANGED <<scenario, localVersion, obligationRegistered,`,
        violation: /Invariant OfflineDeliveryRequiresCustodianOrRecipient is violated/,
      },
      {
        name: 'drop-ttl-expiry-keeps-covered',
        before: `    /\\ ackExpired' = TRUE
    /\\ offlineOblState' = "DeliveryWindowExpired"`,
        after: `    /\\ ackExpired' = TRUE
    /\\ UNCHANGED offlineOblState`,
        violation: /Invariant (OfflineDeliveryRequiresCustodianOrRecipient|ExpiredDropNeverStaysCovered) is violated/,
      },
      {
        name: 'no-digest-recovery-on-silent-drop',
        before: `DigestAndSyncFetch ==
    /\\ scenario \\in {0, 1}
    /\\ peerOnline`,
        after: `DigestAndSyncFetch ==
    /\\ scenario \\in {0, 1}
    /\\ peerOnline
    /\\ ~gossipDroppedSilently`,
        violation: /Temporal properties were violated/,
      },
    ],
  },
  {
    id: 'drop-cursor-shared-aoi',
    module: 'DropCursorAndSharedAoi',
    assertions: ['#7', '#8', '#15', '#16b', 'INV-25'],
    witnesses: [
      'pendingDepQueue = {1}',
      'gapSyncTriggered = TRUE',
      'digestCheckDone = TRUE',
      'localWroteInS = TRUE',
      'paginationDone = TRUE',
    ],
    mutations: [
      {
        name: 'drop-cursor-hol-blocks-on-pending',
        before: `DropDeliverSeq2 ==
    /\\ scenario = 0
    /\\ localBootEpoch = custodianBootEpoch
    /\\ localCursorSeq = 1`,
        after: `DropDeliverSeq2 ==
    /\\ scenario = 0
    /\\ localBootEpoch = custodianBootEpoch
    /\\ localCursorSeq = 1
    /\\ pendingDepQueue = {}`,
        violation: /Temporal properties were violated/,
      },
      {
        name: 'steady-state-opens-redundant-sync',
        before: `    /\\ digestCheckDone' = TRUE
    \\* Zero Sync opened!
    /\\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS,`,
        after: `    /\\ digestCheckDone' = TRUE
    /\\ redundantSyncOpened' = TRUE
    /\\ syncCount' = syncCount + 1
    /\\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, localWroteInS,`,
        violation: /Invariant NoRedundantSyncWhenConverged is violated/,
      },
      {
        name: 'local-write-in-s-skips-invalidation',
        before: `    /\\ localWroteInS' = TRUE
    /\\ cachedSharedValid' = FALSE   \\* Immediate invalidation!
    /\\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedRoot,`,
        after: `    /\\ localWroteInS' = TRUE
    /\\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot,`,
        violation: /Invariant LocalWriteInSInvalidatesConvergedRoot is violated/,
      },
      {
        name: 'pagination-truncates-after-first-page',
        before: '/\\ paginationDone\' = (remaining \\ page = {})',
        after: '/\\ paginationDone\' = TRUE',
        violation: /Invariant PaginationExactAndDuplicateFree is violated/,
      },
    ],
  },
  {
    id: 'crdt-frontier-durability',
    module: 'CrdtFrontierAndDurability',
    assertions: ['#6', 'INV-27'],
    witnesses: [
      'snapshotPublished = TRUE',
      'recoveredOps = {"a1", "a2", "b1"}',
      'viewerPresenceAccepted = TRUE',
    ],
    mutations: [
      {
        name: 'naive-epoch-cursor-recovery',
        before: `    /\\ LET covered == CoveredByFrontier(snapshotFrontier)
           replay == admittedOps \\ covered
       IN /\\ recoveredOps' = covered \\cup replay`,
        after: `    /\\ LET covered == CoveredByFrontier(snapshotFrontier)
           replay == { op \\in admittedOps : EpochOf(op) > snapshotEpoch }
       IN /\\ recoveredOps' = covered \\cup replay`,
        violation: /Invariant FrontierRecoveryIncludesEarlierEpochDelta is violated/,
      },
      {
        name: 'ack-user-save-on-ephemeral-only',
        before: `    /\\ ephemeralBuffer' = ephemeralBuffer \\cup {op}
    \\* INV-27: Ephemeral preview NEVER sets userAckedEdits!
    /\\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,`,
        after: `    /\\ ephemeralBuffer' = ephemeralBuffer \\cup {op}
    /\\ userAckedEdits' = userAckedEdits \\cup {op}
    /\\ UNCHANGED <<admittedOps, localWorkEdits, snapshotPublished, snapshotFrontier,`,
        violation: /Invariant AcknowledgedEditAlwaysDurable is violated/,
      },
    ],
  },
  {
    id: 'blob-compression-safety',
    module: 'BlobCompressionSafety',
    assertions: ['#17'],
    witnesses: [
      'readOutcome = "Accepted"',
      'readOutcome = "RejectedAead"',
      'readOutcome = "RejectedZipBombOrLen"',
      'readOutcome = "RejectedWindow"',
      'readOutcome = "RejectedTrailing"',
      'readOutcome = "UnsupportedCodec"',
      'readOutcome = "RejectedFingerprint"',
      'wcase = "WriteOffDedupHit"',
    ],
    mutations: [
      {
        name: 'decompress-before-aead',
        before: `    /\\ IF AeadOK(rcase) THEN
          /\\ aeadVerified' = TRUE
          /\\ step' = 1
          /\\ UNCHANGED readOutcome
       ELSE
          /\\ aeadVerified' = FALSE
          /\\ step' = 5
          /\\ readOutcome' = "RejectedAead"
    /\\ UNCHANGED <<mode, rcase, wcase, zstdCalled, writeCodec, writeReusedDedup, writeDone>>`,
        after: `    /\\ IF AeadOK(rcase) THEN
          /\\ aeadVerified' = TRUE
          /\\ step' = 1
          /\\ UNCHANGED <<readOutcome, zstdCalled>>
       ELSE
          /\\ aeadVerified' = FALSE
          /\\ zstdCalled' = TRUE
          /\\ step' = 5
          /\\ readOutcome' = "RejectedAead"
    /\\ UNCHANGED <<mode, rcase, wcase, writeCodec, writeReusedDedup, writeDone>>`,
        violation: /Invariant AeadStrictlyBeforeZstd is violated/,
      },
      {
        name: 'skip-zip-bomb-length-check',
        before: `             ELSE IF ~OutMatchesLogical(rcase) THEN
                /\\ step' = 5
                /\\ readOutcome' = "RejectedZipBombOrLen"`,
        after: `             ELSE IF FALSE THEN
                /\\ step' = 5
                /\\ readOutcome' = "RejectedZipBombOrLen"`,
        violation: /Invariant ReadOnlyAcceptsValidChunks is violated/,
      },
      {
        name: 'off-policy-reuses-compressed-dedup',
        before: `         [] wcase = "WriteOffDedupHit" ->
              \\* Security rule: Policy=Off MUST IGNORE compressed dedup hit and seal fresh None!
              /\\ writeCodec' = 0
              /\\ writeReusedDedup' = FALSE`,
        after: `         [] wcase = "WriteOffDedupHit" ->
              /\\ writeCodec' = 1
              /\\ writeReusedDedup' = TRUE`,
        violation: /Invariant OffPolicyNeverReusesCompressedChunk is violated/,
      },
    ],
  },
];
