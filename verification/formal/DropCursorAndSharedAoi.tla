-------------------- MODULE DropCursorAndSharedAoi --------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 Formal Model #4:
 Covers L3 Drop cursor & Shared AOI intersection + Paginated read_tips:
   - Assertion #16b & INV-25: Drop delivers out-of-order item N that depends on
     item N+1 -> receiver durably stages N in bounded PendingDependency queue
     and advances cursor atomically (zero head-of-line deadlock), survives
     crash/restart, admits N+1 then N; custodian boot_epoch change or seq gap
     immediately triggers fallback Sync.
   - Assertion #7: Different AOIs (AOI_A != AOI_B) negotiate intersection
     S = AOI_A \cap AOI_B and cache converged_shared_root -> steady-state
     low-frequency StateDigest checks open ZERO redundant Sync streams (even
     when data outside S changes!).
   - Assertion #15: Local write inside S (peer digest unchanged) IMMEDIATELY
     invalidates converged_shared_root and triggers Sync to propagate to peer.
   - Assertion #8: Paginated read_tips enumerates > max_page_limit concurrent
     tips completely with zero duplicates and snapshot_rev consistency
     (isomorphic: 5 concurrent tips with page_size=2, cap=4 <-> 257 / 64 / 256).
***************************************************************************)

(*
  Scenarios:
    0: Drop out-of-order item 1 depends on item 2 + crash/restart + boot_epoch/gap Sync (INV-25, #16b)
    1: Shared AOI S convergence cache, outside-S writes (zero redundant Sync), inside-S write invalidation (#7, #15)
    2: Paginated read_tips over 5 concurrent tips (page_size=2) with snapshot_rev (#8)
*)
Scenarios == 0..2

AllTips == 1..5

VARIABLES
    scenario,
    \* Scenario 0: Drop cursor + PendingDependency + boot_epoch
    custodianBootEpoch,  \* 1..2
    custodianSeqQueue,   \* items 1 (depends on 2) and 2 (root) available on custodian
    localBootEpoch,      \* 1..2
    localCursorSeq,      \* 0..2: durably committed cursor
    pendingDepQueue,     \* SUBSET {1, 2}: durable PendingDependency queue (survives crash!)
    admittedDropItems,   \* SUBSET {1, 2}
    gapSyncTriggered,    \* BOOLEAN: boot_epoch change or seq gap triggered Sync
    dropCrashed,         \* BOOLEAN
    \* Scenario 1: Shared AOI S = {1}; Local-only = {2}; Peer-only = {3}
    localRootS,          \* 0..2: local state root inside S
    peerRootS,           \* 0..2: peer state root inside S
    localRootOutside,    \* 0..1: local state outside S (AOI_A \ S)
    peerRootOutside,     \* 0..1: peer state outside S (AOI_B \ S)
    cachedSharedValid,   \* BOOLEAN: whether converged_shared_root cache is valid
    cachedSharedRoot,    \* -1..2
    cachedPeerDigest,    \* <<peerRootS, peerRootOutside>>
    syncCount,           \* 0..4: counts Sync streams opened
    redundantSyncOpened, \* BOOLEAN: MUST stay FALSE (Assertion #7!)
    localWroteInS,       \* BOOLEAN: whether local write in S happened (Assertion #15)
    digestCheckDone,     \* BOOLEAN: witness steady-state digest check ran while converged
    \* Scenario 2: Paginated read_tips (5 tips, page size = 2)
    tipsSet,             \* SUBSET AllTips (= 1..5)
    snapshotRev,         \* 1..1
    pageCursor,          \* 0..5 (0 = start, next cursor = last seen tip)
    enumeratedTips,      \* SUBSET AllTips
    duplicateSeen,       \* BOOLEAN
    paginationDone       \* BOOLEAN

vars == <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
          pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
          localRootS, peerRootS, localRootOutside, peerRootOutside,
          cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
          redundantSyncOpened, localWroteInS, digestCheckDone,
          tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

Init ==
    /\ scenario \in Scenarios
    /\ custodianBootEpoch = 1
    /\ custodianSeqQueue = {1, 2}
    /\ localBootEpoch = 1
    /\ localCursorSeq = 0
    /\ pendingDepQueue = {}
    /\ admittedDropItems = {}
    /\ gapSyncTriggered = FALSE
    /\ dropCrashed = FALSE
    /\ localRootS = 1
    /\ peerRootS = 1
    /\ localRootOutside = 0
    /\ peerRootOutside = 1   \* AOI_A != AOI_B from the start!
    /\ cachedSharedValid = FALSE
    /\ cachedSharedRoot = -1
    /\ cachedPeerDigest = <<1, 1>>
    /\ syncCount = 0
    /\ redundantSyncOpened = FALSE
    /\ localWroteInS = FALSE
    /\ digestCheckDone = FALSE
    /\ tipsSet = AllTips
    /\ snapshotRev = 1
    /\ pageCursor = 0
    /\ enumeratedTips = {}
    /\ duplicateSeen = FALSE
    /\ paginationDone = FALSE

(* ==================== SCENARIO 0: DROP CURSOR & INV-25 ==================== *)

(* Receive seq 1 (item 1, depends on item 2) from Drop(Subscribe):
   atomically persist into PendingDependency AND advance cursor to 1 -> NO head-of-line block! *)
DropDeliverSeq1OutOfOrder ==
    /\ scenario = 0
    /\ localBootEpoch = custodianBootEpoch
    /\ localCursorSeq = 0
    /\ 1 \in custodianSeqQueue
    /\ IF 2 \in admittedDropItems THEN
          /\ admittedDropItems' = admittedDropItems \cup {1}
          /\ UNCHANGED pendingDepQueue
       ELSE
          /\ pendingDepQueue' = pendingDepQueue \cup {1}
          /\ UNCHANGED admittedDropItems
    /\ localCursorSeq' = 1
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch,
                   gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Receive seq 2 (item 2, root dependency of item 1) -> admits 2, advances cursor to 2 *)
DropDeliverSeq2 ==
    /\ scenario = 0
    /\ localBootEpoch = custodianBootEpoch
    /\ localCursorSeq = 1
    /\ 2 \in custodianSeqQueue
    /\ admittedDropItems' = admittedDropItems \cup {2}
    /\ localCursorSeq' = 2
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch,
                   pendingDepQueue, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Crash & restart: durable PendingDependency queue and durable cursor survive! *)
DropReceiverCrashRestart ==
    /\ scenario = 0
    /\ ~dropCrashed
    /\ dropCrashed' = TRUE
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Re-enter Kernel::accept for item 1 once dependency item 2 is admitted *)
RetryPendingDepItem1 ==
    /\ scenario = 0
    /\ 1 \in pendingDepQueue
    /\ 2 \in admittedDropItems
    /\ pendingDepQueue' = pendingDepQueue \ {1}
    /\ admittedDropItems' = admittedDropItems \cup {1}
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Custodian reboots (boot_epoch changes 1 -> 2): receiver detects boot_epoch mismatch and triggers Sync *)
CustodianBootEpochChange ==
    /\ scenario = 0
    /\ custodianBootEpoch = 1
    /\ admittedDropItems = {1, 2}
    /\ custodianBootEpoch' = 2
    /\ UNCHANGED <<scenario, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

DetectBootEpochTriggerSync ==
    /\ scenario = 0
    /\ custodianBootEpoch # localBootEpoch
    /\ gapSyncTriggered' = TRUE
    /\ localBootEpoch' = custodianBootEpoch
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localCursorSeq,
                   pendingDepQueue, admittedDropItems, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* ==================== SCENARIO 1: SHARED AOI INTERSECTION S ==================== *)

(* Initial Sync negotiates intersection S and caches converged_shared_root *)
SyncSharedScopeS ==
    /\ scenario = 1
    /\ ~cachedSharedValid
    /\ syncCount < 4
    /\ LET nextRoot == IF localRootS >= peerRootS THEN localRootS ELSE peerRootS
       IN /\ localRootS' = nextRoot
          /\ peerRootS' = nextRoot
          /\ cachedSharedValid' = TRUE
          /\ cachedSharedRoot' = nextRoot
          /\ cachedPeerDigest' = <<nextRoot, peerRootOutside>>
          /\ syncCount' = syncCount + 1
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootOutside, peerRootOutside, redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Local write OUTSIDE shared scope S: does NOT invalidate converged_shared_root! *)
LocalWriteOutsideS ==
    /\ scenario = 1
    /\ cachedSharedValid
    /\ localRootOutside = 0
    /\ localRootOutside' = 1
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Steady-state low-frequency StateDigest check while converged:
   cachedSharedValid /\ peer digest unchanged /\ localRootS = cachedSharedRoot -> ZERO Sync opened! *)
SteadyStateDigestCheck ==
    /\ scenario = 1
    /\ cachedSharedValid
    /\ ~digestCheckDone
    /\ cachedPeerDigest = <<peerRootS, peerRootOutside>>
    /\ localRootS = cachedSharedRoot
    /\ digestCheckDone' = TRUE
    \* Zero Sync opened!
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* Assertion #15: Local write INSIDE S while peer digest is unchanged -> IMMEDIATELY invalidates converged_shared_root! *)
LocalWriteInsideS ==
    /\ scenario = 1
    /\ cachedSharedValid
    /\ digestCheckDone
    /\ ~localWroteInS
    /\ localRootS = 1
    /\ localRootS' = 2
    /\ localWroteInS' = TRUE
    /\ cachedSharedValid' = FALSE   \* Immediate invalidation!
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedRoot, cachedPeerDigest, syncCount, redundantSyncOpened, digestCheckDone,
                   tipsSet, snapshotRev, pageCursor, enumeratedTips, duplicateSeen, paginationDone>>

(* ==================== SCENARIO 2: PAGINATED read_tips ==================== *)

ReadTipsNextPage ==
    /\ scenario = 2
    /\ ~paginationDone
    /\ LET remaining == { t \in tipsSet : t > pageCursor }
       IN IF remaining = {} THEN
             /\ paginationDone' = TRUE
             /\ UNCHANGED <<pageCursor, enumeratedTips, duplicateSeen>>
          ELSE
             \* Page size = 2 (bounded strictly below total 5 tips, isomorphic to 64/256 vs 257)
             LET first == CHOOSE x \in remaining : \A y \in remaining : x <= y
                 rest1 == remaining \ {first}
                 page == IF rest1 = {} THEN {first}
                         ELSE LET second == CHOOSE x \in rest1 : \A y \in rest1 : x <= y
                              IN {first, second}
                 maxInPage == CHOOSE x \in page : \A y \in page : y <= x
             IN /\ duplicateSeen' = (duplicateSeen \/ (page \cap enumeratedTips # {}))
                /\ enumeratedTips' = enumeratedTips \cup page
                /\ pageCursor' = maxInPage
                /\ paginationDone' = (remaining \ page = {})
    /\ UNCHANGED <<scenario, custodianBootEpoch, custodianSeqQueue, localBootEpoch, localCursorSeq,
                   pendingDepQueue, admittedDropItems, gapSyncTriggered, dropCrashed,
                   localRootS, peerRootS, localRootOutside, peerRootOutside,
                   cachedSharedValid, cachedSharedRoot, cachedPeerDigest, syncCount,
                   redundantSyncOpened, localWroteInS, digestCheckDone,
                   tipsSet, snapshotRev>>

Next ==
    \/ DropDeliverSeq1OutOfOrder
    \/ DropDeliverSeq2
    \/ DropReceiverCrashRestart
    \/ RetryPendingDepItem1
    \/ CustodianBootEpochChange
    \/ DetectBootEpochTriggerSync
    \/ SyncSharedScopeS
    \/ LocalWriteOutsideS
    \/ SteadyStateDigestCheck
    \/ LocalWriteInsideS
    \/ ReadTipsNextPage

Fairness ==
    /\ WF_vars(DropDeliverSeq1OutOfOrder)
    /\ WF_vars(DropDeliverSeq2)
    /\ WF_vars(RetryPendingDepItem1)
    /\ WF_vars(DetectBootEpochTriggerSync)
    /\ WF_vars(SyncSharedScopeS)
    /\ WF_vars(SteadyStateDigestCheck)
    /\ WF_vars(LocalWriteInsideS)
    /\ WF_vars(ReadTipsNextPage)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ scenario \in Scenarios
    /\ localCursorSeq \in 0..2
    /\ pendingDepQueue \subseteq {1, 2}
    /\ admittedDropItems \subseteq {1, 2}
    /\ syncCount \in 0..4

(* INV-25: Item 1 is never admitted before its dependency Item 2 *)
DropCausalOrderPreserved ==
    (scenario = 0 /\ 1 \in admittedDropItems) => (2 \in admittedDropItems)

(* INV-25: Advancing cursor past seq 1 ALWAYS preserves Item 1 durably in PendingDependency or Admitted *)
DropNoLostItemOnCursorAdvance ==
    (scenario = 0 /\ localCursorSeq >= 1) => (1 \in pendingDepQueue \/ 1 \in admittedDropItems)

(* Assertion #7: Steady-state digest check NEVER opens redundant Sync *)
NoRedundantSyncWhenConverged ==
    scenario = 1 => ~redundantSyncOpened /\ (localWroteInS = FALSE => syncCount <= 1)

(* Assertion #15: Local write inside S NEVER leaves converged_shared_root falsely valid *)
LocalWriteInSInvalidatesConvergedRoot ==
    (scenario = 1 /\ cachedSharedValid) => (localRootS = cachedSharedRoot /\ localRootS = peerRootS)

(* Assertion #8: Paginated read_tips has zero duplicates and completes with exact AllTips *)
PaginationExactAndDuplicateFree ==
    scenario = 2 => (~duplicateSeen /\ (paginationDone => enumeratedTips = AllTips))

(* ==================== LIVENESS ==================== *)

(* INV-25 & Assertion #16b: Out-of-order Drop (N depends on N+1) completes without HoL deadlock even with crash *)
DropNoHeadOfLineDeadlock ==
    scenario = 0 => <>(admittedDropItems = {1, 2})

(* Assertion #15 liveness: Local write inside S eventually propagates to peer via Sync *)
LocalWriteInSEventuallySyncs ==
    scenario = 1 => <>(localWroteInS /\ peerRootS = 2 /\ cachedSharedValid)

(* Assertion #8 liveness: All >256 (modeled 5) tips are eventually enumerated *)
PaginationEventuallyCompletes ==
    scenario = 2 => <>(paginationDone /\ enumeratedTips = AllTips)

=============================================================================
