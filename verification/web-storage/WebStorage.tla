---------------------------- MODULE WebStorage ----------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 Multi-tab Origin IndexedDB store + navigator.locks exclusive writer lock
 model grounded in:
   - crates/local-repository/src/wasm.rs (Web Locks exclusive lease,
     monotonic owner/writer epoch fencing, strict write transaction
     durability, OutcomeUnknown recovery barrier, hydrate_from_idb)

 Entities:
   Tabs       = {0, 1}   (0 = Tab1, 1 = Tab2)
   MaxEpoch   = 3        (bounded monotonic writer epochs)
   MaxCommits = 2        (bounded total write settlements)

 Tab phases (`tabPhase[t]`):
   0 = Idle    (not writing, not blocked)
   1 = Writing (in-flight IndexedDB readwrite transaction)
   2 = Blocked (recovery_required = TRUE after CommitOutcomeUnknown)

 Result codes:
   -1 = Init
    1 = Ok (accepted)
    2 = ErrLockBusy (navigator.locks ifAvailable returned null)
    3 = ErrBlockedRecoveryRequired (tab must recover before writing)
    4 = ErrNoLock (tab does not hold exclusive writer lock)
    5 = ErrStaleEpoch (used_epoch < writer_epoch or < persisted_epoch)
    6 = ErrOutcomeUnknown (IDB abort/crash; durability uncertain, tab blocked)
**************************************************************************)

CONSTANTS Tabs, MaxEpoch, MaxCommits

VARIABLES holders, writerEpoch, tabEpoch, tabPhase, tabViewRev, pendingRev,
          persistedRev, persistedEpoch, commitCount,
          event, result, observation

vars == <<holders, writerEpoch, tabEpoch, tabPhase, tabViewRev, pendingRev,
          persistedRev, persistedEpoch, commitCount,
          event, result, observation>>

Bit(b) == IF b THEN 1 ELSE 0
HoldersMask == Bit(0 \in holders) + 2 * Bit(1 \in holders)

Projection == <<
    HoldersMask,
    writerEpoch,
    tabEpoch[0], tabEpoch[1],
    tabPhase[0], tabPhase[1],
    tabViewRev[0], tabViewRev[1],
    persistedRev,
    persistedEpoch,
    commitCount,
    pendingRev[0] + pendingRev[1],
    result
>>

Init ==
    /\ holders = {}
    /\ writerEpoch = 0
    /\ tabEpoch = [t \in Tabs |-> 0]
    /\ tabPhase = [t \in Tabs |-> 0]
    /\ tabViewRev = [t \in Tabs |-> 0]
    /\ pendingRev = [t \in Tabs |-> 0]
    /\ persistedRev = 0
    /\ persistedEpoch = 0
    /\ commitCount = 0
    /\ result = -1
    /\ event = <<0, 0, 0, 0>>
    /\ observation = Projection

AcquireLock(tab) ==
    /\ tab \in Tabs
    /\ tabPhase[tab] = 0
    /\ tab \notin holders
    /\ (holders # {} \/ writerEpoch < MaxEpoch)
    /\ LET outcome == IF holders = {} THEN 1 ELSE 2
       IN /\ IF outcome = 1 THEN
                 /\ holders' = holders \cup {tab}
                 /\ writerEpoch' = writerEpoch + 1
                 /\ tabEpoch' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]
                 /\ tabViewRev' = [tabViewRev EXCEPT ![tab] = persistedRev]
             ELSE
                 /\ UNCHANGED <<holders, writerEpoch, tabEpoch, tabViewRev>>
          /\ result' = outcome
    /\ event' = <<1, tab, 0, 0>>
    /\ UNCHANGED <<tabPhase, pendingRev, persistedRev, persistedEpoch, commitCount>>
    /\ observation' = Projection'

BeginWrite(tab) ==
    /\ tab \in Tabs
    /\ tabPhase[tab] # 1
    /\ commitCount < MaxCommits
    /\ LET outcome ==
               IF tabPhase[tab] = 2 THEN 3
               ELSE IF tab \notin holders THEN 4
               ELSE IF tabEpoch[tab] < writerEpoch \/ tabEpoch[tab] < persistedEpoch \/ tabEpoch[tab] = 0 THEN 5
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ tabPhase' = [tabPhase EXCEPT ![tab] = 1]
                 /\ pendingRev' = [pendingRev EXCEPT ![tab] = tabViewRev[tab] + 1]
             ELSE
                 /\ UNCHANGED <<tabPhase, pendingRev>>
          /\ result' = outcome
    /\ event' = <<2, tab, 0, 0>>
    /\ UNCHANGED <<holders, writerEpoch, tabEpoch, tabViewRev, persistedRev,
                   persistedEpoch, commitCount>>
    /\ observation' = Projection'

CommitOK(tab) ==
    /\ tab \in Tabs
    /\ tabPhase[tab] = 1
    /\ tab \in holders
    /\ tabEpoch[tab] = writerEpoch
    /\ persistedRev' = pendingRev[tab]
    /\ persistedEpoch' = tabEpoch[tab]
    /\ tabViewRev' = [tabViewRev EXCEPT ![tab] = pendingRev[tab]]
    /\ tabPhase' = [tabPhase EXCEPT ![tab] = 0]
    /\ pendingRev' = [pendingRev EXCEPT ![tab] = 0]
    /\ commitCount' = commitCount + 1
    /\ result' = 1
    /\ event' = <<3, tab, 0, 0>>
    /\ UNCHANGED <<holders, writerEpoch, tabEpoch>>
    /\ observation' = Projection'

CommitOutcomeUnknown(tab, persisted) ==
    /\ tab \in Tabs
    /\ tabPhase[tab] = 1
    /\ tab \in holders
    /\ tabEpoch[tab] = writerEpoch
    /\ persisted \in {0, 1}
    /\ persistedRev' = IF persisted = 1 THEN pendingRev[tab] ELSE persistedRev
    /\ persistedEpoch' = IF persisted = 1 THEN tabEpoch[tab] ELSE persistedEpoch
    /\ tabPhase' = [tabPhase EXCEPT ![tab] = 2]
    /\ pendingRev' = [pendingRev EXCEPT ![tab] = 0]
    /\ commitCount' = commitCount + 1
    /\ result' = 6
    /\ event' = <<4, tab, persisted, 0>>
    /\ UNCHANGED <<holders, writerEpoch, tabEpoch, tabViewRev>>
    /\ observation' = Projection'

ReleaseLock(tab) ==
    /\ tab \in Tabs
    /\ tab \in holders
    /\ tabPhase[tab] # 1
    /\ holders' = holders \ {tab}
    /\ result' = 1
    /\ event' = <<5, tab, 0, 0>>
    /\ UNCHANGED <<writerEpoch, tabEpoch, tabPhase, tabViewRev, pendingRev,
                   persistedRev, persistedEpoch, commitCount>>
    /\ observation' = Projection'

StaleWriteAttempt(tab, usedEpoch) ==
    /\ tab \in Tabs
    /\ usedEpoch \in 0..MaxEpoch
    /\ commitCount < MaxCommits
    /\ (usedEpoch = tabEpoch[tab] \/ (writerEpoch > 0 /\ usedEpoch = writerEpoch - 1))
    /\ (tab \notin holders \/ usedEpoch < writerEpoch \/ tabPhase[tab] = 2)
    /\ LET outcome ==
               IF tabPhase[tab] = 2 THEN 3
               ELSE IF tab \notin holders THEN 4
               ELSE IF usedEpoch < writerEpoch \/ usedEpoch < persistedEpoch \/ usedEpoch = 0 THEN 5
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ persistedRev' = tabViewRev[tab] + 1
                 /\ persistedEpoch' = usedEpoch
                 /\ tabViewRev' = [tabViewRev EXCEPT ![tab] = tabViewRev[tab] + 1]
                 /\ commitCount' = commitCount + 1
             ELSE
                 /\ UNCHANGED <<persistedRev, persistedEpoch, tabViewRev, commitCount>>
          /\ result' = outcome
    /\ event' = <<6, tab, usedEpoch, 0>>
    /\ UNCHANGED <<holders, writerEpoch, tabEpoch, tabPhase, pendingRev>>
    /\ observation' = Projection'

RecoverTab(tab) ==
    /\ tab \in Tabs
    /\ tabPhase[tab] = 2
    /\ (holders = {} \/ tab \in holders)
    /\ tabPhase' = [tabPhase EXCEPT ![tab] = 0]
    /\ tabViewRev' = [tabViewRev EXCEPT ![tab] = persistedRev]
    /\ result' = 1
    /\ event' = <<7, tab, 0, 0>>
    /\ UNCHANGED <<holders, writerEpoch, tabEpoch, pendingRev, persistedRev,
                   persistedEpoch, commitCount>>
    /\ observation' = Projection'

Next ==
    \/ (\E tab \in Tabs : AcquireLock(tab))
    \/ (\E tab \in Tabs : BeginWrite(tab))
    \/ (\E tab \in Tabs : CommitOK(tab))
    \/ (\E tab \in Tabs, persisted \in {0, 1} : CommitOutcomeUnknown(tab, persisted))
    \/ (\E tab \in Tabs : ReleaseLock(tab))
    \/ (\E tab \in Tabs, usedEpoch \in 0..MaxEpoch : StaleWriteAttempt(tab, usedEpoch))
    \/ (\E tab \in Tabs : RecoverTab(tab))

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ (\A tab \in Tabs : WF_vars(CommitOK(tab)))
    /\ (\A tab \in Tabs : WF_vars(ReleaseLock(tab)))
    /\ (\A tab \in Tabs : WF_vars(RecoverTab(tab)))

TypeOK ==
    /\ holders \subseteq Tabs
    /\ writerEpoch \in 0..MaxEpoch
    /\ persistedEpoch \in 0..MaxEpoch
    /\ persistedRev \in 0..MaxCommits
    /\ commitCount \in 0..MaxCommits
    /\ tabEpoch \in [Tabs -> 0..MaxEpoch]
    /\ tabPhase \in [Tabs -> 0..2]
    /\ tabViewRev \in [Tabs -> 0..MaxCommits]
    /\ pendingRev \in [Tabs -> 0..MaxCommits]
    /\ result \in -1..6
    /\ observation = Projection

SingleLockHolder ==
    /\ Cardinality(holders) <= 1
    /\ \A t \in Tabs : tabPhase[t] = 1 => t \in holders

MonotonicEpochFencing ==
    /\ persistedEpoch <= writerEpoch
    /\ \A t \in Tabs : tabEpoch[t] <= writerEpoch
    /\ \A t \in Tabs : t \in holders => (tabEpoch[t] = writerEpoch /\ writerEpoch > 0)
    /\ \A t \in Tabs : tabPhase[t] = 1 => (tabEpoch[t] = writerEpoch /\ tabEpoch[t] >= persistedEpoch)
    /\ ((event[1] = 6 /\ result = 1) =>
           (event[2] \in holders /\ event[3] = writerEpoch /\ event[3] >= persistedEpoch /\ event[3] > 0 /\ tabPhase[event[2]] # 2))

NoWriteWhenBlocked ==
    /\ \A t \in Tabs : (event[1] \in {2, 6} /\ event[2] = t /\ tabPhase[t] = 2) => result # 1
    /\ \A t \in Tabs : tabPhase[t] = 2 => pendingRev[t] = 0

LinearRevisionHistory ==
    /\ persistedRev <= commitCount
    /\ \A t \in Tabs : tabPhase[t] = 0 => tabViewRev[t] <= persistedRev
    /\ \A t \in Tabs : tabPhase[t] = 1 => pendingRev[t] = persistedRev + 1
    /\ \A t \in Tabs : (t \in holders /\ tabPhase[t] = 0) => tabViewRev[t] = persistedRev

StorageSafetyTransitions ==
    [][
        /\ writerEpoch' >= writerEpoch
        /\ persistedEpoch' >= persistedEpoch
        /\ persistedRev' >= persistedRev
        /\ persistedRev' <= persistedRev + 1
        /\ ((event'[1] = 1 /\ result' = 1) =>
               (writerEpoch' = writerEpoch + 1 /\ tabEpoch'[event'[2]] = writerEpoch' /\ tabViewRev'[event'[2]] = persistedRev'))
        /\ \A t \in Tabs :
               tabPhase[t] = 2 =>
                   /\ tabPhase'[t] # 1
                   /\ ~(event'[1] \in {2, 6} /\ event'[2] = t /\ result' = 1)
        /\ (event'[1] = 7 =>
               (tabPhase'[event'[2]] = 0 /\ tabViewRev'[event'[2]] = persistedRev'))
    ]_vars

InFlightWriteSettles ==
    \A t \in Tabs : (tabPhase[t] = 1) ~> (tabPhase[t] # 1)

BlockedTabRecovers ==
    \A t \in Tabs : (tabPhase[t] = 2) ~> (tabPhase[t] = 0)

LockEventuallyReleases ==
    \A t \in Tabs : (t \in holders) ~> (t \notin holders)
=============================================================================
