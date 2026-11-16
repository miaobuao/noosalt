------------------------- MODULE UserControlRound -------------------------
EXTENDS Integers, Sequences, FiniteSets

(**************************************************************************
 Two-phase causal own-user control reconciliation and recovery anchor bootstrap.
 Phase 1 stages missing ancestors depth-first via stateless prechecks and a
 snapshot identity preview without mutating Kernel or persistent storage. Phase
 2 drains already-validated transitions topologically one commit at a time.

 Scenarios:
  0: Healthy device chain (0 <- 1 <- 2), c0 initially retained. First commit
     ends the DeviceSession (AcceptanceEndsOldSession) while the already-
     staged round completes the remaining queued transition.
  1: Uninitialized recovery bootstrap of 4-node diamond (0 <- {1, 2} <- 3),
     covering Discovery -> Heads, shared anchor deduplication, Unavailable,
     wrong-scope mismatch, and topological commit (0 -> 1 -> 2 -> 3).
  2: Repository faults before and after Phase 2 commit of node 1 on device
     chain, distinguishing in-process Recover from cold Restart; neither
     revives the stale round or session, and a fresh authenticated round skips
     retained controls to finish node 2.
  3: Adversarial wire replies (Unavailable, WrongScope/mismatch, duplicate
     Staged and Retained retries) and lifecycle barriers (Close, Lock, Unlock)
     in Device mode.
  4: Recovery bootstrap conflicts (local UserSetupConflict and out-of-band
     initialization invalidating open Discovery) plus wrong recovery-key genesis.
  5: Cryptographic input rejections on hash-addressed requested IDs (bad
     precheck requester signature, bad management preview signature, and
     replacement genesis on an already-initialized identity).

 Abstract: fresh instance entropy, arbitrary DAG depths beyond 4 nodes, and
 QUIC framing. Real Ed25519 keys and BLAKE3 object IDs are checked in Rust replay.
**************************************************************************)

VARIABLES scenario, phase, recoveryMode, targetKind, durable, pending, blocked,
          live, roundLive, locked, disturbed, faultUsed, userSetup,
          bootstrapAnchor, stack, activeSet, readySet, asked, requested,
          commitQueue, commitCalls, externalInit, event, result, observation

vars == <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked,
          live, roundLive, locked, disturbed, faultUsed, userSetup,
          bootstrapAnchor, stack, activeSet, readySet, asked, requested,
          commitQueue, commitCalls, externalInit, event, result, observation>>

Nodes == 0..3
Scenarios == 0..5
Bit(b) == IF b THEN 1 ELSE 0

Mask(S) == Bit(0 \in S) + 2 * Bit(1 \in S) + 4 * Bit(2 \in S) + 8 * Bit(3 \in S)

Parents(n) == CASE n = 0 -> <<>>
    [] n = 1 -> <<0>>
    [] n = 2 -> IF scenario = 1 THEN <<0>> ELSE <<1>>
    [] n = 3 -> <<1, 2>>
    [] OTHER -> <<>>

ParentSet(n) == IF n = 0 THEN {}
    ELSE IF n = 1 THEN {0}
    ELSE IF n = 2 THEN IF scenario = 1 THEN {0} ELSE {1}
    ELSE {1, 2}

Targets == IF scenario = 1 THEN {0, 1, 2, 3} ELSE IF scenario = 4 THEN {0} ELSE {1, 2}
Done == phase = "done"

Usable == ~blocked /\ ~locked /\ roundLive

Drain(rSet, aSet, q) ==
    LET step1Nodes == {n \in aSet : ParentSet(n) \subseteq (durable \cup rSet)}
        pick1 == IF 0 \in step1Nodes THEN <<0>>
            ELSE IF 1 \in step1Nodes /\ 2 \in step1Nodes THEN <<1, 2>>
            ELSE IF 1 \in step1Nodes THEN <<1>>
            ELSE IF 2 \in step1Nodes THEN <<2>>
            ELSE IF 3 \in step1Nodes THEN <<3>>
            ELSE <<>>
        r1 == rSet \cup step1Nodes
        a1 == aSet \ step1Nodes
        q1 == q \o pick1
        step2Nodes == {n \in a1 : ParentSet(n) \subseteq (durable \cup r1)}
        pick2 == IF 1 \in step2Nodes /\ 2 \in step2Nodes THEN <<1, 2>>
            ELSE IF 1 \in step2Nodes THEN <<1>>
            ELSE IF 2 \in step2Nodes THEN <<2>>
            ELSE IF 3 \in step2Nodes THEN <<3>>
            ELSE <<>>
        r2 == r1 \cup step2Nodes
        a2 == a1 \ step2Nodes
        q2 == q1 \o pick2
        step3Nodes == {n \in a2 : ParentSet(n) \subseteq (durable \cup r2)}
        pick3 == IF 3 \in step3Nodes THEN <<3>> ELSE <<>>
    IN [ready |-> r2 \cup step3Nodes, active |-> a2 \ step3Nodes, queue |-> q2 \o pick3]

MissingParentsReversed(n, rSet) ==
    LET ps == Parents(n)
    IN IF Len(ps) = 0 THEN <<>>
       ELSE IF Len(ps) = 1 THEN
           IF ps[1] \in (durable \cup rSet) THEN <<>> ELSE <<ps[1]>>
       ELSE LET p1 == ps[1]
                p2 == ps[2]
                m1 == ~(p1 \in (durable \cup rSet))
                m2 == ~(p2 \in (durable \cup rSet))
            IN IF m1 /\ m2 THEN <<p2, p1>>
               ELSE IF m1 THEN <<p1>>
               ELSE IF m2 THEN <<p2>>
               ELSE <<>>

PopReadyStack(st, rSet) ==
    LET s1 == IF Len(st) >= 1 /\ st[Len(st)] \in (durable \cup rSet)
              THEN SubSeq(st, 1, Len(st) - 1) ELSE st
        s2 == IF Len(s1) >= 1 /\ s1[Len(s1)] \in (durable \cup rSet)
              THEN SubSeq(s1, 1, Len(s1) - 1) ELSE s1
    IN s2

Projection == <<Mask(durable), 0, requested, commitCalls, Bit(pending # -1),
                Bit(blocked), Bit(live), Bit(roundLive), result, Bit(Done),
                Bit(userSetup) + 2 * Bit(locked) + 4 * Bit(disturbed) + 8 * targetKind>>

Init == /\ scenario \in Scenarios
    /\ phase = (IF scenario \in {1, 4, 5} THEN "discover" ELSE "round")
    /\ recoveryMode = (scenario \in {1, 4})
    /\ targetKind = 0
    /\ durable = (IF scenario \in {1, 4} THEN {} ELSE {0})
    /\ pending = -1 /\ blocked = FALSE
    /\ live = (scenario \notin {1, 4})
    /\ roundLive = TRUE /\ locked = FALSE /\ disturbed = FALSE
    /\ faultUsed = FALSE /\ userSetup = FALSE /\ externalInit = FALSE
    /\ bootstrapAnchor = -1
    /\ stack = (IF scenario \in {0, 2, 3} THEN <<2>> ELSE <<>>)
    /\ activeSet = {} /\ readySet = {} /\ asked = {} /\ requested = -1
    /\ commitQueue = <<>> /\ commitCalls = 0
    /\ event = <<0, scenario, 0, 0>> /\ result = -1
    /\ observation = Projection

\* StartRound (action 3): kind selects which seed/round to start in Scenarios 1, 4, 5.
StartRoundKinds == IF scenario = 1 THEN {0}
    ELSE IF scenario = 4 THEN {0, 1}
    ELSE IF scenario = 5 THEN 0..2
    ELSE {}

StartRound(kind) ==
    /\ kind \in StartRoundKinds /\ phase = "discover"
    /\ IF blocked THEN
           /\ result' = 10
           /\ UNCHANGED <<phase, stack, roundLive, targetKind>>
       ELSE IF ~roundLive \/ locked \/ externalInit THEN
           /\ result' = 9
           /\ roundLive' = FALSE
           /\ UNCHANGED <<phase, stack, targetKind>>
       ELSE IF recoveryMode /\ userSetup THEN
           /\ result' = 8
           /\ UNCHANGED <<phase, stack, roundLive, targetKind>>
       ELSE
           /\ phase' = "round"
           /\ targetKind' = kind
           /\ stack' = (IF scenario = 1 THEN <<3>> ELSE IF scenario = 4 THEN <<0>> ELSE <<2>>)
           /\ result' = 12
           /\ UNCHANGED <<roundLive>>
    /\ UNCHANGED <<durable, pending, blocked, live, locked, disturbed, faultUsed, userSetup, bootstrapAnchor, activeSet, readySet, asked, requested, commitQueue, commitCalls, externalInit, recoveryMode, scenario>>
    /\ event' = <<3, kind, 0, 0>>
    /\ observation' = Projection'

\* SetUserSetup (action 4): kind 0 = local begin_user_setup (discover),
\* kind 1 = out-of-band InitializeUser invalidating active Bootstrap round.
SetUserSetup(kind) ==
    /\ scenario = 4 /\ ~userSetup /\ ~externalInit /\ ~Done
    /\ ((kind = 0 /\ phase = "discover") \/ (kind = 1 /\ phase = "round" /\ targetKind = 0 /\ durable = {}))
    /\ userSetup' = (IF kind = 0 THEN TRUE ELSE userSetup)
    /\ externalInit' = (IF kind = 1 THEN TRUE ELSE externalInit)
    /\ durable' = (IF kind = 1 THEN {0} ELSE durable)
    /\ roundLive' = (IF kind = 1 THEN FALSE ELSE roundLive)
    /\ commitCalls' = commitCalls + 1
    /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, pending, blocked, live, locked, disturbed, faultUsed, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue>>
    /\ event' = <<4, kind, 0, 0>>
    /\ observation' = Projection'

\* Advance (action 1): kind 0 = normal, 1 = Fault::BeforeCommit, 2 = Fault::AfterCommit.
AdvanceKinds == IF scenario = 2 THEN 0..2 ELSE {0}

Advance(kind) ==
    /\ kind \in AdvanceKinds
    /\ phase # "discover"
    /\ LET effectiveStack == PopReadyStack(stack, readySet)
           committing == requested = -1 /\ Len(effectiveStack) = 0 /\ Len(commitQueue) > 0
           nextCommit == IF committing THEN commitQueue[1] ELSE -1
           faultStep == Usable /\ committing /\ nextCommit \notin durable
               /\ scenario = 2 /\ nextCommit = 1 /\ kind \in {1, 2} /\ ~faultUsed
       IN /\ (kind = 0 \/ faultStep)
          /\ IF blocked THEN
                 /\ result' = 10
                 /\ UNCHANGED <<phase, durable, pending, blocked, live, roundLive, stack, asked, requested, commitQueue, commitCalls, faultUsed>>
             ELSE IF ~Usable THEN
                 /\ result' = 9
                 /\ roundLive' = FALSE
                 /\ UNCHANGED <<phase, durable, pending, blocked, live, stack, asked, requested, commitQueue, commitCalls, faultUsed>>
             ELSE IF phase = "done" THEN
                 /\ result' = 4
                 /\ UNCHANGED <<phase, durable, pending, blocked, live, roundLive, stack, asked, requested, commitQueue, commitCalls, faultUsed>>
             ELSE IF requested # -1 THEN
                 /\ result' = 1
                 /\ UNCHANGED <<phase, durable, pending, blocked, live, roundLive, stack, asked, requested, commitQueue, commitCalls, faultUsed>>
             ELSE IF Len(effectiveStack) > 0 THEN
                 LET top == effectiveStack[Len(effectiveStack)]
                 IN /\ stack' = SubSeq(effectiveStack, 1, Len(effectiveStack) - 1)
                    /\ requested' = top
                    /\ asked' = asked \cup {top}
                    /\ result' = 1
                    /\ UNCHANGED <<phase, durable, pending, blocked, live, roundLive, commitQueue, commitCalls, faultUsed>>
             ELSE IF Len(commitQueue) > 0 THEN
                 IF nextCommit \in durable THEN
                     /\ stack' = effectiveStack
                     /\ commitQueue' = Tail(commitQueue)
                     /\ result' = 3
                     /\ UNCHANGED <<phase, durable, pending, blocked, live, roundLive, asked, requested, commitCalls, faultUsed>>
                 ELSE IF faultStep THEN
                     /\ stack' = effectiveStack
                     /\ commitCalls' = commitCalls + 1
                     /\ durable' = (IF kind = 2 THEN durable \cup {nextCommit} ELSE durable)
                     /\ pending' = nextCommit
                     /\ blocked' = TRUE
                     /\ live' = FALSE
                     /\ faultUsed' = TRUE
                     /\ result' = 11
                     /\ UNCHANGED <<phase, roundLive, asked, requested, commitQueue>>
                 ELSE
                     /\ stack' = effectiveStack
                     /\ commitCalls' = commitCalls + 1
                     /\ durable' = durable \cup {nextCommit}
                     /\ live' = FALSE
                     /\ commitQueue' = Tail(commitQueue)
                     /\ result' = 3
                     /\ UNCHANGED <<phase, pending, blocked, roundLive, asked, requested, faultUsed>>
             ELSE
                 /\ stack' = effectiveStack
                 /\ phase' = "done"
                 /\ result' = 4
                 /\ UNCHANGED <<durable, pending, blocked, live, roundLive, asked, requested, commitQueue, commitCalls, faultUsed>>
    /\ UNCHANGED <<scenario, recoveryMode, targetKind, locked, disturbed, userSetup, bootstrapAnchor, activeSet, readySet, externalInit>>
    /\ event' = <<1, kind, 0, 0>>
    /\ observation' = Projection'

\* Supply (action 2): kind 0 = exact body for requested ID, 1 = Unavailable, 2 = WrongScope/Head/mismatched-ID.
\* In Scenario 4 (targetKind = 1): node 0 carries wrong recovery key -> rejected by precheck_genesis (7).
\* In Scenario 5: targetKind 0 = bad precheck sig (7), 1 = bad mgmt preview sig (7), 2 = replacement genesis (7).
SupplyAllowed ==
    IF scenario = 0 THEN {0} \X Nodes
    ELSE IF scenario = 1 THEN {0, 1, 2} \X Nodes
    ELSE IF scenario = 2 THEN {0} \X Nodes
    ELSE IF scenario = 3 THEN
        IF requested = 2 /\ ~disturbed /\ ~blocked /\ roundLive THEN {0, 1, 2} \X {2}
        ELSE {0} \X Nodes
    ELSE IF scenario \in {4, 5} /\ requested # -1 THEN {<<0, requested>>}
    ELSE {}

Supply(kind, node) ==
    /\ <<kind, node>> \in SupplyAllowed
    /\ phase # "discover"
    /\ IF blocked THEN
           /\ result' = 10
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF ~Usable THEN
           /\ result' = 9
           /\ roundLive' = FALSE
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor>>
       ELSE IF ~(node \in asked) THEN
           /\ result' = 6
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF kind = 1 THEN
           IF requested = node THEN
               /\ result' = 5
               /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
           ELSE
               /\ result' = 6
               /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF kind = 2 THEN
           /\ result' = 6
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF requested # node THEN
           IF node \in durable THEN
               /\ result' = 3
               /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
           ELSE IF node \in (activeSet \cup readySet) THEN
               /\ result' = 2
               /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
           ELSE
               /\ result' = 6
               /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF scenario = 4 /\ targetKind = 1 /\ node = 0 THEN
           /\ result' = 6
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF scenario = 5 /\ targetKind = 0 THEN
           /\ result' = 7
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF scenario = 5 /\ targetKind = 1 THEN
           /\ result' = 7
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF scenario = 5 /\ targetKind = 2 THEN
           /\ result' = 7
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF scenario \in {0, 2, 3} /\ ~(node \in {1, 2}) THEN
           /\ result' = 7
           /\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>
       ELSE
           LET missing == MissingParentsReversed(node, readySet)
               nextActive == activeSet \cup {node}
               drained == IF Len(missing) = 0
                          THEN Drain(readySet \cup {node}, activeSet, commitQueue \o <<node>>)
                          ELSE [ready |-> readySet, active |-> nextActive, queue |-> commitQueue]
               rawStack == IF Len(missing) = 0 THEN stack ELSE stack \o missing
               cleanStack == IF Len(missing) = 0 THEN PopReadyStack(rawStack, drained.ready) ELSE rawStack
           IN /\ bootstrapAnchor' = (IF recoveryMode /\ node = 0 THEN 0 ELSE bootstrapAnchor)
              /\ readySet' = drained.ready
              /\ activeSet' = drained.active
              /\ commitQueue' = drained.queue
              /\ stack' = cleanStack
              /\ requested' = -1
              /\ result' = 2
              /\ UNCHANGED <<roundLive>>
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, live, locked, disturbed, faultUsed, userSetup, asked, commitCalls, externalInit>>
    /\ event' = <<2, kind, node, 0>>
    /\ observation' = Projection'

\* Recover (action 5), ColdRestart (action 6), Authenticate (action 7), FreshRound (action 8): Scenario 2.
Recover ==
    /\ blocked /\ scenario = 2
    /\ durable' = (IF pending # -1 THEN durable \cup {pending} ELSE durable)
    /\ commitCalls' = (IF pending # -1 /\ ~(pending \in durable) THEN commitCalls + 1 ELSE commitCalls)
    /\ pending' = -1 /\ blocked' = FALSE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, locked, disturbed, faultUsed, userSetup, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue, externalInit>>
    /\ event' = <<5, 0, 0, 0>>
    /\ observation' = Projection'

Restart ==
    /\ blocked /\ scenario = 2
    /\ pending' = -1 /\ blocked' = FALSE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, locked, disturbed, faultUsed, userSetup, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue, commitCalls, externalInit>>
    /\ event' = <<6, 0, 0, 0>>
    /\ observation' = Projection'

Authenticate ==
    /\ scenario = 2 /\ ~blocked /\ ~locked /\ ~live /\ ~roundLive /\ ~Done
    /\ live' = TRUE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, roundLive, locked, disturbed, faultUsed, userSetup, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue, commitCalls, externalInit>>
    /\ event' = <<7, 0, 0, 0>>
    /\ observation' = Projection'

FreshRound ==
    /\ scenario = 2 /\ ~blocked /\ ~locked /\ live /\ ~roundLive /\ ~Done
    /\ roundLive' = TRUE /\ phase' = "round"
    /\ stack' = (IF 2 \in durable THEN <<>> ELSE <<2>>)
    /\ activeSet' = {} /\ readySet' = {} /\ asked' = {} /\ requested' = -1 /\ commitQueue' = <<>>
    /\ result' = 12
    /\ UNCHANGED <<scenario, recoveryMode, targetKind, durable, pending, blocked, live, locked, disturbed, faultUsed, userSetup, bootstrapAnchor, commitCalls, externalInit>>
    /\ event' = <<8, 0, 0, 0>>
    /\ observation' = Projection'

\* Close (action 9), Lock (action 10), Unlock (action 11): Scenario 3 lifecycle barriers.
Close ==
    /\ scenario = 3 /\ ~disturbed
    /\ disturbed' = TRUE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, locked, faultUsed, userSetup, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue, commitCalls, externalInit>>
    /\ event' = <<9, 0, 0, 0>>
    /\ observation' = Projection'

Lock ==
    /\ scenario = 3 /\ ~disturbed
    /\ disturbed' = TRUE /\ locked' = TRUE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, faultUsed, userSetup, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue, commitCalls, externalInit>>
    /\ event' = <<10, 0, 0, 0>>
    /\ observation' = Projection'

Unlock ==
    /\ scenario = 3 /\ locked
    /\ locked' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, live, roundLive, disturbed, faultUsed, userSetup, bootstrapAnchor, stack, activeSet, readySet, asked, requested, commitQueue, commitCalls, externalInit>>
    /\ event' = <<11, 0, 0, 0>>
    /\ observation' = Projection'

Next ==
    \/ (\E k \in 0..2 : StartRound(k))
    \/ (\E k \in {0, 1} : SetUserSetup(k))
    \/ (\E k \in 0..2 : Advance(k))
    \/ (\E k \in 0..2, n \in Nodes : Supply(k, n))
    \/ Recover
    \/ Restart
    \/ Authenticate
    \/ FreshRound
    \/ Close
    \/ Lock
    \/ Unlock

SupplyRequested == requested # -1 /\ Supply(0, requested)
AdvanceProgress == requested = -1 /\ ~Done /\ Advance(0)

Spec == Init /\ [][Next]_vars
    /\ WF_vars(StartRound(0))
    /\ WF_vars(AdvanceProgress)
    /\ WF_vars(SupplyRequested)
    /\ WF_vars(Recover)
    /\ WF_vars(Authenticate)
    /\ WF_vars(FreshRound)

TypeOK ==
    /\ scenario \in Scenarios
    /\ phase \in {"discover", "round", "done"}
    /\ recoveryMode \in BOOLEAN
    /\ targetKind \in 0..2
    /\ durable \subseteq Nodes
    /\ pending \in (-1)..3
    /\ blocked \in BOOLEAN
    /\ (pending # -1 <=> blocked)
    /\ live \in BOOLEAN
    /\ roundLive \in BOOLEAN
    /\ locked \in BOOLEAN
    /\ disturbed \in BOOLEAN
    /\ faultUsed \in BOOLEAN
    /\ userSetup \in BOOLEAN
    /\ externalInit \in BOOLEAN
    /\ bootstrapAnchor \in (-1)..3
    /\ activeSet \subseteq Nodes
    /\ readySet \subseteq Nodes
    /\ asked \subseteq Nodes
    /\ requested \in (-1)..3
    /\ commitCalls \in 0..6
    /\ result \in (-1)..12
    /\ observation = Projection

\* Safety invariants and action properties
TopologicalCommit ==
    /\ (1 \in durable => 0 \in durable)
    /\ (2 \in durable => IF scenario = 1 THEN 0 \in durable ELSE {0, 1} \subseteq durable)
    /\ (3 \in durable => {0, 1, 2} \subseteq durable)

CompletionRequiresTargets == Done => Targets \subseteq durable

BootstrapHasNoDeviceSession == recoveryMode => ~live

QualificationRequiredForStep ==
    [][ /\ ((event'[1] \in {1, 2} /\ result' \in {1, 2, 3, 4}) => Usable)
        /\ ((event'[1] = 3 /\ result' = 12) => (Usable /\ (~recoveryMode \/ (~userSetup /\ ~externalInit)))) ]_vars

PhaseOneNeverCommits ==
    [][(event'[1] \in {1, 2} /\ result' \in {1, 2, 5, 6, 7, 8, 9, 10})
        => (durable' = durable /\ commitCalls' = commitCalls)]_vars

RejectedInputIsAtomic ==
    [][(event'[1] \in {1, 2, 3} /\ result' \in {5, 6, 7, 8, 9, 10})
        => UNCHANGED <<durable, readySet, activeSet, requested, commitQueue, bootstrapAnchor, pending, blocked, phase>>]_vars

DeviceCommitEndsDeviceSession ==
    [][(scenario \in {0, 2, 3, 5} /\ event'[1] = 1 /\ commitCalls' > commitCalls)
        => ~live']_vars

OldRoundNeverRevives ==
    [][(~roundLive /\ event'[1] # 8) => ~roundLive']_vars

UserSetupBlocksBootstrap ==
    [][(scenario = 4 /\ userSetup /\ event'[1] = 3)
        => (durable' = durable /\ result' \in {8, 9})]_vars

InvalidInputsNeverCommit ==
    [][((event'[1] = 2 /\ event'[2] \in {1, 2}) \/ (scenario = 5 /\ event'[1] = 2) \/ (scenario = 4 /\ targetKind = 1 /\ event'[1] = 2))
        => (durable' = durable /\ result' \in {5, 6, 7, 9, 10})]_vars

BootstrapAnchorCommitsFirst ==
    [][(scenario = 1 /\ durable = {} /\ durable' # {}) => durable' = {0}]_vars

RecoveryPreservesPendingUpdate ==
    [][(event'[1] = 5 /\ pending # -1)
        => (durable' = durable \cup {pending} /\ pending' = -1 /\ ~blocked' /\ ~live' /\ ~roundLive')]_vars

RestartUsesOnlyDurableState ==
    [][(event'[1] = 6)
        => (pending' = -1 /\ ~blocked' /\ ~live' /\ ~roundLive' /\ durable' = durable)]_vars

HealthyReconciliationCompletes == (scenario \in {0, 1, 2}) => <>Done

=============================================================================
