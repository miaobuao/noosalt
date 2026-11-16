------------------------- MODULE DomainControlRound -------------------------
EXTENDS Integers, Sequences, FiniteSets

(**************************************************************************
 Two-phase causal domain-control reconciliation round:
   0 = Uninitialized domain bootstrap (0=Genesis -> 1=Bob -> 2=Carol -> 3=Handoff(Carol))
       with explicit expected_genesis anchor, NeedUserControl(Carol) pause after
       domain-level provenance checks, mid-round participant sync, topological
       Phase 2 commit, and live DeviceSession preservation across domain commits.
   1 = Established domain diamond fork recovery (0 <- 1 <- {2, 3} <- 4):
       shared ancestor deduplication (node 1 fetched once), deterministic
       empty-seal settlement of selected pending node 1 (item 6 = Settle(1))
       immediately before Recover(4), non-settlement of abandoned fork branches
       {2, 3}, and fail-closed WaitingSeal rejection for non-empty pending
       selected branch (targetKind = 1).
   2 = Phase 2 repository faults (BeforeCommit and AfterCommit) on 0 <- 1 <- 2,
       distinguishing in-process Recover (commits verified pending control and
       rotates kernel, ending old round) from cold Restart (recovers only durable
       state), followed by fresh DeviceSession re-authentication and resumption.
   3 = Security & lifecycle barriers across two domains in one session:
       OpenNoAnchor (expected_genesis = None) and kind 0 (wrong expected_genesis)
       on uninitialized domain; kind 1 (non-participant Bob bootstrap); kind 2
       (forged manager signature on RotateSecret rejected before NeedUserControl);
       kind 3 (established Carol host retirement during NeedUserControl(Dave)
       absorbed via reset/re-preview, failing Observe with ManagementHostUnavailable);
       kind 4 (Unavailable, WrongScope, CloseSession, Lock, Unlock, ExternalMutate).
**************************************************************************)

VARIABLES scenario, phase, targetKind, durable, settled, established, pending, blocked,
          live, roundLive, locked, externalMut, faultUsed, carolRetained, daveRetained,
          hostRetired, suspended, awaitingUser, bootstrapAnchor, stack, activeSet,
          readySet, stagedOrder, commitQueue, asked, requested, commitCalls,
          noAnchorTried, event, result, observation

vars == <<scenario, phase, targetKind, durable, settled, established, pending, blocked,
          live, roundLive, locked, externalMut, faultUsed, carolRetained, daveRetained,
          hostRetired, suspended, awaitingUser, bootstrapAnchor, stack, activeSet,
          readySet, stagedOrder, commitQueue, asked, requested, commitCalls,
          noAnchorTried, event, result, observation>>

Nodes == 0..4
Scenarios == 0..3
Bit(b) == IF b THEN 1 ELSE 0

Mask(S) == Bit(0 \in S) + 2 * Bit(1 \in S) + 4 * Bit(2 \in S) + 8 * Bit(3 \in S) + 16 * Bit(4 \in S)

Parents(n) ==
    IF scenario = 0 THEN
        CASE n = 0 -> <<>>
          [] n = 1 -> <<0>>
          [] n = 2 -> <<1>>
          [] n = 3 -> <<2>>
          [] OTHER -> <<>>
    ELSE IF scenario = 1 THEN
        CASE n = 1 -> <<0>>
          [] n = 2 -> <<1>>
          [] n = 3 -> <<1>>
          [] n = 4 -> <<2, 3>>
          [] OTHER -> <<>>
    ELSE IF scenario = 2 THEN
        CASE n = 1 -> <<0>>
          [] n = 2 -> <<1>>
          [] OTHER -> <<>>
    ELSE
        IF targetKind \in {0, 2, 3, 4} THEN
            IF targetKind = 3 /\ n = 2 THEN <<1>> ELSE <<>>
        ELSE \* targetKind = 1: 3 (alice_genesis) <- 4 (add_carol) on uninitialized domain
            CASE n = 4 -> <<3>>
              [] OTHER -> <<>>

ParentSet(n) ==
    LET ps == Parents(n)
    IN {ps[i] : i \in 1..Len(ps)}

Targets ==
    IF scenario = 0 THEN {0, 1, 2, 3}
    ELSE IF scenario = 1 THEN {0, 1, 2, 3, 4}
    ELSE IF scenario = 3 /\ targetKind = 4 THEN {0, 1}
    ELSE {0, 1, 2}

Done == phase = "done"

Usable == ~blocked /\ ~locked /\ roundLive /\ live /\ ~externalMut

Drain(rSet, aSet, q) ==
    LET step1Nodes == {n \in aSet : ParentSet(n) \subseteq (durable \cup rSet)}
        pick1 == IF 0 \in step1Nodes THEN <<0>>
            ELSE IF 1 \in step1Nodes THEN <<1>>
            ELSE IF 2 \in step1Nodes /\ 3 \in step1Nodes THEN <<2, 3>>
            ELSE IF 2 \in step1Nodes THEN <<2>>
            ELSE IF 3 \in step1Nodes THEN <<3>>
            ELSE IF 4 \in step1Nodes THEN <<4>>
            ELSE <<>>
        r1 == rSet \cup step1Nodes
        a1 == aSet \ step1Nodes
        q1 == q \o pick1
        step2Nodes == {n \in a1 : ParentSet(n) \subseteq (durable \cup r1)}
        pick2 == IF 1 \in step2Nodes THEN <<1>>
            ELSE IF 2 \in step2Nodes /\ 3 \in step2Nodes THEN <<2, 3>>
            ELSE IF 2 \in step2Nodes THEN <<2>>
            ELSE IF 3 \in step2Nodes THEN <<3>>
            ELSE IF 4 \in step2Nodes THEN <<4>>
            ELSE <<>>
        r2 == r1 \cup step2Nodes
        a2 == a1 \ step2Nodes
        q2 == q1 \o pick2
        step3Nodes == {n \in a2 : ParentSet(n) \subseteq (durable \cup r2)}
        pick3 == IF 2 \in step3Nodes THEN <<2>>
            ELSE IF 3 \in step3Nodes THEN <<3>>
            ELSE IF 4 \in step3Nodes THEN <<4>>
            ELSE <<>>
        r3 == r2 \cup step3Nodes
        a3 == a2 \ step3Nodes
        q3 == q2 \o pick3
        step4Nodes == {n \in a3 : ParentSet(n) \subseteq (durable \cup r3)}
        pick4 == IF 3 \in step4Nodes THEN <<3>>
            ELSE IF 4 \in step4Nodes THEN <<4>>
            ELSE <<>>
    IN [ready |-> r3 \cup step4Nodes, active |-> a3 \ step4Nodes, queue |-> q3 \o pick4]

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

PhaseCode == CASE phase = "discover" -> 0
               [] Done -> 4
               [] awaitingUser # -1 -> 2
               [] Len(commitQueue) > 0 -> 3
               [] OTHER -> 1

Projection == <<
    Mask(durable),
    Mask(settled),
    requested,
    awaitingUser,
    commitCalls,
    Bit(pending # -1) + 2 * Bit(blocked) + 4 * Bit(live) + 8 * Bit(roundLive),
    Bit(carolRetained) + 2 * Bit(daveRetained) + 4 * Bit(hostRetired) + 8 * Bit(suspended),
    Bit(established) + 2 * Bit(locked) + 4 * Bit(externalMut) + 8 * Bit(Done),
    result,
    targetKind,
    PhaseCode
>>

Init ==
    /\ scenario \in Scenarios
    /\ phase = (IF scenario = 2 THEN "round" ELSE "discover")
    /\ targetKind = 0
    /\ durable = (IF scenario = 0 THEN {} ELSE {0})
    /\ settled = (IF scenario = 0 THEN {} ELSE {0})
    /\ established = (scenario # 0)
    /\ pending = -1
    /\ blocked = FALSE
    /\ live = TRUE
    /\ roundLive = TRUE
    /\ locked = FALSE
    /\ externalMut = FALSE
    /\ faultUsed = FALSE
    /\ carolRetained = (scenario # 0)
    /\ daveRetained = FALSE
    /\ hostRetired = FALSE
    /\ suspended = FALSE
    /\ awaitingUser = -1
    /\ bootstrapAnchor = -1
    /\ stack = (IF scenario = 2 THEN <<2>> ELSE <<>>)
    /\ activeSet = {}
    /\ readySet = {}
    /\ stagedOrder = <<>>
    /\ commitQueue = <<>>
    /\ asked = {}
    /\ requested = -1
    /\ commitCalls = 0
    /\ noAnchorTried = FALSE
    /\ event = <<0, scenario, 0, 0>>
    /\ result = -1
    /\ observation = Projection

\* StartRound (action 3): starts from "discover" in scenarios 0, 1, 3.
\* In scenario 3, kind = 5 tests missing expected_genesis on uninitialized domain (fails NotAuthorized).
StartRoundKinds ==
    IF scenario = 0 THEN {0}
    ELSE IF scenario = 1 THEN {0, 1}
    ELSE IF scenario = 3 THEN 0..5
    ELSE {}

StartRound(kind) ==
    /\ kind \in StartRoundKinds
    /\ phase = "discover"
    /\ IF kind = 5 THEN
           /\ ~noAnchorTried
           /\ noAnchorTried' = TRUE
           /\ result' = 8
           /\ UNCHANGED <<phase, targetKind, stack, roundLive>>
       ELSE IF ~roundLive \/ locked \/ ~live \/ externalMut THEN
           /\ result' = 9
           /\ roundLive' = FALSE
           /\ UNCHANGED <<phase, targetKind, stack, noAnchorTried>>
       ELSE
           /\ phase' = "round"
           /\ targetKind' = kind
           /\ stack' = IF scenario = 0 THEN <<3>>
                       ELSE IF scenario = 1 THEN <<4>>
                       ELSE IF kind = 0 THEN <<3>>
                       ELSE IF kind = 1 THEN <<4>>
                       ELSE IF kind \in {2, 4} THEN <<1>>
                       ELSE <<2>>
           /\ result' = 12
           /\ UNCHANGED <<roundLive, noAnchorTried>>
    /\ UNCHANGED <<scenario, durable, settled, established, pending, blocked, live, locked, externalMut,
                   faultUsed, carolRetained, daveRetained, hostRetired, suspended, awaitingUser,
                   bootstrapAnchor, activeSet, readySet, stagedOrder, commitQueue, asked, requested, commitCalls>>
    /\ event' = <<3, kind, 0, 0>>
    /\ observation' = Projection'

\* SyncParticipant (action 4): u=0 is Carol (Scenario 0), u=1 is Dave (Scenario 3 kind=3).
SyncParticipant(u) ==
    /\ ((scenario = 0 /\ u = 0 /\ awaitingUser = 0 /\ ~carolRetained)
        \/ (scenario = 3 /\ targetKind = 3 /\ u = 1 /\ awaitingUser = 1 /\ ~daveRetained))
    /\ carolRetained' = (IF u = 0 THEN TRUE ELSE carolRetained)
    /\ daveRetained' = (IF u = 1 THEN TRUE ELSE daveRetained)
    /\ commitCalls' = commitCalls + 1
    /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,
                   roundLive, locked, externalMut, faultUsed, hostRetired, suspended, awaitingUser,
                   bootstrapAnchor, stack, activeSet, readySet, stagedOrder, commitQueue, asked,
                   requested, noAnchorTried>>
    /\ event' = <<4, u, 0, 0>>
    /\ observation' = Projection'

\* RetireHost (action 5): Carol's management device retires while DomainControlRound waits in Scenario 3 kind=3.
RetireHost ==
    /\ scenario = 3 /\ targetKind = 3 /\ awaitingUser = 1 /\ ~hostRetired
    /\ ~blocked /\ ~locked
    /\ hostRetired' = TRUE
    /\ suspended' = TRUE
    /\ commitCalls' = commitCalls + 1
    /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,
                   roundLive, locked, externalMut, faultUsed, carolRetained, daveRetained,
                   awaitingUser, bootstrapAnchor, stack, activeSet, readySet, stagedOrder,
                   commitQueue, asked, requested, noAnchorTried>>
    /\ event' = <<5, 0, 0, 0>>
    /\ observation' = Projection'

PlannedCommitQueue ==
    IF scenario = 1 /\ targetKind = 0 /\ 1 \in readySet THEN <<1, 2, 3, 6, 4>>
    ELSE stagedOrder

\* Advance (action 1): kind 0 = normal, 1 = Fault::BeforeCommit, 2 = Fault::AfterCommit.
AdvanceKinds == IF scenario = 2 THEN 0..2 ELSE {0}

Advance(kind) ==
    /\ kind \in AdvanceKinds
    /\ phase # "discover"
    /\ LET waitingSatisfied == awaitingUser # -1
               /\ ((awaitingUser = 0 /\ carolRetained) \/ (awaitingUser = 1 /\ daveRetained))
           effectiveStack == PopReadyStack(stack, readySet)
           enteringPreview == requested = -1 /\ Len(effectiveStack) = 0 /\ Len(commitQueue) = 0 /\ Len(stagedOrder) > 0
           enteringCommit == Len(commitQueue) > 0 \/ enteringPreview
           planned == IF Len(commitQueue) > 0 THEN commitQueue ELSE IF enteringPreview THEN PlannedCommitQueue ELSE <<>>
           willFailPreview == enteringPreview /\
               ( (scenario = 1 /\ targetKind = 1)
                 \/ (scenario = 3 /\ targetKind \in {1, 2})
                 \/ (scenario = 3 /\ targetKind = 3 /\ suspended) )
           willNeedCarol == enteringPreview /\ scenario = 0 /\ ~carolRetained
           willNeedDave == enteringPreview /\ scenario = 3 /\ targetKind = 3 /\ ~daveRetained
           canCommitNow == Usable /\ (awaitingUser = -1 \/ waitingSatisfied)
               /\ (enteringCommit /\ ~willFailPreview /\ ~willNeedCarol /\ ~willNeedDave)
           headCommit == IF Len(planned) > 0 THEN planned[1] ELSE -1
           faultStep == canCommitNow /\ scenario = 2 /\ headCommit = 1 /\ ~(1 \in durable)
               /\ kind \in {1, 2} /\ ~faultUsed
       IN /\ (kind = 0 \/ faultStep)
          /\ IF blocked THEN
                 /\ result' = 10
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live, roundLive,
                                suspended, awaitingUser, stack, stagedOrder, commitQueue, asked,
                                requested, commitCalls, faultUsed>>
             ELSE IF awaitingUser # -1 /\ ~waitingSatisfied THEN
                 IF ~Usable THEN
                     /\ result' = 9
                     /\ roundLive' = FALSE
                     /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live,
                                    suspended, awaitingUser, stack, stagedOrder, commitQueue, asked,
                                    requested, commitCalls, faultUsed>>
                 ELSE
                     /\ result' = 6
                     /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live,
                                    roundLive, suspended, awaitingUser, stack, stagedOrder,
                                    commitQueue, asked, requested, commitCalls, faultUsed>>
             ELSE IF ~Usable THEN
                 /\ result' = 9
                 /\ roundLive' = FALSE
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live,
                                suspended, awaitingUser, stack, stagedOrder, commitQueue, asked,
                                requested, commitCalls, faultUsed>>
             ELSE IF phase = "done" THEN
                 /\ result' = 4
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live, roundLive,
                                suspended, awaitingUser, stack, stagedOrder, commitQueue, asked,
                                requested, commitCalls, faultUsed>>
             ELSE IF requested # -1 THEN
                 /\ result' = 1
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live, roundLive,
                                suspended, awaitingUser, stack, stagedOrder, commitQueue, asked,
                                requested, commitCalls, faultUsed>>
             ELSE IF Len(effectiveStack) > 0 THEN
                 LET top == effectiveStack[Len(effectiveStack)]
                 IN /\ stack' = SubSeq(effectiveStack, 1, Len(effectiveStack) - 1)
                    /\ requested' = top
                    /\ asked' = asked \cup {top}
                    /\ result' = 1
                    /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live,
                                   roundLive, suspended, awaitingUser, stagedOrder, commitQueue,
                                   commitCalls, faultUsed>>
             ELSE IF willNeedCarol THEN
                 /\ stack' = effectiveStack
                 /\ awaitingUser' = 0
                 /\ result' = 6
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live, roundLive,
                                suspended, stagedOrder, commitQueue, asked, requested, commitCalls, faultUsed>>
             ELSE IF willNeedDave THEN
                 /\ stack' = effectiveStack
                 /\ awaitingUser' = 1
                 /\ result' = 6
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live, roundLive,
                                suspended, stagedOrder, commitQueue, asked, requested, commitCalls, faultUsed>>
             ELSE IF willFailPreview THEN
                 /\ stack' = effectiveStack
                 /\ awaitingUser' = -1
                 /\ result' = 0
                 /\ UNCHANGED <<phase, durable, settled, established, pending, blocked, live, roundLive,
                                suspended, stagedOrder, commitQueue, asked, requested, commitCalls, faultUsed>>
             ELSE IF Len(planned) > 0 THEN
                 LET item == planned[1]
                     rest == Tail(planned)
                     isSettle == item >= 5
                     targetNode == IF isSettle THEN item - 5 ELSE item
                 IN IF faultStep THEN
                        /\ stack' = effectiveStack
                        /\ awaitingUser' = -1
                        /\ stagedOrder' = <<>>
                        /\ commitQueue' = planned
                        /\ commitCalls' = commitCalls + 1
                        /\ durable' = (IF kind = 2 THEN durable \cup {1} ELSE durable)
                        /\ pending' = 1
                        /\ blocked' = TRUE
                        /\ live' = FALSE
                        /\ faultUsed' = TRUE
                        /\ result' = 11
                        /\ UNCHANGED <<phase, settled, established, roundLive, suspended, asked, requested>>
                    ELSE IF isSettle THEN
                        /\ stack' = effectiveStack
                        /\ awaitingUser' = -1
                        /\ stagedOrder' = <<>>
                        /\ commitQueue' = rest
                        /\ settled' = settled \cup {targetNode}
                        /\ commitCalls' = commitCalls + (IF targetNode \in settled THEN 0 ELSE 1)
                        /\ result' = 7
                        /\ UNCHANGED <<phase, durable, established, pending, blocked, live, roundLive,
                                       suspended, asked, requested, faultUsed>>
                    ELSE
                        /\ stack' = effectiveStack
                        /\ awaitingUser' = -1
                        /\ stagedOrder' = <<>>
                        /\ commitQueue' = rest
                        /\ durable' = durable \cup {item}
                        /\ settled' = (IF item = 0 \/ (scenario = 1 /\ item = 4)
                                       THEN settled \cup {item} ELSE settled)
                        /\ established' = TRUE
                        /\ commitCalls' = commitCalls + (IF item \in durable THEN 0 ELSE 1)
                        /\ result' = 3
                        /\ UNCHANGED <<phase, pending, blocked, live, roundLive, suspended, asked,
                                       requested, faultUsed>>
             ELSE
                 /\ stack' = effectiveStack
                 /\ awaitingUser' = -1
                 /\ phase' = "done"
                 /\ result' = 4
                 /\ UNCHANGED <<durable, settled, established, pending, blocked, live, roundLive,
                                suspended, stagedOrder, commitQueue, asked, requested, commitCalls, faultUsed>>
    /\ UNCHANGED <<scenario, targetKind, locked, externalMut, carolRetained, daveRetained, hostRetired,
                   bootstrapAnchor, activeSet, readySet, noAnchorTried>>
    /\ event' = <<1, kind, 0, 0>>
    /\ observation' = Projection'

\* Supply (action 2): kind 0 = configured original, 1 = Unavailable, 2 = WrongScope/Head/mismatch.
SupplyAllowed ==
    IF scenario = 0 THEN ({0} \X Nodes)
    ELSE IF scenario = 1 THEN ({0} \X Nodes)
    ELSE IF scenario = 2 THEN ({0} \X Nodes)
    ELSE IF scenario = 3 THEN
        IF targetKind = 4 /\ requested = 1 /\ ~externalMut /\ ~blocked /\ roundLive /\ live THEN {0, 1, 2} \X {1}
        ELSE ({0} \X Nodes)
    ELSE {}

Supply(kind, node) ==
    /\ <<kind, node>> \in SupplyAllowed
    /\ phase # "discover"
    /\ IF blocked THEN
           /\ result' = 10
           /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF ~Usable THEN
           /\ result' = 9
           /\ roundLive' = FALSE
           /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor>>
       ELSE IF ~(node \in asked) THEN
           /\ result' = 0
           /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF kind = 1 THEN
           IF requested = node THEN
               /\ result' = 5
               /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
           ELSE
               /\ result' = 0
               /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF kind = 2 THEN
           /\ result' = 0
           /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF requested # node THEN
           IF node \in durable THEN
               /\ result' = 3
               /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
           ELSE IF node \in (activeSet \cup readySet) THEN
               /\ result' = 2
               /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
           ELSE
               /\ result' = 0
               /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
       ELSE IF scenario = 3 /\ targetKind = 0 /\ node = 3 THEN
           /\ result' = 0
           /\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>
       ELSE
           LET missing == MissingParentsReversed(node, readySet)
               nextActive == activeSet \cup {node}
               drained == IF Len(missing) = 0
                          THEN Drain(readySet \cup {node}, activeSet, stagedOrder \o <<node>>)
                          ELSE [ready |-> readySet, active |-> nextActive, queue |-> stagedOrder]
               rawStack == IF Len(missing) = 0 THEN stack ELSE stack \o missing
               cleanStack == IF Len(missing) = 0 THEN PopReadyStack(rawStack, drained.ready) ELSE rawStack
           IN /\ bootstrapAnchor' = (IF ~established /\ node = 0 THEN 0 ELSE bootstrapAnchor)
              /\ readySet' = drained.ready
              /\ activeSet' = drained.active
              /\ stagedOrder' = drained.queue
              /\ stack' = cleanStack
              /\ requested' = -1
              /\ result' = 2
              /\ UNCHANGED <<roundLive>>
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,
                   locked, externalMut, faultUsed, carolRetained, daveRetained, hostRetired,
                   suspended, awaitingUser, asked, commitCalls, noAnchorTried, commitQueue>>
    /\ event' = <<2, kind, node, 0>>
    /\ observation' = Projection'

\* Recover (action 6), Restart (action 7), ReopenRound (action 8): Scenario 2 recovery/resumption.
Recover ==
    /\ blocked /\ scenario = 2
    /\ durable' = (IF pending # -1 THEN durable \cup {pending} ELSE durable)
    /\ commitCalls' = (IF pending # -1 /\ ~(pending \in durable) THEN commitCalls + 1 ELSE commitCalls)
    /\ pending' = -1 /\ blocked' = FALSE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, settled, established, locked, externalMut, faultUsed,
                   carolRetained, daveRetained, hostRetired, suspended, awaitingUser, bootstrapAnchor,
                   stack, activeSet, readySet, stagedOrder, commitQueue, asked, requested, noAnchorTried>>
    /\ event' = <<6, 0, 0, 0>>
    /\ observation' = Projection'

Restart ==
    /\ blocked /\ scenario = 2
    /\ pending' = -1 /\ blocked' = FALSE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, locked, externalMut, faultUsed,
                   carolRetained, daveRetained, hostRetired, suspended, awaitingUser, bootstrapAnchor,
                   stack, activeSet, readySet, stagedOrder, commitQueue, asked, requested, commitCalls, noAnchorTried>>
    /\ event' = <<7, 0, 0, 0>>
    /\ observation' = Projection'

ReopenRound ==
    /\ scenario = 2 /\ ~blocked /\ ~locked /\ ~roundLive /\ ~Done
    /\ live' = TRUE /\ roundLive' = TRUE /\ phase' = "round"
    /\ stack' = (IF 2 \in durable THEN <<>> ELSE <<2>>)
    /\ activeSet' = {} /\ readySet' = {} /\ stagedOrder' = <<>> /\ commitQueue' = <<>>
    /\ asked' = {} /\ requested' = -1 /\ awaitingUser' = -1 /\ result' = 12
    /\ UNCHANGED <<scenario, targetKind, durable, settled, established, pending, blocked, locked,
                   externalMut, faultUsed, carolRetained, daveRetained, hostRetired, suspended,
                   bootstrapAnchor, commitCalls, noAnchorTried>>
    /\ event' = <<8, 0, 0, 0>>
    /\ observation' = Projection'

\* CloseSession (9), Lock (10), Unlock (11), ExternalMutate (12): Scenario 3 kind=4 lifecycle barriers.
CanDisturbLifecycle ==
    scenario = 3 /\ targetKind = 4 /\ ~Done /\ ~externalMut /\ ~locked /\ roundLive /\ live /\ Len(commitQueue) = 0

CloseSession ==
    /\ CanDisturbLifecycle
    /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, locked,
                   externalMut, faultUsed, carolRetained, daveRetained, hostRetired, suspended,
                   awaitingUser, bootstrapAnchor, stack, activeSet, readySet, stagedOrder,
                   commitQueue, asked, requested, commitCalls, noAnchorTried>>
    /\ event' = <<9, 0, 0, 0>>
    /\ observation' = Projection'

Lock ==
    /\ CanDisturbLifecycle
    /\ locked' = TRUE /\ live' = FALSE /\ roundLive' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked,
                   externalMut, faultUsed, carolRetained, daveRetained, hostRetired, suspended,
                   awaitingUser, bootstrapAnchor, stack, activeSet, readySet, stagedOrder,
                   commitQueue, asked, requested, commitCalls, noAnchorTried>>
    /\ event' = <<10, 0, 0, 0>>
    /\ observation' = Projection'

Unlock ==
    /\ scenario = 3 /\ locked
    /\ locked' = FALSE /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,
                   roundLive, externalMut, faultUsed, carolRetained, daveRetained, hostRetired,
                   suspended, awaitingUser, bootstrapAnchor, stack, activeSet, readySet, stagedOrder,
                   commitQueue, asked, requested, commitCalls, noAnchorTried>>
    /\ event' = <<11, 0, 0, 0>>
    /\ observation' = Projection'

ExternalMutate ==
    /\ CanDisturbLifecycle
    /\ externalMut' = TRUE /\ roundLive' = FALSE /\ commitCalls' = commitCalls + 1 /\ result' = 12
    /\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,
                   locked, faultUsed, carolRetained, daveRetained, hostRetired, suspended,
                   awaitingUser, bootstrapAnchor, stack, activeSet, readySet, stagedOrder,
                   commitQueue, asked, requested, noAnchorTried>>
    /\ event' = <<12, 0, 0, 0>>
    /\ observation' = Projection'

Next ==
    \/ (\E k \in 0..5 : StartRound(k))
    \/ (\E u \in {0, 1} : SyncParticipant(u))
    \/ RetireHost
    \/ (\E k \in 0..2 : Advance(k))
    \/ (\E k \in 0..2, n \in Nodes : Supply(k, n))
    \/ Recover
    \/ Restart
    \/ ReopenRound
    \/ CloseSession
    \/ Lock
    \/ Unlock
    \/ ExternalMutate

SupplyRequested == requested # -1 /\ Supply(0, requested)
AdvanceProgress == requested = -1 /\ ~Done /\ Advance(0)
SyncCarolProgress == scenario = 0 /\ awaitingUser = 0 /\ ~carolRetained /\ SyncParticipant(0)

Spec == Init /\ [][Next]_vars
    /\ WF_vars(StartRound(0))
    /\ WF_vars(AdvanceProgress)
    /\ WF_vars(SupplyRequested)
    /\ WF_vars(SyncCarolProgress)
    /\ WF_vars(Recover)
    /\ WF_vars(ReopenRound)

TypeOK ==
    /\ scenario \in Scenarios
    /\ phase \in {"discover", "round", "done"}
    /\ targetKind \in 0..5
    /\ durable \subseteq Nodes
    /\ settled \subseteq Nodes
    /\ established \in BOOLEAN
    /\ pending \in (-1)..4
    /\ blocked \in BOOLEAN
    /\ (pending # -1 <=> blocked)
    /\ live \in BOOLEAN
    /\ roundLive \in BOOLEAN
    /\ locked \in BOOLEAN
    /\ externalMut \in BOOLEAN
    /\ faultUsed \in BOOLEAN
    /\ carolRetained \in BOOLEAN
    /\ daveRetained \in BOOLEAN
    /\ hostRetired \in BOOLEAN
    /\ suspended \in BOOLEAN
    /\ awaitingUser \in (-1)..1
    /\ bootstrapAnchor \in (-1)..4
    /\ activeSet \subseteq Nodes
    /\ readySet \subseteq Nodes
    /\ asked \subseteq Nodes
    /\ requested \in (-1)..4
    /\ commitCalls \in 0..10
    /\ noAnchorTried \in BOOLEAN
    /\ result \in (-1)..12
    /\ observation = Projection

\* Safety invariants and action properties
SettledSubsetDurable == settled \subseteq durable

TopologicalCommitAndSettlement ==
    /\ (scenario = 0 =>
        /\ (1 \in durable => 0 \in durable)
        /\ (2 \in durable => 1 \in durable)
        /\ (3 \in durable => 2 \in durable))
    /\ (scenario = 1 =>
        /\ (2 \in durable => 1 \in durable)
        /\ (3 \in durable => 1 \in durable)
        /\ (4 \in durable => {1, 2, 3} \subseteq durable /\ 1 \in settled /\ 4 \in settled))
    /\ (scenario = 2 => (2 \in durable => 1 \in durable))

CompletionRequiresTargets ==
    /\ (Done => Targets \subseteq durable)
    /\ (scenario = 1 /\ Done => 1 \in settled /\ 4 \in settled /\ ~(2 \in settled) /\ ~(3 \in settled))

QualificationRequiredForStep ==
    [][ /\ ((event'[1] \in {1, 2} /\ result' \in {1, 2, 3, 4, 6, 7}) => Usable)
        /\ ((event'[1] = 3 /\ event'[2] # 5 /\ result' = 12) => (~blocked /\ ~locked /\ live /\ roundLive /\ ~externalMut)) ]_vars

PhaseOneNeverCommits ==
    [][(event'[1] \in {1, 2} /\ result' \in {1, 2, 5, 6, 8, 9, 10})
        => (durable' = durable /\ settled' = settled /\ commitCalls' = commitCalls)]_vars

RejectedInputIsAtomic ==
    [][(event'[1] \in {1, 2, 3} /\ result' \in {0, 5, 8, 9, 10})
        => UNCHANGED <<durable, settled, readySet, activeSet, stagedOrder, commitQueue, stack, requested, bootstrapAnchor, pending, blocked, phase>>]_vars

BootstrapRequiresExpectedGenesis ==
    [][((event'[1] = 3 /\ event'[2] = 5) => (result' = 8 /\ durable' = durable /\ phase' = "discover"))
        /\ ((scenario = 3 /\ targetKind = 0) => durable' = durable)]_vars

NonParticipantNeverBootstraps ==
    [][(scenario = 3 /\ targetKind = 1) => durable' = durable]_vars

UnauthorizedControlNeverQueriesParticipant ==
    [][(scenario = 3 /\ targetKind = 2) => (awaitingUser' = -1 /\ result' # 6)]_vars

WaitingSealNeverCommitsOrSettles ==
    [][(scenario = 1 /\ targetKind = 1) => (durable' = durable /\ settled' = settled)]_vars

HostRetirementSuspendsPendingObserve ==
    [][(scenario = 3 /\ targetKind = 3 /\ suspended /\ event'[1] = 1) => (result' # 3 /\ durable' = durable)]_vars

DomainCommitPreservesDeviceSession ==
    [][(scenario = 0 /\ event'[1] = 1 /\ commitCalls' > commitCalls) => live']_vars

OldRoundNeverRevives ==
    [][ /\ ((~roundLive /\ event'[1] # 8) => ~roundLive')
        /\ ((event'[1] \in {6, 7, 9, 10, 12}) => ~roundLive') ]_vars

RecoveryPreservesPendingUpdate ==
    [][(event'[1] = 6 /\ pending # -1)
        => (durable' = durable \cup {pending} /\ pending' = -1 /\ ~blocked' /\ ~live' /\ ~roundLive')]_vars

RestartUsesOnlyDurableState ==
    [][(event'[1] = 7)
        => (pending' = -1 /\ ~blocked' /\ ~live' /\ ~roundLive' /\ durable' = durable)]_vars

HealthyReconciliationCompletes ==
    /\ (scenario \in {0, 2} => <>Done)
    /\ (scenario = 1 => <>(phase # "discover"))
    /\ []((scenario = 1 /\ phase # "discover" /\ targetKind = 0) => <>Done)

=============================================================================
