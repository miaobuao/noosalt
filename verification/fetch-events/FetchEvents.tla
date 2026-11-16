---------------------------- MODULE FetchEvents ----------------------------
EXTENDS Integers

(**************************************************************************
 One private wish and one authenticated source, without network exchange.
 owner: 0 absent, 1 local FIFO, 2 delayed, 3 timer ready but not observed.
 The original wish is pending (1) or cancelled (2). A one-shot subscription
 coalesces changes until explicitly replaced; readiness is not authority.

 Observe immediately returns a ready owner to the local FIFO. The host may
 instead abandon it explicitly. Cancelling a pending borrowed observation
 preserves both the owner and subscription. No acquisition, transport IO,
 recovery, source discovery, arbitrary executor fairness or crypto is modeled.
**************************************************************************)

VARIABLES phase, owner, notified, admitted, event, result,
          previousPhase, previousOwner, previousNotified, observation
vars == <<phase, owner, notified, admitted, event, result,
    previousPhase, previousOwner, previousNotified, observation>>
Flag(condition) == IF condition THEN 1 ELSE 0
Projection == <<phase, owner, notified, result, Flag(owner # 0),
    admitted, Flag(owner = 2), 0>>
Record(action, item, outcome) ==
    /\ event' = <<action, item, 0, 0>> /\ result' = outcome
    /\ previousPhase' = phase /\ previousOwner' = owner
    /\ previousNotified' = notified /\ observation' = Projection'

Init == /\ phase = 1 /\ owner = 0 /\ notified = 0 /\ admitted = 0
    /\ event = <<0, 0, 0, 0>> /\ result = -1
    /\ previousPhase = 1 /\ previousOwner = 0 /\ previousNotified = 0
    /\ observation = Projection

Begin(mode) == LET accepted == owner = 0 /\ phase = 1 IN
    /\ mode \in 0..1
    /\ owner' = (IF accepted THEN mode + 1 ELSE owner)
    /\ admitted' = (IF accepted THEN 1 ELSE admitted)
    /\ UNCHANGED <<phase, notified>>
    /\ Record(1, mode, IF owner # 0 THEN 0 ELSE IF accepted THEN 1 ELSE -1)

Fire == /\ owner' = (IF owner = 2 THEN 3 ELSE owner)
    /\ UNCHANGED <<phase, notified, admitted>>
    /\ Record(2, 0, Flag(owner = 2))

Cancel == /\ phase' = 2
    /\ notified' = (IF phase = 1 THEN 1 ELSE notified)
    /\ UNCHANGED <<owner, admitted>>
    /\ Record(3, 0, 1)

Rearm == /\ notified' = 0
    /\ UNCHANGED <<phase, owner, admitted>>
    /\ Record(4, 0, 1)

Cleanup == LET removed == phase = 2 /\ owner # 0 IN
    /\ owner' = (IF removed THEN 0 ELSE owner)
    /\ admitted' = (IF removed THEN 0 ELSE admitted)
    /\ UNCHANGED <<phase, notified>>
    /\ Record(5, 0, Flag(removed))

Observe == LET outcome == IF notified = 1 THEN 2 ELSE IF owner \in {1, 3} THEN 1 ELSE 0 IN
    /\ owner' = (IF outcome = 1 THEN 1 ELSE owner)
    /\ UNCHANGED <<phase, notified, admitted>>
    /\ Record(6, 0, outcome)

Abandon == /\ owner' = 0 /\ admitted' = 0
    /\ UNCHANGED <<phase, notified>>
    /\ Record(7, 0, Flag(owner # 0))

CancelObservation == /\ notified = 0 /\ owner \in {0, 2}
    /\ owner' = owner
    /\ UNCHANGED <<phase, notified, admitted>>
    /\ Record(8, 0, 0)

Next == (\E mode \in 0..1 : Begin(mode)) \/ Fire \/ Cancel \/ Rearm
    \/ Cleanup \/ Observe \/ Abandon \/ CancelObservation
Spec == Init /\ [][Next]_vars
TypeOK == /\ phase \in 1..2 /\ owner \in 0..3 /\ notified \in 0..1
    /\ admitted \in 0..1 /\ result \in -1..2
    /\ previousPhase \in 1..2 /\ previousOwner \in 0..3
    /\ previousNotified \in 0..1 /\ observation = Projection
NoLeakedAdmission == admitted = Flag(owner # 0)
NotificationFirst == event[1] = 6 /\ previousNotified = 1 =>
    result = 2 /\ owner = previousOwner
IdleObservationPending == event[1] = 6 /\ previousNotified = 0 /\
    previousOwner \in {0, 2} => result = 0 /\ owner = previousOwner
CancelledObservationPreservesOwner == event[1] = 8 =>
    result = 0 /\ owner = previousOwner
PendingCleanupPreservesOwner == event[1] = 5 /\ previousPhase = 1 =>
    owner = previousOwner
CleanupKeepsWish == event[1] \in {5, 7} => phase = previousPhase
RearmedIsPending == event[1] = 4 => notified = 0
=============================================================================
