--------------------------- MODULE UserControl ---------------------------
EXTENDS Integers

(**************************************************************************
 One trusted local user, one exact ordinary update, one authenticated device
 session and the existing control transaction. Scenario 0 has fair valid
 delivery; 1/2 fail once before/after commit; 3 exercises untrusted replies,
 closure and lock/unlock. Signatures, fresh instance entropy and collision-free IDs are abstract.

 Missing dependencies never become accepted originals. This is not a model
 of recursive discovery, forks, recovery controls, unknown-device bootstrap,
 QUIC, cryptography or complete Rust refinement. Public API replay separately
 supplies real signed originals and checks IO/entropy on rejection/retry.
 Recovery in the same process retries verified pending updates; raw teardown
 loses an uncommitted pending update. Neither operation revives old sessions.
**************************************************************************)

VARIABLES scenario, retained, pending, ready, locked, live, disturbed, faultUsed,
          event, result, observation
vars == <<scenario, retained, pending, ready, locked, live, disturbed, faultUsed,
          event, result, observation>>
Bit(value) == IF value THEN 1 ELSE 0
Projection == <<Bit(retained), Bit(pending), Bit(ready), Bit(locked), Bit(live),
    Bit(disturbed), Bit(faultUsed), 0, result, 0, 0>>

Init == /\ scenario \in 0..3
    /\ retained = FALSE /\ pending = FALSE /\ ready = TRUE
    /\ locked = FALSE /\ live = TRUE /\ disturbed = FALSE /\ faultUsed = FALSE
    /\ event = <<0, scenario, 0, 0>> /\ result = -1
    /\ observation = Projection

\* Kinds: exact, unavailable, substituted ID, bad signature, missing parent,
\* replacement anchor, foreign user, head, retained anchor, other connection.
Kinds == IF scenario = 3 THEN 0..9 ELSE {0}
Usable(kind) == ready /\ ~locked /\ live /\ kind # 9
WillFail(kind) == kind = 0 /\ ~retained /\ scenario \in {1, 2} /\ ~faultUsed
Outcome(kind) == CASE ~ready -> 6
    [] ~Usable(kind) -> 7
    [] kind = 1 -> 2
    [] kind \in {2, 6, 7} -> 3
    [] kind = 3 -> 8
    [] kind = 4 -> 5
    [] kind = 5 -> 4
    [] WillFail(kind) -> 9
    [] OTHER -> 1

Supply(kind) == /\ kind \in Kinds
    /\ LET accepted == Usable(kind) /\ kind = 0 /\ ~retained
           failed == accepted /\ WillFail(kind)
       IN /\ retained' = (retained \/ (accepted /\ (~failed \/ scenario = 2)))
          /\ pending' = (pending \/ failed)
          /\ ready' = (ready /\ ~failed)
          /\ live' = (live /\ ~accepted)
          /\ faultUsed' = (faultUsed \/ failed)
    /\ result' = Outcome(kind)
    /\ UNCHANGED <<scenario, locked, disturbed>>
    /\ event' = <<1, kind, 0, 0>> /\ observation' = Projection'

Authenticate == /\ ready /\ ~locked /\ ~live
    /\ live' = TRUE /\ result' = 10
    /\ UNCHANGED <<scenario, retained, pending, ready, locked, disturbed, faultUsed>>
    /\ event' = <<2, 0, 0, 0>> /\ observation' = Projection'

Recover == /\ ~ready
    /\ retained' = (retained \/ pending)
    /\ pending' = FALSE /\ ready' = TRUE /\ live' = FALSE /\ result' = 10
    /\ UNCHANGED <<scenario, locked, disturbed, faultUsed>>
    /\ event' = <<3, 0, 0, 0>> /\ observation' = Projection'

Restart == /\ ~ready
    /\ pending' = FALSE /\ ready' = TRUE /\ live' = FALSE /\ result' = 10
    /\ UNCHANGED <<scenario, retained, locked, disturbed, faultUsed>>
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Close == /\ scenario = 3 /\ ~disturbed
    /\ disturbed' = TRUE /\ live' = FALSE /\ result' = 10
    /\ UNCHANGED <<scenario, retained, pending, ready, locked, faultUsed>>
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Lock == /\ scenario = 3 /\ ~disturbed
    /\ disturbed' = TRUE /\ locked' = TRUE /\ live' = FALSE /\ result' = 10
    /\ UNCHANGED <<scenario, retained, pending, ready, faultUsed>>
    /\ event' = <<6, 0, 0, 0>> /\ observation' = Projection'

Unlock == /\ locked
    /\ locked' = FALSE /\ result' = 10
    /\ UNCHANGED <<scenario, retained, pending, ready, live, disturbed, faultUsed>>
    /\ event' = <<7, 0, 0, 0>> /\ observation' = Projection'

Next == (\E kind \in 0..9 : Supply(kind)) \/ Authenticate \/ Recover
    \/ Restart \/ Close \/ Lock \/ Unlock
Spec == Init /\ [][Next]_vars /\ WF_vars(Supply(0)) /\ WF_vars(Authenticate)

TypeOK == /\ scenario \in 0..3
    /\ retained \in BOOLEAN /\ pending \in BOOLEAN /\ ready \in BOOLEAN
    /\ locked \in BOOLEAN /\ live \in BOOLEAN /\ disturbed \in BOOLEAN
    /\ faultUsed \in BOOLEAN /\ result \in -1..10
    /\ (pending <=> ~ready) /\ (live => ready /\ ~locked)
    /\ observation = Projection

\* Independent transition contracts, including success that invalidates the
\* very credential which authorized it. They never infer authority from bytes.
RejectedInputIsAtomic == [][(event'[1] = 1 /\ result' \in {2, 3, 4, 5, 6, 7, 8})
    => UNCHANGED <<retained, pending, ready, live, faultUsed>>]_vars
OnlyQualifiedExactInputWrites == [][(event'[1] = 1 /\ ~retained /\ retained')
    => (ready /\ ~locked /\ live /\ event'[2] = 0)]_vars
AcceptanceEndsOldSession == [][(event'[1] = 1 /\ ~retained /\ (retained' \/ pending'))
    => ~live']_vars
ReadyReceiptIsDurable == [][(event'[1] = 1 /\ event'[2] = 0 /\ result' = 1)
    => (ready' /\ retained') ]_vars
ReceiptRequiresQualification == [][(event'[1] = 1 /\ result' = 1)
    => (ready /\ ~locked /\ live /\ event'[2] \in {0, 8})]_vars
UnavailableIsNotReceipt == [][(event'[1] = 1 /\ event'[2] = 1 /\ ready /\ ~locked /\ live)
    => result' = 2]_vars
RecoveryPreservesObservedUpdate == [][(event'[1] = 3 /\ pending)
    => (retained' /\ ready' /\ ~live') ]_vars
RestartUsesOnlyDurableState == [][(event'[1] = 4)
    => (retained' = retained /\ ~pending' /\ ~live') ]_vars
OldSessionNeverRevives == [][(~live /\ event'[1] # 2) => ~live']_vars
HealthyDeliveryProgress == scenario = 0 => <>retained
=============================================================================
