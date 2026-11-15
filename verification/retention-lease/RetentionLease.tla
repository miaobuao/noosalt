-------------------------- MODULE RetentionLease --------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 Two initial readers lease one parent -> leaf storage closure. A third reader
 may acquire once; one restart preserves durable deletion marks and, in the
 second scenario, an independent persistent leaf root. Drop enqueues cleanup,
 never IO or direct reference mutation. Reaping, new acquisition and marking
 use the original owner. Counters do not overflow in this finite workload.
 Object authenticity, arbitrary DAGs, physical durability, kernel permissions
 and arbitrary thread schedules are separate contracts, not proved here.
 The last projection field is an expected destructive end-of-trace reap probe;
 it is not claimed to be a read-only public observation of the Rust queue.
**************************************************************************)

VARIABLES scenario, owned, tracked, pending, born, epoch, used, marks, revision,
          planned, selection, planRevision, planEpoch, event, result, value,
          expected, observation
vars == <<scenario, owned, tracked, pending, born, epoch, used, marks, revision,
          planned, selection, planRevision, planEpoch, event, result, value,
          expected, observation>>
Slots == 0..2
Objects == 0..1
Bit(b) == IF b THEN 1 ELSE 0
Mask(values) == Bit(0 \in values) + 2 * Bit(1 \in values) + 4 * Bit(2 \in values)
CurrentHeld == {slot \in owned : born[slot] = epoch}
Free(readers, deleting) == (IF readers # {} THEN {} ELSE
    Objects \ (IF scenario = 1 THEN {0} ELSE {})) \ deleting
CanMark == planEpoch = epoch /\ (selection = {} \/
    (planRevision = revision + Cardinality(pending) /\ selection \subseteq Free(tracked \ pending, marks)))
ExpectedMark == IF planEpoch # epoch THEN 0 ELSE IF selection = {} THEN 1
    ELSE IF planRevision # revision + Cardinality(pending) THEN 0
    ELSE Bit(selection \subseteq Free(tracked \ pending, marks))
Projection == <<Mask(owned), Mask(CurrentHeld), Mask(Free(tracked, marks)), epoch,
    Bit(used), Mask(marks), result, value, IF planned THEN Mask(selection) ELSE 0,
    IF planned THEN planEpoch ELSE -1, Cardinality(pending)>>

Init == /\ scenario \in 0..1 /\ owned = {0, 1} /\ tracked = owned /\ pending = {}
    /\ born = [slot \in Slots |-> 0] /\ epoch = 0 /\ used = FALSE /\ marks = {}
    /\ revision = 0 /\ planned = FALSE /\ selection = {} /\ planRevision = 0 /\ planEpoch = -1
    /\ result = -1 /\ value = -1 /\ expected = -1
    /\ event = <<0, scenario, 0, 0>> /\ observation = Projection

Acquire == /\ ~used
    /\ LET accepted == marks = {}
       IN /\ tracked' = (tracked \ pending) \cup (IF accepted THEN {2} ELSE {})
          /\ owned' = owned \cup (IF accepted THEN {2} ELSE {})
          /\ born' = (IF accepted THEN [born EXCEPT ![2] = epoch] ELSE born)
          /\ used' = accepted /\ revision' = revision + Cardinality(pending) + Bit(accepted)
          /\ result' = Bit(accepted) /\ expected' = Bit(marks = {})
    /\ pending' = {} /\ value' = 2 /\ event' = <<1, 0, 0, 0>>
    /\ UNCHANGED <<scenario, epoch, marks, planned, selection, planRevision, planEpoch>>
    /\ observation' = Projection'

Drop(slot) == /\ slot \in owned
    /\ owned' = owned \ {slot}
    /\ pending' = (IF born[slot] = epoch THEN pending \cup {slot} ELSE pending)
    /\ UNCHANGED <<scenario, tracked, born, epoch, used, marks, revision,
        planned, selection, planRevision, planEpoch>>
    /\ result' = 1 /\ expected' = 1 /\ value' = slot /\ event' = <<2, slot, 0, 0>>
    /\ observation' = Projection'

Release(slot) == /\ slot \in owned
    /\ LET live == born[slot] = epoch /\ slot \in tracked
       IN /\ tracked' = (IF live THEN tracked \ {slot} ELSE tracked)
          /\ revision' = revision + Bit(live) /\ result' = Bit(live)
    /\ owned' = owned \ {slot} /\ expected' = Bit(slot \in CurrentHeld)
    /\ UNCHANGED <<scenario, pending, born, epoch, used, marks,
        planned, selection, planRevision, planEpoch>>
    /\ value' = slot /\ event' = <<3, slot, 0, 0>> /\ observation' = Projection'

Reap == /\ tracked' = tracked \ pending /\ pending' = {}
    /\ revision' = revision + Cardinality(pending)
    /\ UNCHANGED <<scenario, owned, born, epoch, used, marks,
        planned, selection, planRevision, planEpoch>>
    /\ result' = 1 /\ expected' = 1 /\ value' = Cardinality(pending)
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Plan == /\ planned' = TRUE /\ selection' = Free(tracked, marks)
    /\ planRevision' = revision /\ planEpoch' = epoch
    /\ UNCHANGED <<scenario, owned, tracked, pending, born, epoch, used, marks, revision>>
    /\ result' = 1 /\ expected' = 1 /\ value' = Mask(Free(tracked, marks))
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Mark == /\ planned
    /\ tracked' = (IF planEpoch = epoch THEN tracked \ pending ELSE tracked)
    /\ revision' = revision + (IF planEpoch = epoch THEN Cardinality(pending) ELSE 0)
    /\ pending' = (IF planEpoch = epoch THEN {} ELSE pending)
    /\ marks' = (IF CanMark THEN marks \cup selection ELSE marks)
    /\ result' = Bit(CanMark) /\ expected' = ExpectedMark
    /\ value' = (IF CanMark THEN Mask(selection) ELSE -1)
    /\ planned' = FALSE /\ selection' = {} /\ planRevision' = 0 /\ planEpoch' = -1
    /\ UNCHANGED <<scenario, owned, born, epoch, used>>
    /\ event' = <<6, 0, 0, 0>> /\ observation' = Projection'

Recover == /\ epoch = 0 /\ epoch' = 1 /\ tracked' = {} /\ pending' = {} /\ revision' = 0
    /\ UNCHANGED <<scenario, owned, born, used, marks, planned, selection, planRevision, planEpoch>>
    /\ result' = 1 /\ expected' = 1 /\ value' = -1 /\ event' = <<7, 0, 0, 0>>
    /\ observation' = Projection'

Check(slot) == /\ slot \in owned
    /\ UNCHANGED <<scenario, owned, tracked, pending, born, epoch, used, marks, revision,
        planned, selection, planRevision, planEpoch>>
    /\ result' = Bit(born[slot] = epoch /\ slot \in tracked)
    /\ expected' = Bit(slot \in CurrentHeld) /\ value' = slot
    /\ event' = <<8, slot, 0, 0>> /\ observation' = Projection'

Next == Acquire \/ Reap \/ Plan \/ Mark \/ Recover \/
    (\E slot \in Slots : Drop(slot) \/ Release(slot) \/ Check(slot))
Spec == Init /\ [][Next]_vars /\ WF_vars(Reap)
TypeOK == /\ scenario \in 0..1 /\ owned \subseteq Slots /\ tracked \subseteq Slots
    /\ pending \subseteq tracked /\ born \in [Slots -> 0..1] /\ epoch \in 0..1
    /\ used \in BOOLEAN /\ marks \subseteq Objects /\ revision \in 0..8
    /\ planned \in BOOLEAN /\ selection \subseteq Objects /\ planRevision \in 0..8
    /\ planEpoch \in -1..1 /\ result \in -1..1 /\ value \in -1..3 /\ observation = Projection
LastResultMatchesOracle == result = expected
TrackedMatchesOwnership == tracked = CurrentHeld \cup pending
LiveReadersBlockCollection == tracked # {} => marks = {}
PersistentRootsSurvive == scenario = 1 => 0 \notin marks
DropOnlySchedules == [][event'[1] = 2 => tracked' = tracked /\ revision' = revision]_vars
FairCleanup == pending # {} ~> pending = {}
=============================================================================
