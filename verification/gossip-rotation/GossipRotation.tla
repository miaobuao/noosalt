--------------------------- MODULE GossipRotation ---------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 Per-domain iroh-gossip phase-rotation, retired-topic drain window,
 anti-replay sequence watermark, lag-recovery, and lock/reset state machine.

 Bounded domain parameters:
   - 3 phases (P1=1, P2=2, P3=3; 0 = none active)
   - 2 senders (S1=0, S2=1)
   - bounded sequence numbers (1..3; 0 = unseen)

 Scenario 0 exercises 3-phase rotation (including concurrent draining of
 {P1, P2} while P3 is active), out-of-order drain expiry, active/draining/
 closed delivery & lag handling, and ResetLock.
 Scenario 1 exercises multi-sender anti-replay isolation across 2 phases,
 re-activation of a draining topic (active \notin draining), and ResetLock
 clearing both senders' watermarks.
**************************************************************************)

CONSTANTS Phases, Senders, Seqs

VARIABLES scenario, active, draining, lastSeq, controlDirty, catalogDirty,
          reactivated, event, result, expected, observation

vars == <<scenario, active, draining, lastSeq, controlDirty, catalogDirty,
          reactivated, event, result, expected, observation>>

Bit(b) == IF b THEN 1 ELSE 0
DrainMask(S) ==
    (IF 1 \in S THEN 1 ELSE 0)
    + (IF 2 \in S THEN 2 ELSE 0)
    + (IF 3 \in S THEN 4 ELSE 0)

IsOpen(p) == (p = active) \/ (p \in draining)
FullDirty == controlDirty /\ catalogDirty

\* result codes:
\*   -1 = Init
\*    0 = Rejected / No-op
\*    1 = Accepted / Changed
Projection == <<scenario, active, DrainMask(draining), lastSeq[0], lastSeq[1],
                Bit(controlDirty), Bit(catalogDirty), result>>

Init ==
    /\ scenario \in 0..1
    /\ active = 0
    /\ draining = {}
    /\ lastSeq = [s \in Senders |-> 0]
    /\ controlDirty = FALSE
    /\ catalogDirty = FALSE
    /\ reactivated = FALSE
    /\ result = -1
    /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

AllowedReconcilePhase(phase) ==
    IF scenario = 0 THEN
        IF active = 0 THEN phase = 1
        ELSE IF active < 3 THEN phase \in {active, active + 1}
        ELSE phase = 3
    ELSE
        IF active = 0 THEN phase = 1
        ELSE IF active = 1 THEN phase \in {1, 2}
        ELSE (phase = 2) \/ (phase = 1 /\ 1 \in draining /\ ~reactivated)

ReconcilePhase(phase) ==
    /\ phase \in Phases
    /\ AllowedReconcilePhase(phase)
    /\ LET changed == active # phase
           newDraining ==
               IF ~changed THEN draining
               ELSE IF active # 0 THEN (draining \cup {active}) \ {phase}
               ELSE draining \ {phase}
       IN /\ active' = phase
          /\ draining' = newDraining
          /\ reactivated' = IF scenario = 1 /\ active = 2 /\ phase = 1 THEN TRUE ELSE reactivated
          /\ result' = Bit(changed)
          /\ expected' = Bit(changed)
    /\ event' = <<1, phase, 0, 0>>
    /\ UNCHANGED <<scenario, lastSeq, controlDirty, catalogDirty>>
    /\ observation' = Projection'

AllowedDeliver(phase, sender, seq) ==
    /\ phase \in IF scenario = 0 THEN Phases ELSE {1, 2}
    /\ sender \in IF scenario = 0 THEN {0} ELSE Senders
    /\ seq \in ({1, lastSeq[sender], lastSeq[sender] + 1} \cap Seqs)

DeliverHint(phase, sender, seq) ==
    /\ AllowedDeliver(phase, sender, seq)
    /\ LET ok == IsOpen(phase) /\ seq > lastSeq[sender]
           oracle == IsOpen(phase) /\ seq > lastSeq[sender]
       IN /\ IF ok THEN
                 /\ lastSeq' = [lastSeq EXCEPT ![sender] = seq]
                 /\ catalogDirty' = TRUE
             ELSE
                 /\ UNCHANGED <<lastSeq, catalogDirty>>
          /\ result' = Bit(ok)
          /\ expected' = Bit(oracle)
    /\ event' = <<2, phase, sender, seq>>
    /\ UNCHANGED <<scenario, active, draining, controlDirty, reactivated>>
    /\ observation' = Projection'

ExpireDrain(phase) ==
    /\ phase \in IF scenario = 0 THEN Phases ELSE {1, 2}
    /\ LET ok == phase \in draining
       IN /\ draining' = draining \ {phase}
          /\ result' = Bit(ok)
          /\ expected' = Bit(ok)
    /\ event' = <<3, phase, 0, 0>>
    /\ UNCHANGED <<scenario, active, lastSeq, controlDirty, catalogDirty, reactivated>>
    /\ observation' = Projection'

LagEvent(phase) ==
    /\ phase \in IF scenario = 0 THEN Phases ELSE {1, 2}
    /\ LET ok == IsOpen(phase)
       IN /\ IF ok THEN
                 /\ controlDirty' = TRUE
                 /\ catalogDirty' = TRUE
             ELSE
                 /\ UNCHANGED <<controlDirty, catalogDirty>>
          /\ result' = Bit(ok)
          /\ expected' = Bit(ok)
    /\ event' = <<4, phase, 0, 0>>
    /\ UNCHANGED <<scenario, active, draining, lastSeq, reactivated>>
    /\ observation' = Projection'

ResetLock ==
    /\ active' = 0
    /\ draining' = {}
    /\ lastSeq' = [s \in Senders |-> 0]
    /\ controlDirty' = FALSE
    /\ catalogDirty' = FALSE
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<5, 0, 0, 0>>
    /\ UNCHANGED <<scenario, reactivated>>
    /\ observation' = Projection'

Next ==
    (\E phase \in Phases : ReconcilePhase(phase))
    \/ (\E phase \in Phases, sender \in Senders, seq \in Seqs : DeliverHint(phase, sender, seq))
    \/ (\E phase \in Phases : ExpireDrain(phase))
    \/ (\E phase \in Phases : LagEvent(phase))
    \/ ResetLock

Spec == Init /\ [][Next]_vars /\ \A p \in Phases : WF_vars(ExpireDrain(p))

TypeOK ==
    /\ scenario \in 0..1
    /\ active \in 0..3
    /\ draining \subseteq Phases
    /\ lastSeq \in [Senders -> 0..3]
    /\ controlDirty \in BOOLEAN
    /\ catalogDirty \in BOOLEAN
    /\ reactivated \in BOOLEAN
    /\ result \in -1..1
    /\ expected \in -1..1
    /\ observation = Projection

ResultsMatchOracle == result = expected

TopicDisjointness ==
    /\ active \in 0..3
    /\ (active # 0 => active \notin draining)
    /\ (active = 0 => draining = {})

GossipSafetyTransitions ==
    [][
        \* Zero replay or stale sequence accepted
        /\ ((event'[1] = 2 /\ event'[4] <= lastSeq[event'[3]])
            => (result' = 0 /\ lastSeq' = lastSeq /\ controlDirty' = controlDirty /\ catalogDirty' = catalogDirty))
        \* Closed/expired/reset topics never accept hints or set dirty flags
        /\ ((event'[1] \in {2, 4} /\ ~IsOpen(event'[2]))
            => (result' = 0 /\ lastSeq' = lastSeq /\ controlDirty' = controlDirty /\ catalogDirty' = catalogDirty))
        \* Lag on an active or draining topic always sets full_dirty
        /\ ((event'[1] = 4 /\ IsOpen(event'[2]))
            => (result' = 1 /\ controlDirty' = TRUE /\ catalogDirty' = TRUE))
        \* ResetLock clears active, draining, watermarks, and dirty flags
        /\ (event'[1] = 5
            => (active' = 0 /\ draining' = {} /\ lastSeq'[0] = 0 /\ lastSeq'[1] = 0
                /\ ~controlDirty' /\ ~catalogDirty'))
        \* Watermarks are monotonic except on ResetLock
        /\ (event'[1] # 5 => (lastSeq'[0] >= lastSeq[0] /\ lastSeq'[1] >= lastSeq[1]))
    ]_vars

DrainsEventuallyExpire ==
    draining # {} ~> draining = {}
=============================================================================
