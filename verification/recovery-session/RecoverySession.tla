------------------------- MODULE RecoverySession -------------------------
EXTENDS Integers

(**************************************************************************
 One known user, one runtime challenge, and one connection. Scenario 0 checks
 healthy delivery; scenario 1 begins with a forked identity and allows each
 original owner to invalidate the qualification before/after completion.
 Fresh challenges, root signatures and transport endpoint authentication are
 abstract. No device registration, unique head, domain right, backup grant,
 original acceptance, storage, QUIC or complete Rust refinement is modeled.
**************************************************************************)

VARIABLES scenario, stage, disturbed, locked, heads, event, result, observation
vars == <<scenario, stage, disturbed, locked, heads, event, result, observation>>
Bit(value) == IF value THEN 1 ELSE 0
Live == stage \in {1, 2} /\ disturbed = 0
Projection == <<stage, Bit(Live), Bit(locked), disturbed,
    Bit(stage = 2 /\ Live), scenario, Bit(stage # 0 /\ ~Live), result, heads, 0, 0>>

Init == /\ scenario \in 0..1
    /\ stage = 0 /\ disturbed = 0 /\ locked = FALSE /\ heads = 0
    /\ event = <<0, scenario, 0, 0>> /\ result = -1
    /\ observation = Projection

Begin == /\ stage = 0
    /\ stage' = 1 /\ heads' = 0 /\ result' = 1
    /\ UNCHANGED <<scenario, disturbed, locked>>
    /\ event' = <<1, 0, 0, 0>> /\ observation' = Projection'

\* exact; profile, user, verifier, prover, role, nonce substitutions;
\* wrong root, wrong signing purpose, malformed signature, foreign kernel.
Kinds == IF scenario = 0 THEN {0} ELSE 0..10
Finish(kind) == /\ stage = 1 /\ kind \in Kinds
    /\ LET accepted == Live /\ kind = 0
       IN /\ stage' = (IF accepted THEN 2 ELSE 3)
          /\ result' = Bit(accepted)
    /\ heads' = 0
    /\ UNCHANGED <<scenario, disturbed, locked>>
    /\ event' = <<2, kind, 0, 0>> /\ observation' = Projection'

\* own retained original, foreign user, unknown original, other connection.
Read(kind) == /\ stage = 2 /\ kind \in 0..3
    /\ heads' = 0
    /\ result' = Bit(Live /\ kind = 0)
    /\ UNCHANGED <<scenario, stage, disturbed, locked>>
    /\ event' = <<3, kind, 0, 0>> /\ observation' = Projection'

\* owner close/drop, lock, identity update, connection close, kernel drop,
\* connection owner drop. At most one disturbance per bounded execution.
Invalidate(kind) == /\ scenario = 1 /\ disturbed = 0
    /\ stage \in {1, 2} /\ kind \in 0..5
    /\ disturbed' = kind + 1
    /\ locked' = (kind = 1)
    /\ stage' = (IF kind = 0 THEN 3 ELSE stage)
    /\ heads' = 0
    /\ result' = 1
    /\ UNCHANGED scenario
    /\ event' = <<4, kind, 0, 0>> /\ observation' = Projection'

Unlock == /\ locked
    /\ locked' = FALSE /\ heads' = 0 /\ result' = 1
    /\ UNCHANGED <<scenario, stage, disturbed>>
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

\* bound connection, other connection.
Heads(kind) == /\ stage = 2 /\ kind \in 0..1
    /\ LET ok == Live /\ kind = 0
       IN /\ heads' = (IF ok THEN (IF scenario = 0 THEN 1 ELSE 2) ELSE 0)
          /\ result' = Bit(ok)
    /\ UNCHANGED <<scenario, stage, disturbed, locked>>
    /\ event' = <<6, kind, 0, 0>> /\ observation' = Projection'

Next == Begin \/ (\E kind \in 0..10 : Finish(kind))
    \/ (\E kind \in 0..3 : Read(kind))
    \/ (\E kind \in 0..5 : Invalidate(kind)) \/ Unlock
    \/ (\E kind \in 0..1 : Heads(kind))
Spec == Init /\ [][Next]_vars /\ WF_vars(Begin) /\ WF_vars(Finish(0))
TypeOK == /\ scenario \in 0..1 /\ stage \in 0..3
    /\ disturbed \in 0..6 /\ locked \in BOOLEAN /\ heads \in 0..2 /\ result \in -1..1
    /\ observation = Projection

OnlyExactRootProofQualifies == [][(event'[1] = 2 /\ stage' = 2)
    => (stage = 1 /\ disturbed = 0 /\ event'[2] = 0)]_vars
EveryFinishConsumesChallenge == [][event'[1] = 2 => stage' \in {2, 3}]_vars
OwnOriginalOnly == [][(event'[1] = 3 /\ result' = 1)
    => (stage = 2 /\ disturbed = 0 /\ event'[2] = 0)]_vars
ReadNeverChangesQualification == [][event'[1] = 3
    => UNCHANGED <<stage, disturbed, locked>>]_vars
HeadsMatchesLiveIdentity == [][event'[1] = 6 =>
    /\ heads' = (IF (Live /\ event'[2] = 0) THEN (IF scenario = 0 THEN 1 ELSE 2) ELSE 0)
    /\ result' = Bit(Live /\ event'[2] = 0)]_vars
HeadsNeverChangesQualification == [][event'[1] = 6
    => UNCHANGED <<stage, disturbed, locked>>]_vars
InvalidationEndsQualification == [][event'[1] = 4 => ~Live']_vars
OldQualificationNeverRevives == [][disturbed # 0 => ~Live']_vars
HealthyDeliveryProgress == scenario = 0 => <>(stage = 2)
=============================================================================
