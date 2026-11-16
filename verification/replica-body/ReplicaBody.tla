---------------------------- MODULE ReplicaBody ----------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 One qualified, immutable file selection, including nested and empty cases. Hashes,
 AEAD, manifest geometry and source/control evidence are abstract inputs;
 their independent implementations are not proved here. A valid supply only
 stages ciphertext. Ordinary object publication and the original retention
 journal must complete before acknowledgement. Cache hits still authenticate
 actual bytes; unindexed crash bytes do not count as durable cache entries.

 Fourteen finite workloads cover ordinary/empty bodies, cached roots, physical
 leftovers, one failed object publication, both index-commit failure sides,
 explicit closure, cold reopen, closure inside object/index publication,
 a range selecting three of five nested objects, and empty byte intervals.
 Objects denotes only the selected closure, not every object in the file.
 One interruption is a workload bound, not a production limit. Recovery may
 reconcile its original uncertain transaction but never revive an old round.
 Fair valid delivery and recovery establish only finite runtime acquisition,
 not a cryptographic proof, full Rust refinement, durable save or protection.
 Rust replay additionally observes original kernel qualification invalidation;
 service IO barriers and arbitrary executor scheduling remain separate.
**************************************************************************)

VARIABLES scenario, durable, physical, acknowledged, position, pending, requested,
          retained, blocked, uncertain, change, fresh, sessionOpen, completed,
          commits, event, result, value, expected, expectedValue, observation
vars == <<scenario, durable, physical, acknowledged, position, pending, requested,
          retained, blocked, uncertain, change, fresh, sessionOpen, completed,
          commits, event, result, value, expected, expectedValue, observation>>

Scenarios == 0..13
Count == IF scenario \in {12, 13} THEN 0 ELSE IF scenario = 11 THEN 3
    ELSE IF scenario = 1 THEN 1 ELSE 2
Objects == 0..(Count - 1)
FileObjects == IF scenario \in {11, 12, 13} THEN 0..4 ELSE Objects
Bit(b) == IF b THEN 1 ELSE 0
Mask(objects) == Bit(0 \in objects) + 2 * Bit(1 \in objects) + 4 * Bit(2 \in objects)
RoundLive == sessionOpen /\ (scenario \notin {5, 6, 8} \/ change = 0 \/ fresh)
Usable == ~blocked /\ RoundLive
ResponseOK(kind) == kind = 0
ExpectedLive == sessionOpen /\ ~(scenario \in {5, 6, 8} /\ change = 1 /\ ~fresh)

AdvanceResult(kind) == IF blocked THEN 9 ELSE IF ~RoundLive THEN 10
    ELSE IF pending # -1 THEN IF kind = 0 THEN 2
        ELSE CASE scenario = 4 -> 6 [] scenario = 5 -> 7 [] scenario = 6 -> 8 [] OTHER -> 10
    ELSE IF position = Count THEN 4 ELSE IF position \in durable THEN 2 ELSE 1
SupplyResult(kind, object) == IF blocked THEN 9 ELSE IF ~RoundLive THEN 10
    ELSE IF ~ResponseOK(kind) THEN 0
    ELSE IF pending # -1 THEN IF pending = object THEN 3 ELSE IF retained = object THEN 2 ELSE 0
    ELSE IF requested = object THEN 3 ELSE IF retained = object THEN 2 ELSE 0

\* Public oracle, stated independently of the mutable scheduler predicates.
ExpectedAdvance(kind) == IF blocked THEN <<9, -1>> ELSE IF ~ExpectedLive THEN <<10, -1>>
    ELSE IF pending >= 0 THEN IF kind = 0 THEN <<2, pending>>
        ELSE IF scenario = 4 THEN <<6, -1>> ELSE IF scenario = 5 THEN <<7, -1>>
        ELSE IF scenario = 6 THEN <<8, -1>> ELSE <<10, -1>>
    ELSE IF position >= Count THEN <<4, -1>>
    ELSE IF position \in durable THEN <<2, position>> ELSE <<1, position>>
ExpectedSupply(kind, object) == IF blocked THEN <<9, -1>> ELSE IF ~ExpectedLive THEN <<10, -1>>
    ELSE IF kind = 1 THEN <<0, -1>>
    ELSE IF pending >= 0 THEN IF object = pending THEN <<3, -1>>
        ELSE IF object = retained THEN <<2, object>> ELSE <<0, -1>>
    ELSE IF object = requested THEN <<3, -1>>
    ELSE IF object = retained THEN <<2, object>> ELSE <<0, -1>>

Projection == <<IF blocked THEN -1 ELSE Mask(durable), Mask(acknowledged), Bit(blocked),
    Bit(Usable), change, Bit(fresh), Bit(completed), pending, result, value, commits,
    IF pending = -1 /\ requested # -1 THEN position ELSE -1>>

Init == /\ scenario \in Scenarios
    /\ durable = (IF scenario = 2 THEN {0} ELSE {})
    /\ physical = (IF scenario \in {2, 3} THEN {0} ELSE {})
    /\ acknowledged = {} /\ position = 0 /\ pending = -1 /\ requested = -1 /\ retained = -1
    /\ blocked = FALSE /\ uncertain = -1 /\ change = 0 /\ fresh = FALSE
    /\ sessionOpen = TRUE /\ completed = FALSE /\ commits = 0
    /\ event = <<0, scenario, 0, 0>> /\ result = -1 /\ value = -1
    /\ expected = -1 /\ expectedValue = -1 /\ observation = Projection

Advance(kind) == /\ kind \in {0, 1}
    /\ (kind = 1 => scenario \in {4, 5, 6, 9, 10} /\ change = 0 /\ Usable /\ pending # -1)
    /\ LET publishing == Usable /\ pending # -1
           cached == Usable /\ pending = -1 /\ position < Count /\ position \in durable
           failing == publishing /\ kind = 1
           wroteBytes == publishing /\ ~(failing /\ scenario = 4)
           wroteIndex == publishing /\ (~failing \/ scenario \in {6, 10})
           attemptedIndex == publishing /\ (~failing \/ scenario \in {5, 6, 10})
           answer == AdvanceResult(kind)
           object == IF pending # -1 THEN pending ELSE position
       IN /\ physical' = (IF wroteBytes THEN physical \cup {pending} ELSE physical)
          /\ durable' = (IF wroteIndex THEN durable \cup {pending} ELSE durable)
          /\ acknowledged' = (IF answer = 2 THEN acknowledged \cup {object} ELSE acknowledged)
          /\ position' = position + Bit(cached)
          /\ pending' = (IF publishing /\ ~failing THEN -1 ELSE pending)
          /\ requested' = (IF Usable /\ answer = 1 THEN position
              ELSE IF Usable /\ answer = 2 THEN -1 ELSE requested)
          /\ retained' = (IF Usable /\ answer = 2 THEN object ELSE retained)
          /\ blocked' = (blocked \/ (failing /\ scenario \in {5, 6}))
          /\ uncertain' = (IF failing /\ scenario \in {5, 6} THEN pending ELSE uncertain)
          /\ sessionOpen' = (sessionOpen /\ ~(failing /\ scenario \in {9, 10}))
          /\ change' = (IF failing THEN 1 ELSE change)
          /\ completed' = (completed \/ answer = 4)
          /\ commits' = commits + Bit(attemptedIndex)
          /\ result' = answer /\ value' = (IF answer \in {1, 2} THEN object ELSE -1)
    /\ UNCHANGED <<scenario, fresh>>
    /\ expected' = ExpectedAdvance(kind)[1] /\ expectedValue' = ExpectedAdvance(kind)[2]
    /\ event' = <<1, kind, 0, 0>> /\ observation' = Projection'

Supply(kind, object) == /\ kind \in {0, 1} /\ object \in Objects
    /\ LET answer == SupplyResult(kind, object)
           staging == Usable /\ ResponseOK(kind) /\ pending = -1 /\ requested = object
       IN /\ pending' = (IF staging THEN object ELSE pending)
          /\ position' = position + Bit(staging)
          /\ acknowledged' = (IF answer = 2 THEN acknowledged \cup {object} ELSE acknowledged)
          /\ result' = answer /\ value' = (IF answer = 2 THEN object ELSE -1)
    /\ UNCHANGED <<scenario, durable, physical, requested, retained, blocked, uncertain,
        change, fresh, sessionOpen, completed, commits>>
    /\ expected' = ExpectedSupply(kind, object)[1] /\ expectedValue' = ExpectedSupply(kind, object)[2]
    /\ event' = <<2, kind, object, 0>> /\ observation' = Projection'

Close == /\ scenario \in {7, 13} /\ change = 0
    /\ sessionOpen' = FALSE /\ change' = 1
    /\ UNCHANGED <<scenario, durable, physical, acknowledged, position, pending, requested,
        retained, blocked, uncertain, fresh, completed, commits>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<3, 0, 0, 0>> /\ observation' = Projection'

ColdProbe ==
    /\ UNCHANGED <<scenario, durable, physical, acknowledged, position, pending, requested,
        retained, blocked, uncertain, change, fresh, sessionOpen, completed, commits>>
    /\ result' = 5 /\ value' = Mask(durable) + 4 * Mask(physical)
    /\ expected' = 5 /\ expectedValue' = Mask(durable) + 4 * Mask(physical)
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Recover == /\ blocked /\ uncertain \in Objects
    /\ durable' = durable \cup {uncertain} /\ blocked' = FALSE /\ uncertain' = -1
    /\ commits' = commits + Bit(uncertain \notin durable)
    /\ UNCHANGED <<scenario, physical, acknowledged, position, pending, requested,
        retained, change, fresh, sessionOpen, completed>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

ColdRestart == /\ scenario = 8 /\ change = 0 /\ change' = 1
    /\ UNCHANGED <<scenario, durable, physical, acknowledged, position, pending, requested,
        retained, blocked, uncertain, fresh, sessionOpen, completed, commits>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<6, 0, 0, 0>> /\ observation' = Projection'

FreshRound == /\ change = 1 /\ scenario # 4 /\ ~blocked /\ ~fresh
    /\ fresh' = TRUE /\ sessionOpen' = TRUE /\ completed' = FALSE
    /\ position' = 0 /\ pending' = -1 /\ requested' = -1 /\ retained' = -1
    /\ UNCHANGED <<scenario, durable, physical, acknowledged, blocked, uncertain, change, commits>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<7, 0, 0, 0>> /\ observation' = Projection'

OldRound(kind) == /\ fresh /\ kind \in {0, 1}
    /\ UNCHANGED <<scenario, durable, physical, acknowledged, position, pending, requested,
        retained, blocked, uncertain, change, fresh, sessionOpen, completed, commits>>
    /\ result' = 10 /\ value' = -1 /\ expected' = 10 /\ expectedValue' = -1
    /\ event' = <<8, kind, 0, 0>> /\ observation' = Projection'

Deliver == requested \in Objects /\ pending = -1 /\ Supply(0, requested)
Next == (\E kind \in {0, 1} : Advance(kind) \/ OldRound(kind))
    \/ (\E kind \in {0, 1}, object \in 0..2 : Supply(kind, object))
    \/ Close \/ ColdProbe \/ Recover \/ ColdRestart \/ FreshRound
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance(0)) /\ WF_vars(Deliver)
    /\ WF_vars(Recover) /\ WF_vars(FreshRound)

TypeOK == /\ scenario \in Scenarios /\ durable \subseteq Objects /\ physical \subseteq Objects
    /\ acknowledged \subseteq Objects /\ position \in 0..Count
    /\ pending \in {-1} \cup Objects /\ requested \in {-1} \cup FileObjects
    /\ retained \in {-1} \cup Objects /\ uncertain \in {-1} \cup Objects
    /\ blocked \in BOOLEAN /\ fresh \in BOOLEAN /\ sessionOpen \in BOOLEAN /\ completed \in BOOLEAN
    /\ change \in {0, 1} /\ commits \in 0..3 /\ result \in -1..10 /\ value \in -1..35
    /\ observation = Projection
LastResultMatchesOracle == <<result, value>> = <<expected, expectedValue>>
RequestsStayInSelection == requested = -1 \/ requested \in Objects
IndexRequiresPublishedBytes == durable \subseteq physical
AcknowledgementRequiresIndex == acknowledged \subseteq durable
StagingIsNotAcknowledgement == pending # -1 => pending \notin acknowledged
CompletionRequiresSelectedBody == completed => durable = Objects /\ pending = -1 /\ position = Count
RejectionsCannotAdvance == [][event'[1] \in {1, 2} /\ result' \in {0, 9, 10}
    => UNCHANGED <<acknowledged, position>>]_vars
RecoveryReconcilesOriginal == [][event'[1] = 5 => uncertain \in durable']_vars
FairBodyProgress == <>[](RoundLive /\ completed)
=============================================================================
