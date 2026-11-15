--------------------------- MODULE ReplicaDemand ---------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 Two qualified body rounds already request the same missing root in one
 installation session. Coordination owns neither ciphertext nor authority.
 Cancellation/drop withdraws one interest; a transfer owns no consumer.
 Recovery replaces the runtime registry, leaving old rounds stale. Individual
 qualification, publication, cryptography and arbitrary thread schedules are
 separate scopes. Fair local claiming promises only scheduling responsibility,
 not delivery, availability, persistence or full Rust refinement.
 Rust replay binds the two rounds to independent authenticated connection
 instances and rejects cross-connection substitution before claiming. The
 shared demand itself remains source-neutral; real distinct-device handoff
 and transport cancellation have separate network regression coverage.
**************************************************************************)

VARIABLES owned, flights, changed, event, result, value, expected, observation
vars == <<owned, flights, changed, event, result, value, expected, observation>>
Consumers == 0..1
Bit(b) == IF b THEN 1 ELSE 0
Mask(values) == Bit(0 \in values) + 2 * Bit(1 \in values)
CanClaim == flights = {}
DemandLive == ~changed /\ owned # {}
Needed == IF DemandLive THEN Mask(flights) ELSE 0
Projection == <<Mask(owned), Mask(flights), Bit(changed), Needed, result, value>>

Init == /\ owned = Consumers /\ flights = {} /\ changed = FALSE
    /\ result = -1 /\ value = -1 /\ expected = -1
    /\ event = <<0, 0, 0, 0>> /\ observation = Projection

Claim(consumer) == /\ consumer \in owned
    /\ LET answer == IF changed THEN 0 ELSE IF CanClaim THEN 1 ELSE 2
       IN /\ flights' = (IF answer = 1 THEN flights \cup {consumer} ELSE flights)
          /\ result' = answer
    /\ expected' = (IF changed THEN 0 ELSE IF flights = {} THEN 1 ELSE 2)
    /\ value' = consumer /\ event' = <<1, consumer, 0, 0>>
    /\ UNCHANGED <<owned, changed>> /\ observation' = Projection'

Cancel(consumer, kind) == /\ consumer \in owned /\ kind \in {0, 1}
    /\ owned' = owned \ {consumer}
    /\ UNCHANGED <<flights, changed>>
    /\ result' = 3 /\ expected' = 3 /\ value' = consumer
    /\ event' = <<2, consumer, kind, 0>> /\ observation' = Projection'

Release(consumer) == /\ consumer \in flights
    /\ flights' = flights \ {consumer}
    /\ UNCHANGED <<owned, changed>>
    /\ result' = 3 /\ expected' = 3 /\ value' = consumer
    /\ event' = <<3, consumer, 0, 0>> /\ observation' = Projection'

Recover == /\ ~changed /\ changed' = TRUE
    /\ UNCHANGED <<owned, flights>>
    /\ result' = 3 /\ expected' = 3 /\ value' = -1
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Probe == /\ UNCHANGED <<owned, flights, changed>>
    /\ result' = 3 /\ expected' = 3 /\ value' = Needed
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Next == (\E consumer \in Consumers : Claim(consumer) \/ Release(consumer)
    \/ (\E kind \in {0, 1} : Cancel(consumer, kind))) \/ Recover \/ Probe
Spec == Init /\ [][Next]_vars /\ WF_vars(Claim(0)) /\ WF_vars(Claim(1))

TypeOK == /\ owned \subseteq Consumers /\ flights \subseteq Consumers
    /\ changed \in BOOLEAN /\ result \in -1..3 /\ value \in -1..3
    /\ observation = Projection
LastResultMatchesOracle == result = expected
OneTransferPerObject == Cardinality(flights) <= 1
TransferDoesNotOwnDemand == owned = {} => Needed = 0
RecoveryInvalidatesOldTransfers == changed => Needed = 0
DemandObservationMatchesOracle == Needed = (IF changed \/ owned = {} THEN 0 ELSE Mask(flights))
CancellationIsLocal == [][event'[1] = 2 => owned' = owned \ {event'[2]}]_vars
ReleaseFreesTheTransfer == [][event'[1] = 3 => flights' = flights \ {event'[2]}]_vars
FairScheduling == (owned # {} /\ ~changed) ~> (flights # {} \/ owned = {} \/ changed)
=============================================================================
