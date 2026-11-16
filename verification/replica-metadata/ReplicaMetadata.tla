-------------------------- MODULE ReplicaMetadata --------------------------
EXTENDS Integers, FiniteSets, Sequences

(**************************************************************************
 A head-only fetch of the three-fact chain 0 <- 1 <- 2. Pending originals are
 ciphertext in one disposable round; only the original candidate transaction
 can extend durable metadata. Facts, signatures, source disclosure and local
 control/material are qualified inputs. Hash-addressed dependencies are
 collision-free and acyclic. This is neither a cryptographic proof nor full
 Rust refinement, network bootstrap, inventory completeness or body recovery.

 Eight finite workloads: healthy delivery, session closure, one failure before
 commit, one lost receipt after commit, cold restart, and an already retained
 root, a requested ancestor arriving through another intake, and an untouched
 head seed arriving through another intake. A queued retained seed yields once
 before completion; arbitrary-width dependency queues are a Rust test scope.
 Requests/responses may repeat; responses may be unsolicited or carry
 the wrong original. Failures cover both supplied and buffered originals.
 Cold probes inspect only committed records. In-process recovery additionally
 reconciles the original uncertain transaction, invalidating the old round.
 Reauthentication starts a fresh round; the old one cannot be revived.

 Rust replay derives initial and renewed head seeds from one persistent file
 wish and checks that metadata completion never ends it. That static binding
 is not a model of arbitrary private tasks or combined body/network scheduling.
 It also observes original kernel-scope invalidation without changing this
 projection. Service IO barriers and arbitrary executor scheduling are separate.

 The bounded workload permits one interruption, not an implementation limit.
 Fair valid delivery and local recovery guarantee metadata completion, never
 full synchronization, body availability, shared confirmation or protection.
**************************************************************************)

VARIABLES scenario, durable, acknowledged, pending, requested, asked, seedQueued,
          blocked, uncertain, change, fresh, sessionOpen, completed, commits,
          event, result, value, expected, expectedValue, observation
vars == <<scenario, durable, acknowledged, pending, requested, asked, seedQueued,
          blocked, uncertain, change, fresh, sessionOpen, completed, commits,
          event, result, value, expected, expectedValue, observation>>

Facts == 0..2
Scenarios == 0..7
Bit(b) == IF b THEN 1 ELSE 0
Mask(facts) == Bit(0 \in facts) + 2 * Bit(1 \in facts) + 4 * Bit(2 \in facts)
Top == IF Len(pending) = 0 THEN -1 ELSE pending[Len(pending)]
ParentsPresent(fact) == fact = 0 \/ fact - 1 \in durable
RoundLive == sessionOpen /\ (change = 0 \/ fresh)
Usable == ~blocked /\ RoundLive
ResponseOK(kind, fact) == kind # 1 /\ fact \in asked
AdvanceRetains == requested = -1 /\ Top # -1 /\ ParentsPresent(Top)
RequestArrived == requested # -1 /\ requested \in durable
SeedArrived == requested = -1 /\ Top = -1 /\ seedQueued /\ 2 \in durable
Wanted == IF requested # -1 THEN requested
    ELSE IF Top # -1 THEN IF ParentsPresent(Top) THEN Top ELSE Top - 1
    ELSE IF seedQueued THEN 2 ELSE -1
AdvanceResult(failing) == IF blocked THEN 6 ELSE IF ~RoundLive THEN 7
    ELSE IF RequestArrived \/ SeedArrived THEN 2
    ELSE IF AdvanceRetains THEN IF failing THEN 6 + scenario ELSE 2
    ELSE IF Wanted = -1 THEN 4 ELSE 1
SupplyResult(kind, fact) == IF blocked THEN 6 ELSE IF ~RoundLive THEN 7
    ELSE IF ~ResponseOK(kind, fact) THEN 0
    ELSE IF requested = fact THEN IF ~ParentsPresent(fact) THEN 3
        ELSE IF kind = 2 THEN 6 + scenario ELSE 2
    ELSE IF fact \in durable THEN 2
    ELSE IF fact \in {pending[i] : i \in 1..Len(pending)} THEN 3 ELSE 0

\* Separately stated public oracle, including rejection precedence. It does
\* not treat buffering or a new connection as durable or live qualification.
ExpectedLive == sessionOpen /\ ~(change = 1 /\ ~fresh)
ExpectedAdvance(kind) == IF blocked THEN <<6, -1>>
    ELSE IF ~ExpectedLive THEN <<7, -1>>
    ELSE IF requested # -1 THEN IF requested \in durable THEN <<2, requested>> ELSE <<1, requested>>
    ELSE IF Len(pending) = 0 THEN IF seedQueued
        THEN <<IF 2 \in durable THEN 2 ELSE 1, 2>> ELSE <<4, -1>>
    ELSE LET fact == pending[Len(pending)]
         IN IF fact > 0 /\ fact - 1 \notin durable THEN <<1, fact - 1>>
            ELSE IF kind = 1 THEN <<6 + scenario, -1>> ELSE <<2, fact>>
ExpectedSupply(kind, fact) == IF blocked THEN <<6, -1>>
    ELSE IF ~ExpectedLive THEN <<7, -1>>
    ELSE IF kind = 1 \/ fact \notin asked THEN <<0, -1>>
    ELSE IF requested = fact THEN
        IF fact > 0 /\ fact - 1 \notin durable THEN <<3, -1>>
        ELSE IF kind = 2 THEN <<6 + scenario, -1>> ELSE <<2, fact>>
    ELSE IF fact \in durable THEN <<2, fact>>
    ELSE IF \E i \in 1..Len(pending) : pending[i] = fact THEN <<3, -1>>
    ELSE <<0, -1>>

Projection == <<IF blocked THEN -1 ELSE Mask(durable), Mask(acknowledged),
    Bit(blocked), Bit(RoundLive), change, Bit(fresh), Bit(completed),
    Bit(sessionOpen), result, value, commits>>

Init == /\ scenario \in Scenarios
    /\ durable = (IF scenario = 5 THEN {0} ELSE {}) /\ acknowledged = {}
    /\ pending = <<>> /\ requested = -1 /\ asked = {} /\ seedQueued = TRUE
    /\ blocked = FALSE /\ uncertain = -1 /\ change = 0 /\ fresh = FALSE
    /\ sessionOpen = TRUE /\ completed = FALSE /\ commits = 0
    /\ event = <<0, scenario, 0, 0>> /\ result = -1 /\ value = -1
    /\ expected = -1 /\ expectedValue = -1 /\ observation = Projection

Advance(kind) == /\ kind \in {0, 1}
    /\ (kind = 1 => scenario \in {2, 3} /\ change = 0 /\ Usable /\ AdvanceRetains)
    /\ LET retaining == Usable /\ AdvanceRetains
           failing == retaining /\ kind = 1
           arrived == Usable /\ (RequestArrived \/ SeedArrived)
           fetching == Usable /\ ~AdvanceRetains /\ ~RequestArrived /\ ~SeedArrived /\ Wanted # -1
           answer == AdvanceResult(failing)
       IN /\ durable' = (IF retaining /\ (~failing \/ scenario = 3) THEN durable \cup {Top} ELSE durable)
          /\ acknowledged' = (IF arrived THEN acknowledged \cup {Wanted}
              ELSE IF retaining /\ ~failing THEN acknowledged \cup {Top} ELSE acknowledged)
          /\ pending' = (IF retaining /\ ~failing THEN SubSeq(pending, 1, Len(pending) - 1) ELSE pending)
          /\ requested' = (IF arrived THEN -1 ELSE IF fetching THEN Wanted ELSE requested)
          /\ asked' = (IF fetching THEN asked \cup {Wanted} ELSE asked)
          /\ seedQueued' = (seedQueued /\ ~(Usable /\ requested = -1 /\ Top = -1))
          /\ blocked' = (blocked \/ failing)
          /\ uncertain' = (IF failing THEN Top ELSE uncertain)
          /\ change' = (IF failing THEN 1 ELSE change)
          /\ completed' = (completed \/ (Usable /\ answer = 4))
          /\ commits' = commits + Bit(retaining)
          /\ result' = answer /\ value' = (IF answer \in {1, 2} THEN Wanted ELSE -1)
    /\ UNCHANGED <<scenario, fresh, sessionOpen>>
    /\ expected' = ExpectedAdvance(kind)[1] /\ expectedValue' = ExpectedAdvance(kind)[2]
    /\ event' = <<1, kind, 0, 0>> /\ observation' = Projection'

Supply(kind, fact) == /\ kind \in 0..2 /\ fact \in Facts
    /\ (kind = 2 => scenario \in {2, 3} /\ change = 0 /\ Usable
        /\ requested = fact /\ fact \notin durable /\ ParentsPresent(fact))
    /\ LET received == Usable /\ ResponseOK(kind, fact) /\ requested = fact
           retaining == received /\ fact \notin durable /\ ParentsPresent(fact)
           failing == retaining /\ kind = 2
           buffering == Usable /\ ResponseOK(kind, fact) /\ requested = fact /\ ~ParentsPresent(fact)
           answer == SupplyResult(kind, fact)
       IN /\ durable' = (IF retaining /\ (~failing \/ scenario = 3) THEN durable \cup {fact} ELSE durable)
          /\ acknowledged' = (IF answer = 2 THEN acknowledged \cup {fact} ELSE acknowledged)
          /\ pending' = (IF buffering THEN Append(pending, fact) ELSE pending)
          /\ requested' = (IF received /\ ~failing THEN -1 ELSE requested)
          /\ blocked' = (blocked \/ failing)
          /\ uncertain' = (IF failing THEN fact ELSE uncertain)
          /\ change' = (IF failing THEN 1 ELSE change)
          /\ commits' = commits + Bit(retaining)
          /\ result' = answer /\ value' = (IF answer = 2 THEN fact ELSE -1)
    /\ UNCHANGED <<scenario, asked, seedQueued, fresh, sessionOpen, completed>>
    /\ expected' = ExpectedSupply(kind, fact)[1] /\ expectedValue' = ExpectedSupply(kind, fact)[2]
    /\ event' = <<2, kind, fact, 0>> /\ observation' = Projection'

Close == /\ scenario = 1 /\ change = 0
    /\ sessionOpen' = FALSE /\ change' = 1
    /\ UNCHANGED <<scenario, durable, acknowledged, pending, requested, asked, seedQueued,
        blocked, uncertain, fresh, completed, commits>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<3, 0, 0, 0>> /\ observation' = Projection'

ColdProbe ==
    /\ UNCHANGED <<scenario, durable, acknowledged, pending, requested, asked, seedQueued,
        blocked, uncertain, change, fresh, sessionOpen, completed, commits>>
    /\ result' = 5 /\ value' = Mask(durable) /\ expected' = 5 /\ expectedValue' = Mask(durable)
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Recover == /\ blocked /\ uncertain \in Facts
    /\ durable' = durable \cup {uncertain} /\ blocked' = FALSE /\ uncertain' = -1
    /\ commits' = commits + Bit(scenario = 2)
    /\ UNCHANGED <<scenario, acknowledged, pending, requested, asked, seedQueued, change, fresh, sessionOpen, completed>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

ColdRestart == /\ scenario = 4 /\ change = 0 /\ change' = 1
    /\ UNCHANGED <<scenario, durable, acknowledged, pending, requested, asked, seedQueued,
        blocked, uncertain, fresh, sessionOpen, completed, commits>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<6, 0, 0, 0>> /\ observation' = Projection'

FreshRound == /\ change = 1 /\ ~blocked /\ ~fresh
    /\ fresh' = TRUE /\ sessionOpen' = TRUE /\ completed' = FALSE
    /\ pending' = <<>> /\ requested' = -1 /\ asked' = {} /\ seedQueued' = (2 \notin durable)
    /\ UNCHANGED <<scenario, durable, acknowledged, blocked, uncertain, change, commits>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<7, 0, 0, 0>> /\ observation' = Projection'

OldRound(kind) == /\ fresh /\ kind \in {0, 1}
    /\ UNCHANGED <<scenario, durable, acknowledged, pending, requested, asked, seedQueued,
        blocked, uncertain, change, fresh, sessionOpen, completed, commits>>
    /\ result' = 7 /\ value' = -1 /\ expected' = 7 /\ expectedValue' = -1
    /\ event' = <<8, kind, 0, 0>> /\ observation' = Projection'

RetainElsewhere == /\ Usable
    /\ ((scenario = 6 /\ requested = 0 /\ 0 \notin durable)
        \/ (scenario = 7 /\ seedQueued /\ Top = -1 /\ requested = -1 /\ durable = {}))
    /\ durable' = (IF scenario = 6 THEN durable \cup {0} ELSE Facts)
    /\ commits' = commits + (IF scenario = 6 THEN 1 ELSE 3)
    /\ UNCHANGED <<scenario, acknowledged, pending, requested, asked, seedQueued,
        blocked, uncertain, change, fresh, sessionOpen, completed>>
    /\ result' = 5 /\ value' = -1 /\ expected' = 5 /\ expectedValue' = -1
    /\ event' = <<9, 0, 0, 0>> /\ observation' = Projection'

Deliver == requested \in Facts /\ Supply(0, requested)
Next == (\E kind \in {0, 1} : Advance(kind) \/ OldRound(kind))
    \/ (\E kind \in 0..2, fact \in Facts : Supply(kind, fact))
    \/ Close \/ ColdProbe \/ Recover \/ ColdRestart \/ FreshRound \/ RetainElsewhere
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance(0)) /\ WF_vars(Deliver)
    /\ WF_vars(Recover) /\ WF_vars(FreshRound)

TypeOK == /\ scenario \in Scenarios /\ durable \subseteq Facts /\ acknowledged \subseteq Facts
    /\ pending \in Seq(Facts) /\ Len(pending) <= 3
    /\ requested \in {-1} \cup Facts /\ asked \subseteq Facts /\ uncertain \in {-1} \cup Facts
    /\ blocked \in BOOLEAN /\ fresh \in BOOLEAN /\ sessionOpen \in BOOLEAN /\ completed \in BOOLEAN
    /\ seedQueued \in BOOLEAN
    /\ change \in {0, 1} /\ commits \in 0..4 /\ result \in -1..9 /\ value \in -1..7
    /\ observation = Projection
LastResultMatchesOracle == <<result, value>> = <<expected, expectedValue>>
DurableMetadataIsCausallyClosed == \A fact \in durable : ParentsPresent(fact)
AcknowledgementRequiresDurability == acknowledged \subseteq durable
CompletionRequiresSeed == completed => 2 \in durable
RejectionsAreAtomic == [][event'[1] \in {1, 2} /\ result' \in {0, 6, 7}
    => UNCHANGED <<durable, acknowledged, pending, requested, asked, seedQueued, commits>>]_vars
RecoveryReconcilesOriginal == [][event'[1] = 5 => uncertain \in durable']_vars
FairMetadataProgress == <>[](RoundLive /\ completed)
=============================================================================
