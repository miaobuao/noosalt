-------------------------- MODULE ResourceChain --------------------------
EXTENDS Integers, FiniteSets, Sequences

(**************************************************************************
 Two consecutive pending controls, two resources, four qualified originals.
 The first control rotates the phase; the second introduces a member. Fact 0
 is an old A genesis, fact 1 is its new-phase child, fact 2 is a B genesis.
 Fact 3 is either an old unvalidated child or a new competing A genesis.

 Scenarios: 0 valid dependency; 1 absence then untrusted old genesis;
 2 repeated validated old fact; 3 unvalidated old child; 4 competing genesis;
 5 omitted causal basis; 6 confirmed anchor across absence; 7 ready recovery
 anchor with absent A; 8 a separate pending fork used for a splice attempt.
 In scenario 7, member changes follow the recovery (no secret is available).

 Validate is one read-only call. Its prefix contains only whole preceding
 leaves in that exact call, never the current additions or another call's
 result. A receipt is not a completion/admission/authorization ledger.
 The signed root is an injective abstraction, not a proof of BLAKE3 or the
 sparse tree. Signatures, identity and individually valid metadata are assumed.
 Recovery closes the old path; it is not an abstraction of all recovery rules.
 A separate initialized scenario checks that a ready recovery is a new anchor.
 Every original uses its actual signed policy source within its phase; this
 model does not enumerate unrelated same-phase policy aliases or identities.
 Finite fair metadata arrival is assumed unless completion/recovery changes
 the boundary. This is bounded public-API conformance, not Rust refinement.
**************************************************************************)

Facts == 0..3
Scenarios == 0..8
Kinds == 0..8

VARIABLES scenario, observed, retained, firstReady, recovered, admitted,
          event, result, observation
vars == <<scenario, observed, retained, firstReady, recovered, admitted,
          event, result, observation>>
ResourceOf == [f \in Facts |-> IF f = 2 THEN 1 ELSE 0]
Parents == [f \in Facts |-> IF f = 1 \/ (f = 3 /\ scenario # 4) THEN {0} ELSE {}]
FactPhase == [f \in Facts |->
    IF (f = 1 /\ scenario # 7) \/ (f = 3 /\ scenario = 4) THEN 2 ELSE 1]

Anchor == IF scenario = 6 THEN {0} ELSE {}
FirstA == IF scenario \in {1, 5, 6, 7} THEN {} ELSE {0}
SecondA == CASE scenario = 1 -> {0}
             [] scenario = 2 -> {0, 1}
             [] scenario \in {3, 4} -> {3}
             [] scenario = 7 -> {}
             [] OTHER -> {1}
FirstAll == FirstA \cup {2}
Needed == Anchor \cup FirstAll \cup SecondA
          \cup UNION {Parents[f] : f \in SecondA}
Confirmed == Anchor \cup (IF firstReady THEN FirstAll ELSE {})

\* Path 3 is a sibling of control 1, not a predecessor of control 2.
Predecessor(control) == IF control = 2 THEN 1 ELSE 0
Leaf(control) == IF control = 2 THEN SecondA ELSE FirstA
Phase(control) == IF scenario = 7 THEN control + 1
                  ELSE IF control = 2 THEN 2 ELSE 1
Live(control) == observed /\ ~recovered /\ (control # 1 \/ ~firstReady)
                 /\ (control # 3 \/ scenario = 8)
Ready(control) == control = 0 \/ (control = 1 /\ firstReady)

\* Exact, second-only, reversed, repeated, empty, fork splice, wrong resource,
\* altered proof, and first-only. All supplied proofs are exact except 6/7.
Path(kind) == CASE kind = 0 -> <<1, 2>>
               [] kind = 1 -> <<2>>
               [] kind = 2 -> <<2, 1>>
               [] kind = 3 -> <<1, 1, 2>>
               [] kind = 4 -> <<>>
               [] kind = 5 -> <<3, 2>>
               [] kind = 8 -> <<1>>
               [] OTHER -> <<1, 2>>
BoundaryOK(path) == /\ Len(path) > 0
    /\ (\A i \in 1..Len(path) : Live(path[i]))
    /\ (IF Len(path) = 0 THEN FALSE ELSE Ready(Predecessor(path[1])))
    /\ (\A i \in 2..Len(path) : Predecessor(path[i]) = path[i - 1])

LeafValid(control, prefix) ==
    LET additions == Leaf(control)
        phaseBasis == prefix
        included == prefix \cup additions
    IN /\ additions \subseteq retained
       /\ (\A f \in additions :
            /\ ResourceOf[f] = 0
            /\ (f \in phaseBasis \/ FactPhase[f] = Phase(control))
            /\ Parents[f] \subseteq included)
       /\ (scenario # 4 \/ ~({0, 3} \subseteq included))

RECURSIVE ValidateFrom(_, _, _)
ValidateFrom(path, position, prefix) ==
    IF position > Len(path) THEN TRUE
    ELSE /\ LeafValid(path[position], prefix)
         /\ ValidateFrom(path, position + 1, prefix \cup Leaf(path[position]))
CanValidate(kind) == /\ observed /\ ~recovered /\ kind \notin {6, 7}
    /\ BoundaryOK(Path(kind))
    /\ ValidateFrom(Path(kind), 1, Confirmed)

\* Independent finite oracle: no path walk, prefix fold, or phase predicate.
ValidScenarios == {0, 2, 6, 7, 8}
RequiredA == (Anchor \cup FirstA \cup SecondA) \ {2}
Expected(kind) == observed /\ ~recovered /\
    CASE kind = 0 -> ~firstReady /\ scenario \in ValidScenarios
                     /\ RequiredA \subseteq retained
      [] kind = 1 -> firstReady /\ scenario \in ValidScenarios
                     /\ RequiredA \subseteq retained
      [] kind = 8 -> ~firstReady /\ FirstA \subseteq retained
      [] OTHER -> FALSE
CanFinishFirst == observed /\ ~firstReady /\ ~recovered /\ scenario # 7
                  /\ FirstAll \subseteq retained

Mask(facts) == IF facts = {} THEN 0 ELSE
    LET RECURSIVE Sum(_)
        Sum(s) == IF s = {} THEN 0 ELSE
            LET f == CHOOSE x \in s : TRUE
            IN 2^f + Sum(s \ {f})
    IN Sum(facts)
Bit(value) == IF value THEN 1 ELSE 0
Projection == <<Bit(observed), Mask(retained), Bit(firstReady), Bit(recovered),
    Mask(Confirmed), Bit(admitted),
    Bit(observed) * (IF scenario = 8 THEN 3 ELSE 2) + Bit(firstReady) + Bit(recovered),
    result, Bit(CanValidate(0)), Bit(Live(1)), Bit(Live(2))>>

Init == /\ scenario \in Scenarios /\ observed = FALSE /\ retained = Anchor
    /\ firstReady = FALSE /\ recovered = FALSE /\ admitted = FALSE
    /\ event = <<0, scenario, 0, 0>> /\ result = -1
    /\ observation = Projection

Observe == /\ ~observed /\ observed' = TRUE
    /\ UNCHANGED <<scenario, retained, firstReady, recovered, admitted>>
    /\ event' = <<1, 0, 0, 0>> /\ result' = 1 /\ observation' = Projection'
Retain(fact) == /\ observed /\ ~recovered /\ fact \in Needed \ retained
    /\ Parents[fact] \subseteq retained /\ retained' = retained \cup {fact}
    /\ UNCHANGED <<scenario, observed, firstReady, recovered, admitted>>
    /\ event' = <<2, fact, 0, 0>> /\ result' = 1 /\ observation' = Projection'
Validate(kind) == /\ observed /\ kind \in Kinds /\ (kind # 5 \/ scenario = 8)
    /\ admitted' = admitted
    /\ UNCHANGED <<scenario, observed, retained, firstReady, recovered>>
    /\ event' = <<3, kind, 0, 0>> /\ result' = Bit(CanValidate(kind))
    /\ observation' = Projection'
FinishFirst == /\ observed /\ ~recovered /\ ~firstReady
    /\ firstReady' = CanFinishFirst
    /\ UNCHANGED <<scenario, observed, retained, recovered, admitted>>
    /\ event' = <<4, 0, 0, 0>> /\ result' = Bit(CanFinishFirst)
    /\ observation' = Projection'
Recover == /\ observed /\ ~recovered /\ scenario # 7
    /\ recovered' = TRUE
    /\ UNCHANGED <<scenario, observed, retained, firstReady, admitted>>
    /\ event' = <<5, 0, 0, 0>> /\ result' = 1 /\ observation' = Projection'

Next == Observe \/ (\E f \in Facts : Retain(f))
        \/ (\E kind \in Kinds : Validate(kind)) \/ FinishFirst \/ Recover
Spec == Init /\ [][Next]_vars /\ WF_vars(Observe)
        /\ (\A f \in Facts : WF_vars(Retain(f))) /\ WF_vars(Validate(0))

TypeOK == /\ scenario \in Scenarios /\ observed \in BOOLEAN
    /\ retained \subseteq Needed /\ Anchor \subseteq retained
    /\ firstReady \in BOOLEAN /\ recovered \in BOOLEAN /\ admitted \in BOOLEAN
    /\ result \in {-1, 0, 1} /\ observation = Projection
ImplementationMatchesSpecification == \A kind \in Kinds :
    (kind # 5 \/ scenario = 8) => CanValidate(kind) = Expected(kind)
AcceptanceRequiresExactBoundary == (event[1] = 3 /\ result = 1) => Expected(event[2])
NoAdmission == ~admitted
ValidationIsReadOnly == [][(event'[1] = 3) =>
    UNCHANGED <<observed, retained, firstReady, recovered, admitted>>]_vars
RejectionIsAtomic == [][(result' = 0) =>
    UNCHANGED <<observed, retained, firstReady, recovered, admitted>>]_vars
ValidEventuallyResolves == scenario \in ValidScenarios =>
    <>(recovered \/ firstReady \/ (event[1] = 3 /\ event[2] = 0 /\ result = 1))
=============================================================================
