---------------------------- MODULE ResourceRead ----------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 A ready anchor confirms old A genesis 0. Its old source includes only Alice;
 the current anchor's source includes admitted Alice and Bob. Facts 1 and 3
 are current-phase A children of 0; B genesis 2 is initially missing locally.
 Pending control 1 grants Bob the old source and seals A={1}, B={2}. Pending
 control 2 introduces Carol with authenticated A absence and advances phase.

 Scenarios 0..4 read respectively Alice/0, Bob/0, Carol/0, Alice/3, Bob/1.
 Scenario 3 starts before control 2, making the final-phase boundary visible.
 B arrival permits full completion; grants and membership have separate latches.
 Scenarios 5..13 hold Alice/1 (Bob/1 for 8/12) across one finite disturbance:
 new tip, fork, recovery, management freeze, identity change, lock/unlock,
 competing genesis binding, removal/rejoin, and a foreign Kernel instance.
 Scenarios 14/15 retire a nonparticipant author while reading respectively
 unconfirmed/explicitly resource-proven fact 3 in phase 3. Historical retention
 and proof validation survive; only unconfirmed current eligibility is revoked.

 Proof kinds: exact current suffix, empty, first-only, wrong resource, second-
 only. Completion changes the valid suffix. Reads never complete anything.
 Incoming metadata preflight requires current participants and exact source
 disclosure, not a completed seal or current-version eligibility. It checks
 retained candidates and missing hints only; service transactions, malformed
 originals and issuing-session lifetimes are separate API regression scope.
 One locally cached file handle is modeled; failure does not replace it. Hot
 fragments check generations/instance/binding, not proofs or history walks.
 CurrentMaterial opens the selected head's original recipient envelope while
 its metadata may be pending. It checks the unretired recipient cut (additive
 device enrollments do not stall existing devices, while any retired recipient
 fails closed), not full seal readiness; receipt changes neither admission nor
 confirmation. This fixture inherits an existing phase through a pending grant.
 Receiving a newly rotated pending phase, material transactions and cold replay
 remain covered by service API regressions, not by this model's abstract cache bit.
 AncestorMaterial names control 1 explicitly, including after control 2 clears
 the head distribution. It still requires a live selected source, current
 projected participants and the unretired original recipient cut.
 Rejoined Bob may receive his original envelope without regaining admission.
 Inventory observations also replay canonical snapshot pages, repeated cursors
 and scope-bound commitments/root probes of the same exact set through the
 public API. Cached lifetimes, concurrent arrivals and cross-snapshot cursor
 substitution are separate API test scope. Tree hashes, prefix proofs and
 sparse difference traversal have independent vectors/API regressions, not a
 model of arbitrary anti-entropy exchanges or a cryptographic proof.

 Commitment authentication, qualified signatures and valid original metadata
 are assumed. This bounded workload does not enumerate arbitrary identities,
 grant ancestry, control forks, cryptography, or transport failures. It checks
 three independent read gates, not complete Rust refinement or byte delivery.
**************************************************************************)

VARIABLES scenario, stage, haveB, firstReady, secondReady, material, change,
          haveHandle, handleGeneration, handleBinding, handleInstance, event, result, history,
          observation
vars == <<scenario, stage, haveB, firstReady, secondReady, material, change,
          haveHandle, handleGeneration, handleBinding, handleInstance, event, result, history,
          observation>>

Scenarios == 0..15
Kinds == 0..4
Main == scenario <= 4
Actor == CASE scenario \in {1, 4, 8, 12} -> 1 [] scenario = 2 -> 2 [] OTHER -> 0
Version == CASE scenario <= 2 -> 0 [] scenario \in {3, 14, 15} -> 3 [] OTHER -> 1
Changed == change > 0
Recovery == scenario = 7 /\ Changed
Locked == scenario = 10 /\ change = 1
Foreign == scenario = 13 /\ Changed
Frozen == scenario = 8 /\ Changed
Forked == scenario = 6 /\ Changed
NewTip == scenario = 5 /\ Changed
Rejoined == scenario = 12 /\ Changed
ReadyNow == Recovery \/ (firstReady /\ (stage = 1 \/ secondReady))
Members == IF secondReady THEN {0, 1, 2} ELSE {0, 1}
CurrentMember == Actor \in (IF Rejoined THEN Members \ {1} ELSE Members)
ServiceOK == ~Locked /\ ~Frozen /\ ~Forked /\ CurrentMember

ProofScoped(kind) == kind # 3
TipCovered(kind) == ~NewTip /\ (kind # 2 \/ stage = 1)
PathShape(kind) == CASE ReadyNow -> kind \in {0, 1}
    [] kind = 1 -> FALSE
    [] kind = 2 -> ~firstReady
    [] kind = 4 -> stage = 2 /\ firstReady /\ ~secondReady
    [] OTHER -> TRUE
ScopeOK(kind) == ServiceOK /\ ProofScoped(kind) /\ TipCovered(kind) /\ PathShape(kind)

FinalPhase == IF Recovery THEN 5 ELSE IF stage = 1 THEN 3 ELSE 4
ReadPhase == FinalPhase
FactPhase(fact) == IF fact = 0 THEN 1 ELSE 3
Trusted(fact) == fact = 0 \/ (fact = 1 /\ ~Recovery) \/ (fact = 3 /\ scenario = 15)
AuthorActive(fact) == ~(scenario \in {14, 15} /\ Changed /\ fact = 3)
Eligible(fact) == Trusted(fact) \/ (FactPhase(fact) = ReadPhase /\ AuthorActive(fact))
OriginalReaders(fact) == IF fact = 0 THEN {0} ELSE {0, 1}
Disclosed(fact) == Actor \in OriginalReaders(fact) \/ (Actor = 1 /\ firstReady)
FileOK(kind) == ScopeOK(kind) /\ Eligible(Version) /\ Disclosed(Version)
IntakeScopeOK == ServiceOK
IntakeFactOK == IntakeScopeOK /\ Disclosed(Version)
HistoryFacts == {fact \in (IF scenario \in {3, 14, 15} THEN {0, 1, 3} ELSE {0, 1}) : Eligible(fact)}
HistoryOK(kind) == ScopeOK(kind) /\ (\A fact \in HistoryFacts : Disclosed(fact))
SecretOK == ServiceOK /\ ReadyNow /\ ~Recovery /\ stage = 1 /\ Actor \in {0, 1}
AncestorMaterialOK == ~Locked /\ ~Frozen /\ ~Forked /\ ~Recovery /\ Actor \in {0, 1}
    /\ ~(scenario \in {14, 15} /\ Changed)
CurrentMaterialOK == ServiceOK /\ stage = 1 /\ ~Recovery
    /\ ~(scenario \in {14, 15} /\ Changed)

CurrentGeneration == <<stage, firstReady, secondReady,
    IF scenario \in {11, 13} THEN 0 ELSE change>>
CurrentBinding == IF scenario = 11 /\ Changed THEN 1 ELSE 0
FragmentOK == haveHandle /\ ServiceOK /\ handleInstance = (IF Foreign THEN 1 ELSE 0)
    /\ handleGeneration = CurrentGeneration /\ handleBinding = CurrentBinding

\* Independent finite oracle: explicit scenario outcomes, not the predicates
\* above. In particular it never uses material as source or member evidence.
ExpectedService == ~(scenario = 10 /\ change = 1)
    /\ ~(scenario \in {6, 8} /\ change > 0)
    /\ (scenario # 2 \/ secondReady) /\ ~(scenario = 12 /\ change > 0)
ExpectedScope(kind) == ExpectedService /\ ~(scenario = 5 /\ change > 0) /\
    CASE (scenario = 7 /\ change > 0) \/ (firstReady /\ (stage = 1 \/ secondReady))
        -> kind \in {0, 1}
      [] kind = 0 -> TRUE
      [] kind = 2 -> stage = 1 /\ ~firstReady
      [] kind = 4 -> stage = 2 /\ firstReady /\ ~secondReady
      [] OTHER -> FALSE
ExpectedFile(kind) == ExpectedScope(kind)
    /\ (CASE Version = 0 -> TRUE [] Version = 1 -> ~(scenario = 7 /\ change > 0)
            [] OTHER -> stage = 1 /\ ~(scenario = 14 /\ Changed))
    /\ (Actor = 0 \/ (Actor = 1 /\ (Version # 0 \/ firstReady)))
ExpectedHistory(kind) == ExpectedScope(kind) /\ (Actor = 0 \/ (Actor = 1 /\ firstReady))
ExpectedIntakeFact == ExpectedService
    /\ (Actor = 0 \/ (Actor = 1 /\ (Version # 0 \/ firstReady)))
ExpectedCurrentMaterial == scenario \in {3, 14, 15} /\ stage = 1
    /\ ~(scenario \in {14, 15} /\ change > 0)
ExpectedAncestorMaterial == scenario # 2 /\ ~(scenario = 10 /\ change = 1)
    /\ ~(scenario \in {6, 7, 8, 14, 15} /\ change > 0)
ExpectedHistoryFacts == IF scenario = 7 /\ change > 0 THEN {0}
    ELSE IF scenario \in {3, 14, 15} /\ stage = 1 /\ ~(scenario = 14 /\ Changed)
        THEN {0, 1, 3} ELSE {0, 1}
ExpectedFragment == haveHandle /\ ExpectedService
    /\ handleInstance = (IF scenario = 13 /\ change > 0 THEN 1 ELSE 0)
    /\ handleGeneration = <<stage, firstReady, secondReady,
         IF scenario \in {11, 13} THEN 0 ELSE change>>
    /\ handleBinding = (IF scenario = 11 /\ change > 0 THEN 1 ELSE 0)

Bit(value) == IF value THEN 1 ELSE 0
Mask(facts) == IF facts = {} THEN 0 ELSE
    LET RECURSIVE Sum(_)
        Sum(s) == IF s = {} THEN 0 ELSE
            LET f == CHOOSE x \in s : TRUE
            IN 2^f + Sum(s \ {f})
    IN Sum(facts)
Retained == {0, 1} \cup (IF haveB THEN {2} ELSE {})
    \cup (IF scenario \in {3, 14, 15} THEN {3} ELSE {})
    \cup (IF scenario = 11 /\ Changed THEN {4} ELSE {})
AuthorityDelta == Bit(firstReady) + Bit(secondReady)
    + (IF scenario = 3 /\ stage = 2 THEN 1 ELSE 0)
    + (IF Changed /\ scenario \in {5, 6, 7, 8} THEN 1
       ELSE IF Rejoined THEN 2 ELSE 0)
Projection == <<stage, Mask(Retained), Bit(firstReady) + 2 * Bit(secondReady),
    Bit(material), change, Bit(~Frozen /\ ~Forked /\ CurrentMember), Bit(haveHandle), Bit(FragmentOK),
    result, history, AuthorityDelta>>

Init == /\ scenario \in Scenarios /\ stage = (IF scenario \in {3, 14, 15} THEN 1 ELSE 2)
    /\ haveB = FALSE /\ firstReady = FALSE /\ secondReady = FALSE
    /\ material = FALSE /\ change = 0 /\ haveHandle = FALSE
    /\ handleGeneration = <<0, FALSE, FALSE, 0>> /\ handleBinding = 0 /\ handleInstance = 0
    /\ event = <<0, scenario, 0, 0>> /\ result = -1 /\ history = -1
    /\ observation = Projection

RetainB == /\ Main /\ ~haveB /\ haveB' = TRUE
    /\ UNCHANGED <<scenario, stage, firstReady, secondReady, material, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<1, 0, 0, 0>> /\ result' = 1 /\ history' = -1 /\ observation' = Projection'
Advance == /\ scenario = 3 /\ stage = 1 /\ stage' = 2
    /\ UNCHANGED <<scenario, haveB, firstReady, secondReady, material, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<2, 0, 0, 0>> /\ result' = 1 /\ history' = -1 /\ observation' = Projection'
CacheMaterial == /\ scenario \in {1, 4} /\ ~material /\ material' = TRUE
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<3, 0, 0, 0>> /\ result' = 1 /\ history' = -1 /\ observation' = Projection'
FinishFirst == /\ Main /\ ~firstReady /\ firstReady' = haveB
    /\ UNCHANGED <<scenario, stage, haveB, secondReady, material, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<4, 0, 0, 0>> /\ result' = Bit(haveB) /\ history' = -1 /\ observation' = Projection'
FinishSecond == /\ Main /\ stage = 2 /\ ~secondReady /\ secondReady' = firstReady
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, material, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<5, 0, 0, 0>> /\ result' = Bit(firstReady) /\ history' = -1 /\ observation' = Projection'
Open(kind) == /\ kind \in (IF Main THEN Kinds ELSE {0})
    /\ haveHandle' = (haveHandle \/ FileOK(kind))
    /\ handleGeneration' = (IF FileOK(kind) THEN CurrentGeneration ELSE handleGeneration)
    /\ handleBinding' = (IF FileOK(kind) THEN CurrentBinding ELSE handleBinding)
    /\ handleInstance' = (IF FileOK(kind) THEN (IF Foreign THEN 1 ELSE 0) ELSE handleInstance)
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material, change>>
    /\ event' = <<6, kind, 0, 0>> /\ result' = Bit(FileOK(kind))
    /\ history' = -1 /\ observation' = Projection'
Fact(kind) == /\ (Main \/ scenario \in {14, 15}) /\ kind \in (IF Main THEN Kinds ELSE {0})
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        change, haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<7, kind, 0, 0>>
    /\ result' = 2 * Bit(ScopeOK(kind)) + Bit(FileOK(kind))
    /\ history' = -1 /\ observation' = Projection'
History(kind) == /\ (Main \/ scenario \in {14, 15}) /\ kind \in (IF Main THEN Kinds ELSE {0})
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        change, haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<8, kind, 0, 0>> /\ result' = Bit(HistoryOK(kind))
    /\ history' = (IF HistoryOK(kind) THEN Mask(HistoryFacts) ELSE -1)
    /\ observation' = Projection'
Fragment == /\ haveHandle
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        change, haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<9, 0, 0, 0>> /\ result' = Bit(FragmentOK)
    /\ history' = -1 /\ observation' = Projection'
Disturb == /\ ~Main /\ change = 0 /\ change' = 1
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<10, 0, 0, 0>> /\ result' = 1 /\ history' = -1 /\ observation' = Projection'
Unlock == /\ scenario = 10 /\ change = 1 /\ change' = 2
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<11, 0, 0, 0>> /\ result' = 1 /\ history' = -1 /\ observation' = Projection'
Secret ==
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        change, haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<12, 0, 0, 0>> /\ result' = Bit(SecretOK)
    /\ history' = -1 /\ observation' = Projection'
Intake ==
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, material,
        change, haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<13, 0, 0, 0>>
    /\ result' = 2 * Bit(IntakeScopeOK) + Bit(IntakeFactOK)
    /\ history' = -1 /\ observation' = Projection'
CurrentMaterial ==
    /\ material' = (material \/ CurrentMaterialOK)
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<14, 0, 0, 0>> /\ result' = Bit(CurrentMaterialOK)
    /\ history' = -1 /\ observation' = Projection'
AncestorMaterial ==
    /\ material' = (material \/ AncestorMaterialOK)
    /\ UNCHANGED <<scenario, stage, haveB, firstReady, secondReady, change,
        haveHandle, handleGeneration, handleBinding, handleInstance>>
    /\ event' = <<15, 0, 0, 0>> /\ result' = Bit(AncestorMaterialOK)
    /\ history' = -1 /\ observation' = Projection'

Next == RetainB \/ Advance \/ CacheMaterial \/ FinishFirst \/ FinishSecond
    \/ (\E kind \in Kinds : Open(kind) \/ Fact(kind) \/ History(kind))
    \/ Fragment \/ Disturb \/ Unlock \/ Secret \/ Intake \/ CurrentMaterial \/ AncestorMaterial
Spec == Init /\ [][Next]_vars /\ WF_vars(RetainB) /\ WF_vars(Advance)
    /\ WF_vars(FinishFirst) /\ WF_vars(FinishSecond)

TypeOK == /\ scenario \in Scenarios /\ stage \in {1, 2} /\ change \in 0..2
    /\ haveB \in BOOLEAN /\ firstReady \in BOOLEAN /\ secondReady \in BOOLEAN
    /\ material \in BOOLEAN /\ haveHandle \in BOOLEAN
    /\ handleBinding \in 0..1 /\ handleInstance \in 0..1
    /\ (secondReady => firstReady)
    /\ (firstReady => haveB)
    /\ result \in {-1, 0, 1, 2, 3} /\ history \in {-1, 1, 3, 11}
    /\ observation = Projection
ThreeIndependentEvidenceGates == \A kind \in Kinds :
    /\ ScopeOK(kind) = ExpectedScope(kind)
    /\ FileOK(kind) = ExpectedFile(kind)
    /\ HistoryOK(kind) = ExpectedHistory(kind)
HotFragmentRequiresOriginalLease == FragmentOK = ExpectedFragment
LastReadMatchesOracle ==
    /\ (event[1] = 6 => result = Bit(ExpectedFile(event[2])))
    /\ (event[1] = 7 => result = 2 * Bit(ExpectedScope(event[2])) + Bit(ExpectedFile(event[2])))
    /\ (event[1] = 8 => /\ result = Bit(ExpectedHistory(event[2]))
        /\ history = (IF ExpectedHistory(event[2]) THEN Mask(ExpectedHistoryFacts) ELSE -1))
    /\ (event[1] = 9 => result = Bit(ExpectedFragment))
    /\ (event[1] = 13 => result = 2 * Bit(ExpectedService) + Bit(ExpectedIntakeFact))
    /\ (event[1] = 14 => result = Bit(ExpectedCurrentMaterial))
    /\ (event[1] = 15 => result = Bit(ExpectedAncestorMaterial))
NoSecretPromotion == (event[1] = 12 /\ result = 1) => ReadyNow
ReadsDoNotMutateAuthority == [][(event'[1] \in {6, 7, 8, 9, 12, 13}) =>
    UNCHANGED <<stage, haveB, firstReady, secondReady, material, change>>]_vars
MaterialsDoNotMutateAuthority == [][(event'[1] \in {14, 15}) =>
    UNCHANGED <<stage, haveB, firstReady, secondReady, change>>]_vars
FullCompletionRemainsPossible == Main => <>secondReady
=============================================================================
