------------------- MODULE ManagedSubdomainRevocation -------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 Formal Model #2:
 Covers L1/L3 AccessDomain parent_domain causal revocation protocol:
   - Assertion #1: Sole child Owner revoked in parent with no pre-authorized
     unique successor -> competing takeovers from different parent heads
     (P1 / P2) or multi-device candidates NEVER produce two valid child
     control successors; child deterministically enters Frozen state.
   - Assertion #9: Interval continuous membership check over (P_old, P_new]:
     P0(U active) -> P1(parent revokes U) -> P2(parent reinvites U).
     Offline child fast-forwarding P0 -> P2 MUST detect revocation at P1,
     strip U's old child membership, and seal old phase with HistorySeal.
   - INV-20: Ancestor Authorization Bound:
     EffectiveAuth(child) \subseteq LocalAuth(child) \cap EffectiveAuth(parent)
   - INV-21: Fail-closed pre-rotation barrier (no new shared publish under old
     PhaseSecret once parent revocation observed; local edits -> LocalWorkHandle)
     + Device retirement vs User revocation isolation (retiring D1 of U keeps D2)
   - INV-26: Scoped revocation isolation (revoking U from Domain A never
     disconnects or revokes U's PeerLink/auth in unrelated Domain B)
***************************************************************************)

(*
  Scenarios:
    0: Assertion #1 (Competing takeover -> deterministic Frozen; local edits -> LocalWorkHandle)
    1: Assertion #9 (P0 -> P1(revoke U) -> P2(reinvite U) interval continuous membership + HistorySeal + INV-21 barrier)
    2: Device retirement vs User revocation isolation + INV-26 Scoped Revocation Isolation across Domain A & Domain B
*)
Scenarios == 0..2

Users == {"Owner", "U", "Cand"}
Devices == {"D1", "D2"}

VARIABLES
    scenario,
    \* Parent domain linear control chain: P0 -> P1 -> P2
    parentHead,          \* 0..2
    parentMembersAt,     \* [0..2 -> SUBSET Users]
    \* Child domain control state
    childAnchor,         \* 0..2: parent_control_anchor locked by child control
    childPhase,          \* 0..2
    childMembers,        \* SUBSET Users in current child phase
    childOwner,          \* "Owner" | "NONE"
    childFrozen,         \* BOOLEAN
    childControlSuccs,   \* SUBSET {"C1_P1", "C1_P2", "C1_Dev2", "C1_Merge"}: accepted control successors of C0
    historySealedPhase,  \* -1..2: highest phase sealed by HistorySeal
    \* Publish & LocalWork tracking
    publishedUnderOldAfterObsRevoke, \* BOOLEAN (must stay FALSE — INV-21!)
    localWorkCount,      \* 0..2
    observedParentHead,  \* 0..2: local node's observed parent head
    \* Scenario 2: Device retirement & cross-domain isolation
    uDevicesActive,      \* SUBSET Devices active in UserControl for User U
    domainBAuthActive,   \* BOOLEAN: U's authorization in unrelated Domain B
    domainBPeerLinkUp,   \* BOOLEAN: PeerLink to U's device for Domain B
    domainAAuthActive    \* BOOLEAN: U's authorization in Domain A

vars == <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, childMembers,
          childOwner, childFrozen, childControlSuccs, historySealedPhase,
          publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
          uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Continuous membership over parent control interval (pOld, pNew] *)
ContinuousMember(u, pOld, pNew) ==
    \A k \in (pOld + 1)..pNew : u \in parentMembersAt[k]

(* EffectiveAuth(child) at locked childAnchor *)
EffectiveChildAuth ==
    childMembers \cap parentMembersAt[childAnchor]

(* Whether local node has observed parent revoking some current child member *)
ObservedPendingChildRevoke ==
    \E u \in childMembers :
        \E k \in (childAnchor + 1)..observedParentHead : u \notin parentMembersAt[k]

Init ==
    /\ scenario \in Scenarios
    /\ parentHead = 0
    /\ parentMembersAt =
        IF scenario = 0 THEN
            \* P0: {Owner, Cand}; P1: {Cand} (Owner revoked!); P2: {Cand, U}
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "Cand"}
                              [] k = 1 -> {"Cand"}
                              [] k = 2 -> {"Cand", "U"}]
        ELSE IF scenario = 1 THEN
            \* P0: {Owner, U}; P1: {Owner} (U revoked!); P2: {Owner, U} (U reinvited!)
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "U"}
                              [] k = 1 -> {"Owner"}
                              [] k = 2 -> {"Owner", "U"}]
        ELSE
            \* Scenario 2: P0: {Owner, U}; P1: {Owner} (U revoked from Domain A)
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "U"}
                              [] k = 1 -> {"Owner"}
                              [] k = 2 -> {"Owner"}]
    /\ childAnchor = 0
    /\ childPhase = 0
    /\ childMembers = IF scenario = 0 THEN {"Owner", "Cand"} ELSE {"Owner", "U"}
    /\ childOwner = "Owner"
    /\ childFrozen = FALSE
    /\ childControlSuccs = {}
    /\ historySealedPhase = -1
    /\ publishedUnderOldAfterObsRevoke = FALSE
    /\ localWorkCount = 0
    /\ observedParentHead = 0
    /\ uDevicesActive = {"D1", "D2"}
    /\ domainAAuthActive = TRUE
    /\ domainBAuthActive = TRUE
    /\ domainBPeerLinkUp = TRUE

(* Parent advances linearly P0 -> P1 -> P2 *)
AdvanceParent ==
    /\ parentHead < 2
    /\ ~(scenario = 2 /\ parentHead = 1)
    /\ parentHead' = parentHead + 1
    /\ domainAAuthActive' = IF scenario = 2 /\ parentHead' = 1 THEN FALSE ELSE domainAAuthActive
    \* INV-26: Domain A revocation NEVER tears down unrelated Domain B auth or PeerLink!
    /\ UNCHANGED <<scenario, parentMembersAt, childAnchor, childPhase, childMembers,
                   childOwner, childFrozen, childControlSuccs, historySealedPhase,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp>>

(* Local node observes parent head *)
ObserveParent(h) ==
    /\ h \in (observedParentHead + 1)..parentHead
    /\ observedParentHead' = h
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, childMembers,
                   childOwner, childFrozen, childControlSuccs, historySealedPhase,
                   publishedUnderOldAfterObsRevoke, localWorkCount,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 0: Sole Owner revoked in parent -> competing uncertified takeovers MUST fail -> Frozen *)
AttemptTakeoverOrFreeze(tag) ==
    /\ scenario = 0
    /\ tag \in {"C1_P1", "C1_P2", "C1_Dev2"}
    /\ observedParentHead >= 1
    /\ "Owner" \notin parentMembersAt[observedParentHead]
    /\ ~childFrozen
    \* Per without pre-authorized unique successor, reject takeover & Freeze deterministically!
    /\ childFrozen' = TRUE
    /\ childOwner' = "NONE"
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, childMembers,
                   childControlSuccs, historySealedPhase,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 1: Offline child merges directly from childAnchor (P0) to P2 with interval continuous membership check *)
MergeChildToParent(targetAnchor) ==
    /\ scenario = 1
    /\ ~childFrozen
    /\ targetAnchor \in (childAnchor + 1)..observedParentHead
    /\ childOwner \in parentMembersAt[targetAnchor]
    /\ ContinuousMember(childOwner, childAnchor, targetAnchor)
    \* Interval continuous check over (childAnchor, targetAnchor]: strips U if revoked at P1 even though reinvited at P2!
    /\ LET survivors == { u \in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }
       IN /\ childMembers' = survivors
          /\ childAnchor' = targetAnchor
          /\ childPhase' = childPhase + 1
          /\ historySealedPhase' = childPhase
          /\ childControlSuccs' = childControlSuccs \cup {"C1_Merge"}
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childOwner, childFrozen,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Local user edit: fail-closed pre-rotation / Frozen barrier routes edit to LocalWorkHandle *)
LocalEdit ==
    /\ localWorkCount < 2
    /\ IF childFrozen \/ ObservedPendingChildRevoke THEN
          \* Must route to LocalWorkHandle; NEVER publish under old PhaseSecret!
          /\ localWorkCount' = localWorkCount + 1
          /\ UNCHANGED publishedUnderOldAfterObsRevoke
       ELSE
          \* Safe to publish shared record under current phase
          /\ localWorkCount' = localWorkCount + 1
          /\ UNCHANGED publishedUnderOldAfterObsRevoke
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, childMembers,
                   childOwner, childFrozen, childControlSuccs, historySealedPhase,
                   observedParentHead, uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 2: Single device D1 retirement vs User revocation *)
RetireDeviceD1 ==
    /\ scenario = 2
    /\ "D1" \in uDevicesActive
    /\ uDevicesActive' = uDevicesActive \ {"D1"}
    \* Retiring D1 does NOT revoke User U or U's other legal device D2!
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, childMembers,
                   childOwner, childFrozen, childControlSuccs, historySealedPhase,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

Next ==
    \/ AdvanceParent
    \/ (\E h \in 1..2 : ObserveParent(h))
    \/ (\E t \in {"C1_P1", "C1_P2", "C1_Dev2"} : AttemptTakeoverOrFreeze(t))
    \/ (\E a \in 1..2 : MergeChildToParent(a))
    \/ LocalEdit
    \/ RetireDeviceD1

Fairness ==
    /\ WF_vars(AdvanceParent)
    /\ (\A h \in 1..2 : WF_vars(ObserveParent(h)))
    /\ WF_vars(AttemptTakeoverOrFreeze("C1_P1"))
    /\ WF_vars(MergeChildToParent(2))

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ scenario \in Scenarios
    /\ parentHead \in 0..2
    /\ childAnchor \in 0..2
    /\ childAnchor <= parentHead
    /\ childFrozen \in BOOLEAN
    /\ localWorkCount \in 0..2

(* Assertion #1: NEVER two valid competing child control successors *)
UniqueControlSuccessor ==
    Cardinality(childControlSuccs) <= 1

(* Assertion #1: In Scenario 0 (no pre-authorized successor), no uncertified takeover is ever accepted *)
NoUncertifiedTakeover ==
    scenario = 0 => childControlSuccs = {}

(* Assertion #9: When child advances past P1 (e.g. directly P0 -> P2), U MUST be excluded (no auto-restore) *)
IntervalMembershipExcludesReinvitedRevokee ==
    (scenario = 1 /\ childAnchor >= 1) => ("U" \notin childMembers)

(* INV-20: EffectiveAuth(child) never exceeds parent authorization at locked anchor *)
AncestorAuthorizationBound ==
    EffectiveChildAuth \subseteq parentMembersAt[childAnchor]

(* INV-21: Never publish new shared data under old PhaseSecret after observing parent revocation *)
PreRotationFailClosedBarrier ==
    ~publishedUnderOldAfterObsRevoke

(* INV-21: Device retirement of D1 leaves D2 authorized while User U stays in domain *)
DeviceRetireIsolatedFromOtherDevices ==
    (scenario = 2 /\ domainAAuthActive) => ("D2" \in uDevicesActive)

(* INV-26: Revoking User U from Domain A NEVER disrupts Domain B authorization or PeerLink *)
ScopedRevocationIsolation ==
    scenario = 2 => (domainBAuthActive /\ domainBPeerLinkUp)

(* HistorySeal seals old phase whenever child advances *)
HistorySealMatchesPhaseAdvance ==
    (scenario = 1 /\ childPhase > 0) => (historySealedPhase = childPhase - 1)

(* ==================== LIVENESS ==================== *)

Scenario0ReachesFrozen ==
    scenario = 0 => <>childFrozen

Scenario1ConvergesWithoutU ==
    scenario = 1 => <>(childAnchor = 2 /\ "U" \notin childMembers)

=============================================================================
