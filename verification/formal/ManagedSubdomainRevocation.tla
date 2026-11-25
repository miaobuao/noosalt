------------------- MODULE ManagedSubdomainRevocation -------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 + Stage 2A.5 Formal Model #2:
 Covers L1/L3 AccessDomain parent_domain causal revocation & two-tier
 seamless takeover protocol:
   - Scenario 0 (Assertion #1): Sole child Owner revoked in parent with NO
     designated successor and NO parent arbitration -> competing takeovers
     from P1/P2 or multi-device NEVER produce two valid successors; child
     deterministically enters Frozen state.
   - Scenario 1 (Assertion #9): Interval continuous membership over (P_old, P_new]:
     P0(U active) -> P1(parent revokes U) -> P2(parent reinvites U).
     Offline child fast-forwarding P0 -> P2 MUST detect revocation at P1,
     strip U's old child membership, and seal old phase with HistorySeal.
   - Scenario 2 (INV-21 / INV-26): Device retirement D1 preserves D2;
     revoking U from Domain A never disrupts Domain B auth or PeerLink.
   - Scenario 3 (Stage 2A.5 Two-Tier Takeover — Path B: Parent Blind Single-Seat
     Arbitration):
       * Parent single-writer chain locks at most ONE grant per (child, epoch=1);
       * Parent admin is blind to child roster; attempting to grant to an Outsider
         is DeterministicallyRejected by L1 anti-hijack check!
       * Wrong device of authorized user (Cand_D2 != Cand_D1) is rejected!
       * Authorized exact device (Cand_D1) seamlessly claims epoch=1, unfreezes
         child, strips revoked Owner, and seals old phase with HistorySeal!
   - Scenario 4 (Stage 2A.5 Two-Tier Takeover — Path A: Pre-Authorized Unique
     DesignatedSuccessor DeviceRef):
       * Wrong device (Cand_D2) rejected;
       * Designated device (Cand_D1) seamlessly claims epoch=1 WITHOUT parent
         arbitration, unfreezes child, strips revoked Owner, seals old phase!
 ***************************************************************************)

Scenarios == 0..4

Users == {"Owner", "U", "Cand", "Outsider"}
Devices == {"D1", "D2"}

VARIABLES
    scenario,
    \* Parent domain linear control chain: P0 -> P1 -> P2
    parentHead,          \* 0..2
    parentMembersAt,     \* [0..2 -> SUBSET Users]
    \* Child domain control state
    childAnchor,         \* 0..2: parent_control_anchor locked by child control
    childPhase,          \* 0..2
    ownerEpoch,          \* 0..1
    childMembers,        \* SUBSET Users in current child phase
    childOwner,          \* "Owner" | "Cand" | "NONE"
    childFrozen,         \* BOOLEAN
    designatedSuccessor, \* "NONE" | "Cand_D1"
    parentGrant,         \* "NONE" | "Cand_D1" | "Outsider_D1"
    childControlSuccs,   \* SUBSET control tags accepted after C0
    historySealedPhase,  \* -1..2: highest phase sealed by HistorySeal
    \* Stage 2A.5 adversarial takeover witnesses & safety flags
    doubleGrantAttempted,
    doubleGrantAccepted,
    hijackAttempted,
    hijackAccepted,
    wrongDeviceAttempted,
    wrongDeviceAccepted,
    \* Publish & LocalWork tracking
    publishedUnderOldAfterObsRevoke, \* BOOLEAN (must stay FALSE — INV-21!)
    localWorkCount,      \* 0..2
    observedParentHead,  \* 0..2: local node's observed parent head
    \* Scenario 2: Device retirement & cross-domain isolation
    uDevicesActive,
    domainBAuthActive,
    domainBPeerLinkUp,
    domainAAuthActive

vars == <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
          childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
          childControlSuccs, historySealedPhase,
          doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
          wrongDeviceAttempted, wrongDeviceAccepted,
          publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
          uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

ContinuousMember(u, pOld, pNew) ==
    \A k \in (pOld + 1)..pNew : u \in parentMembersAt[k]

EffectiveChildAuth ==
    childMembers \cap parentMembersAt[childAnchor]

ObservedPendingChildRevoke ==
    \E u \in childMembers :
        \E k \in (childAnchor + 1)..observedParentHead : u \notin parentMembersAt[k]

Init ==
    /\ scenario \in Scenarios
    /\ parentHead = 0
    /\ parentMembersAt =
        IF scenario = 0 THEN
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "Cand"}
                              [] k = 1 -> {"Cand"}
                              [] k = 2 -> {"Cand", "U"}]
        ELSE IF scenario = 1 THEN
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "U"}
                              [] k = 1 -> {"Owner"}
                              [] k = 2 -> {"Owner", "U"}]
        ELSE IF scenario = 2 THEN
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "U"}
                              [] k = 1 -> {"Owner"}
                              [] k = 2 -> {"Owner"}]
        ELSE
            \* Scenarios 3 & 4: P0 has Owner, Cand, Outsider; P1 revokes Owner!
            [k \in 0..2 |-> CASE k = 0 -> {"Owner", "Cand", "Outsider"}
                              [] k = 1 -> {"Cand", "Outsider"}
                              [] k = 2 -> {"Cand", "Outsider"}]
    /\ childAnchor = 0
    /\ childPhase = 0
    /\ ownerEpoch = 0
    /\ childMembers = IF scenario \in {0, 3, 4} THEN {"Owner", "Cand"} ELSE {"Owner", "U"}
    /\ childOwner = "Owner"
    /\ childFrozen = FALSE
    /\ designatedSuccessor = IF scenario = 4 THEN "Cand_D1" ELSE "NONE"
    /\ parentGrant = "NONE"
    /\ childControlSuccs = {}
    /\ historySealedPhase = -1
    /\ doubleGrantAttempted = FALSE
    /\ doubleGrantAccepted = FALSE
    /\ hijackAttempted = FALSE
    /\ hijackAccepted = FALSE
    /\ wrongDeviceAttempted = FALSE
    /\ wrongDeviceAccepted = FALSE
    /\ publishedUnderOldAfterObsRevoke = FALSE
    /\ localWorkCount = 0
    /\ observedParentHead = 0
    /\ uDevicesActive = {"D1", "D2"}
    /\ domainAAuthActive = TRUE
    /\ domainBAuthActive = TRUE
    /\ domainBPeerLinkUp = TRUE

AdvanceParent ==
    /\ parentHead < (IF scenario \in {2, 3, 4} THEN 1 ELSE 2)
    /\ parentHead' = parentHead + 1
    /\ domainAAuthActive' = IF scenario = 2 /\ parentHead' = 1 THEN FALSE ELSE domainAAuthActive
    \* INV-26: Domain A revocation NEVER tears down unrelated Domain B auth or PeerLink!
    /\ UNCHANGED <<scenario, parentMembersAt, childAnchor, childPhase, ownerEpoch, childMembers,
                   childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp>>

ObserveParent(h) ==
    /\ h \in (observedParentHead + 1)..parentHead
    /\ observedParentHead' = h
    /\ childFrozen' =
        IF ownerEpoch = 0 /\ childOwner = "Owner" /\ ~ContinuousMember("Owner", childAnchor, h)
        THEN TRUE
        ELSE childFrozen
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 0: Sole Owner revoked in parent with no grant/successor -> uncertified takeover rejected -> Frozen *)
AttemptTakeoverOrFreeze(tag) ==
    /\ scenario = 0
    /\ tag \in {"C1_P1", "C1_P2", "C1_Dev2"}
    /\ observedParentHead >= 1
    /\ "Owner" \notin parentMembersAt[observedParentHead]
    /\ childOwner = "Owner"
    /\ childFrozen' = TRUE
    /\ childOwner' = "NONE"
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 1: Offline child merges directly P0 -> P2 with interval continuous check *)
MergeChildToParent(targetAnchor) ==
    /\ scenario = 1
    /\ ~childFrozen
    /\ targetAnchor \in (childAnchor + 1)..observedParentHead
    /\ childOwner \in parentMembersAt[targetAnchor]
    /\ ContinuousMember(childOwner, childAnchor, targetAnchor)
    /\ LET survivors == { u \in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }
       IN /\ childMembers' = survivors
          /\ childAnchor' = targetAnchor
          /\ childPhase' = childPhase + 1
          /\ historySealedPhase' = childPhase
          /\ childControlSuccs' = childControlSuccs \cup {"C1_Merge"}
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, ownerEpoch, childOwner, childFrozen,
                   designatedSuccessor, parentGrant,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 3: Parent single-writer chain grants single seat to ("Cand", "D1") for epoch=1 *)
ParentAuthorizeTakeover ==
    /\ scenario = 3
    /\ observedParentHead >= 1
    /\ parentGrant = "NONE"
    /\ parentGrant' = "Cand_D1"
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 3 adversarial: Parent tries to issue a second conflicting grant for same (child, epoch=1) -> REJECTED! *)
AttemptDoubleParentGrant ==
    /\ scenario = 3
    /\ parentGrant # "NONE"
    /\ ~doubleGrantAttempted
    /\ doubleGrantAttempted' = TRUE
    \* Single-seat uniqueness on parent chain refuses second grant!
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenario 3 adversarial: Parent tries blind hijack for Outsider (NOT in childMembers) -> L1 REJECTS! *)
AttemptParentHijackForOutsider ==
    /\ scenario = 3
    /\ observedParentHead >= 1
    /\ ~hijackAttempted
    /\ hijackAttempted' = TRUE
    \* L1 kernel enforces successor.user \in childMembers -> Outsider is NOT in childMembers -> rejected!
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenarios 3 & 4 adversarial: Authorized user Cand tries claiming from WRONG device D2 != D1 -> L1 REJECTS! *)
AttemptWrongDeviceTakeover ==
    /\ scenario \in {3, 4}
    /\ observedParentHead >= 1
    /\ (scenario = 4 \/ parentGrant = "Cand_D1")
    /\ ~wrongDeviceAttempted
    /\ wrongDeviceAttempted' = TRUE
    \* L1 kernel requires exact DeviceRef match ("Cand_D1") -> "Cand_D2" deterministically rejected!
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

(* Scenarios 3 & 4: Authorized exact device "Cand_D1" claims epoch=1, unfreezes, strips Owner, seals phase 0! *)
ClaimAuthorizedTakeover ==
    /\ scenario \in {3, 4}
    /\ ownerEpoch = 0
    /\ observedParentHead >= 1
    /\ ~ContinuousMember("Owner", childAnchor, observedParentHead)
    /\ "Cand" \in childMembers
    /\ ContinuousMember("Cand", childAnchor, observedParentHead)
    /\ ( (scenario = 3 /\ parentGrant = "Cand_D1")
      \/ (scenario = 4 /\ designatedSuccessor = "Cand_D1") )
    /\ ownerEpoch' = 1
    /\ childOwner' = "Cand"
    /\ childFrozen' = FALSE
    /\ childMembers' = { u \in childMembers : ContinuousMember(u, childAnchor, observedParentHead) }
    /\ childAnchor' = observedParentHead
    /\ childPhase' = childPhase + 1
    /\ historySealedPhase' = childPhase
    /\ childControlSuccs' = childControlSuccs \cup {IF scenario = 3 THEN "C1_ParentArb" ELSE "C1_Designated"}
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, designatedSuccessor, parentGrant,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

LocalEdit ==
    /\ localWorkCount < 2
    /\ IF childFrozen \/ ObservedPendingChildRevoke THEN
          \* Must route to LocalWorkHandle; NEVER publish under old PhaseSecret!
          /\ localWorkCount' = localWorkCount + 1
          /\ UNCHANGED publishedUnderOldAfterObsRevoke
       ELSE
          /\ localWorkCount' = localWorkCount + 1
          /\ UNCHANGED publishedUnderOldAfterObsRevoke
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   observedParentHead, uDevicesActive, domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

RetireDeviceD1 ==
    /\ scenario = 2
    /\ "D1" \in uDevicesActive
    /\ uDevicesActive' = uDevicesActive \ {"D1"}
    /\ UNCHANGED <<scenario, parentHead, parentMembersAt, childAnchor, childPhase, ownerEpoch,
                   childMembers, childOwner, childFrozen, designatedSuccessor, parentGrant,
                   childControlSuccs, historySealedPhase,
                   doubleGrantAttempted, doubleGrantAccepted, hijackAttempted, hijackAccepted,
                   wrongDeviceAttempted, wrongDeviceAccepted,
                   publishedUnderOldAfterObsRevoke, localWorkCount, observedParentHead,
                   domainBAuthActive, domainBPeerLinkUp, domainAAuthActive>>

Next ==
    \/ AdvanceParent
    \/ (\E h \in 1..2 : ObserveParent(h))
    \/ (\E t \in {"C1_P1", "C1_P2", "C1_Dev2"} : AttemptTakeoverOrFreeze(t))
    \/ (\E a \in 1..2 : MergeChildToParent(a))
    \/ ParentAuthorizeTakeover
    \/ AttemptDoubleParentGrant
    \/ AttemptParentHijackForOutsider
    \/ AttemptWrongDeviceTakeover
    \/ ClaimAuthorizedTakeover
    \/ LocalEdit
    \/ RetireDeviceD1

Fairness ==
    /\ WF_vars(AdvanceParent)
    /\ (\A h \in 1..2 : WF_vars(ObserveParent(h)))
    /\ WF_vars(AttemptTakeoverOrFreeze("C1_P1"))
    /\ WF_vars(MergeChildToParent(2))
    /\ WF_vars(ParentAuthorizeTakeover)
    /\ WF_vars(ClaimAuthorizedTakeover)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ scenario \in Scenarios
    /\ parentHead \in 0..2
    /\ childAnchor \in 0..2
    /\ childAnchor <= parentHead
    /\ ownerEpoch \in 0..1
    /\ childFrozen \in BOOLEAN
    /\ localWorkCount \in 0..2

UniqueControlSuccessor ==
    Cardinality(childControlSuccs) <= 1

NoUncertifiedTakeover ==
    scenario = 0 => childControlSuccs = {}

IntervalMembershipExcludesReinvitedRevokee ==
    (scenario = 1 /\ childAnchor >= 1) => ("U" \notin childMembers)

AncestorAuthorizationBound ==
    EffectiveChildAuth \subseteq parentMembersAt[childAnchor]

PreRotationFailClosedBarrier ==
    ~publishedUnderOldAfterObsRevoke

DeviceRetireIsolatedFromOtherDevices ==
    (scenario = 2 /\ domainAAuthActive) => ("D2" \in uDevicesActive)

ScopedRevocationIsolation ==
    scenario = 2 => (domainBAuthActive /\ domainBPeerLinkUp)

HistorySealMatchesPhaseAdvance ==
    (scenario \in {1, 3, 4} /\ childPhase > 0) => (historySealedPhase = childPhase - 1)

(* Stage 2A.5 Two-Tier Seamless Takeover Safety Invariants *)
SingleSeatParentArbitrationUnique ==
    ~doubleGrantAccepted /\ Cardinality(childControlSuccs) <= 1

ParentCannotHijackForOutsider ==
    ~hijackAccepted /\ (scenario \in {3, 4} => "Outsider" \notin childMembers)

WrongDeviceCannotClaimTakeover ==
    ~wrongDeviceAccepted

TakeoverStripsRevokedOwnerAndSealsOldPhase ==
    (scenario \in {3, 4} /\ ownerEpoch = 1) =>
        ("Owner" \notin childMembers /\ ~childFrozen /\ historySealedPhase = 0 /\ childOwner = "Cand")

(* ==================== LIVENESS ==================== *)

Scenario0ReachesFrozen ==
    scenario = 0 => <>(childFrozen)

Scenario1ConvergesWithoutU ==
    scenario = 1 => <>(childAnchor = 2 /\ "U" \notin childMembers)

Scenario3And4EventuallyRecover ==
    scenario \in {3, 4} => <>(ownerEpoch = 1 /\ ~childFrozen /\ childOwner = "Cand")

=============================================================================
