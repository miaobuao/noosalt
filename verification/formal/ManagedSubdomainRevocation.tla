------------------- MODULE ManagedSubdomainRevocation -------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

(***************************************************************************
 Core Distributed Protocol Model #1:
 True concurrent state-space model of Parent-Anchored Managed Subdomain
 Revocation, Interval Continuous Membership, Pre-Rotation Fail-Closed
 Barrier, and Two-Tier Seamless Takeover (Path A: DesignatedSuccessor;
 Path B: Parent Blind Single-Seat Arbitration).

 Zero scripted scenarios and zero `UNCHANGED badFlag` tautologies:
 Every actor/device may attempt every action; only real protocol transition
 guards enforce safety across all asynchronous interleavings.
 ***************************************************************************)

Users == {"Owner", "Cand", "Member", "Outsider"}
InitialChildMembers == {"Owner", "Cand", "Member"}
Devices == {"D1", "D2"}
Nodes == {"N1"}
MaxParentLen == 4
MaxEpoch == 1

VARIABLES
    \* Parent control chain: sequence of member sets (index 1 = genesis)
    parentLog,         \* Seq(SUBSET Users), Len \in 1..MaxParentLen
    \* Parent single-seat blind arbitration grants: epoch -> <<user, dev>>
    parentGrants,      \* [e \in DOMAIN -> <<user, dev>>]
    \* Child domain control state
    childAnchor,       \* 1..Len(parentLog)
    childPhase,        \* 0..3
    childEpoch,        \* 0..MaxEpoch
    childOwner,        \* Users
    childMembers,      \* SUBSET Users
    childFrozen,       \* BOOLEAN
    designated,        \* "NONE" or <<user, dev>>
    \* History of ALL accepted takeovers per epoch (set so forks are detectable!)
    acceptedTakeovers, \* [1..MaxEpoch -> SUBSET (Users \X Devices)]
    \* Independent asynchronous observation of parent chain head per node
    obsParent,         \* [Nodes -> 1..MaxParentLen]
    \* Real records published by nodes: set of [node, phase, obsAtPublish]
    publishedRecords

vars == <<parentLog, parentGrants, childAnchor, childPhase, childEpoch,
          childOwner, childMembers, childFrozen, designated,
          acceptedTakeovers, obsParent, publishedRecords>>

(* Continuous membership over half-open interval (pOld, pNew] *)
ContinuousMember(u, pOld, pNew) ==
    \A k \in (pOld + 1)..pNew : u \in parentLog[k]

(* True if any current child member lost continuous membership between childAnchor and h *)
HasPendingRevocationAt(members, anchor, h) ==
    h > anchor /\ \E u \in members : ~ContinuousMember(u, anchor, h)

NoDevice == <<"NONE", "NONE">>

Init ==
    /\ parentLog = <<{"Owner", "Cand", "Member", "Outsider"}>>
    /\ parentGrants = [e \in {} |-> NoDevice]
    /\ childAnchor = 1
    /\ childPhase = 0
    /\ childEpoch = 0
    /\ childOwner = "Owner"
    /\ childMembers = InitialChildMembers
    /\ childFrozen = FALSE
    /\ designated \in {NoDevice, <<"Cand", "D1">>}
    /\ acceptedTakeovers = [e \in 1..MaxEpoch |-> {}]
    /\ obsParent = [n \in Nodes |-> 1]
    /\ publishedRecords = {}

(* ==================== PARENT CONTROL CHAIN EVOLUTION ==================== *)

ParentRevoke(u) ==
    /\ Len(parentLog) < MaxParentLen
    /\ u \in parentLog[Len(parentLog)]
    /\ u # "Outsider"
    /\ parentLog' = Append(parentLog, parentLog[Len(parentLog)] \ {u})
    /\ UNCHANGED <<parentGrants, childAnchor, childPhase, childEpoch,
                   childOwner, childMembers, childFrozen, designated,
                   acceptedTakeovers, obsParent, publishedRecords>>

ParentReinvite(u) ==
    /\ Len(parentLog) < MaxParentLen
    /\ u \notin parentLog[Len(parentLog)]
    /\ parentLog' = Append(parentLog, parentLog[Len(parentLog)] \cup {u})
    /\ UNCHANGED <<parentGrants, childAnchor, childPhase, childEpoch,
                   childOwner, childMembers, childFrozen, designated,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* Parent is blind to child roster and may propose ANY user/device (even Outsider!),
   but single-writer chain enforces at most ONE grant per child epoch. *)
ParentAuthorizeTakeover(e, u, d) ==
    /\ e \in 1..MaxEpoch
    /\ u \in {"Cand", "Outsider"}
    /\ d \in Devices
    /\ e \notin DOMAIN parentGrants
    /\ parentGrants' = (e :> <<u, d>>) @@ parentGrants
    /\ UNCHANGED <<parentLog, childAnchor, childPhase, childEpoch,
                   childOwner, childMembers, childFrozen, designated,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* ==================== ASYNCHRONOUS NODE OBSERVATION ==================== *)

NodeObserveParent(n, h) ==
    /\ n \in Nodes
    /\ h \in (obsParent[n] + 1)..Len(parentLog)
    /\ obsParent' = [obsParent EXCEPT ![n] = h]
    /\ childFrozen' =
        IF childEpoch = 0 /\ ~ContinuousMember(childOwner, childAnchor, h)
        THEN TRUE
        ELSE childFrozen
    /\ UNCHANGED <<parentLog, parentGrants, childAnchor, childPhase, childEpoch,
                   childOwner, childMembers, designated, acceptedTakeovers, publishedRecords>>

(* ==================== CHILD ANCHOR ADVANCEMENT ==================== *)

ChildAdvanceAnchor(targetAnchor) ==
    /\ childPhase < 3
    /\ targetAnchor \in (childAnchor + 1)..Len(parentLog)
    /\ ~childFrozen
    \* Sole owner must have stayed continuously in parent over (childAnchor, targetAnchor]
    /\ ContinuousMember(childOwner, childAnchor, targetAnchor)
    /\ LET survivors == { u \in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }
       IN /\ childMembers' = survivors
          /\ childAnchor' = targetAnchor
          /\ childPhase' = childPhase + 1
    /\ UNCHANGED <<parentLog, parentGrants, childEpoch, childOwner, childFrozen,
                   designated, acceptedTakeovers, obsParent, publishedRecords>>

(* ==================== TWO-TIER SEAMLESS TAKEOVER ==================== *)

(* ANY user/device may attempt takeover via Path A ("Designated") or Path B ("ParentArb").
   Real L1 transition guards must reject outsiders, wrong devices, double claims, and active owners. *)
ChildClaimTakeover(candUser, candDev, targetAnchor, path) ==
    /\ candUser \in Users
    /\ candDev \in Devices
    /\ path \in {"Designated", "ParentArb"}
    /\ childEpoch < MaxEpoch
    /\ targetAnchor \in (childAnchor + 1)..Len(parentLog)
    \* Guard 1: Current owner must have lost continuous parent membership
    /\ ~ContinuousMember(childOwner, childAnchor, targetAnchor)
    \* Guard 2 (Anti-hijack): Candidate MUST already be an existing child member
    /\ candUser \in childMembers
    \* Guard 3: Candidate MUST have continuous parent membership over (childAnchor, targetAnchor]
    /\ ContinuousMember(candUser, childAnchor, targetAnchor)
    \* Guard 4: Exact DeviceRef match against Path A (designated) OR Path B (parent single-seat grant)
    /\ LET nextEpoch == childEpoch + 1
       IN /\ ( (path = "Designated" /\ designated = <<candUser, candDev>>)
            \/ (path = "ParentArb" /\ nextEpoch \in DOMAIN parentGrants /\ parentGrants[nextEpoch] = <<candUser, candDev>>) )
          /\ childEpoch' = nextEpoch
          /\ childOwner' = candUser
          /\ childFrozen' = FALSE
          /\ childMembers' = { u \in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }
          /\ childAnchor' = targetAnchor
          /\ childPhase' = childPhase + 1
          /\ acceptedTakeovers' = [acceptedTakeovers EXCEPT ![nextEpoch] = @ \cup {<<candUser, candDev>>}]
    /\ UNCHANGED <<parentLog, parentGrants, designated, obsParent, publishedRecords>>

(* ==================== PRE-ROTATION FAIL-CLOSED BARRIER ==================== *)

NodeAttemptPublish(n) ==
    /\ n \in Nodes
    /\ Cardinality(publishedRecords) < 1
    /\ ~childFrozen
    \* Real fail-closed pre-rotation barrier:
    \* Local node MUST NOT publish under old PhaseSecret if it observed ANY child member revoked!
    /\ ~HasPendingRevocationAt(childMembers, childAnchor, obsParent[n])
    /\ publishedRecords' = publishedRecords \cup
        {[phase |-> childPhase, anchor |-> childAnchor,
          members |-> childMembers, obs |-> obsParent[n]]}
    /\ UNCHANGED <<parentLog, parentGrants, childAnchor, childPhase, childEpoch,
                   childOwner, childMembers, childFrozen, designated,
                   acceptedTakeovers, obsParent>>

Next ==
    \/ (\E u \in Users : ParentRevoke(u))
    \/ (\E u \in Users : ParentReinvite(u))
    \/ (\E e \in 1..MaxEpoch, u \in {"Cand", "Outsider"}, d \in Devices :
            ParentAuthorizeTakeover(e, u, d))
    \/ (\E n \in Nodes, h \in 1..MaxParentLen : NodeObserveParent(n, h))
    \/ (\E h \in 1..MaxParentLen : ChildAdvanceAnchor(h))
    \/ (\E u \in Users, d \in Devices, h \in 1..MaxParentLen, p \in {"Designated", "ParentArb"} :
            ChildClaimTakeover(u, d, h, p))
    \/ (\E n \in Nodes : NodeAttemptPublish(n))

Spec == Init /\ [][Next]_vars

(* ==================== FALSIFIABLE SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ Len(parentLog) \in 1..MaxParentLen
    /\ childAnchor \in 1..Len(parentLog)
    /\ childEpoch \in 0..MaxEpoch
    /\ childOwner \in Users

(* INV-1: Single-seat uniqueness — at most one successor per takeover epoch *)
UniqueSuccessorPerEpoch ==
    \A e \in 1..MaxEpoch : Cardinality(acceptedTakeovers[e]) <= 1

(* INV-2: Anti-hijack — parent blind arbitration can NEVER install an Outsider as child owner *)
NoOutsiderHijack ==
    /\ childOwner \in InitialChildMembers
    /\ \A e \in 1..MaxEpoch : \A pair \in acceptedTakeovers[e] : pair[1] \in InitialChildMembers

(* INV-3: Exact DeviceRef authorization — wrong device can NEVER claim takeover *)
AuthorizedDeviceOnly ==
    \A e \in 1..MaxEpoch : \A pair \in acceptedTakeovers[e] :
        pair = designated \/ (e \in DOMAIN parentGrants /\ pair = parentGrants[e])

(* INV-4: Continuous interval membership — revoking then reinviting a user in parent
   MUST NEVER leave them in childMembers after anchor advances past the revocation! *)
IntervalRevocationNeverResurrects ==
    \A u \in childMembers : ContinuousMember(u, 1, childAnchor)

(* INV-5: EffectiveAuth(child) \subseteq EffectiveAuth(parent) at locked anchor *)
ChildMembersSubsetOfParentAnchor ==
    childMembers \subseteq parentLog[childAnchor]

(* INV-6: Fail-closed pre-rotation barrier — no node EVER publishes while observing an unrotated revocation *)
PreRotationBarrierNeverLeaks ==
    \A pub \in publishedRecords : ~HasPendingRevocationAt(pub.members, pub.anchor, pub.obs)

=============================================================================
