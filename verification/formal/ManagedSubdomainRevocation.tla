------------------- MODULE ManagedSubdomainRevocation -------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

(***************************************************************************
 Core Distributed Protocol Model #1:
 True concurrent state-space model of Parent-Anchored Managed Subdomain
 Revocation, Interval Continuous Membership, Pre-Rotation Fail-Closed
 Barrier, Historical Pre-Revocation Control Replay, Certified FreezeEpoch
 Base, and Unified Parent Single-Seat Takeover.

 Zero scripted scenarios and zero `UNCHANGED badFlag` tautologies:
 Every actor/device may attempt every action (including a child-removed
 member asking a blind parent for takeover on stale C0, or a designated
 successor attempting unilateral takeover); only real protocol transition
 guards enforce safety across all asynchronous interleavings.
 ***************************************************************************)

Users == {"Owner", "Cand", "Member", "Outsider"}
InitialChildMembers == {"Owner", "Cand", "Member"}
Devices == {"D1", "D2"}
Nodes == {"N1"}
MaxParentLen == 4
MaxChildLen == 4
MaxEpoch == 1

NoDevice == <<"NONE", "NONE">>

VARIABLES
    \* Parent control chain: sequence of member sets (index 1 = genesis)
    parentLog,         \* Seq(SUBSET Users), Len \in 1..MaxParentLen
    \* Parent single-seat blind arbitration grants: epoch -> [base, user, dev]
    parentGrants,      \* [e \in DOMAIN -> [base: Nat, user: Users, dev: Devices]]
    \* Child domain control chain history (each entry is a historical control state C_k)
    childLog,          \* Seq([epoch, anchor, owner, members, isFreezeBase, designated])
    \* Explicit child-domain revocations recorded in epoch 0 (tracks M removed in C1)
    childRevokedUsers, \* SUBSET Users
    \* Current freeze status of child domain
    childFrozen,       \* BOOLEAN
    \* History of ALL accepted takeovers per epoch (set so forks are detectable!)
    acceptedTakeovers, \* [1..MaxEpoch -> SUBSET (Users \X Devices)]
    \* Independent asynchronous observation of parent chain head per node
    obsParent,         \* [Nodes -> 1..MaxParentLen]
    \* Real records published by nodes: set of [phase, anchor, members, obs]
    publishedRecords

vars == <<parentLog, parentGrants, childLog, childRevokedUsers, childFrozen,
          acceptedTakeovers, obsParent, publishedRecords>>

Cur == childLog[Len(childLog)]
childAnchor == Cur.anchor
childEpoch == Cur.epoch
childOwner == Cur.owner
childMembers == Cur.members
designated == Cur.designated
epochSealed == Cur.isFreezeBase

(* Continuous membership over half-open interval (pOld, pNew] *)
ContinuousMember(u, pOld, pNew) ==
    \A k \in (pOld + 1)..pNew : u \in parentLog[k]

(* True if any current child member lost continuous membership between anchor and h *)
HasPendingRevocationAt(members, anchor, h) ==
    h > anchor /\ \E u \in members : ~ContinuousMember(u, anchor, h)

Init ==
    /\ parentLog = <<{"Owner", "Cand", "Member", "Outsider"}>>
    /\ parentGrants = [e \in {} |-> [base |-> 1, user |-> "NONE", dev |-> "NONE"]]
    /\ childLog = <<[
            epoch |-> 0,
            anchor |-> 1,
            owner |-> "Owner",
            members |-> InitialChildMembers,
            isFreezeBase |-> FALSE,
            designated |-> NoDevice
       ]>>
    /\ childRevokedUsers = {}
    /\ childFrozen = FALSE
    /\ acceptedTakeovers = [e \in 1..MaxEpoch |-> {}]
    /\ obsParent = [n \in Nodes |-> 1]
    /\ publishedRecords = {}

(* ==================== PARENT CONTROL CHAIN EVOLUTION ==================== *)

ParentRevoke(u) ==
    /\ Len(parentLog) < MaxParentLen
    /\ u \in parentLog[Len(parentLog)]
    /\ u # "Outsider"
    /\ parentLog' = Append(parentLog, parentLog[Len(parentLog)] \ {u})
    /\ UNCHANGED <<parentGrants, childLog, childRevokedUsers, childFrozen,
                   acceptedTakeovers, obsParent, publishedRecords>>

ParentReinvite(u) ==
    /\ Len(parentLog) < MaxParentLen
    /\ u \notin parentLog[Len(parentLog)]
    /\ parentLog' = Append(parentLog, parentLog[Len(parentLog)] \cup {u})
    /\ UNCHANGED <<parentGrants, childLog, childRevokedUsers, childFrozen,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* Parent is blind to child roster and control history: it may pick ANY historical
   baseIdx (including stale C0 before ChildRemoveMember!) and ANY user (including
   child-removed Member or Outsider), enforcing only single-seat uniqueness per epoch. *)
ParentAuthorizeTakeover(e, baseIdx, u, d) ==
    /\ e \in 1..MaxEpoch
    /\ baseIdx \in 1..Len(childLog)
    /\ u \in {"Cand", "Member", "Outsider"}
    /\ d \in Devices
    /\ e \notin DOMAIN parentGrants
    /\ parentGrants' = (e :> [base |-> baseIdx, user |-> u, dev |-> d]) @@ parentGrants
    /\ UNCHANGED <<parentLog, childLog, childRevokedUsers, childFrozen,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* ==================== ASYNCHRONOUS NODE OBSERVATION ==================== *)

NodeObserveParent(n, h) ==
    /\ n \in Nodes
    /\ h \in (obsParent[n] + 1)..Len(parentLog)
    /\ obsParent' = [obsParent EXCEPT ![n] = h]
    /\ childFrozen' =
        IF epochSealed \/ ~ContinuousMember(childOwner, childAnchor, h)
        THEN TRUE
        ELSE childFrozen
    /\ UNCHANGED <<parentLog, parentGrants, childLog, childRevokedUsers,
                   acceptedTakeovers, publishedRecords>>

(* ==================== CHILD CONTROL CHAIN EVOLUTION ==================== *)

(* Child owner removes Member locally in epoch 0 (historical op anchored at childAnchor;
   may arrive even after parent revoked Owner, keeping childFrozen TRUE on arrival!). *)
ChildRemoveMember ==
    /\ Len(childLog) < MaxChildLen
    /\ ~epochSealed
    /\ childEpoch = 0
    /\ "Member" \in childMembers
    /\ childOwner = "Owner"
    /\ LET nextEntry == [
            epoch |-> childEpoch,
            anchor |-> childAnchor,
            owner |-> childOwner,
            members |-> childMembers \ {"Member"},
            isFreezeBase |-> FALSE,
            designated |-> IF designated[1] = "Member" THEN NoDevice ELSE designated
       ]
       IN /\ childLog' = Append(childLog, nextEntry)
          /\ childRevokedUsers' = childRevokedUsers \cup {"Member"}
    /\ UNCHANGED <<parentLog, parentGrants, childFrozen,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* Advisory successor preference hint (NEVER grants independent takeover authority, P0-3). *)
ChildSetDesignated ==
    /\ Len(childLog) < MaxChildLen
    /\ ~epochSealed
    /\ childEpoch = 0
    /\ designated = NoDevice
    /\ "Cand" \in childMembers
    /\ LET nextEntry == [
            epoch |-> childEpoch,
            anchor |-> childAnchor,
            owner |-> childOwner,
            members |-> childMembers,
            isFreezeBase |-> FALSE,
            designated |-> <<"Cand", "D1">>
       ]
       IN childLog' = Append(childLog, nextEntry)
    /\ UNCHANGED <<parentLog, parentGrants, childRevokedUsers, childFrozen,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* Terminal FreezeEpoch record certifying a unique, non-rollbackable freeze base (P0-2).
   Once appended, NO further control ops of the same epoch are permitted. *)
ChildFreezeEpoch ==
    /\ Len(childLog) < MaxChildLen
    /\ ~epochSealed
    /\ childEpoch = 0
    /\ LET nextEntry == [
            epoch |-> childEpoch,
            anchor |-> childAnchor,
            owner |-> childOwner,
            members |-> childMembers,
            isFreezeBase |-> TRUE,
            designated |-> designated
       ]
       IN /\ childLog' = Append(childLog, nextEntry)
          /\ childFrozen' = TRUE
    /\ UNCHANGED <<parentLog, parentGrants, childRevokedUsers,
                   acceptedTakeovers, obsParent, publishedRecords>>

ChildAdvanceAnchor(targetAnchor) ==
    /\ Len(childLog) < MaxChildLen
    /\ ~epochSealed
    /\ ~childFrozen
    /\ targetAnchor \in (childAnchor + 1)..Len(parentLog)
    \* Sole owner must have stayed continuously in parent over (childAnchor, targetAnchor]
    /\ ContinuousMember(childOwner, childAnchor, targetAnchor)
    /\ LET survivors == { u \in childMembers : ContinuousMember(u, childAnchor, targetAnchor) }
           nextEntry == [
                epoch |-> childEpoch,
                anchor |-> targetAnchor,
                owner |-> childOwner,
                members |-> survivors,
                isFreezeBase |-> FALSE,
                designated |-> IF designated # NoDevice /\ designated[1] \in survivors THEN designated ELSE NoDevice
           ]
       IN childLog' = Append(childLog, nextEntry)
    /\ UNCHANGED <<parentLog, parentGrants, childRevokedUsers, childFrozen,
                   acceptedTakeovers, obsParent, publishedRecords>>

(* ==================== UNIFIED CERTIFIED TAKEOVER (P0-2 + P0-3) ==================== *)

(* ANY user/device may attempt takeover from ANY historical baseIdx in childLog.
   Real L1 transition guards enforce:
   - Certified terminal FreezeEpoch head (ZERO historical suffix rollback, P0-2),
   - Unified parent single-seat authorization (ZERO Path A / Path B split, P0-3),
   - Anti-hijack membership & continuous parent membership over (baseAnchor, targetAnchor]. *)
ChildClaimTakeover(candUser, candDev, baseIdx, targetAnchor) ==
    /\ Len(childLog) < MaxChildLen
    /\ candUser \in Users
    /\ candDev \in Devices
    /\ baseIdx \in 1..Len(childLog)
    /\ childEpoch < MaxEpoch
    /\ LET base == childLog[baseIdx]
           nextEpoch == base.epoch + 1
       IN /\ targetAnchor \in (base.anchor + 1)..Len(parentLog)
          \* Guard P0-2: base_control MUST be the latest head AND a certified terminal FreezeEpoch!
          /\ baseIdx = Len(childLog) /\ base.isFreezeBase
          \* Guard 1: Current owner must have lost continuous parent membership
          /\ ~ContinuousMember(base.owner, base.anchor, targetAnchor)
          \* Guard 2 (Anti-hijack): Candidate MUST already be an existing child member at base
          /\ candUser \in base.members
          \* Guard 3: Candidate MUST have continuous parent membership over (base.anchor, targetAnchor]
          /\ ContinuousMember(candUser, base.anchor, targetAnchor)
          \* Guard P0-3: Unified parent single-seat authorization (advisory designated NEVER bypasses!)
          /\ nextEpoch \in DOMAIN parentGrants /\ parentGrants[nextEpoch] = [base |-> baseIdx, user |-> candUser, dev |-> candDev]
          /\ LET survivors == { u \in base.members : ContinuousMember(u, base.anchor, targetAnchor) }
                 nextEntry == [
                      epoch |-> nextEpoch,
                      anchor |-> targetAnchor,
                      owner |-> candUser,
                      members |-> survivors,
                      isFreezeBase |-> FALSE,
                      designated |-> NoDevice
                 ]
             IN /\ childLog' = Append(childLog, nextEntry)
                /\ childFrozen' = FALSE
                /\ acceptedTakeovers' = [acceptedTakeovers EXCEPT ![nextEpoch] = @ \cup {<<candUser, candDev>>}]
    /\ UNCHANGED <<parentLog, parentGrants, childRevokedUsers, obsParent, publishedRecords>>

(* ==================== PRE-ROTATION FAIL-CLOSED BARRIER ==================== *)

NodeAttemptPublish(n) ==
    /\ n \in Nodes
    /\ Cardinality(publishedRecords) < 1
    /\ ~childFrozen
    \* Real fail-closed pre-rotation barrier:
    /\ ~HasPendingRevocationAt(childMembers, childAnchor, obsParent[n])
    /\ publishedRecords' = publishedRecords \cup
        {[phase |-> Len(childLog), anchor |-> childAnchor,
          members |-> childMembers, obs |-> obsParent[n]]}
    /\ UNCHANGED <<parentLog, parentGrants, childLog, childRevokedUsers,
                   childFrozen, acceptedTakeovers, obsParent>>

Next ==
    \/ (\E u \in Users : ParentRevoke(u))
    \/ (\E u \in Users : ParentReinvite(u))
    \/ (\E e \in 1..MaxEpoch, b \in 1..Len(childLog), u \in {"Cand", "Member", "Outsider"}, d \in Devices :
            ParentAuthorizeTakeover(e, b, u, d))
    \/ (\E n \in Nodes, h \in 1..MaxParentLen : NodeObserveParent(n, h))
    \/ ChildRemoveMember
    \/ ChildSetDesignated
    \/ ChildFreezeEpoch
    \/ (\E h \in 1..MaxParentLen : ChildAdvanceAnchor(h))
    \/ (\E u \in Users, d \in Devices, b \in 1..Len(childLog), h \in 1..MaxParentLen :
            ChildClaimTakeover(u, d, b, h))
    \/ (\E n \in Nodes : NodeAttemptPublish(n))

Spec == Init /\ [][Next]_vars

(* ==================== FALSIFIABLE SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ Len(parentLog) \in 1..MaxParentLen
    /\ Len(childLog) \in 1..MaxChildLen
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

(* INV-3: Unified parent authorization — every accepted takeover MUST match the unique parent grant *)
AuthorizedDeviceOnly ==
    \A e \in 1..MaxEpoch : \A pair \in acceptedTakeovers[e] :
        e \in DOMAIN parentGrants
        /\ pair = <<parentGrants[e].user, parentGrants[e].dev>>

(* INV-4 (P0-2): A member removed in child control history MUST NEVER become Owner via stale base_control! *)
RevokedChildMemberNeverTakeover ==
    \A u \in childRevokedUsers :
        /\ childOwner # u
        /\ \A e \in 1..MaxEpoch : \A pair \in acceptedTakeovers[e] : pair[1] # u

(* INV-5 (P0-2): Terminal FreezeEpoch — no same-epoch control record can ever follow a FreezeEpoch *)
NoControlOpAfterFreezeBase ==
    \A i \in 1..(Len(childLog) - 1) :
        childLog[i].isFreezeBase => childLog[i + 1].epoch > childLog[i].epoch

(* INV-6: Continuous interval membership — revoking then reinviting a user in parent
   MUST NEVER leave them in childMembers after anchor advances past the revocation! *)
IntervalRevocationNeverResurrects ==
    \A u \in childMembers : ContinuousMember(u, 1, childAnchor)

(* INV-7: EffectiveAuth(child) \subseteq EffectiveAuth(parent) at locked anchor *)
ChildMembersSubsetOfParentAnchor ==
    childMembers \subseteq parentLog[childAnchor]

(* INV-8: Fail-closed pre-rotation barrier — no node EVER publishes while observing an unrotated revocation *)
PreRotationBarrierNeverLeaks ==
    \A pub \in publishedRecords : ~HasPendingRevocationAt(pub.members, pub.anchor, pub.obs)

=============================================================================
