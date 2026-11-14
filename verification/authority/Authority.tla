---------------------------- MODULE Authority ----------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 One domain, a fixed honest owner/management device, and one target member.
 Roles are absent (0), viewer (1), and editor (2). Signatures are valid and
 seals are empty and valid. Identity changes, ownership transfer, key/attacker
 knowledge, persistence and transport are outside this abstraction.

 MaxControls bounds created records, not production membership or history.
 The initial target is absent or an established editor. Node 0 is the ready
 baseline; other nodes represent imported controls or owner recoveries.
 Episode identifiers specify uninterrupted membership, not Rust latch layout.
 Weak fairness assumes the host eventually finishes every enabled empty seal.
 Progress is for this finite workload, not arbitrary network availability.
 It drains pending seals; it does not promise competing heads will converge.
**************************************************************************)

CONSTANT MaxControls
Nodes == 0..MaxControls
Roles == 0..2

VARIABLES next, parents, roles, epochs, phases, ready, pending, heads,
          admitted, recoveries, cuts, event, observation

vars == <<next, parents, roles, epochs, phases, ready, pending, heads,
          admitted, recoveries, cuts, event, observation>>

Used == 0..(next - 1)
Mask(nodes) == IF nodes = {} THEN 0 ELSE
    LET RECURSIVE Sum(_)
        Sum(s) == IF s = {} THEN 0 ELSE
            LET n == CHOOSE x \in s : TRUE
            IN 2^n + Sum(s \ {n})
    IN Sum(nodes)

RECURSIVE Cut(_)
Cut(nodes) == nodes \cup UNION {
    IF n \in ready THEN {} ELSE Cut(parents[n]) : n \in nodes
}

Minimum(s) == CHOOSE n \in s : \A m \in s : n <= m
Maximum(s) == CHOOSE n \in s : \A m \in s : n >= m
Floor(cut, selected) == Minimum({roles[selected]} \cup {roles[n] : n \in Cut(cut)})

Status == IF Cardinality(heads) # 1 THEN 2
          ELSE IF heads \subseteq ready THEN 0 ELSE 1
SingleHead == CHOOSE n \in heads : TRUE
Read == IF Status = 2 THEN 3
        ELSE IF roles[SingleHead] # 0 /\ epochs[SingleHead] \in admitted THEN 0 ELSE 1
Edit == IF Status = 2 THEN 3 ELSE IF Status = 1 THEN 2
        ELSE IF roles[SingleHead] = 2 THEN 0 ELSE 1

\* The bridge consumes only integer tuples, never TLC's internal map format.
Projection == <<Status, Read, Edit, IF Status = 2 THEN 3 ELSE 0,
                IF Status = 2 THEN 3 ELSE IF Status = 1 THEN 2 ELSE 0,
                IF Status = 0 THEN phases[SingleHead] ELSE -1,
                Mask(heads), Mask(pending), Mask(ready), next,
                next - 1 + Cardinality(ready \ (recoveries \cup {0}))>>

Init ==
    /\ next = 1
    /\ parents = [n \in Nodes |-> {}]
    /\ \E initial \in {0, 2} :
        /\ roles = [n \in Nodes |-> IF n = 0 THEN initial ELSE 0]
        /\ phases = [n \in Nodes |-> IF n = 0 /\ initial # 0 THEN 1 ELSE 0]
        /\ admitted = IF initial = 0 THEN {} ELSE {0}
        /\ event = <<0, initial, 0, 0>>
    /\ epochs = [n \in Nodes |-> 0]
    /\ ready = {0}
    /\ pending = {}
    /\ heads = {0}
    /\ recoveries = {}
    /\ cuts = [n \in Nodes |-> {}]
    /\ observation = Projection

Observe(parent, role) ==
    LET id == next
        epoch == IF role = 0 THEN 0
                 ELSE IF roles[parent] = 0 THEN id ELSE epochs[parent]
    IN /\ next <= MaxControls
       /\ parent \in ready \cup pending
       /\ role # roles[parent]
       /\ next' = next + 1
       /\ parents' = [parents EXCEPT ![id] = {parent}]
       /\ roles' = [roles EXCEPT ![id] = role]
       /\ epochs' = [epochs EXCEPT ![id] = epoch]
       /\ phases' = [phases EXCEPT ![id] = phases[parent] + 1]
       /\ pending' = pending \cup {id}
       /\ heads' = (heads \ {parent}) \cup {id}
       /\ admitted' = admitted
       /\ UNCHANGED <<ready, recoveries, cuts>>
       /\ event' = <<1, parent, role, 0>>
       /\ observation' = Projection'

Finish(id) ==
    /\ id \in pending
    /\ parents[id] \subseteq ready
    /\ ready' = ready \cup {id}
    /\ pending' = pending \ {id}
    /\ admitted' = IF roles[id] = 0 THEN admitted ELSE admitted \cup {epochs[id]}
    /\ UNCHANGED <<next, parents, roles, epochs, phases, heads, recoveries, cuts>>
    /\ event' = <<2, id, 0, 0>>
    /\ observation' = Projection'

\* An exact original cut also permits a competing recovery, exposing a fork.
ValidRecovery(cut, selected) ==
    /\ cut # {}
    /\ \A h \in heads : h \in cut \/ (h \in recoveries /\ parents[h] = cut)
    /\ UNION {IF h \in cut THEN {h} ELSE parents[h] : h \in heads} = cut
    /\ selected \in Cut(cut) \cap ready

Recover(cut, selected) ==
    LET id == next
    IN /\ next <= MaxControls
       /\ ValidRecovery(cut, selected)
       /\ next' = next + 1
       /\ parents' = [parents EXCEPT ![id] = cut]
       /\ roles' = [roles EXCEPT ![id] = Floor(cut, selected)]
       /\ epochs' = [epochs EXCEPT ![id] = IF roles'[id] = 0 THEN 0 ELSE epochs[selected]]
       /\ phases' = [phases EXCEPT ![id] = 1 + Maximum({phases[n] : n \in Cut(cut) \cup {selected}})]
       /\ ready' = ready \cup {id}
       /\ pending' = pending \ Cut(cut)
       /\ heads' = (heads \ cut) \cup {id}
       /\ recoveries' = recoveries \cup {id}
       /\ cuts' = [cuts EXCEPT ![id] = Cut(cut)]
       /\ UNCHANGED admitted
       /\ event' = <<3, Mask(cut), selected, 0>>
       /\ observation' = Projection'

Next == (\E p \in Used, r \in Roles : Observe(p, r))
        \/ (\E n \in Used : Finish(n))
        \/ (\E c \in SUBSET Used, s \in Used : Recover(c, s))

Spec == Init /\ [][Next]_vars /\ \A n \in Nodes : WF_vars(Finish(n))

TypeOK ==
    /\ next \in 1..(MaxControls + 1)
    /\ parents \in [Nodes -> SUBSET Nodes]
    /\ roles \in [Nodes -> Roles]
    /\ epochs \in [Nodes -> Nodes]
    /\ phases \in [Nodes -> Nat]
    /\ ready \subseteq Used /\ pending \subseteq Used /\ heads \subseteq Used
    /\ heads # {} /\ ready \cap pending = {}
    /\ recoveries \subseteq ready /\ admitted \subseteq Used
    /\ cuts \in [Nodes -> SUBSET Nodes]
    /\ \A n \in Used \ {0} : parents[n] # {} /\ parents[n] \subseteq 0..(n - 1)
    /\ observation = Projection

AdmissionSealed == /\ admitted \subseteq ready
                   /\ (Read = 0 => epochs[SingleHead] \in ready)
MembershipContinuity == \A n \in Used \ ({0} \cup recoveries) :
    LET p == CHOOSE x \in parents[n] : TRUE
    IN roles[n] # 0 => epochs[n] = IF roles[p] = 0 THEN n ELSE epochs[p]
RecoveryNarrowing == \A n \in recoveries :
    \A p \in cuts[n] : roles[n] <= roles[p]
RecoveryClosesPending == \A n \in recoveries : cuts[n] \cap pending = {}
EventuallySettled == pending # {} ~> pending = {}
=============================================================================
