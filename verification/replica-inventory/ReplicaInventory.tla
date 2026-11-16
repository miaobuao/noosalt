-------------------------- MODULE ReplicaInventory -------------------------
EXTENDS Integers, FiniteSets, Sequences

(**************************************************************************
 One fixed, scope-qualified local snapshot and one pinned remote claim. Four
 remote IDs occupy the four two-bit prefixes; local extra ID 4 shares prefix
 00. Roots are collision-free abstract set hashes, not a cryptographic model.
 Qualified signatures, control and source material are fixture assumptions.

 Eight workloads cover sparse differences, equality, a local superset, empty
 sets, an empty receiver, closure, kernel recovery, and ordinary local arrival.
 Responses may repeat, be unsolicited, be corrupted or replace the requested
 prefix. Only the latest expanded response is idempotent. A completed result
 contains fetch hints, never metadata acceptance, availability or durability.

 Public Rust replay uses real snapshot roots/proofs and an audited repository.
 It also observes original snapshot invalidation, including an empty binding,
 and a local change hint on arrival without changing the pinned comparison.
 Arbitrary executor scheduling and service IO barriers remain separate.
 Cryptographic tree vectors, exact scope substitution and further runtime
 barriers are separate API tests. Fair delivery completes this finite pinned
 comparison, not arbitrary network synchronization or full Rust refinement.
**************************************************************************)

VARIABLES scenario, pending, requested, last, found, done, live, invalid, arrived,
          event, result, value, expected, expectedValue, observation
vars == <<scenario, pending, requested, last, found, done, live, invalid, arrived,
          event, result, value, expected, expectedValue, observation>>

Scenarios == 0..7
Facts == 0..3
Nodes == 0..6
Local == CASE scenario \in {1, 2} -> Facts \cup (IF scenario = 2 THEN {4} ELSE {})
    [] scenario \in {3, 4} -> {} [] OTHER -> {0}
Remote == IF scenario = 3 THEN {} ELSE Facts
Keys(node) == CASE node = 0 -> 0..4 [] node = 1 -> {0, 1, 4}
    [] node = 2 -> {2, 3} [] node = 3 -> {0, 4}
    [] OTHER -> {node - 3}
Same(node) == Local \cap Keys(node) = Remote \cap Keys(node)
Usable == live /\ ~invalid
Children(node) == IF node = 0 THEN <<1, 2>> ELSE <<2 * node + 1, 2 * node + 2>>
Mask(facts) == (IF 0 \in facts THEN 1 ELSE 0) + (IF 1 \in facts THEN 2 ELSE 0)
    + (IF 2 \in facts THEN 4 ELSE 0) + (IF 3 \in facts THEN 8 ELSE 0)
Bit(b) == IF b THEN 1 ELSE 0
Durable == Local \cup (IF arrived THEN {1} ELSE {})
Projection == <<Bit(live), Bit(invalid), Bit(arrived), Bit(done),
    IF Usable /\ done THEN Mask(found) ELSE -1, Cardinality(Durable), 0, 0,
    result, value, 0>>

RECURSIVE Pruned(_)
Pruned(todo) == IF Len(todo) = 0 THEN <<>>
    ELSE IF Same(Head(todo)) THEN Pruned(Tail(todo)) ELSE todo

Wanted == IF requested # -1 THEN requested
    ELSE IF Len(Pruned(pending)) = 0 THEN -1 ELSE Head(Pruned(pending))
Allowed(node) == node = requested \/ node = last
SupplyAnswer(kind, node) == IF ~Usable THEN 7
    ELSE IF kind # 0 \/ ~Allowed(node) THEN 0 ELSE IF node = last THEN 3 ELSE 2

\* Independent public oracle: select the first unequal pending prefix by
\* position rather than by the recursive pruning/response guards above.
ExpectedPositions == {i \in 1..Len(pending) :
    Local \cap Keys(pending[i]) # Remote \cap Keys(pending[i])}
ExpectedWanted == IF requested # -1 THEN requested
    ELSE IF ExpectedPositions = {} THEN -1
    ELSE pending[CHOOSE i \in ExpectedPositions : \A j \in ExpectedPositions : i <= j]
ExpectedAdvance == IF ~live \/ invalid THEN <<7, -1>>
    ELSE IF done \/ ExpectedWanted = -1 THEN <<4, -1>> ELSE <<1, ExpectedWanted>>
ExpectedSupply(kind, node) == IF ~live \/ invalid THEN <<7, -1>>
    ELSE IF kind \in {1, 2} \/ (node # requested /\ node # last) THEN <<0, -1>>
    ELSE IF node = last THEN <<3, node>> ELSE <<2, node>>

Init == /\ scenario \in Scenarios
    /\ pending = (IF Same(0) THEN <<>> ELSE <<0>>)
    /\ requested = -1 /\ last = -1 /\ found = {} /\ done = Same(0)
    /\ live = TRUE /\ invalid = FALSE /\ arrived = FALSE
    /\ event = <<0, scenario, 0, 0>> /\ result = -1 /\ value = -1
    /\ expected = -1 /\ expectedValue = -1 /\ observation = Projection

Advance ==
    /\ LET fresh == Usable /\ ~done /\ requested = -1
           wanted == Wanted
       IN /\ pending' = (IF fresh THEN IF wanted = -1 THEN <<>> ELSE Tail(Pruned(pending)) ELSE pending)
          /\ requested' = (IF fresh /\ wanted # -1 THEN wanted ELSE requested)
          /\ done' = (done \/ (Usable /\ wanted = -1))
          /\ result' = (IF ~Usable THEN 7 ELSE IF done \/ wanted = -1 THEN 4 ELSE 1)
          /\ value' = (IF Usable /\ ~done /\ wanted # -1 THEN wanted ELSE -1)
    /\ UNCHANGED <<scenario, last, found, live, invalid, arrived>>
    /\ expected' = ExpectedAdvance[1] /\ expectedValue' = ExpectedAdvance[2]
    /\ event' = <<1, 0, 0, 0>> /\ observation' = Projection'

Supply(kind, node) == /\ kind \in 0..2 /\ node \in Nodes
    /\ (kind # 0 => node = requested \/ node = last)
    /\ LET answer == SupplyAnswer(kind, node)
           expanding == answer = 2
           leaf == node >= 3
           missing == leaf /\ node - 3 \notin Local
       IN /\ pending' = (IF expanding /\ ~leaf /\ Remote # {} THEN Children(node) \o pending ELSE pending)
          /\ requested' = (IF expanding THEN -1 ELSE requested)
          /\ last' = (IF expanding THEN node ELSE last)
          /\ found' = (IF expanding /\ missing THEN found \cup {node - 3} ELSE found)
          /\ result' = answer /\ value' = (IF answer \in {2, 3} THEN node ELSE -1)
    /\ UNCHANGED <<scenario, done, live, invalid, arrived>>
    /\ expected' = ExpectedSupply(kind, node)[1] /\ expectedValue' = ExpectedSupply(kind, node)[2]
    /\ event' = <<2, kind, node, 0>> /\ observation' = Projection'

Read == /\ result' = (IF ~Usable THEN 7 ELSE IF done THEN 6 ELSE 5)
    /\ value' = (IF Usable /\ done THEN Mask(found) ELSE -1)
    /\ expected' = (IF ~live \/ invalid THEN 7 ELSE IF done THEN 6 ELSE 5)
    /\ expectedValue' = (IF live /\ ~invalid /\ done THEN Mask(Remote \ Local) ELSE -1)
    /\ UNCHANGED <<scenario, pending, requested, last, found, done, live, invalid, arrived>>
    /\ event' = <<3, 0, 0, 0>> /\ observation' = Projection'

Close == /\ scenario = 5 /\ live /\ live' = FALSE
    /\ UNCHANGED <<scenario, pending, requested, last, found, done, invalid, arrived>>
    /\ result' = 8 /\ value' = -1 /\ expected' = 8 /\ expectedValue' = -1
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Invalidate == /\ scenario = 6 /\ ~invalid /\ invalid' = TRUE
    /\ UNCHANGED <<scenario, pending, requested, last, found, done, live, arrived>>
    /\ result' = 8 /\ value' = -1 /\ expected' = 8 /\ expectedValue' = -1
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Arrive == /\ scenario = 7 /\ ~arrived /\ arrived' = TRUE
    /\ UNCHANGED <<scenario, pending, requested, last, found, done, live, invalid>>
    /\ result' = 8 /\ value' = -1 /\ expected' = 8 /\ expectedValue' = -1
    /\ event' = <<6, 0, 0, 0>> /\ observation' = Projection'

Next == Advance \/ (\E kind \in 0..2, node \in Nodes : Supply(kind, node))
    \/ Read \/ Close \/ Invalidate \/ Arrive
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)
    /\ (\A node \in Nodes : WF_vars(Supply(0, node)))

TypeOK == /\ scenario \in Scenarios /\ pending \in Seq(Nodes)
    /\ requested \in {-1} \cup Nodes /\ last \in {-1} \cup Nodes /\ found \subseteq Facts
    /\ done \in BOOLEAN /\ live \in BOOLEAN /\ invalid \in BOOLEAN /\ arrived \in BOOLEAN
    /\ result \in -1..8 /\ value \in -1..15
LastResultMatchesOracle == result = expected /\ value = expectedValue
HintsAreOnlyRemoteMissing == found \subseteq Remote \ Local
CompletionIsExact == done => found = Remote \ Local
Work == <<pending, requested, last, found, done>>
RejectionsAreAtomic == [][(result' \in {0, 7} => Work' = Work)]_vars
FairPinnedComparison == ([]Usable) => <>done
=============================================================================
