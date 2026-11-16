--------------------------- MODULE ReplicaSource ---------------------------
EXTENDS Integers

(**************************************************************************
 One already qualified source, one exact immutable file selection. Ordinals
 count successful walker supplies: Full deduplicates private contexts; Range
 retains repeated logical occurrences. Next and forward At requests use the
 same walker, at most one indexed read per call, including skipped prefixes.
 Six workloads cover a simple file, nested shared contexts, one selected
 path, repeated range occurrences, an empty interval and an empty file root.
 Representative hints cover Next and each comparison branch. The largest
 abstract hint (6) replays as u64::MAX, not a byte address.
 Missing/corrupt objects and a closing IO callback cannot consume a position.
 Qualification and namespace still fence empty/completed selections. Model
 progress assumes fair successful local Next calls, not network delivery or
 any retained/remote receipt. Cryptography, arbitrary trees and transport
 framing/backpressure are separate scopes, not a full Rust refinement proof.
**************************************************************************)

VARIABLES scenario, position, closed, namespace, event, result, value, reads,
          expected, observation
vars == <<scenario, position, closed, namespace, event, result, value, reads,
          expected, observation>>
Scenarios == 0..5
Hints == {-1, 0, 1, 6}
Count == CASE scenario = 0 -> 2 [] scenario = 1 -> 5 [] scenario = 2 -> 3
    [] scenario = 3 -> 4 [] scenario = 4 -> 0 [] OTHER -> 1
Bit(b) == IF b THEN 1 ELSE 0
Forward(hint) == hint = -1 \/ hint >= position
Skip(hint) == hint > position
Reads(hint) == ~closed /\ namespace /\ Forward(hint) /\ position < Count
Answer(hint, fault) == IF closed THEN 7 ELSE IF ~namespace THEN 8
    ELSE IF ~Forward(hint) THEN 4 ELSE IF position = Count THEN 3
    ELSE IF fault = 1 THEN 5 ELSE IF fault = 2 THEN 6 ELSE IF fault = 3 THEN 7
    ELSE IF Skip(hint) THEN 1 ELSE 2

Oracle(hint, fault) ==
    IF closed THEN <<7, -1, 0>> ELSE IF ~namespace THEN <<8, -1, 0>>
    ELSE IF hint # -1 /\ hint < position THEN <<4, -1, 0>>
    ELSE IF position >= Count THEN <<3, -1, 0>>
    ELSE IF fault # 0 THEN <<IF fault = 1 THEN 5 ELSE IF fault = 2 THEN 6 ELSE 7, -1, 1>>
    ELSE IF hint > position THEN <<1, -1, 1>> ELSE <<2, position, 1>>
Projection == <<position, Bit(closed), Bit(namespace), result, value, reads>>

Init == /\ scenario \in Scenarios /\ position = 0 /\ closed = FALSE /\ namespace = TRUE
    /\ result = -1 /\ value = -1 /\ reads = 0 /\ expected = <<-1, -1, 0>>
    /\ event = <<0, scenario, 0, 0>> /\ observation = Projection

Read(hint, fault) == /\ hint \in Hints /\ fault \in 0..3
    /\ (fault = 3 => Reads(hint))
    /\ LET answer == Answer(hint, fault)
       IN /\ position' = position + Bit(answer \in {1, 2})
          /\ closed' = (closed \/ (Reads(hint) /\ fault = 3))
          /\ result' = answer /\ value' = (IF answer = 2 THEN position ELSE -1)
          /\ reads' = Bit(Reads(hint))
    /\ UNCHANGED <<scenario, namespace>>
    /\ expected' = Oracle(hint, fault)
    /\ event' = <<1, hint, fault, 0>> /\ observation' = Projection'

Close == /\ ~closed /\ closed' = TRUE
    /\ UNCHANGED <<scenario, position, namespace>>
    /\ result' = 9 /\ value' = -1 /\ reads' = 0 /\ expected' = <<9, -1, 0>>
    /\ event' = <<2, 0, 0, 0>> /\ observation' = Projection'

Namespace == /\ namespace /\ namespace' = FALSE
    /\ UNCHANGED <<scenario, position, closed>>
    /\ result' = 9 /\ value' = -1 /\ reads' = 0 /\ expected' = <<9, -1, 0>>
    /\ event' = <<3, 0, 0, 0>> /\ observation' = Projection'

Next == (\E hint \in Hints, fault \in 0..3 : Read(hint, fault)) \/ Close \/ Namespace
Spec == Init /\ [][Next]_vars /\ WF_vars(Read(-1, 0))
TypeOK == /\ scenario \in Scenarios /\ position \in 0..Count /\ closed \in BOOLEAN
    /\ namespace \in BOOLEAN /\ result \in -1..9 /\ value \in -1..(Count - 1)
    /\ reads \in {0, 1} /\ observation = Projection
LastResultMatchesOracle == <<result, value, reads>> = expected
OneContextPerStep == [][event'[1] = 1 => position' - position \in {0, 1}]_vars
RejectionsCannotAdvance == [][event'[1] = 1 /\ result' \notin {1, 2}
    => UNCHANGED position]_vars
FairExhaustion == <>[](closed \/ ~namespace \/ position = Count)
=============================================================================
