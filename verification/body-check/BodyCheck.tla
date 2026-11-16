----------------------------- MODULE BodyCheck -----------------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 One fresh service body check: an encrypted empty root, a root with a repeated
 valid chunk, a root repeating that chunk with a wrong private key, or a valid
 current version with an undisclosed old content-fact ancestor. Object
 authentication is abstracted to its tested result. Reads can fail or return
 corrupted bytes; retries do not advance. A competing genesis invalidates read
 qualification without releasing the lease. One recovery invalidates both.
 Body finish needs current-version access; content/material finish also needs
 disclosure of its old ancestor. Original committed key material is available;
 protected-store errors are covered by service regressions, not this model.
 Finish/cancel consume their check; drop only queues
 original-owner cleanup. No resume, upload, receipt, arbitrary metadata DAG,
 control/identity/material closure, physical durability or arbitrary
 DAG/concurrent Rust execution is proved. Returned evidence records past
 validation and may survive later invalidation; it is not ongoing authority.
***************************************************************************)

VARIABLES scenario, owned, position, expectedPosition, tracked, pending, status, proof, issued,
          event, result, expected, value, reads, expectedReads, observation
vars == <<scenario, owned, position, expectedPosition, tracked, pending, status, proof, issued,
          event, result, expected, value, reads, expectedReads, observation>>
Bit(b) == IF b THEN 1 ELSE 0
Count == IF scenario = 0 THEN 1 ELSE 2
Mask == IF scenario = 0 THEN 1 ELSE 3
Qualified == status = 0
Complete == position = Count /\ scenario # 2
Projection == <<Bit(owned), position, IF tracked THEN 0 ELSE Mask,
                result, value, reads, proof, status>>

Init == /\ scenario \in 0..3
    /\ owned = TRUE /\ position = 0 /\ expectedPosition = 0 /\ tracked = TRUE /\ pending = FALSE
    /\ status = 0 /\ proof = 0 /\ issued = -1
    /\ result = -1 /\ expected = -1 /\ value = -1
    /\ reads = 0 /\ expectedReads = 0
    /\ event = <<0, scenario, 0, 0>> /\ observation = Projection

Step(mode) == /\ owned /\ mode \in 0..2
    /\ LET accepted == Qualified /\ (Complete \/ (mode = 0 /\ position < Count))
           advanced == Qualified /\ ~Complete /\ mode = 0 /\ position < Count
       IN /\ position' = position + Bit(advanced)
          /\ result' = Bit(accepted)
          /\ value' = IF advanced THEN position ELSE -1
    /\ expected' = Bit(status = 0 /\ (Complete \/ (mode = 0 /\ position < Count)))
    /\ expectedPosition' = position + Bit(status = 0 /\ mode = 0 /\ position < Count)
    /\ reads' = Bit(Qualified /\ ~Complete)
    /\ expectedReads' = Bit(status = 0 /\ ~Complete)
    /\ event' = <<1, mode, 0, 0>>
    /\ UNCHANGED <<scenario, owned, tracked, pending, status, proof, issued>>
    /\ observation' = Projection'

Finish(mode) == /\ owned /\ mode \in 0..2
    /\ LET accepted == Qualified /\ Complete /\ (mode = 0 \/ scenario # 3)
       IN /\ proof' = IF accepted THEN Mask ELSE 0
          /\ issued' = IF accepted THEN status ELSE -1
          /\ result' = Bit(accepted)
          /\ value' = IF accepted THEN Mask ELSE -1
    /\ expected' = Bit(status = 0 /\ position = Count /\ scenario # 2 /\ (mode = 0 \/ scenario # 3))
    /\ owned' = FALSE /\ tracked' = FALSE /\ pending' = FALSE
    /\ reads' = 0 /\ expectedReads' = 0 /\ event' = <<2, mode, 0, 0>>
    /\ UNCHANGED <<scenario, position, expectedPosition, status>>
    /\ observation' = Projection'

Cancel == /\ owned
    /\ owned' = FALSE /\ tracked' = FALSE /\ pending' = FALSE
    /\ result' = Bit(status # 2) /\ expected' = Bit(status # 2)
    /\ value' = -1 /\ reads' = 0 /\ expectedReads' = 0
    /\ event' = <<3, 0, 0, 0>>
    /\ UNCHANGED <<scenario, position, expectedPosition, status, proof, issued>>
    /\ observation' = Projection'

Drop == /\ owned /\ owned' = FALSE
    /\ pending' = (status # 2) /\ result' = 1 /\ expected' = 1
    /\ value' = -1 /\ reads' = 0 /\ expectedReads' = 0
    /\ event' = <<4, 0, 0, 0>>
    /\ UNCHANGED <<scenario, position, expectedPosition, tracked, status, proof, issued>>
    /\ observation' = Projection'

Reap == /\ tracked' = (tracked /\ ~pending) /\ pending' = FALSE
    /\ result' = 1 /\ expected' = 1 /\ value' = -1
    /\ reads' = 0 /\ expectedReads' = 0 /\ event' = <<5, 0, 0, 0>>
    /\ UNCHANGED <<scenario, owned, position, expectedPosition, status, proof, issued>>
    /\ observation' = Projection'

Revoke == /\ status = 0 /\ status' = 1
    /\ result' = 1 /\ expected' = 1 /\ value' = -1
    /\ reads' = 0 /\ expectedReads' = 0 /\ event' = <<6, 0, 0, 0>>
    /\ UNCHANGED <<scenario, owned, position, expectedPosition, tracked, pending, proof, issued>>
    /\ observation' = Projection'

Recover == /\ status # 2 /\ status' = 2 /\ tracked' = FALSE /\ pending' = FALSE
    /\ result' = 1 /\ expected' = 1 /\ value' = -1
    /\ reads' = 0 /\ expectedReads' = 0 /\ event' = <<7, 0, 0, 0>>
    /\ UNCHANGED <<scenario, owned, position, expectedPosition, proof, issued>>
    /\ observation' = Projection'

Next == (\E mode \in 0..2 : Step(mode)) \/ (\E mode \in 0..2 : Finish(mode))
        \/ Cancel \/ Drop \/ Reap \/ Revoke \/ Recover
Spec == Init /\ [][Next]_vars /\ WF_vars(Reap) /\ WF_vars(Step(0))
TypeOK == /\ scenario \in 0..3 /\ owned \in BOOLEAN /\ position \in 0..Count
    /\ tracked \in BOOLEAN /\ pending \in BOOLEAN /\ status \in 0..2
    /\ proof \in {0, Mask} /\ issued \in -1..2
    /\ result \in -1..1 /\ expected \in -1..1 /\ value \in -1..3
    /\ reads \in 0..1 /\ expectedReads \in 0..1 /\ observation = Projection
ResultsMatchOracle == result = expected /\ reads = expectedReads /\ position = expectedPosition
CleanupMatchesOwnership == tracked = ((owned /\ status # 2) \/ pending)
EvidenceRequiresFreshCompletion == proof # 0 => issued = 0 /\ Complete /\ ~owned
DropDoesNotRelease == [][event'[1] = 4 => tracked' = tracked]_vars
FairCleanup == pending ~> ~pending
FairValidation == (scenario # 2 /\ owned /\ status = 0) ~> (~owned \/ status # 0 \/ Complete)
=============================================================================
