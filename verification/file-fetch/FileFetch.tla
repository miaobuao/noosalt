---------------------------- MODULE FileFetch ----------------------------
EXTENDS Integers

(**************************************************************************
 One private, immutable acquisition wish and one runtime receiver round.
 Two scenarios use an already cached valid full body or an empty interval.
 A single restart requalifies new work, never the old round. Request and
 terminal observations use the original authenticated local journal; body
 authentication is an abstract prerequisite, exercised through the actual
 validator during Rust replay. No keys or runtime credentials are restored.

 This model checks workflow safety, not network progress, arbitrary clients,
 cryptography or crash durability. Commit failures, real SQLite reopen and
 missing/evicted cache bytes have separate regression coverage. Pending and
 historical acquired wishes are not persistent retention/availability claims.
**************************************************************************)

VARIABLES scenario, phase, round, epoch, roundEpoch, commits, event, result,
          value, expected, expectedValue, observation
vars == <<scenario, phase, round, epoch, roundEpoch, commits, event, result,
          value, expected, expectedValue, observation>>

Bit(b) == IF b THEN 1 ELSE 0
RoundLive == round # 0 /\ roundEpoch = epoch
FinishAllowed == phase # 1 \/ (round = 2 /\ RoundLive)
CancelChanges == phase = 1
Collectible == IF scenario = 0 /\ RoundLive THEN 0 ELSE 2
Projection == <<phase, Bit(phase = 1), Bit(phase # 0), Collectible,
    commits, result, value, IF round = 0 THEN -1 ELSE Bit(RoundLive)>>

Init == /\ scenario \in 0..1 /\ phase = 0 /\ round = 0 /\ epoch = 0 /\ roundEpoch = -1
    /\ commits = 0 /\ event = <<0, scenario, 0, 0>> /\ result = -1 /\ value = -1
    /\ expected = -1 /\ expectedValue = -1 /\ observation = Projection

Request == /\ phase' = (IF phase = 0 THEN 1 ELSE phase)
    /\ commits' = commits + Bit(phase = 0)
    /\ UNCHANGED <<scenario, round, epoch, roundEpoch>>
    /\ result' = 1 /\ value' = phase' /\ expected' = 1
    /\ expectedValue' = (IF phase = 0 THEN 1 ELSE phase)
    /\ event' = <<1, 0, 0, 0>> /\ observation' = Projection'

Conflict == /\ phase # 0
    /\ UNCHANGED <<scenario, phase, round, epoch, roundEpoch, commits>>
    /\ result' = 0 /\ value' = -1 /\ expected' = 0 /\ expectedValue' = -1
    /\ event' = <<2, 0, 0, 0>> /\ observation' = Projection'

Begin == /\ round = 0
    /\ round' = (IF phase = 1 THEN IF scenario = 1 THEN 2 ELSE 1 ELSE 0)
    /\ roundEpoch' = (IF phase = 1 THEN epoch ELSE -1)
    /\ UNCHANGED <<scenario, phase, epoch, commits>>
    /\ result' = Bit(phase = 1) /\ value' = -1
    /\ expected' = Bit(phase = 1) /\ expectedValue' = -1
    /\ event' = <<3, 0, 0, 0>> /\ observation' = Projection'

Validate == /\ round # 0
    /\ round' = (IF RoundLive THEN 2 ELSE round)
    /\ UNCHANGED <<scenario, phase, epoch, roundEpoch, commits>>
    /\ result' = Bit(RoundLive) /\ value' = -1
    /\ expected' = Bit(roundEpoch = epoch) /\ expectedValue' = -1
    /\ event' = <<4, 0, 0, 0>> /\ observation' = Projection'

Finish == /\ round # 0
    /\ phase' = (IF FinishAllowed /\ phase = 1 THEN 2 ELSE phase)
    /\ commits' = commits + Bit(FinishAllowed /\ phase = 1)
    /\ round' = 0 /\ roundEpoch' = -1
    /\ UNCHANGED <<scenario, epoch>>
    /\ result' = Bit(FinishAllowed) /\ value' = (IF FinishAllowed THEN phase' ELSE -1)
    /\ expected' = Bit(phase \in {2, 3} \/ (round = 2 /\ roundEpoch = epoch))
    /\ expectedValue' = (IF phase \in {2, 3} THEN phase
        ELSE IF round = 2 /\ roundEpoch = epoch THEN 2 ELSE -1)
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Cancel == /\ phase' = (IF CancelChanges THEN 3 ELSE phase)
    /\ commits' = commits + Bit(CancelChanges)
    /\ UNCHANGED <<scenario, round, epoch, roundEpoch>>
    /\ result' = Bit(phase # 0) /\ value' = (IF phase = 0 THEN -1 ELSE phase')
    /\ expected' = Bit(phase # 0) /\ expectedValue' = (IF phase = 0 THEN -1 ELSE IF phase = 1 THEN 3 ELSE phase)
    /\ event' = <<6, 0, 0, 0>> /\ observation' = Projection'

Drop == /\ round # 0 /\ round' = 0 /\ roundEpoch' = -1
    /\ UNCHANGED <<scenario, phase, epoch, commits>>
    /\ result' = 1 /\ value' = -1 /\ expected' = 1 /\ expectedValue' = -1
    /\ event' = <<7, 0, 0, 0>> /\ observation' = Projection'

Recover == /\ epoch = 0 /\ epoch' = 1
    /\ UNCHANGED <<scenario, phase, round, roundEpoch, commits>>
    /\ result' = 1 /\ value' = -1 /\ expected' = 1 /\ expectedValue' = -1
    /\ event' = <<8, 0, 0, 0>> /\ observation' = Projection'

Next == Request \/ Conflict \/ Begin \/ Validate \/ Finish \/ Cancel \/ Drop \/ Recover
Spec == Init /\ [][Next]_vars
TypeOK == /\ scenario \in 0..1 /\ phase \in 0..3 /\ round \in 0..2
    /\ epoch \in 0..1 /\ roundEpoch \in -1..1 /\ commits \in 0..2
    /\ result \in -1..1 /\ value \in -1..3 /\ observation = Projection
LastResultMatchesOracle == result = expected /\ value = expectedValue
NoPersistentCacheClaim == (~RoundLive \/ scenario = 1) => observation[4] = 2
TerminalIsStable == [][(phase \in {2, 3}) => phase' = phase]_vars
CompletionNeedsValidation == [][phase = 1 /\ phase' = 2 => round = 2 /\ roundEpoch = epoch]_vars
DropKeepsWish == [][event'[1] = 7 => phase' = phase]_vars
RecoveryCannotReviveRound == [][event'[1] = 8 => roundEpoch' = roundEpoch]_vars
=============================================================================
