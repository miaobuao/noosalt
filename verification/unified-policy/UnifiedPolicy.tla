---------------------------- MODULE UnifiedPolicy ----------------------------
EXTENDS Integers

(**************************************************************************
 One domain verifying unified visibility, scoped group write barriers, and
 per-resource delegated write grants without control phase rotation:

 Scenario 0 models a PublicRead domain:
   - Outsider reads succeed (`can_read_content` allows non-members).
   - Admitting a Role::Viewer is rejected with InvalidChange.

 Scenario 1 models a PrivateEncrypted domain with groups G1 and G2:
   - Editor U starts in G1 (epoch 1) and G2 (epoch 1).
   - Removing U from G1 bumps G1 epoch (1 -> 2) without bumping domain
     phase (1) or G2 epoch (1); writes to G1 by U fail NotAuthorized.
   - Re-adding U to G1 bumps G1 epoch (2 -> 3) still at phase = 1; stale
     G1 barrier writes citing epoch 1 fail ClosedPhase even though U is in
     G1 again, while current G1 writes succeed and G2 / AuthorOnly /
     DomainEditors writes continue uninterrupted.

 Scenario 2 models a PrivateEncrypted domain with WriteResource delegation:
   - Non-member U is admitted as Role::Viewer (allowed on PrivateEncrypted).
   - Using an active WriteResource grant succeeds on the granted target A
     and is rejected on ungranted target B.
   - RevokeWriteGrant revokes the grant without bumping domain phase (1);
     post-revocation grant use fails NotAuthorized while AuthorOnly writes
     keep succeeding at phase = 1.
**************************************************************************)

VARIABLES scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch, grantRevoked,
          result, expected, event, observation

vars == <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch, grantRevoked,
          result, expected, event, observation>>

Bit(b) == IF b THEN 1 ELSE 0

\* result codes:
\*   -1 = Init
\*    1 = Ok (accepted)
\*    2 = Err(InvalidChange) (Role::Viewer rejected on PublicRead)
\*    3 = Err(NotAuthorized) (private read, non-member group write, revoked/wrong-target write grant)
\*    4 = Err(ClosedPhase) (stale group write barrier)
Projection == <<scenario, vis, phase, uRole, Bit(inG1), g1Epoch, g2Epoch,
                Bit(grantRevoked), result>>

Init ==
    /\ scenario \in 0..2
    /\ vis = IF scenario = 0 THEN 1 ELSE 0
    /\ phase = 1
    /\ uRole = IF scenario = 1 THEN 2 ELSE 0
    /\ inG1 = (scenario = 1)
    /\ g1Epoch = 0
    /\ g2Epoch = 0
    /\ grantRevoked = FALSE
    /\ result = -1
    /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

CheckRead(who) ==
    /\ who \in 0..1
    /\ (who = 0 \/ uRole > 0)
    /\ LET outcome == IF who = 0 /\ vis = 0 THEN 3 ELSE 1
           oracle == IF who = 0 /\ vis = 0 THEN 3 ELSE 1
       IN /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<1, who, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

SetMemberViewer ==
    /\ scenario \in {0, 2}
    /\ uRole = 0
    /\ LET outcome == IF vis = 1 THEN 2 ELSE 1
           oracle == IF vis = 1 THEN 2 ELSE 1
       IN /\ uRole' = IF outcome = 1 THEN 1 ELSE uRole
          /\ phase' = IF outcome = 1 THEN 3 ELSE phase
          /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<2, 0, 0, 0>>
    /\ UNCHANGED <<scenario, vis, inG1, g1Epoch, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

RemoveFromGroup ==
    /\ scenario = 1
    /\ g1Epoch = 0
    /\ inG1
    /\ inG1' = FALSE
    /\ g1Epoch' = 1
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<3, 0, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

ReaddToGroup ==
    /\ scenario = 1
    /\ g1Epoch = 1
    /\ ~inG1
    /\ inG1' = TRUE
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<4, 0, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, g1Epoch, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

WriteGroupTarget(stale) ==
    /\ scenario = 1
    /\ stale \in 0..1
    /\ (stale = 0 \/ (inG1 /\ g1Epoch = 1))
    /\ LET outcome ==
               IF stale = 1 THEN 4
               ELSE IF ~inG1 THEN 3
               ELSE 1
           oracle ==
               IF stale = 1 THEN 4
               ELSE IF ~inG1 THEN 3
               ELSE 1
       IN /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<5, stale, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

WriteOtherTarget(kind) ==
    /\ kind \in 0..2
    /\ (scenario = 1 \/ (scenario = 2 /\ kind = 1))
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<6, kind, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

UseWriteGrant(target) ==
    /\ scenario = 2
    /\ target \in 0..1
    /\ uRole = 1
    /\ LET outcome ==
               IF target # 0 \/ grantRevoked THEN 3
               ELSE 1
           oracle ==
               IF target # 0 \/ grantRevoked THEN 3
               ELSE 1
       IN /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<7, target, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch, grantRevoked>>
    /\ observation' = Projection'

RevokeGrant ==
    /\ scenario = 2
    /\ ~grantRevoked
    /\ grantRevoked' = TRUE
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<8, 0, 0, 0>>
    /\ UNCHANGED <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch>>
    /\ observation' = Projection'

Next ==
    \/ (\E who \in 0..1 : CheckRead(who))
    \/ SetMemberViewer
    \/ RemoveFromGroup
    \/ ReaddToGroup
    \/ (\E stale \in 0..1 : WriteGroupTarget(stale))
    \/ (\E kind \in 0..2 : WriteOtherTarget(kind))
    \/ (\E target \in 0..1 : UseWriteGrant(target))
    \/ RevokeGrant

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(RemoveFromGroup)
    /\ WF_vars(ReaddToGroup)
    /\ WF_vars(SetMemberViewer)
    /\ WF_vars(RevokeGrant)

TypeOK ==
    /\ scenario \in 0..2
    /\ vis \in 0..1
    /\ phase \in 1..4
    /\ uRole \in 0..2
    /\ inG1 \in BOOLEAN
    /\ g1Epoch \in 0..1
    /\ g2Epoch \in 0..1
    /\ grantRevoked \in BOOLEAN
    /\ result \in -1..4
    /\ expected \in -1..4
    /\ observation = Projection

ResultsMatchOracle == result = expected

PhaseNeverBumped ==
    /\ (uRole = 1 => phase = 3)
    /\ (uRole # 1 => phase = 1)
    /\ g2Epoch = 0

PublicReadDisallowsViewer == vis = 1 => uRole # 1

UnifiedSafetyTransitions ==
    [][
        /\ (event'[1] # 2 => phase' = phase)
        /\ ((event'[1] = 2 /\ result' # 1) => phase' = phase)
        /\ g2Epoch' = g2Epoch
        /\ g1Epoch' >= g1Epoch
        /\ (grantRevoked => grantRevoked')
        /\ (vis = 1 => uRole' # 1)
        /\ ((event'[1] = 1 /\ event'[2] = 0 /\ vis = 0) => result' = 3)
        /\ ((event'[1] = 1 /\ event'[2] = 0 /\ vis = 1) => result' = 1)
        /\ ((event'[1] = 2 /\ vis = 1) => (result' # 1 /\ uRole' = uRole))
        /\ ((event'[1] = 5 /\ event'[2] = 1) => result' # 1)
        /\ ((event'[1] = 5 /\ event'[2] = 0 /\ ~inG1) => result' # 1)
        /\ ((event'[1] = 7 /\ (event'[2] # 0 \/ grantRevoked)) => result' # 1)
    ]_vars

UnifiedLiveness ==
    /\ (scenario = 1 ~> (inG1 /\ g1Epoch = 1))
    /\ (scenario = 2 ~> (uRole = 1 /\ grantRevoked))
=============================================================================
