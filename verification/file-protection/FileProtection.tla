--------------------------- MODULE FileProtection ---------------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 Bounded model of encrypted-backup destination approval, sealed recovery
 bundle preparation, purpose-separated custody receipts, online replica
 verification, failure/revocation/retirement attention transitions, and cold
 session reopen for one file version.

 Scenario 0 covers a dedicated custodian target from unapproved through
 approval, bundle preparation, receipt recording, two-step replica check
 (sealed bundle + empty-file root manifest), check failure, target
 revocation, and cold reopen.
 Scenario 1 covers a peer-device target with a three-step replica check
 (sealed bundle + root manifest + chunk) and live peer-device retirement.
 Scenario 2 covers custodian store migration (receipt rotation resetting
 ReplicaVerified back to ReceiptRecorded while preserving CheckFailed) and
 receipt replay idempotence.

 Cryptographic primitives (Ed25519, X25519, HKDF, ChaCha20-Poly1305) are
 abstracted to their contract-tested outcomes. Physical loss immunity across
 all external failure modes is never claimed.
***************************************************************************)

VARIABLES scenario, approval, peerActive, prepared, replica, storeGen,
          verifiedGen, checking, checkPos, recovered,
          event, result, expected, localReads, observation

vars == <<scenario, approval, peerActive, prepared, replica, storeGen,
          verifiedGen, checking, checkPos, recovered,
          event, result, expected, localReads, observation>>

Bit(b) == IF b THEN 1 ELSE 0
TotalSteps == IF scenario = 1 THEN 3 ELSE 2
TargetActive == approval = 1 /\ (scenario # 1 \/ peerActive)
CheckQualified == checking /\ prepared /\ replica > 0 /\ TargetActive

ProtectionPhase ==
    IF ~prepared THEN 0
    ELSE IF replica = 2 /\ TargetActive THEN 2
    ELSE IF replica = 3 \/ ~TargetActive THEN 3
    ELSE 1

ProtectedMask == IF prepared THEN 3 ELSE 1

Projection == <<approval, Bit(TargetActive), ProtectionPhase, replica, storeGen,
                Bit(checking), checkPos, ProtectedMask, localReads, result>>

Init == /\ scenario \in 0..2
    /\ approval = (IF scenario = 0 THEN 0 ELSE 1)
    /\ peerActive = TRUE
    /\ prepared = (scenario = 2)
    /\ replica = 0 /\ storeGen = 0 /\ verifiedGen = -1
    /\ checking = FALSE /\ checkPos = 0 /\ recovered = 0
    /\ localReads = 0 /\ result = -1 /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

Approve(mode) == /\ scenario \in 0..1 /\ mode \in 0..1
    /\ (mode = 1 => ~checking /\ recovered = 0)
    /\ LET accepted == mode = 0 /\ approval \in {0, 1} /\ (scenario # 1 \/ peerActive)
       IN /\ approval' = (IF accepted /\ approval = 0 THEN 1 ELSE approval)
          /\ result' = Bit(accepted)
    /\ expected' = Bit(mode = 0 /\ approval # 2 /\ (scenario = 0 \/ peerActive))
    /\ localReads' = 0 /\ event' = <<1, mode, 0, 0>>
    /\ UNCHANGED <<scenario, peerActive, prepared, replica, storeGen,
                   verifiedGen, checking, checkPos, recovered>>
    /\ observation' = Projection'

Revoke == /\ LET accepted == approval > 0
             IN /\ approval' = (IF accepted THEN 2 ELSE 0)
                /\ result' = Bit(accepted)
    /\ expected' = Bit(approval \in {1, 2})
    /\ localReads' = 0 /\ event' = <<2, 0, 0, 0>>
    /\ UNCHANGED <<scenario, peerActive, prepared, replica, storeGen,
                   verifiedGen, checking, checkPos, recovered>>
    /\ observation' = Projection'

Retire == /\ scenario = 1 /\ peerActive
    /\ peerActive' = FALSE
    /\ result' = 1 /\ expected' = 1 /\ localReads' = 0
    /\ event' = <<3, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, prepared, replica, storeGen,
                   verifiedGen, checking, checkPos, recovered>>
    /\ observation' = Projection'

Prepare == /\ LET accepted == prepared \/ TargetActive
              IN /\ prepared' = accepted
                 /\ result' = Bit(accepted)
    /\ expected' = Bit(prepared \/ (approval = 1 /\ (scenario # 1 \/ peerActive)))
    /\ localReads' = 0 /\ event' = <<4, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, replica, storeGen,
                   verifiedGen, checking, checkPos, recovered>>
    /\ observation' = Projection'

Receipt(mode) == /\ mode \in (IF scenario = 2 THEN {0, 1, 2} ELSE {0, 2})
    /\ (mode = 2 => ~checking /\ recovered = 0)
    /\ LET accepted == mode \in {0, 1} /\ prepared /\ TargetActive
           sameReceipt == replica > 0 /\ storeGen = mode
       IN /\ replica' = (IF ~accepted THEN replica
                         ELSE IF replica = 0 THEN 1
                         ELSE IF sameReceipt THEN replica
                         ELSE IF replica = 3 THEN 3
                         ELSE 1)
          /\ storeGen' = (IF accepted THEN mode ELSE storeGen)
          /\ verifiedGen' = (IF ~accepted \/ sameReceipt THEN verifiedGen ELSE -1)
          /\ result' = Bit(accepted)
    /\ expected' = Bit(mode # 2 /\ prepared /\ approval = 1 /\ (scenario # 1 \/ peerActive))
    /\ localReads' = 0 /\ event' = <<5, mode, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared,
                   checking, checkPos, recovered>>
    /\ observation' = Projection'

Begin == /\ ~checking
    /\ LET accepted == prepared /\ replica > 0 /\ TargetActive
       IN /\ checking' = accepted
          /\ checkPos' = 0
          /\ result' = Bit(accepted)
    /\ expected' = Bit(prepared /\ replica # 0 /\ approval = 1 /\ (scenario # 1 \/ peerActive))
    /\ localReads' = 0 /\ event' = <<6, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared, replica,
                   storeGen, verifiedGen, recovered>>
    /\ observation' = Projection'

Step(mode) == /\ checking /\ mode \in 0..1
    /\ LET accepted == CheckQualified /\ mode = 0
           advanced == accepted /\ checkPos < TotalSteps
       IN /\ checkPos' = checkPos + Bit(advanced)
          /\ result' = Bit(accepted)
    /\ expected' = Bit(checking /\ prepared /\ replica > 0 /\ TargetActive /\ mode = 0)
    /\ localReads' = 0 /\ event' = <<7, mode, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared, replica,
                   storeGen, verifiedGen, checking, recovered>>
    /\ observation' = Projection'

Finish == /\ checking
    /\ LET accepted == CheckQualified /\ checkPos = TotalSteps
       IN /\ replica' = (IF accepted THEN 2 ELSE replica)
          /\ verifiedGen' = (IF accepted THEN storeGen ELSE verifiedGen)
          /\ result' = Bit(accepted)
    /\ checking' = FALSE /\ checkPos' = 0
    /\ expected' = Bit(checking /\ prepared /\ replica > 0 /\ TargetActive /\ checkPos = TotalSteps)
    /\ localReads' = 0 /\ event' = <<8, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared, storeGen, recovered>>
    /\ observation' = Projection'

Drop == /\ checking
    /\ checking' = FALSE /\ checkPos' = 0
    /\ result' = 1 /\ expected' = 1 /\ localReads' = 0
    /\ event' = <<9, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared, replica,
                   storeGen, verifiedGen, recovered>>
    /\ observation' = Projection'

Fail == /\ LET accepted == prepared /\ replica > 0
           IN /\ replica' = (IF accepted THEN 3 ELSE replica)
              /\ verifiedGen' = (IF accepted THEN -1 ELSE verifiedGen)
              /\ result' = Bit(accepted)
    /\ expected' = Bit(prepared /\ replica # 0)
    /\ localReads' = 0 /\ event' = <<10, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared, storeGen,
                   checking, checkPos, recovered>>
    /\ observation' = Projection'

Recover == /\ scenario = 0 /\ recovered = 0
    /\ recovered' = 1 /\ checking' = FALSE /\ checkPos' = 0
    /\ result' = 1 /\ expected' = 1 /\ localReads' = 0
    /\ event' = <<11, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, peerActive, prepared, replica,
                   storeGen, verifiedGen>>
    /\ observation' = Projection'

Next == (\E mode \in 0..1 : Approve(mode))
    \/ Revoke
    \/ Retire
    \/ Prepare
    \/ (\E mode \in 0..2 : Receipt(mode))
    \/ Begin
    \/ (\E mode \in 0..1 : Step(mode))
    \/ Finish
    \/ Drop
    \/ Fail
    \/ Recover

Spec == Init /\ [][Next]_vars /\ WF_vars(Step(0)) /\ WF_vars(Finish)

TypeOK == /\ scenario \in 0..2
    /\ approval \in 0..2
    /\ peerActive \in BOOLEAN
    /\ prepared \in BOOLEAN
    /\ replica \in 0..3
    /\ storeGen \in 0..1
    /\ verifiedGen \in -1..1
    /\ checking \in BOOLEAN
    /\ checkPos \in 0..TotalSteps
    /\ recovered \in 0..1
    /\ localReads \in 0..1
    /\ result \in -1..1
    /\ expected \in -1..1
    /\ observation = Projection

ResultsMatchOracle == result = expected /\ localReads = 0

ExtraReplicaRequiresActiveVerifiedTarget ==
    ProtectionPhase = 2 => (prepared /\ TargetActive /\ replica = 2)

ReceiptAloneNeverVerifiesReplica ==
    /\ (replica = 2 => verifiedGen = storeGen)
    /\ (ProtectionPhase = 2 => verifiedGen = storeGen)

OriginalsAndBundlesStayProtected ==
    /\ ProtectedMask >= 1
    /\ (prepared => ProtectedMask = 3)

CheckFailureClearedOnlyByVerifiedCheck ==
    [][(replica = 3 /\ replica' # 3) => event'[1] = 8]_vars

PreparedProtectionMonotonic ==
    [][prepared => prepared']_vars

FairReplicaVerification ==
    CheckQualified ~> (~CheckQualified \/ ~checking \/ replica = 2)
=============================================================================
