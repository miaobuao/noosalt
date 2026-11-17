--------------------------- MODULE CustodyService ---------------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 Bounded model of ciphertext-only custody destination service, single-flight
 recovery-bundle + body-closure intake, purpose-separated receipt issuance,
 physical object loss detection and repair, custody service revocation, live
 peer-device retirement, cold root-authenticated disaster-recovery serving,
 and cold session reopen.

 Scenario 0 models an external non-member Custodian installation holding zero
 Space membership or read keys, serving a 2-object closure (root manifest +
 encrypted chunk) from unapproved through approval, offer, body supply,
 receipt issuance, physical chunk loss & repair, service revocation, cold
 RecoverySession retrieval, and cold store reopen.
 Scenario 1 models an approved PeerDevice installation serving a 1-object
 closure (empty-file root manifest) and live retirement of the uploading peer
 device while preserving root-authenticated cold recovery.
***************************************************************************)

VARIABLES scenario, approval, uploaderActive, accepted, objMask,
          receipt, lostOnce, recovered,
          event, result, expected, spaceSecrets, observation

vars == <<scenario, approval, uploaderActive, accepted, objMask,
          receipt, lostOnce, recovered,
          event, result, expected, spaceSecrets, observation>>

Bit(b) == IF b THEN 1 ELSE 0
TotalObjects == IF scenario = 0 THEN 2 ELSE 1
FullMask == IF scenario = 0 THEN 3 ELSE 1
HasObj(k) == IF k = 0 THEN (objMask % 2) = 1 ELSE (objMask \div 2) = 1
AddObj(mask, k) ==
    IF k = 0 THEN (IF (mask % 2) = 1 THEN mask ELSE mask + 1)
    ELSE (IF (mask \div 2) = 1 THEN mask ELSE mask + 2)
DropObjOne(mask) == mask % 2
NextMissing(mask) ==
    IF (mask % 2) = 0 THEN 0
    ELSE IF scenario = 0 /\ (mask \div 2) = 0 THEN 1
    ELSE -1

ServiceActive == approval = 1
LiveCustodyActive == ServiceActive /\ uploaderActive
ProtectedRoot == Bit(accepted)
ColdTargetIdx == IF scenario = 0 THEN 1 ELSE 0

Projection == <<approval, Bit(ServiceActive), Bit(uploaderActive), Bit(accepted),
                objMask, Bit(receipt), ProtectedRoot, spaceSecrets, result>>

Init == /\ scenario \in 0..1
    /\ approval = (IF scenario = 0 THEN 0 ELSE 1)
    /\ uploaderActive = TRUE
    /\ accepted = FALSE /\ objMask = 0 /\ receipt = FALSE
    /\ lostOnce = FALSE /\ recovered = 0
    /\ spaceSecrets = 0 /\ result = -1 /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

Approve(mode) == /\ mode \in 0..1
    /\ (mode = 1 => recovered = 0 /\ ~accepted)
    /\ LET ok == mode = 0 /\ approval \in {0, 1}
       IN /\ approval' = (IF ok /\ approval = 0 THEN 1 ELSE approval)
          /\ result' = Bit(ok)
    /\ expected' = Bit(mode = 0 /\ approval # 2)
    /\ spaceSecrets' = 0 /\ event' = <<1, mode, 0, 0>>
    /\ UNCHANGED <<scenario, uploaderActive, accepted, objMask,
                   receipt, lostOnce, recovered>>
    /\ observation' = Projection'

Revoke == /\ LET ok == approval > 0
             IN /\ approval' = (IF ok THEN 2 ELSE 0)
                /\ result' = Bit(ok)
    /\ expected' = Bit(approval \in {1, 2})
    /\ spaceSecrets' = 0 /\ event' = <<2, 0, 0, 0>>
    /\ UNCHANGED <<scenario, uploaderActive, accepted, objMask,
                   receipt, lostOnce, recovered>>
    /\ observation' = Projection'

Retire == /\ scenario = 1 /\ uploaderActive
    /\ uploaderActive' = FALSE
    /\ result' = 1 /\ expected' = 1 /\ spaceSecrets' = 0
    /\ event' = <<3, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, accepted, objMask,
                   receipt, lostOnce, recovered>>
    /\ observation' = Projection'

Offer(mode) == /\ mode \in 0..1
    /\ (mode = 1 => recovered = 0)
    /\ LET ok == mode = 0 /\ LiveCustodyActive
           complete == ok /\ objMask = FullMask
       IN /\ accepted' = (accepted \/ ok)
          /\ receipt' = (receipt \/ complete)
          /\ result' = (IF ~ok THEN 0 ELSE IF complete THEN 3 ELSE 2)
    /\ expected' = (IF mode # 0 \/ approval # 1 \/ ~uploaderActive THEN 0
                    ELSE IF objMask = FullMask THEN 3
                    ELSE 2)
    /\ spaceSecrets' = 0 /\ event' = <<4, mode, 0, 0>>
    /\ UNCHANGED <<scenario, approval, uploaderActive, objMask, lostOnce, recovered>>
    /\ observation' = Projection'

Supply(idx) == /\ idx \in 0..2
    /\ (idx = 2 => recovered = 0)
    /\ LET ok == LiveCustodyActive /\ accepted /\ idx < TotalObjects
           nextMask == IF ok THEN AddObj(objMask, idx) ELSE objMask
           complete == ok /\ nextMask = FullMask
       IN /\ objMask' = nextMask
          /\ receipt' = (receipt \/ complete)
          /\ result' = (IF ~ok THEN 0 ELSE IF complete THEN 3 ELSE 2)
    /\ expected' = (IF approval = 1 /\ uploaderActive /\ accepted /\ idx < TotalObjects
                    THEN (IF AddObj(objMask, idx) = FullMask THEN 3 ELSE 2)
                    ELSE 0)
    /\ spaceSecrets' = 0 /\ event' = <<5, idx, 0, 0>>
    /\ UNCHANGED <<scenario, approval, uploaderActive, accepted, lostOnce, recovered>>
    /\ observation' = Projection'

LiveCheck(kind) == /\ kind \in 0..2
    /\ LET ok == LiveCustodyActive /\ accepted
                 /\ (kind = 0
                     \/ (kind = 1 /\ HasObj(0))
                     \/ (kind = 2 /\ scenario = 0 /\ HasObj(1)))
       IN result' = Bit(ok)
    /\ expected' = Bit(approval = 1 /\ uploaderActive /\ accepted
                       /\ (kind = 0
                           \/ (kind = 1 /\ HasObj(0))
                           \/ (kind = 2 /\ TotalObjects = 2 /\ HasObj(1))))
    /\ spaceSecrets' = 0 /\ event' = <<6, kind, 0, 0>>
    /\ UNCHANGED <<scenario, approval, uploaderActive, accepted, objMask,
                   receipt, lostOnce, recovered>>
    /\ observation' = Projection'

ColdFetch(kind) == /\ kind \in 0..2
    /\ LET ok == accepted /\ (kind \in {0, 1} \/ HasObj(ColdTargetIdx))
       IN result' = Bit(ok)
    /\ expected' = Bit(accepted /\ (kind # 2 \/ HasObj(ColdTargetIdx)))
    /\ spaceSecrets' = 0 /\ event' = <<7, kind, 0, 0>>
    /\ UNCHANGED <<scenario, approval, uploaderActive, accepted, objMask,
                   receipt, lostOnce, recovered>>
    /\ observation' = Projection'

LoseObject == /\ scenario = 0 /\ receipt /\ ~lostOnce /\ HasObj(1)
    /\ objMask' = DropObjOne(objMask)
    /\ lostOnce' = TRUE
    /\ result' = 1 /\ expected' = 1 /\ spaceSecrets' = 0
    /\ event' = <<8, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, uploaderActive, accepted, receipt, recovered>>
    /\ observation' = Projection'

Recover == /\ scenario = 0 /\ recovered = 0
    /\ recovered' = 1
    /\ result' = 1 /\ expected' = 1 /\ spaceSecrets' = 0
    /\ event' = <<9, 0, 0, 0>>
    /\ UNCHANGED <<scenario, approval, uploaderActive, accepted, objMask,
                   receipt, lostOnce>>
    /\ observation' = Projection'

RepairStep ==
    /\ LiveCustodyActive /\ accepted /\ objMask # FullMask
    /\ Supply(NextMissing(objMask))

Next == (\E mode \in 0..1 : Approve(mode))
    \/ Revoke
    \/ Retire
    \/ (\E mode \in 0..1 : Offer(mode))
    \/ (\E idx \in 0..2 : Supply(idx))
    \/ (\E kind \in 0..2 : LiveCheck(kind))
    \/ (\E kind \in 0..2 : ColdFetch(kind))
    \/ LoseObject
    \/ Recover

Spec == Init /\ [][Next]_vars /\ WF_vars(RepairStep)

TypeOK == /\ scenario \in 0..1
    /\ approval \in 0..2
    /\ uploaderActive \in BOOLEAN
    /\ accepted \in BOOLEAN
    /\ objMask \in 0..FullMask
    /\ receipt \in BOOLEAN
    /\ lostOnce \in BOOLEAN
    /\ recovered \in 0..1
    /\ spaceSecrets = 0
    /\ result \in -1..3
    /\ expected \in -1..3
    /\ observation = Projection

ResultsMatchOracle == result = expected /\ spaceSecrets = 0

CustodianHoldsZeroSpaceSecrets ==
    spaceSecrets = 0

ReceiptRequiresActiveServiceAndCompleteClosure ==
    /\ (result = 3 => (LiveCustodyActive /\ accepted /\ objMask = FullMask /\ receipt))
    /\ (receipt => accepted)

InactiveLiveServiceDisclosesNothing ==
    (event[1] \in {4, 5, 6} /\ ~LiveCustodyActive) => result = 0

AcceptedBackupsStayProtected ==
    accepted => ProtectedRoot = 1

PhysicalLossDetectedBeforeDisclosure ==
    /\ (event = <<6, 2, 0, 0>> /\ ~HasObj(1)) => result = 0
    /\ (event = <<7, 2, 0, 0>> /\ ~HasObj(ColdTargetIdx)) => result = 0
    /\ (event = <<4, 0, 0, 0>> /\ LiveCustodyActive /\ objMask # FullMask) => result = 2

AcceptedBundleMonotonic ==
    [][accepted => accepted']_vars

ReceiptMonotonic ==
    [][receipt => receipt']_vars

FairClosureCompletion ==
    (LiveCustodyActive /\ accepted /\ objMask # FullMask)
        ~> (~LiveCustodyActive \/ objMask = FullMask)
=============================================================================
