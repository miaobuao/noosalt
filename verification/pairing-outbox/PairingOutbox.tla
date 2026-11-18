--------------------------- MODULE PairingOutbox ---------------------------
EXTENDS Integers, FiniteSets

VARIABLES scenario, handshake, approval, approverActive, hostHead, syncHead,
          outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked,
          spaceAccess, event, result, expected, observation

vars == <<scenario, handshake, approval, approverActive, hostHead, syncHead,
          outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked,
          spaceAccess, event, result, expected, observation>>

Bit(b) == IF b THEN 1 ELSE 0
ApproverKnowsActive == approverActive \/ syncHead < hostHead

\* outbox: 0=None, 1=Prepared, 2=NeedsResync, 3=Completed, 4=FailedClosed
\* approval: 0=None, 1=Approved, 2=Rejected
\* result: -1=Init, 0=RejectedOrFailClosed, 1=Ok, 2=PendingOrStale, 3=PollRejected
Projection == <<scenario, handshake, approval, Bit(approverActive), hostHead, syncHead,
                outbox, Bit(enrolled), Bit(spaceRefreshed), Bit(enrolleeUnlocked),
                Bit(spaceAccess), result>>

Init == /\ scenario \in 0..1
    /\ handshake = 0
    /\ approval = 0
    /\ approverActive = TRUE
    /\ hostHead = 1
    /\ syncHead = 1
    /\ outbox = 0
    /\ rebased = FALSE
    /\ enrolled = FALSE
    /\ spaceRefreshed = FALSE
    /\ enrolleeUnlocked = FALSE
    /\ spaceAccess = FALSE
    /\ result = -1
    /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

Handshake(mode) == /\ mode \in 0..1
    /\ LET ok == mode = 0 /\ handshake = 0 /\ approval = 0 /\ ApproverKnowsActive
       IN /\ handshake' = (IF ok THEN 1 ELSE handshake)
          /\ result' = Bit(ok)
    /\ expected' = Bit(mode = 0 /\ handshake = 0 /\ approval = 0 /\ ApproverKnowsActive)
    /\ event' = <<1, mode, 0, 0>>
    /\ UNCHANGED <<scenario, approval, approverActive, hostHead, syncHead,
                   outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

Approve(mode) == /\ mode \in 0..1
    /\ LET ok == mode = 0 /\ handshake = 1 /\ approval \in {0, 1} /\ ApproverKnowsActive
           first == ok /\ approval = 0
           direct == first /\ scenario = 0
           queued == first /\ scenario = 1
       IN /\ approval' = (IF first THEN 1 ELSE approval)
          /\ outbox' = (IF direct THEN 3 ELSE IF queued THEN 1 ELSE outbox)
          /\ enrolled' = (enrolled \/ direct)
          /\ spaceRefreshed' = (spaceRefreshed \/ direct)
          /\ hostHead' = (IF direct THEN hostHead + 1 ELSE hostHead)
          /\ syncHead' = (IF direct THEN syncHead + 1 ELSE syncHead)
          /\ result' = Bit(ok)
    /\ expected' = Bit(mode = 0 /\ handshake = 1 /\ approval \in {0, 1} /\ ApproverKnowsActive)
    /\ event' = <<2, mode, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approverActive, rebased, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

Reject == /\ approval = 0 /\ ApproverKnowsActive
    /\ approval' = 2
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<3, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approverActive, hostHead, syncHead,
                   outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

HostAdvance == /\ scenario = 1 /\ approverActive /\ hostHead < 2
    /\ hostHead' = hostHead + 1
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<4, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approval, approverActive, syncHead,
                   outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

Submit == /\ scenario = 1 /\ outbox = 1
    /\ LET failClosed == ~approverActive
           stale == approverActive /\ syncHead < hostHead
           accept == approverActive /\ syncHead = hostHead
       IN /\ outbox' = (IF failClosed THEN 4 ELSE IF stale THEN 2 ELSE 3)
          /\ enrolled' = (enrolled \/ accept)
          /\ spaceRefreshed' = (spaceRefreshed \/ accept)
          /\ hostHead' = (IF accept THEN hostHead + 1 ELSE hostHead)
          /\ syncHead' = (IF accept THEN syncHead + 1 ELSE syncHead)
          /\ result' = (IF failClosed THEN 0 ELSE IF stale THEN 2 ELSE 1)
    /\ expected' = (IF ~approverActive THEN 0 ELSE IF syncHead < hostHead THEN 2 ELSE 1)
    /\ event' = <<5, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approval, approverActive, rebased, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

SyncRebase == /\ scenario = 1 /\ (syncHead < hostHead \/ outbox = 2)
    /\ LET hasPending == outbox \in {1, 2}
           failClosed == hasPending /\ ~approverActive
           doRebase == hasPending /\ approverActive
       IN /\ syncHead' = hostHead
          /\ outbox' = (IF failClosed THEN 4 ELSE IF doRebase THEN 1 ELSE outbox)
          /\ rebased' = (rebased \/ doRebase)
          /\ result' = (IF failClosed THEN 0 ELSE 1)
    /\ expected' = (IF outbox \in {1, 2} /\ ~approverActive THEN 0 ELSE 1)
    /\ event' = <<6, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approval, approverActive, hostHead,
                   enrolled, spaceRefreshed, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

RetireApprover == /\ scenario = 1 /\ approverActive /\ hostHead < 2
    /\ approverActive' = FALSE
    /\ hostHead' = hostHead + 1
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<7, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approval, syncHead,
                   outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

Poll == /\ handshake = 1
    /\ LET approverSeesRetired == ~approverActive /\ syncHead = hostHead
           canEnroll == enrolled /\ ~approverSeesRetired /\ approval = 1
           isRejected == approval = 2 \/ outbox = 4 \/ approverSeesRetired
           nextUnlocked == enrolleeUnlocked \/ canEnroll
           nextAccess == spaceAccess \/ (nextUnlocked /\ spaceRefreshed)
       IN /\ enrolleeUnlocked' = nextUnlocked
          /\ spaceAccess' = nextAccess
          /\ result' = (IF canEnroll THEN 1 ELSE IF isRejected THEN 3 ELSE 2)
    /\ expected' = (IF enrolled /\ ~(~approverActive /\ syncHead = hostHead) /\ approval = 1 THEN 1
                    ELSE IF approval = 2 \/ outbox = 4 \/ (~approverActive /\ syncHead = hostHead) THEN 3
                    ELSE 2)
    /\ event' = <<8, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approval, approverActive, hostHead, syncHead,
                   outbox, rebased, enrolled, spaceRefreshed>>
    /\ observation' = Projection'

Reopen == /\ (enrolled \/ outbox \in {1, 2, 4} \/ approval = 2)
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<9, 0, 0, 0>>
    /\ UNCHANGED <<scenario, handshake, approval, approverActive, hostHead, syncHead,
                   outbox, rebased, enrolled, spaceRefreshed, enrolleeUnlocked, spaceAccess>>
    /\ observation' = Projection'

ProgressStep == Submit \/ SyncRebase

Next == (\E mode \in 0..1 : Handshake(mode))
    \/ (\E mode \in 0..1 : Approve(mode))
    \/ Reject
    \/ HostAdvance
    \/ Submit
    \/ SyncRebase
    \/ RetireApprover
    \/ Poll
    \/ Reopen

Spec == Init /\ [][Next]_vars /\ WF_vars(ProgressStep)

TypeOK == /\ scenario \in 0..1
    /\ handshake \in 0..1
    /\ approval \in 0..2
    /\ approverActive \in BOOLEAN
    /\ hostHead \in 1..4
    /\ syncHead \in 1..4
    /\ syncHead <= hostHead
    /\ outbox \in 0..4
    /\ rebased \in BOOLEAN
    /\ enrolled \in BOOLEAN
    /\ spaceRefreshed \in BOOLEAN
    /\ enrolleeUnlocked \in BOOLEAN
    /\ spaceAccess \in BOOLEAN
    /\ result \in -1..3
    /\ expected \in -1..3
    /\ observation = Projection

ResultsMatchOracle == result = expected

CeremonyBoundEnrollment ==
    enrolled => (handshake = 1 /\ approval = 1)

ZeroMnemonicDomainAccess ==
    /\ (enrolleeUnlocked => enrolled /\ spaceRefreshed)
    /\ (spaceAccess => enrolleeUnlocked)

RetiredApproverNeverEnrolls ==
    [][(~approverActive /\ ~enrolled) => ~enrolled']_vars

StaleOutboxNeverEnrolls ==
    [][(outbox = 1 /\ ~enrolled /\ syncHead < hostHead) => ~enrolled']_vars

SingleWriterLinearity ==
    /\ [][outbox = 3 => (outbox' = 3 /\ enrolled' = enrolled /\ hostHead' >= hostHead)]_vars
    /\ [][outbox = 4 => outbox' = 4]_vars

FairOutboxResolution ==
    (outbox \in {1, 2}) ~> (outbox \in {3, 4})
=============================================================================
