--------------------------- MODULE DomainControl ---------------------------
EXTENDS Integers

(**************************************************************************
 Qualified domain-control output across one local DeviceSession/connection and
 one AccessDomain. Scenarios:
   0 = Settled domain with admitted local owner, admitted peer, and admitted
       Carol management host (head = 2).
   1 = WaitingSeal domain with admitted local owner and proposed-but-unadmitted
       peer (head = 2); FinishSeal admits the peer and settles head 2.
   2 = Settled domain at head 2 where local caller is NOT an admitted member.
 Control IDs: 1=Genesis, 2=MemberBob, 3=Rotate, 4=RemoveBob, 5=Recovery,
 6=OtherDomainGenesis, 7=Unknown.
 **************************************************************************)

VARIABLES
    scenario, status, head,
    hasRot, hasRem, hasRec,
    localAdmitted, peerAdmitted,
    mgmtSuspended, locked, storageUncertain,
    sessionLive, view, disturbance,
    didRead, result, event, observation

vars == <<
    scenario, status, head,
    hasRot, hasRem, hasRec,
    localAdmitted, peerAdmitted,
    mgmtSuspended, locked, storageUncertain,
    sessionLive, view, disturbance,
    didRead, result, event, observation
>>

Bit(v) == IF v THEN 1 ELSE 0
StaleIfOpen(v) == IF v = 1 THEN 2 ELSE v

ViewCanOpen ==
    /\ ~locked
    /\ ~storageUncertain
    /\ sessionLive
    /\ ~mgmtSuspended
    /\ status \in {0, 1}
    /\ localAdmitted
    /\ peerAdmitted

ViewCanServe == ViewCanOpen /\ view = 1

Retained(k) ==
    \/ k = 1
    \/ k = 2
    \/ (k = 3 /\ hasRot)
    \/ (k = 4 /\ hasRem)
    \/ (k = 5 /\ hasRec)

QueryKinds ==
    IF scenario = 0 THEN
        IF view = 2 THEN {1, 6}
        ELSE IF disturbance = 0 THEN {1, 2, 3, 6, 7}
        ELSE IF disturbance = 1 THEN {1, 3, 6, 7}
        ELSE IF disturbance = 2 THEN {1, 4, 6}
        ELSE IF disturbance = 3 /\ status = 0 THEN {1, 5, 6, 7}
        ELSE {1, 6}
    ELSE {1, 2, 6, 7}

Projection == <<
    status, head, Bit(localAdmitted), Bit(peerAdmitted),
    Bit(mgmtSuspended), Bit(locked), Bit(storageUncertain), Bit(sessionLive),
    view, result, didRead
>>

Init ==
    /\ scenario \in 0..2
    /\ status = (IF scenario = 1 THEN 1 ELSE 0)
    /\ head = 2
    /\ hasRot = FALSE /\ hasRem = FALSE /\ hasRec = FALSE
    /\ localAdmitted = (scenario # 2)
    /\ peerAdmitted = (scenario # 1)
    /\ mgmtSuspended = FALSE
    /\ locked = FALSE
    /\ storageUncertain = FALSE
    /\ sessionLive = TRUE
    /\ view = 0
    /\ disturbance = 0
    /\ didRead = 0
    /\ result = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

OpenView ==
    /\ view # 1
    /\ LET ok == ViewCanOpen
       IN /\ view' = (IF ok THEN 1 ELSE view)
          /\ result' = Bit(ok)
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,
        sessionLive, disturbance
       >>
    /\ event' = <<1, 0, 0, 0>>
    /\ observation' = Projection'

QueryHead ==
    /\ view \in {1, 2}
    /\ result' = Bit(ViewCanServe)
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,
        sessionLive, view, disturbance
       >>
    /\ event' = <<2, 0, 0, 0>>
    /\ observation' = Projection'

QueryOriginal(kind) ==
    /\ view \in {1, 2}
    /\ kind \in QueryKinds
    /\ LET ok == ViewCanServe
           found == ok /\ Retained(kind)
       IN /\ result' = (IF ~ok THEN 0 ELSE IF found THEN 1 ELSE 2)
          /\ didRead' = Bit(found)
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,
        sessionLive, view, disturbance
       >>
    /\ event' = <<3, kind, 0, 0>>
    /\ observation' = Projection'

ProposeRotate ==
    /\ scenario = 0 /\ status = 0 /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain /\ ~mgmtSuspended
    /\ status' = 1 /\ head' = 3 /\ hasRot' = TRUE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 1
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, hasRem, hasRec, localAdmitted, peerAdmitted,
        mgmtSuspended, locked, storageUncertain, sessionLive
       >>
    /\ event' = <<4, 0, 0, 0>>
    /\ observation' = Projection'

FinishSeal ==
    /\ scenario = 1 /\ status = 1 /\ ~peerAdmitted /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain /\ sessionLive
    /\ status' = 0 /\ peerAdmitted' = TRUE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 1
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, head, hasRot, hasRem, hasRec, localAdmitted,
        mgmtSuspended, locked, storageUncertain, sessionLive
       >>
    /\ event' = <<5, 0, 0, 0>>
    /\ observation' = Projection'

RemovePeer ==
    /\ scenario = 0 /\ status = 0 /\ peerAdmitted /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain /\ ~mgmtSuspended
    /\ status' = 1 /\ head' = 4 /\ hasRem' = TRUE
    /\ peerAdmitted' = FALSE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 2
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, hasRot, hasRec, localAdmitted,
        mgmtSuspended, locked, storageUncertain, sessionLive
       >>
    /\ event' = <<6, 0, 0, 0>>
    /\ observation' = Projection'

ForkDomain ==
    /\ scenario = 0 /\ status = 0 /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain /\ ~mgmtSuspended
    /\ status' = 2 /\ head' = 0
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 3
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, hasRot, hasRem, hasRec, localAdmitted, peerAdmitted,
        mgmtSuspended, locked, storageUncertain, sessionLive
       >>
    /\ event' = <<7, 0, 0, 0>>
    /\ observation' = Projection'

RecoverDomain ==
    /\ scenario = 0 /\ status = 2 /\ disturbance = 3 /\ ~hasRec
    /\ ~locked /\ ~storageUncertain /\ ~mgmtSuspended /\ sessionLive
    /\ status' = 0 /\ head' = 5 /\ hasRec' = TRUE
    /\ view' = StaleIfOpen(view)
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, hasRot, hasRem, localAdmitted, peerAdmitted,
        mgmtSuspended, locked, storageUncertain, sessionLive, disturbance
       >>
    /\ event' = <<8, 0, 0, 0>>
    /\ observation' = Projection'

SuspendMgmt ==
    /\ scenario = 0 /\ status = 0 /\ ~mgmtSuspended /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain
    /\ mgmtSuspended' = TRUE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 4
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, locked, storageUncertain, sessionLive
       >>
    /\ event' = <<9, 0, 0, 0>>
    /\ observation' = Projection'

UpdateOtherMember ==
    /\ scenario = 0 /\ status = 0 /\ ~mgmtSuspended /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain /\ view = 1
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 5
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain, sessionLive
       >>
    /\ event' = <<10, 0, 0, 0>>
    /\ observation' = Projection'

CloseSession ==
    /\ scenario = 0 /\ sessionLive /\ disturbance = 0
    /\ ~locked /\ ~storageUncertain
    /\ sessionLive' = FALSE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 6
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain
       >>
    /\ event' = <<11, 0, 0, 0>>
    /\ observation' = Projection'

Lock ==
    /\ scenario \in {0, 1} /\ ~locked /\ ~storageUncertain
    /\ (disturbance = 0 \/ (scenario = 1 /\ disturbance = 1 /\ view = 1))
    /\ locked' = TRUE
    /\ sessionLive' = FALSE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = (IF scenario = 1 THEN 2 ELSE 7)
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, storageUncertain
       >>
    /\ event' = <<12, 0, 0, 0>>
    /\ observation' = Projection'

Unlock ==
    /\ locked
    /\ locked' = FALSE
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, storageUncertain,
        sessionLive, view, disturbance
       >>
    /\ event' = <<13, 0, 0, 0>>
    /\ observation' = Projection'

Reauthenticate ==
    /\ scenario = 0 /\ ~sessionLive /\ ~locked /\ ~storageUncertain /\ disturbance \in {6, 7, 8}
    /\ sessionLive' = TRUE
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,
        view, disturbance
       >>
    /\ event' = <<14, 0, 0, 0>>
    /\ observation' = Projection'

FaultStorage ==
    /\ scenario = 0 /\ ~storageUncertain /\ ~locked /\ disturbance = 0
    /\ storageUncertain' = TRUE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 8
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, sessionLive
       >>
    /\ event' = <<15, 0, 0, 0>>
    /\ observation' = Projection'

RecoverStorage ==
    /\ storageUncertain /\ ~locked
    /\ storageUncertain' = FALSE
    /\ sessionLive' = FALSE
    /\ view' = StaleIfOpen(view)
    /\ result' = 1 /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, status, head, hasRot, hasRem, hasRec,
        localAdmitted, peerAdmitted, mgmtSuspended, locked, disturbance
       >>
    /\ event' = <<16, 0, 0, 0>>
    /\ observation' = Projection'

Next ==
    \/ OpenView
    \/ QueryHead
    \/ (\E kind \in 1..7 : QueryOriginal(kind))
    \/ ProposeRotate
    \/ FinishSeal
    \/ RemovePeer
    \/ ForkDomain
    \/ RecoverDomain
    \/ SuspendMgmt
    \/ UpdateOtherMember
    \/ CloseSession
    \/ Lock
    \/ Unlock
    \/ Reauthenticate
    \/ FaultStorage
    \/ RecoverStorage

Spec == Init /\ [][Next]_vars /\ WF_vars(OpenView)

TypeOK ==
    /\ scenario \in 0..2
    /\ status \in 0..2
    /\ head \in {0, 2, 3, 4, 5}
    /\ hasRot \in BOOLEAN /\ hasRem \in BOOLEAN /\ hasRec \in BOOLEAN
    /\ localAdmitted \in BOOLEAN /\ peerAdmitted \in BOOLEAN
    /\ mgmtSuspended \in BOOLEAN /\ locked \in BOOLEAN /\ storageUncertain \in BOOLEAN
    /\ sessionLive \in BOOLEAN /\ view \in 0..2 /\ disturbance \in 0..8
    /\ didRead \in 0..1 /\ result \in -1..2
    /\ observation = Projection

NoUnauthorizedView ==
    [][event'[1] = 1 /\ result' = 1 => ViewCanOpen /\ view' = 1]_vars

NoPendingMemberBootstrap ==
    ~peerAdmitted => (view # 1 /\ ~(event[1] \in {1, 2, 3} /\ result = 1))

NoLocalNonMemberView ==
    ~localAdmitted => (view # 1 /\ ~(event[1] = 1 /\ result = 1))

ImmediateRemovalRevokesReader ==
    [][event'[1] = 6 => (~peerAdmitted' /\ view' # 1)]_vars

NoDisclosureDuringForkOrSuspension ==
    (status = 2 \/ mgmtSuspended) => (view # 1 /\ ~(event[1] \in {2, 3} /\ result \in {1, 2}))

NoDisclosureWithoutLiveSession ==
    ~sessionLive => (view # 1 /\ ~(event[1] \in {1, 2, 3} /\ result \in {1, 2}))

StaleViewNeverDisclosesOrRevives ==
    [][
        /\ (view = 2 /\ event'[1] \in {2, 3}) => (result' = 0 /\ didRead' = 0)
        /\ (view = 2 /\ event'[1] \in {5, 13, 14, 16}) => view' = 2
    ]_vars

UnavailableRequiresValidReadyViewAndZeroIo ==
    [][
        /\ (event'[1] = 3 /\ result' = 2) => (ViewCanServe /\ ~Retained(event'[2]) /\ didRead' = 0)
        /\ (event'[1] = 3 /\ event'[2] \in {6, 7}) => (result' # 1 /\ didRead' = 0)
    ]_vars

OtherMemberUpdateInvalidatesViewKeepingSession ==
    [][event'[1] = 10 => (sessionLive' = sessionLive /\ view' = StaleIfOpen(view))]_vars

StorageUncertaintyFailsClosed ==
    [][storageUncertain /\ event'[1] \in {1, 2, 3} => (result' = 0 /\ didRead' = 0)]_vars

ReadActionsPreserveDomainState ==
    [][event'[1] \in {1, 2, 3} =>
        UNCHANGED <<
            scenario, status, head, hasRot, hasRem, hasRec,
            localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,
            sessionLive, disturbance
        >>
    ]_vars

HealthyViewProgress ==
    (scenario = 0 /\ disturbance = 0) ~> (view = 1 \/ disturbance # 0)

=============================================================================
