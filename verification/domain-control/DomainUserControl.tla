------------------------ MODULE DomainUserControl ------------------------
EXTENDS Integers

(**************************************************************************
 Domain-scoped participant user-control output and foreign participant intake:
   0 = Server participant scope & barriers:
       u=1 Carol (current member: genesis -> forked {b1,b2} -> recovery),
       u=2 Dave  (sealed removed historical participant),
       u=3 Erin  (observed SetMember without retained Identity -> Unavailable),
       u=4 Mallory (present inKernel/otherDomain, non-participant -> Unavailable, zero IO).
       Node IDs: 1=Genesis, 2=Branch1, 3=Branch2, 4=Recovery, 5=Unknown.
   1 = Receiver foreign participant bootstrap (Carol, unknown in Kernel) on
       already-onboarded local store: Heads discovery, 2-step chain 2<-1,
       Unavailable idempotence, wrong-profile rejection, Phase 2 commit of
       foreign genesis + control preserving DeviceSession, duplicate genesis
       handling, and anchor-replacement rejection once established.
   2 = Receiver peer_user (Bob) multi-step chain: commits Phase 2 round even
       as peer generation advances past handshake snapshot; subsequent new
       DeviceSession intake/stream open fails StaleGeneration.
   3 = Mid-round disturbances: external Carol bootstrap before StartRound and
       session close mid-round both fail closed with StaleGeneration.
 **************************************************************************)

VARIABLES
    scenario, view, carolState, bobGen,
    locked, storageUncertain, sessionLive, setupDone,
    phase, requested, stagedMask, carolCommitted,
    triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
    extDisturbed, disturbance,
    roundValid, result, didRead, event, observation

vars == <<
    scenario, view, carolState, bobGen,
    locked, storageUncertain, sessionLive, setupDone,
    phase, requested, stagedMask, carolCommitted,
    triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
    extDisturbed, disturbance,
    roundValid, result, didRead, event, observation
>>

Bit(v) == IF v THEN 1 ELSE 0
StaleIfOpen(v) == IF v = 1 THEN 2 ELSE v

ViewCanOpen ==
    /\ ~locked
    /\ ~storageUncertain
    /\ sessionLive

ViewCanServe == ViewCanOpen /\ view = 1

AllowedServerQueries ==
    {<<1, 1>>, <<1, 2>>, <<1, 4>>, <<1, 5>>, <<2, 1>>, <<3, 1>>, <<4, 1>>}

ParticipantRetained(u, node) ==
    \/ (u = 1 /\ node = 1)
    \/ (u = 1 /\ node = 2 /\ carolState >= 2)
    \/ (u = 1 /\ node = 4 /\ carolState = 3)
    \/ (u = 2 /\ node = 1)
    \/ (u = 4 /\ node = 1)

IsDomainParticipant(u) == u \in {1, 2, 3}
HasRetainedIdentity(u) == u \in {1, 2, 4}

Flags ==
    Bit(locked) + 2 * Bit(storageUncertain) + 4 * Bit(sessionLive) + 8 * Bit(setupDone)

RoundHealthy ==
    /\ roundValid
    /\ ~locked
    /\ ~storageUncertain
    /\ sessionLive
    /\ (scenario # 3 \/ carolState = 0)

Projection == <<
    view, carolState, bobGen, phase, requested, carolCommitted,
    Flags, Bit(RoundHealthy), disturbance, result, didRead
>>

Init ==
    /\ scenario \in 0..3
    /\ view = 0
    /\ carolState = (IF scenario = 0 THEN 1 ELSE 0)
    /\ bobGen = 0
    /\ locked = FALSE
    /\ storageUncertain = FALSE
    /\ sessionLive = TRUE
    /\ setupDone = TRUE
    /\ phase = 0
    /\ requested = 0
    /\ stagedMask = 0
    /\ carolCommitted = 0
    /\ triedUnavail = FALSE
    /\ triedBadProf = FALSE
    /\ triedDupGen = FALSE
    /\ triedAnchor = FALSE
    /\ triedNewIntake = FALSE
    /\ extDisturbed = FALSE
    /\ disturbance = 0
    /\ roundValid = FALSE
    /\ result = -1
    /\ didRead = 0
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

\* ---- Scenario 0: Server Participant Scope & Barriers ----

OpenView ==
    /\ scenario = 0
    /\ view # 1
    /\ LET ok == ViewCanOpen
       IN /\ view' = (IF ok THEN 1 ELSE view)
          /\ result' = Bit(ok)
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<1, 0, 0, 0>>
    /\ observation' = Projection'

QueryUserHeads(u) ==
    /\ scenario = 0
    /\ u \in 1..4
    /\ view \in {1, 2}
    /\ result' = (IF ~ViewCanServe THEN 0
                  ELSE IF IsDomainParticipant(u) /\ HasRetainedIdentity(u) THEN 1
                  ELSE 2)
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<2, u, 0, 0>>
    /\ observation' = Projection'

QueryUserOriginal(u, node) ==
    /\ scenario = 0
    /\ <<u, node>> \in AllowedServerQueries
    /\ view \in {1, 2}
    /\ LET ok == ViewCanServe
           found == ok /\ IsDomainParticipant(u) /\ HasRetainedIdentity(u) /\ ParticipantRetained(u, node)
       IN /\ result' = (IF ~ok THEN 0 ELSE IF found THEN 1 ELSE 2)
          /\ didRead' = Bit(found)
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<3, u, node, 0>>
    /\ observation' = Projection'

ForkCarol ==
    /\ scenario = 0 /\ disturbance = 0 /\ carolState = 1 /\ view = 1
    /\ ~locked /\ ~storageUncertain
    /\ carolState' = 2
    /\ view' = StaleIfOpen(view)
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<4, 0, 0, 0>>
    /\ observation' = Projection'

RecoverCarol ==
    /\ scenario = 0 /\ disturbance = 0 /\ carolState = 2 /\ view = 1
    /\ ~locked /\ ~storageUncertain
    /\ carolState' = 3
    /\ view' = StaleIfOpen(view)
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<5, 0, 0, 0>>
    /\ observation' = Projection'

LockServer ==
    /\ scenario = 0 /\ disturbance = 0 /\ carolState = 1 /\ view = 1
    /\ ~locked /\ ~storageUncertain
    /\ locked' = TRUE
    /\ sessionLive' = FALSE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 1
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, carolState, bobGen, storageUncertain,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, roundValid
       >>
    /\ event' = <<6, 0, 0, 0>>
    /\ observation' = Projection'

UnlockServer ==
    /\ scenario = 0 /\ locked
    /\ locked' = FALSE
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<7, 0, 0, 0>>
    /\ observation' = Projection'

FaultStorageServer ==
    /\ scenario = 0 /\ disturbance = 0 /\ carolState = 1 /\ view = 1
    /\ ~locked /\ ~storageUncertain
    /\ storageUncertain' = TRUE
    /\ view' = StaleIfOpen(view)
    /\ disturbance' = 2
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, carolState, bobGen, locked, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, roundValid
       >>
    /\ event' = <<8, 0, 0, 0>>
    /\ observation' = Projection'

RecoverStorageServer ==
    /\ scenario = 0 /\ storageUncertain /\ ~locked
    /\ storageUncertain' = FALSE
    /\ sessionLive' = FALSE
    /\ view' = StaleIfOpen(view)
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, carolState, bobGen, locked,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<9, 0, 0, 0>>
    /\ observation' = Projection'

\* ---- Scenarios 1, 2, 3: Receiver Participant Intake & Reconciliation ----

TargetFor(sc) == IF sc = 2 THEN 2 ELSE 1

OpenDiscovery ==
    /\ scenario \in {1, 2, 3}
    /\ phase = 0
    /\ ~extDisturbed
    /\ phase' = 1
    /\ roundValid' = TRUE
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance
       >>
    /\ event' = <<10, TargetFor(scenario), 0, 0>>
    /\ observation' = Projection'

StartRound(seed) ==
    /\ scenario \in {1, 2, 3}
    /\ phase = 1
    /\ seed = (IF scenario = 2 THEN 4 ELSE 2)
    /\ LET ok == RoundHealthy
       IN /\ result' = Bit(ok)
          /\ phase' = (IF ok THEN 2 ELSE 0)
          /\ roundValid' = ok
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance
       >>
    /\ event' = <<11, seed, 0, 0>>
    /\ observation' = Projection'

AdvanceRound ==
    /\ scenario \in {1, 2, 3}
    /\ phase \in {2, 3}
    /\ IF ~RoundHealthy THEN
           /\ result' = 0
           /\ didRead' = 0
           /\ UNCHANGED <<
               phase, requested, carolState, bobGen, carolCommitted,
               stagedMask, sessionLive, roundValid
              >>
       ELSE IF phase = 2 THEN
           IF requested # 0 THEN
               \* Re-advancing before supply re-emits the same Fetch idempotently.
               /\ result' = 1
               /\ didRead' = 0
               /\ UNCHANGED <<
                   phase, requested, carolState, bobGen, carolCommitted,
                   stagedMask, sessionLive, roundValid
                  >>
           ELSE IF scenario \in {1, 3} THEN
               IF stagedMask = 0 THEN
                   /\ requested' = 2
                   /\ result' = 1 /\ didRead' = 0
                   /\ UNCHANGED <<phase, carolState, bobGen, carolCommitted, stagedMask, sessionLive, roundValid>>
               ELSE
                   /\ requested' = 1
                   /\ result' = 1 /\ didRead' = 0
                   /\ UNCHANGED <<phase, carolState, bobGen, carolCommitted, stagedMask, sessionLive, roundValid>>
           ELSE \* scenario = 2 (Bob nodes 4 -> 3; node 1 is retained Bob genesis)
               IF stagedMask = 0 THEN
                   /\ requested' = 4
                   /\ result' = 1 /\ didRead' = 0
                   /\ UNCHANGED <<phase, carolState, bobGen, carolCommitted, stagedMask, sessionLive, roundValid>>
               ELSE
                   /\ requested' = 3
                   /\ result' = 1 /\ didRead' = 0
                   /\ UNCHANGED <<phase, carolState, bobGen, carolCommitted, stagedMask, sessionLive, roundValid>>
       ELSE \* phase = 3: commit or Complete
           IF scenario = 1 THEN
               IF carolCommitted = 0 THEN
                   /\ carolState' = 1
                   /\ carolCommitted' = 1
                   /\ result' = 1 /\ didRead' = 1
                   \* Foreign commit preserves DeviceSession!
                   /\ UNCHANGED <<phase, requested, bobGen, stagedMask, sessionLive, roundValid>>
               ELSE IF carolCommitted = 1 THEN
                   /\ carolState' = 2
                   /\ carolCommitted' = 2
                   /\ result' = 1 /\ didRead' = 1
                   /\ UNCHANGED <<phase, requested, bobGen, stagedMask, sessionLive, roundValid>>
               ELSE
                   /\ phase' = 4
                   /\ result' = 1 /\ didRead' = 0
                   /\ UNCHANGED <<requested, carolState, bobGen, carolCommitted, stagedMask, sessionLive, roundValid>>
           ELSE \* scenario = 2 (Bob nodes 3 -> 4)
               IF bobGen = 0 THEN
                   /\ bobGen' = 1
                   /\ result' = 1 /\ didRead' = 1
                   /\ UNCHANGED <<phase, requested, carolState, carolCommitted, stagedMask, sessionLive, roundValid>>
               ELSE IF bobGen = 1 THEN
                   /\ bobGen' = 2
                   /\ result' = 1 /\ didRead' = 1
                   /\ UNCHANGED <<phase, requested, carolState, carolCommitted, stagedMask, sessionLive, roundValid>>
               ELSE
                   /\ phase' = 4
                   /\ result' = 1 /\ didRead' = 0
                   /\ UNCHANGED <<requested, carolState, bobGen, carolCommitted, stagedMask, sessionLive, roundValid>>
    /\ UNCHANGED <<
        scenario, view, locked, storageUncertain, setupDone,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        extDisturbed, disturbance
       >>
    /\ event' = <<12, 0, 0, 0>>
    /\ observation' = Projection'

SupplyOriginal(node, kind) ==
    \* kind: 0=Ok, 1=Unavailable, 2=BadProfile, 3=DupGenesis
    /\ scenario \in {1, 2}
    /\ phase \in {2, 3}
    /\ RoundHealthy
    /\ \/ /\ kind = 0 /\ phase = 2 /\ requested = node
          /\ (scenario # 1 \/ node # 1 \/ (triedBadProf /\ triedUnavail))
          /\ IF scenario = 1 THEN
                 IF node = 2 THEN
                     /\ stagedMask' = 2
                     /\ phase' = 2
                 ELSE
                     /\ stagedMask' = 3
                     /\ phase' = 3
             ELSE
                 IF node = 4 THEN
                     /\ stagedMask' = 2
                     /\ phase' = 2
                 ELSE
                     /\ stagedMask' = 3
                     /\ phase' = 3
          /\ requested' = 0
          /\ result' = 1
          /\ UNCHANGED <<triedUnavail, triedBadProf, triedDupGen>>
       \/ /\ scenario = 1 /\ kind = 1 /\ phase = 2 /\ node = 2 /\ requested = 2 /\ ~triedUnavail
          /\ triedUnavail' = TRUE
          /\ result' = 2
          /\ UNCHANGED <<phase, requested, stagedMask, triedBadProf, triedDupGen>>
       \/ /\ scenario = 1 /\ kind = 2 /\ phase = 2 /\ node = 1 /\ requested = 1 /\ ~triedBadProf
          /\ triedBadProf' = TRUE
          /\ result' = 0
          /\ UNCHANGED <<phase, requested, stagedMask, triedUnavail, triedDupGen>>
       \/ /\ scenario = 1 /\ kind = 3 /\ phase = 3 /\ node = 1 /\ carolCommitted = 1 /\ ~triedDupGen
          /\ triedDupGen' = TRUE
          /\ result' = 1
          /\ UNCHANGED <<phase, requested, stagedMask, triedUnavail, triedBadProf>>
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, carolCommitted, triedAnchor, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<13, node, kind, 0>>
    /\ observation' = Projection'

TryAnchorReplacement ==
    /\ scenario = 1 /\ phase = 4 /\ ~triedAnchor
    /\ triedAnchor' = TRUE
    \* Established foreign identity rejects InitializeUser anchor replacement.
    /\ LET accepted == (carolState = 0)
       IN result' = Bit(accepted)
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedNewIntake,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<14, 0, 0, 0>>
    /\ observation' = Projection'

TryOpenIntake ==
    /\ scenario \in {1, 2} /\ phase = 4 /\ ~triedNewIntake
    /\ triedNewIntake' = TRUE
    \* Third-party Carol commit leaves (Alice, Bob) DeviceSession live;
    \* Bob's own commit advances Bob past DeviceSession's pinned generation!
    /\ LET ok == sessionLive /\ ~locked /\ ~storageUncertain /\ bobGen = 0
       IN result' = Bit(ok)
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor,
        extDisturbed, disturbance, roundValid
       >>
    /\ event' = <<15, 0, 0, 0>>
    /\ observation' = Projection'

ExternalBootstrapCarol ==
    /\ scenario = 3 /\ phase = 1 /\ ~extDisturbed /\ disturbance = 0
    /\ carolState' = 1
    /\ extDisturbed' = TRUE
    /\ disturbance' = 3
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, bobGen, locked, storageUncertain, sessionLive,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        roundValid
       >>
    /\ event' = <<16, 0, 0, 0>>
    /\ observation' = Projection'

CloseSession ==
    /\ scenario = 3 /\ phase = 2 /\ requested = 2 /\ ~extDisturbed /\ disturbance = 0
    /\ sessionLive' = FALSE
    /\ extDisturbed' = TRUE
    /\ disturbance' = 4
    /\ result' = 1
    /\ didRead' = 0
    /\ UNCHANGED <<
        scenario, view, carolState, bobGen, locked, storageUncertain,
        setupDone, phase, requested, stagedMask, carolCommitted,
        triedUnavail, triedBadProf, triedDupGen, triedAnchor, triedNewIntake,
        roundValid
       >>
    /\ event' = <<17, 0, 0, 0>>
    /\ observation' = Projection'

Next ==
    \/ OpenView
    \/ (\E u \in 1..4 : QueryUserHeads(u))
    \/ (\E p \in AllowedServerQueries : QueryUserOriginal(p[1], p[2]))
    \/ ForkCarol
    \/ RecoverCarol
    \/ LockServer
    \/ UnlockServer
    \/ FaultStorageServer
    \/ RecoverStorageServer
    \/ OpenDiscovery
    \/ (\E seed \in {2, 4} : StartRound(seed))
    \/ AdvanceRound
    \/ (\E node \in 1..4, kind \in 0..3 : SupplyOriginal(node, kind))
    \/ TryAnchorReplacement
    \/ TryOpenIntake
    \/ ExternalBootstrapCarol
    \/ CloseSession

Spec == Init /\ [][Next]_vars /\ WF_vars(OpenView)

TypeOK ==
    /\ scenario \in 0..3
    /\ view \in 0..2
    /\ carolState \in 0..3
    /\ bobGen \in 0..2
    /\ locked \in BOOLEAN
    /\ storageUncertain \in BOOLEAN
    /\ sessionLive \in BOOLEAN
    /\ setupDone \in BOOLEAN
    /\ phase \in 0..4
    /\ requested \in 0..4
    /\ stagedMask \in 0..3
    /\ carolCommitted \in 0..2
    /\ triedUnavail \in BOOLEAN
    /\ triedBadProf \in BOOLEAN
    /\ triedDupGen \in BOOLEAN
    /\ triedAnchor \in BOOLEAN
    /\ triedNewIntake \in BOOLEAN
    /\ extDisturbed \in BOOLEAN
    /\ disturbance \in 0..4
    /\ roundValid \in BOOLEAN
    /\ result \in -1..2
    /\ didRead \in 0..1
    /\ observation = Projection

NoNonParticipantOracle ==
    [][event'[1] \in {2, 3} /\ event'[2] = 4 => didRead' = 0 /\ result' # 1]_vars

UnsyncedParticipantIsUnavailableZeroIo ==
    [][event'[1] \in {2, 3} /\ event'[2] = 3 /\ ViewCanServe => result' = 2 /\ didRead' = 0]_vars

RemovedHistoricalAuthorServed ==
    [][scenario = 0 /\ ViewCanServe /\ event'[1] \in {2, 3} /\ event'[2] = 2 => result' = 1]_vars

ViewBarriersFailClosed ==
    (locked \/ storageUncertain \/ ~sessionLive) =>
        (view # 1 /\ ~(event[1] \in {2, 3} /\ result \in {1, 2}))

StaleViewNeverDiscloses ==
    [][(view = 2 /\ event'[1] \in {2, 3}) => (result' = 0 /\ didRead' = 0)]_vars

CurrentMemberUpdateInvalidatesViewKeepingSession ==
    [][event'[1] \in {4, 5} => (sessionLive' = sessionLive /\ view' = StaleIfOpen(view))]_vars

WrongProfileGenesisRejected ==
    [][event'[1] = 13 /\ event'[3] = 2 => result' = 0 /\ UNCHANGED <<carolState, stagedMask, carolCommitted>>]_vars

ThirdPartyCommitPreservesDeviceSession ==
    (scenario = 1 /\ carolCommitted > 0) => sessionLive

EstablishedIdentityRejectsAnchorReplacement ==
    [][event'[1] = 14 => result' = 0 /\ UNCHANGED carolState]_vars

PeerAdvanceRetiresNewDeviceIntake ==
    [][event'[1] = 15 /\ bobGen > 0 => result' = 0]_vars

DisturbedRoundRejectsProgress ==
    [][
        /\ (scenario = 3 /\ extDisturbed /\ event'[1] = 11) => (result' = 0 /\ phase' = 0 /\ UNCHANGED carolState)
        /\ (scenario = 3 /\ extDisturbed /\ event'[1] = 12) => (result' = 0 /\ UNCHANGED <<phase, carolState>>)
    ]_vars

HealthyViewProgress ==
    (scenario = 0 /\ disturbance = 0) ~> (view = 1 \/ disturbance # 0)

=============================================================================
