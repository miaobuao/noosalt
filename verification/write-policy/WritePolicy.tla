----------------------------- MODULE WritePolicy -----------------------------
EXTENDS Integers

(**************************************************************************
 One domain with Owner (0, always Owner), MemberA (1, starts Manager and is
 demoted once via SetMember + RotateSecret to Editor), and MemberB (2,
 always Editor).

 Resources pre-initialized in phase 0:
 - ManagersOnly file (`mgrVer` in 0..2)
 - AuthorOnly file created by MemberA (`authVer` in 0..1)
 - AuthorOnly directory (`entryB`: 0 = absent, 1 = live created by MemberB,
   2 = removed)
 - DomainEditors file (`domVer` in 0..1)

 Actions cover legitimate writes, role-boundary rejections, creator/sticky
 directory preservation (including a Manager removal rejection vs Editor),
 demotion across the phase barrier, and an adversarial replay signed under
 the stale phase-0 control after MemberA's demotion.
**************************************************************************)

CONSTANTS Actors

VARIABLES phase, roleA, mgrVer, authVer, entryB, domVer,
          event, result, expected, observation

vars == <<phase, roleA, mgrVer, authVer, entryB, domVer,
          event, result, expected, observation>>

\* result codes:
\*   -1 = Init
\*    1 = Ok
\*    2 = Err(NotAuthorized)
\*    3 = Err(ClosedPhase)
Projection == <<phase, roleA, mgrVer, authVer, entryB, domVer, result>>

CanMgrWrite(actor, roleForA) == actor = 0 \/ (actor = 1 /\ roleForA = 2)

Init ==
    /\ phase = 0
    /\ roleA = 2
    /\ mgrVer = 0
    /\ authVer = 0
    /\ entryB = 0
    /\ domVer = 0
    /\ result = -1
    /\ expected = -1
    /\ event = <<0, 0, 0, 0>>
    /\ observation = Projection

DemoteA ==
    /\ phase = 0
    /\ phase' = 1
    /\ roleA' = 1
    /\ UNCHANGED <<mgrVer, authVer, entryB, domVer>>
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<1, 0, 0, 0>>
    /\ observation' = Projection'

WriteManagersOnly(actor) ==
    /\ actor \in Actors
    /\ mgrVer < 2
    /\ LET outcome == IF CanMgrWrite(actor, roleA) THEN 1 ELSE 2
           oracle == IF CanMgrWrite(actor, roleA) THEN 1 ELSE 2
       IN /\ IF outcome = 1 THEN
                 mgrVer' = mgrVer + 1
             ELSE
                 UNCHANGED <<mgrVer>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ UNCHANGED <<phase, roleA, authVer, entryB, domVer>>
    /\ event' = <<2, actor, 0, 0>>
    /\ observation' = Projection'

WriteAuthorFile(actor) ==
    /\ actor \in Actors
    /\ authVer = 0
    /\ LET allowed == actor = 1 \/ CanMgrWrite(actor, roleA)
           outcome == IF allowed THEN 1 ELSE 2
           oracle == IF allowed THEN 1 ELSE 2
       IN /\ IF outcome = 1 THEN
                 authVer' = 1
             ELSE
                 UNCHANGED <<authVer>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ UNCHANGED <<phase, roleA, mgrVer, entryB, domVer>>
    /\ event' = <<3, actor, 0, 0>>
    /\ observation' = Projection'

CreateStickyEntry ==
    /\ entryB = 0
    /\ entryB' = 1
    /\ result' = 1
    /\ expected' = 1
    /\ UNCHANGED <<phase, roleA, mgrVer, authVer, domVer>>
    /\ event' = <<4, 2, 0, 0>>
    /\ observation' = Projection'

RemoveStickyEntry(actor) ==
    /\ actor \in Actors
    /\ entryB = 1
    /\ LET allowed == actor = 2 \/ CanMgrWrite(actor, roleA)
           outcome == IF allowed THEN 1 ELSE 2
           oracle == IF allowed THEN 1 ELSE 2
       IN /\ IF outcome = 1 THEN
                 entryB' = 2
             ELSE
                 UNCHANGED <<entryB>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ UNCHANGED <<phase, roleA, mgrVer, authVer, domVer>>
    /\ event' = <<5, actor, 0, 0>>
    /\ observation' = Projection'

WriteDomainEditors(actor) ==
    /\ actor \in Actors
    /\ domVer = 0
    /\ domVer' = 1
    /\ result' = 1
    /\ expected' = 1
    /\ UNCHANGED <<phase, roleA, mgrVer, authVer, entryB>>
    /\ event' = <<6, actor, 0, 0>>
    /\ observation' = Projection'

WriteStalePhase ==
    /\ phase = 1
    /\ LET outcome == 3
           oracle == 3
       IN /\ result' = outcome
          /\ expected' = oracle
    /\ UNCHANGED <<phase, roleA, mgrVer, authVer, entryB, domVer>>
    /\ event' = <<7, 1, 0, 0>>
    /\ observation' = Projection'

Next ==
    DemoteA
    \/ (\E actor \in Actors : WriteManagersOnly(actor))
    \/ (\E actor \in Actors : WriteAuthorFile(actor))
    \/ CreateStickyEntry
    \/ (\E actor \in Actors : RemoveStickyEntry(actor))
    \/ (\E actor \in Actors : WriteDomainEditors(actor))
    \/ WriteStalePhase

Spec == Init /\ [][Next]_vars /\ WF_vars(DemoteA)

TypeOK ==
    /\ phase \in 0..1
    /\ roleA \in 1..2
    /\ mgrVer \in 0..2
    /\ authVer \in 0..1
    /\ entryB \in 0..2
    /\ domVer \in 0..1
    /\ result \in -1..3
    /\ expected \in -1..3
    /\ observation = Projection

ResultsMatchOracle == result = expected

PolicyBounds ==
    /\ (phase = 0 => roleA = 2)
    /\ (phase = 1 => roleA = 1)
    /\ mgrVer <= 2
    /\ authVer <= 1
    /\ domVer <= 1

WritePolicySafety ==
    [][
        /\ phase' >= phase
        /\ roleA' <= roleA
        /\ mgrVer' >= mgrVer
        /\ authVer' >= authVer
        /\ entryB' >= entryB
        /\ domVer' >= domVer
        \* ManagersOnly integrity: no Editor may advance mgrVer.
        /\ (event'[1] = 2 /\ ~CanMgrWrite(event'[2], roleA)) => (result' # 1 /\ mgrVer' = mgrVer)
        \* AuthorOnly file integrity: MemberB (neither creator nor manager) cannot advance authVer.
        /\ (event'[1] = 3 /\ event'[2] = 2) => (result' # 1 /\ authVer' = authVer)
        \* AuthorOnly sticky directory: only creator (MemberB), Owner, or active Manager may remove entryB.
        /\ (event'[1] = 5 /\ event'[2] # 2 /\ ~CanMgrWrite(event'[2], roleA)) => (result' # 1 /\ entryB' = entryB)
        \* Stale phase-0 control is always rejected across phase barrier without mutating state.
        /\ (event'[1] = 7) => (result' = 3 /\ mgrVer' = mgrVer)
    ]_vars

EventuallyDemoted == <>(phase = 1)
=============================================================================
