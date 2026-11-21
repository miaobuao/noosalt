--------------------------- MODULE ProcessManager ---------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 Bounded micro-frontend process manager and iframe MessagePort runtime model
 grounded in:
   - crates/sys-apps/frontend/packages/sdk/src/runtime.ts (one-shot hostPort
     attachment, ev.source === win.parent check, AbortSignal local cancel)
   - apps/gui/lib/src/ui/screens/desktop_surface_web.dart (MessageChannel
     attachment, proc.spawn / proc.kill, dynamic mount grants)
   - crates/space-apps/src/process.rs (space/app-scoped mounts, immediate
     namespace invalidation on termination)

 Entities:
   Procs   = {0, 1}   (0 = P1, 1 = P2)
   Spaces  = {0, 1}   (0 = S1, 1 = S2)
   Apps    = {0, 1}   (0 = AppA, 1 = AppB)
   Dirs    = {0, 1}   (0 = D1, 1 = D2)
   Sources = {0, 1}   (0 = Parent, 1 = NonParent / Spoofed)

 Scenarios:
   0 = Cross-space isolation: P1 in (S1, AppA), P2 in (S2, AppB).
       P1 may be granted D1, P2 may be granted D2.
   1 = Same-space cross-app isolation: P1 in (S1, AppA), P2 in (S1, AppB).
       P1 may be granted D2, P2 may be granted D1.

 Process lifecycle states (`procState[p]`):
   0 = Unspawned
   1 = Spawned (awaiting one-shot parent MessagePort)
   2 = Ready   (parent MessagePort attached)
   3 = Terminated (port closed, all mounts & active handles revoked)

 Result codes:
   -1 = Init
    1 = Ok (accepted)
    2 = ErrSpoofedSource (ev.source # parent)
    3 = ErrDuplicatePort (hostPort # null)
    4 = ErrNoPort (access before parent port attached)
    5 = ErrTerminated (process terminated)
    6 = ErrCrossSpace (cross-space mount access denied)
    7 = ErrRevoked (revoked mount access denied)
    8 = ErrUngranted (ungranted dir denied)
    9 = Cancelled (AbortSignal local cancellation)
**************************************************************************)

CONSTANTS Procs, Spaces, Apps, Dirs, Sources

VARIABLES scenario, procState, procSpace, procApp, portAttached, portSource,
          portAttachCount, mounts, revokedMounts, activeHandles, pendingCall,
          event, result, observation

vars == <<scenario, procState, procSpace, procApp, portAttached, portSource,
          portAttachCount, mounts, revokedMounts, activeHandles, pendingCall,
          event, result, observation>>

Bit(b) == IF b THEN 1 ELSE 0
Mask(S) == Bit(0 \in S) + 2 * Bit(1 \in S)

TargetSpace(p) == IF scenario = 0 THEN p ELSE 0
TargetApp(p) == p
TargetDir(p) == IF scenario = 0 THEN p ELSE 1 - p

Projection == <<
    scenario,
    procState[0], procState[1],
    procSpace[0], procSpace[1],
    Mask(mounts[0]), Mask(mounts[1]),
    Mask(revokedMounts[0]), Mask(revokedMounts[1]),
    Mask(activeHandles[0]), Mask(activeHandles[1]),
    Bit(pendingCall[0]) + 2 * Bit(pendingCall[1]),
    result
>>

Init ==
    /\ scenario \in 0..1
    /\ procState = [p \in Procs |-> 0]
    /\ procSpace = [p \in Procs |-> -1]
    /\ procApp = [p \in Procs |-> -1]
    /\ portAttached = [p \in Procs |-> FALSE]
    /\ portSource = [p \in Procs |-> -1]
    /\ portAttachCount = [p \in Procs |-> 0]
    /\ mounts = [p \in Procs |-> {}]
    /\ revokedMounts = [p \in Procs |-> {}]
    /\ activeHandles = [p \in Procs |-> {}]
    /\ pendingCall = [p \in Procs |-> FALSE]
    /\ result = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

Spawn(p, space, app) ==
    /\ p \in Procs
    /\ space \in Spaces
    /\ app \in Apps
    /\ procState[p] = 0
    /\ space = TargetSpace(p)
    /\ app = TargetApp(p)
    /\ procState' = [procState EXCEPT ![p] = 1]
    /\ procSpace' = [procSpace EXCEPT ![p] = space]
    /\ procApp' = [procApp EXCEPT ![p] = app]
    /\ result' = 1
    /\ event' = <<1, p, space, app>>
    /\ UNCHANGED <<scenario, portAttached, portSource, portAttachCount,
                   mounts, revokedMounts, activeHandles, pendingCall>>
    /\ observation' = Projection'

AttachPort(p, source) ==
    /\ p \in Procs
    /\ source \in Sources
    /\ procState[p] \in {1, 2, 3}
    /\ LET outcome ==
               IF procState[p] = 3 THEN 5
               ELSE IF source # 0 THEN 2
               ELSE IF portAttached[p] THEN 3
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ procState' = [procState EXCEPT ![p] = 2]
                 /\ portAttached' = [portAttached EXCEPT ![p] = TRUE]
                 /\ portSource' = [portSource EXCEPT ![p] = source]
                 /\ portAttachCount' = [portAttachCount EXCEPT ![p] = @ + 1]
             ELSE
                 /\ UNCHANGED <<procState, portAttached, portSource, portAttachCount>>
          /\ result' = outcome
    /\ event' = <<2, p, source, 0>>
    /\ UNCHANGED <<scenario, procSpace, procApp, mounts, revokedMounts,
                   activeHandles, pendingCall>>
    /\ observation' = Projection'

GrantMount(p, dir) ==
    /\ p \in Procs
    /\ dir \in Dirs
    /\ procState[p] = 2
    /\ dir = TargetDir(p)
    /\ dir \notin mounts[p]
    /\ dir \notin revokedMounts[p]
    /\ mounts' = [mounts EXCEPT ![p] = @ \cup {dir}]
    /\ result' = 1
    /\ event' = <<3, p, dir, 0>>
    /\ UNCHANGED <<scenario, procState, procSpace, procApp, portAttached,
                   portSource, portAttachCount, revokedMounts, activeHandles,
                   pendingCall>>
    /\ observation' = Projection'

RevokeMount(p, dir) ==
    /\ p \in Procs
    /\ dir \in Dirs
    /\ procState[p] = 2
    /\ dir \in mounts[p]
    /\ mounts' = [mounts EXCEPT ![p] = @ \ {dir}]
    /\ activeHandles' = [activeHandles EXCEPT ![p] = @ \ {dir}]
    /\ revokedMounts' = [revokedMounts EXCEPT ![p] = @ \cup {dir}]
    /\ result' = 1
    /\ event' = <<4, p, dir, 0>>
    /\ UNCHANGED <<scenario, procState, procSpace, procApp, portAttached,
                   portSource, portAttachCount, pendingCall>>
    /\ observation' = Projection'

AccessMount(p, space, dir) ==
    /\ p \in Procs
    /\ space \in Spaces
    /\ dir \in Dirs
    /\ procState[p] \in {1, 2, 3}
    /\ LET outcome ==
               IF procState[p] = 3 THEN 5
               ELSE IF procState[p] # 2 \/ ~portAttached[p] \/ portSource[p] # 0 THEN 4
               ELSE IF space # procSpace[p] THEN 6
               ELSE IF dir \in revokedMounts[p] THEN 7
               ELSE IF dir \notin mounts[p] THEN 8
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ activeHandles' = [activeHandles EXCEPT ![p] = @ \cup {dir}]
                 /\ pendingCall' = [pendingCall EXCEPT ![p] = TRUE]
             ELSE
                 /\ UNCHANGED <<activeHandles, pendingCall>>
          /\ result' = outcome
    /\ event' = <<5, p, space, dir>>
    /\ UNCHANGED <<scenario, procState, procSpace, procApp, portAttached,
                   portSource, portAttachCount, mounts, revokedMounts>>
    /\ observation' = Projection'

AbortCall(p) ==
    /\ p \in Procs
    /\ procState[p] = 2
    /\ pendingCall[p]
    /\ pendingCall' = [pendingCall EXCEPT ![p] = FALSE]
    /\ result' = 9
    /\ event' = <<6, p, 0, 0>>
    /\ UNCHANGED <<scenario, procState, procSpace, procApp, portAttached,
                   portSource, portAttachCount, mounts, revokedMounts,
                   activeHandles>>
    /\ observation' = Projection'

Terminate(p) ==
    /\ p \in Procs
    /\ procState[p] \in {1, 2}
    /\ procState' = [procState EXCEPT ![p] = 3]
    /\ portAttached' = [portAttached EXCEPT ![p] = FALSE]
    /\ revokedMounts' = [revokedMounts EXCEPT ![p] = @ \cup mounts[p]]
    /\ mounts' = [mounts EXCEPT ![p] = {}]
    /\ activeHandles' = [activeHandles EXCEPT ![p] = {}]
    /\ pendingCall' = [pendingCall EXCEPT ![p] = FALSE]
    /\ result' = 1
    /\ event' = <<7, p, 0, 0>>
    /\ UNCHANGED <<scenario, procSpace, procApp, portSource, portAttachCount>>
    /\ observation' = Projection'

Next ==
    \/ (\E p \in Procs, space \in Spaces, app \in Apps : Spawn(p, space, app))
    \/ (\E p \in Procs, source \in Sources : AttachPort(p, source))
    \/ (\E p \in Procs, dir \in Dirs : GrantMount(p, dir))
    \/ (\E p \in Procs, dir \in Dirs : RevokeMount(p, dir))
    \/ (\E p \in Procs, space \in Spaces, dir \in Dirs : AccessMount(p, space, dir))
    \/ (\E p \in Procs : AbortCall(p))
    \/ (\E p \in Procs : Terminate(p))

Spec == Init /\ [][Next]_vars /\ (\A p \in Procs : WF_vars(Terminate(p)))

TypeOK ==
    /\ scenario \in 0..1
    /\ procState \in [Procs -> 0..3]
    /\ procSpace \in [Procs -> {-1} \cup Spaces]
    /\ procApp \in [Procs -> {-1} \cup Apps]
    /\ portAttached \in [Procs -> BOOLEAN]
    /\ portSource \in [Procs -> {-1} \cup Sources]
    /\ portAttachCount \in [Procs -> 0..2]
    /\ mounts \in [Procs -> SUBSET Dirs]
    /\ revokedMounts \in [Procs -> SUBSET Dirs]
    /\ activeHandles \in [Procs -> SUBSET Dirs]
    /\ pendingCall \in [Procs -> BOOLEAN]
    /\ result \in -1..9
    /\ observation = Projection

OneShotParentPort ==
    \A p \in Procs :
        /\ portAttachCount[p] <= 1
        /\ portSource[p] \in {-1, 0}
        /\ (portAttached[p] => (procState[p] = 2 /\ portSource[p] = 0 /\ portAttachCount[p] = 1))

NoCrossSpaceMountAccess ==
    /\ ((event[1] = 5 /\ result = 1) =>
           (procState[event[2]] = 2 /\ procSpace[event[2]] # -1 /\ event[3] = procSpace[event[2]]))
    /\ \A p \in Procs :
           \A h \in activeHandles[p] :
               /\ procState[p] = 2
               /\ h \in mounts[p]

TerminatedProcessNoAccess ==
    /\ \A p \in Procs :
           procState[p] = 3 =>
               /\ ~portAttached[p]
               /\ mounts[p] = {}
               /\ activeHandles[p] = {}
               /\ ~pendingCall[p]
    /\ ((event[1] = 5 /\ procState[event[2]] = 3) => result # 1)

RevokedMountDenied ==
    /\ \A p \in Procs :
           /\ mounts[p] \cap revokedMounts[p] = {}
           /\ activeHandles[p] \cap revokedMounts[p] = {}
    /\ ((event[1] = 5 /\ result = 1) =>
           (event[4] \in mounts[event[2]] /\ event[4] \notin revokedMounts[event[2]]))

ProcessSafetyTransitions ==
    [][
        /\ \A p \in Procs :
               /\ (procState[p] = 3 => procState'[p] = 3)
               /\ portAttachCount'[p] >= portAttachCount[p]
               /\ revokedMounts[p] \subseteq revokedMounts'[p]
        /\ (event'[1] = 6 =>
               LET p == event'[2]
               IN /\ ~pendingCall'[p]
                  /\ mounts'[p] = mounts[p]
                  /\ activeHandles'[p] = activeHandles[p]
                  /\ portAttached'[p] = portAttached[p]
                  /\ portAttachCount'[p] = portAttachCount[p])
        /\ \A p \in Procs :
               (event'[1] \in 1..7 /\ event'[2] # p) =>
                   /\ procState'[p] = procState[p]
                   /\ procSpace'[p] = procSpace[p]
                   /\ procApp'[p] = procApp[p]
                   /\ portAttached'[p] = portAttached[p]
                   /\ mounts'[p] = mounts[p]
                   /\ revokedMounts'[p] = revokedMounts[p]
                   /\ activeHandles'[p] = activeHandles[p]
                   /\ pendingCall'[p] = pendingCall[p]
    ]_vars

SpawnTerminateCompletes ==
    \A p \in Procs : (procState[p] \in {1, 2}) ~> (procState[p] = 3)
=============================================================================
