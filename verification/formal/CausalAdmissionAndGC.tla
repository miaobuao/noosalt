---------------------- MODULE CausalAdmissionAndGC ----------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 + Stage 2A.5 Formal Model #1:
 Covers L1/L2 pure kernel invariants:
   - 6-state inbound admission state machine:
       ReceivedCiphertext -> DurablyStaged -> OuterAuthenticated
       -> PendingDependency / DeterministicallyRejected / Admitted
   - Immutable ObjectId genesis binding & competing genesis rejection (#2)
   - Genesis idempotence under delayed alternate encapsulation replay (#14)
   - Self-certified SubkeyClaimV1 cross-device order-independent auth (INV-19)
   - Native L1 Same-Scope Parent Supersession across:
       * File (RefScope::Object): concurrent overwrite keeps both blobs until merge
       * Dir  (RefScope::Subkey): concurrent Rename+Remove keeps target; seq Remove drops
       * Log  (RefScope::Subkey): distinct event subkeys never supersede; Redact drops (#12)
   - Conservative step-bounded resumable GC & partial-replica safety (#10, INV-22, INV-23)
   - Stage 2A.5 P0-1: Concurrent Mark -> New Commit / ObjectLease -> Sweep Gate linearization
     via monotonic `rootGen` (concurrently committed or leased blobs are NEVER deleted!)
   - Stage 2A.5 P0-3 + P1-4.2: Domain-agnostic `RetentionPin` crash persistence, quota
     priority (#11), and Fail-Closed Monotonic Clock TTL (wall-clock jumps NEVER expire a pin!)
 ***************************************************************************)

Scenarios == 0..3

InboundStates == {
    "Absent",
    "ReceivedCiphertext",
    "DurablyStaged",
    "OuterAuthenticated",
    "PendingDependency",
    "DeterministicallyRejected",
    "Admitted"
}

(* Refs 1..5:
   Scenario 3 (Concurrent GC + ObjectLease + RetentionPin Fail-Closed Monotonic TTL):
     Ref 1 = live causal ref (visited at mark step 1)
     Ref 2 = live causal ref (visited at mark step 2 -> unvisited if budget=1 aborts!)
     Ref 3 = protected by durable RetentionPin until monotonic TTL expires (NOT live causal ref)
     Ref 4 = truly unreachable garbage
     Ref 5 = dynamically written + ObjectLeased + committed concurrently DURING/AFTER Mark!
*)
AllRefs == 1..5

RecordsFor(sc) ==
    CASE sc = 0 -> {"gA", "gBad", "gB", "f1", "f2", "fm"}
      [] sc = 1 -> {"dG", "dCreate", "dRename", "dRemoveConc", "dRemoveSeq"}
      [] sc = 2 -> {"lG", "lEv1", "lEv2", "lRedact", "lSpoof"}
      [] sc = 3 -> {}

IsGenesis(r) == r \in {"gA", "gBad", "gB", "dG", "lG"}
ValidGenesisBinding(r) == r \in {"gA", "gB", "dG", "lG"}

ScopeOf(r) ==
    CASE r \in {"gA", "gBad", "gB", "f1", "f2", "fm", "dG", "lG"} -> "Obj"
      [] r \in {"dCreate", "dRename", "dRemoveConc", "dRemoveSeq"} -> "e1"
      [] r \in {"lEv1", "lRedact", "lSpoof"} -> "ev1"
      [] r = "lEv2" -> "ev2"

ParentsOf(r) ==
    CASE r \in {"gA", "gBad", "gB", "dG", "lG"} -> {}
      [] r \in {"f1", "f2"} -> {"gA"}
      [] r = "fm" -> {"f1", "f2"}
      [] r = "dCreate" -> {"dG"}
      [] r \in {"dRename", "dRemoveConc"} -> {"dCreate"}
      [] r = "dRemoveSeq" -> {"dRename"}
      [] r = "lEv1" -> {"lG"}
      [] r = "lEv2" -> {"lEv1"}
      [] r \in {"lRedact", "lSpoof"} -> {"lEv1"}

DeclaredRefs(r) ==
    CASE r \in {"gA", "gB"} -> {1}
      [] r = "f1" -> {2}
      [] r = "f2" -> {3}
      [] r = "fm" -> {2}
      [] r \in {"dCreate", "dRename"} -> {1}
      [] r = "lEv1" -> {1}
      [] r = "lEv2" -> {2}
      [] OTHER -> {}

SubkeyAuthOK(r) == r # "lSpoof"

VARIABLES
    scenario,
    recState,           \* [r \in RecordsFor(scenario) -> InboundStates]
    genesisInitialized, \* BOOLEAN: true once canonical ObjectGenesisV1 applied at most once
    activeByRec,        \* [r \in RecordsFor(scenario) -> SUBSET AllRefs] active live causal refs
    superseded,         \* SUBSET RecordsFor(scenario): records superseded by same-scope successor
    \* Scenario 3: Concurrent GC + ObjectLease + RetentionPin Monotonic TTL state
    storedRefs,         \* SUBSET AllRefs physically present on local node
    dynamicLiveRefs,    \* SUBSET {5}: newly committed ref during/after Mark
    leasedRefs,         \* SUBSET {5}: runtime ObjectLease covering commit_blob_write -> admit_record
    rootGen,            \* 0..3: monotonic retention_root_generation
    gcStartGen,         \* 0..3: rootGen captured when Mark began
    committedRefs,      \* SUBSET AllRefs protected by durable RetentionPin
    wallClockJumped,    \* BOOLEAN: untrusted wall-clock jumped far into the future!
    monoTtlReached,     \* BOOLEAN: true monotonic clock reached remaining_ttl_ms in current boot
    pinExpired,         \* BOOLEAN: whether Ref 3's RetentionPin expired
    quotaFull,          \* BOOLEAN: node under quota pressure
    newCommitRejected,  \* BOOLEAN: witness that quota rejected new pin instead of evicting existing
    crashed,            \* BOOLEAN: crash/restart occurred in scenario 3
    gcPhase,            \* "Idle" | "Marking" | "AbortedBudget" | "MarkedComplete" | "Swept"
    gcVisited,          \* SUBSET AllRefs visited so far across resumable mark steps
    gcMissingDep,       \* BOOLEAN: unresolved dependency blocks sweep conservatively
    gcStepsUsed,        \* 0..2: tracks resumable step progress
    budgetAbortSeen     \* BOOLEAN: witness that budget abort actually occurred

vars == <<scenario, recState, genesisInitialized, activeByRec, superseded,
          storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
          committedRefs, wallClockJumped, monoTtlReached, pinExpired,
          quotaFull, newCommitRejected, crashed, gcPhase, gcVisited,
          gcMissingDep, gcStepsUsed, budgetAbortSeen>>

LiveCausalRefRoot ==
    IF scenario = 3 THEN {1, 2} \cup dynamicLiveRefs
    ELSE UNION { activeByRec[r] : r \in RecordsFor(scenario) }

(* Current union of ALL 5 kernel retention roots checked inside L2 Write/Sweep Gate *)
ProtectedRefsS3 ==
    {1, 2}
    \cup dynamicLiveRefs
    \cup leasedRefs
    \cup (IF ~pinExpired THEN committedRefs ELSE {})

AdmittedSet == { r \in RecordsFor(scenario) : recState[r] = "Admitted" }

SameScopeSupersedes(q, p) ==
    /\ q \in AdmittedSet
    /\ p \in AdmittedSet
    /\ ScopeOf(q) = ScopeOf(p)
    /\ (p \in ParentsOf(q) \/ (IsGenesis(p) /\ ~IsGenesis(q) /\ ScopeOf(q) = "Obj"))

Init ==
    /\ scenario \in Scenarios
    /\ recState = [r \in RecordsFor(scenario) |-> "Absent"]
    /\ genesisInitialized = FALSE
    /\ activeByRec = [r \in RecordsFor(scenario) |-> {}]
    /\ superseded = {}
    /\ storedRefs = IF scenario = 3 THEN {1, 2, 3, 4} ELSE {}
    /\ dynamicLiveRefs = {}
    /\ leasedRefs = {}
    /\ rootGen = 0
    /\ gcStartGen = 0
    /\ committedRefs = IF scenario = 3 THEN {3} ELSE {}
    /\ wallClockJumped = FALSE
    /\ monoTtlReached = FALSE
    /\ pinExpired = FALSE
    /\ quotaFull = IF scenario = 3 THEN TRUE ELSE FALSE
    /\ newCommitRejected = FALSE
    /\ crashed = FALSE
    /\ gcPhase = "Idle"
    /\ gcVisited = {}
    /\ gcMissingDep = IF scenario = 3 THEN TRUE ELSE FALSE
    /\ gcStepsUsed = 0
    /\ budgetAbortSeen = FALSE

ReceiveCiphertext(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] = "Absent"
    /\ recState' = [recState EXCEPT ![r] = "ReceivedCiphertext"]
    /\ UNCHANGED <<scenario, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcPhase, gcVisited,
                   gcMissingDep, gcStepsUsed, budgetAbortSeen>>

StageDurable(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] = "ReceivedCiphertext"
    /\ recState' = [recState EXCEPT ![r] = "DurablyStaged"]
    /\ UNCHANGED <<scenario, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcPhase, gcVisited,
                   gcMissingDep, gcStepsUsed, budgetAbortSeen>>

AuthenticateOuter(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] = "DurablyStaged"
    /\ recState' = [recState EXCEPT ![r] = "OuterAuthenticated"]
    /\ UNCHANGED <<scenario, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcPhase, gcVisited,
                   gcMissingDep, gcStepsUsed, budgetAbortSeen>>

KernelAccept(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] \in {"OuterAuthenticated", "PendingDependency"}
    /\ IF IsGenesis(r) /\ ~ValidGenesisBinding(r) THEN
          /\ recState' = [recState EXCEPT ![r] = "DeterministicallyRejected"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE IF ~SubkeyAuthOK(r) THEN
          /\ recState' = [recState EXCEPT ![r] = "DeterministicallyRejected"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE IF ~(ParentsOf(r) \subseteq AdmittedSet) THEN
          /\ recState[r] # "PendingDependency"
          /\ recState' = [recState EXCEPT ![r] = "PendingDependency"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE IF IsGenesis(r) /\ genesisInitialized THEN
          \* Assertion #14: Delayed alternate legal encapsulation of same ObjectGenesisV1
          \* Admitted idempotently; NEVER resurrects initial retained_refs!
          /\ recState' = [recState EXCEPT ![r] = "Admitted"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE
          LET toSupersede == { p \in AdmittedSet : ScopeOf(p) = ScopeOf(r) /\ (p \in ParentsOf(r) \/ (IsGenesis(p) /\ ~IsGenesis(r) /\ ScopeOf(r) = "Obj")) }
              clearedActive == [x \in RecordsFor(scenario) |->
                                IF x \in toSupersede THEN {}
                                ELSE IF x = r THEN DeclaredRefs(r)
                                ELSE activeByRec[x]]
          IN /\ recState' = [recState EXCEPT ![r] = "Admitted"]
             /\ genesisInitialized' = (genesisInitialized \/ IsGenesis(r))
             /\ activeByRec' = clearedActive
             /\ superseded' = superseded \cup toSupersede
    /\ UNCHANGED <<scenario, storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcPhase, gcVisited,
                   gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Scenario 3: Concurrent commit_blob_write -> ObjectLease -> admit_record (P0-1) *)
WriteAndLeaseRef5 ==
    /\ scenario = 3
    /\ 5 \notin storedRefs
    /\ dynamicLiveRefs = {}
    /\ leasedRefs = {}
    /\ storedRefs' = storedRefs \cup {5}
    /\ leasedRefs' = {5}
    /\ rootGen' = rootGen + 1
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   dynamicLiveRefs, gcStartGen, committedRefs, wallClockJumped,
                   monoTtlReached, pinExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

CommitRef5AndReleaseLease ==
    /\ scenario = 3
    /\ 5 \in leasedRefs
    /\ dynamicLiveRefs = {}
    /\ dynamicLiveRefs' = {5}
    /\ leasedRefs' = {}
    /\ rootGen' = rootGen + 1
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, gcStartGen, committedRefs, wallClockJumped,
                   monoTtlReached, pinExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Scenario 3: Conservative step-bounded resumable GC & generation-gated Sweep *)
GcStartOrResumeMarkStep ==
    /\ scenario = 3
    /\ gcPhase \in {"Idle", "AbortedBudget"}
    /\ IF gcStepsUsed = 0 THEN
          /\ gcVisited' = gcVisited \cup {1}
          /\ gcStepsUsed' = 1
          /\ gcStartGen' = rootGen
          /\ gcPhase' = "AbortedBudget"
          /\ budgetAbortSeen' = TRUE
       ELSE
          /\ gcVisited' = gcVisited \cup {2} \cup (IF ~pinExpired THEN committedRefs ELSE {})
          /\ gcStepsUsed' = 2
          /\ gcPhase' = IF gcMissingDep THEN "AbortedBudget" ELSE "MarkedComplete"
          /\ UNCHANGED <<gcStartGen, budgetAbortSeen>>
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcMissingDep>>

GcResolveMissingDep ==
    /\ scenario = 3
    /\ gcMissingDep
    /\ gcMissingDep' = FALSE
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcPhase, gcVisited,
                   gcStepsUsed, budgetAbortSeen>>

(* Sweep executes inside L2 Write/Sweep Gate and re-checks ProtectedRefsS3 when rootGen advanced! *)
GcSweep ==
    /\ scenario = 3
    /\ gcPhase = "MarkedComplete"
    /\ ~gcMissingDep
    /\ LET effectiveProtected ==
             IF rootGen # gcStartGen THEN gcVisited \cup ProtectedRefsS3
             ELSE gcVisited \cup ProtectedRefsS3
           unvisited == storedRefs \ effectiveProtected
       IN storedRefs' = storedRefs \ unvisited
    /\ gcPhase' = "Swept"
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, crashed, gcVisited, gcMissingDep,
                   gcStepsUsed, budgetAbortSeen>>

AttemptNewCommitUnderQuota ==
    /\ scenario = 3
    /\ quotaFull
    /\ ~pinExpired
    /\ ~newCommitRejected
    /\ newCommitRejected' = TRUE
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired, quotaFull,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* P1-4.2: Untrusted wall-clock jumps far ahead -> MUST NEVER expire monotonic RetentionPin! *)
WallClockJump ==
    /\ scenario = 3
    /\ ~wallClockJumped
    /\ wallClockJumped' = TRUE
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, monoTtlReached, pinExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Node crash & restart: durable RetentionPin & dynamicLiveRefs survive; volatile ObjectLease & mark reset *)
CrashAndRestartS3 ==
    /\ scenario = 3
    /\ ~crashed
    /\ crashed' = TRUE
    \* Runtime ObjectLease is volatile; durable RetentionPin, dynamicLiveRefs & storedRefs survive!
    /\ leasedRefs' = {}
    /\ gcPhase' = IF gcPhase = "Swept" THEN "Swept" ELSE "Idle"
    /\ gcVisited' = IF gcPhase = "Swept" THEN gcVisited ELSE {}
    /\ gcStepsUsed' = IF gcPhase = "Swept" THEN gcStepsUsed ELSE 0
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, monoTtlReached, pinExpired,
                   quotaFull, newCommitRejected, gcMissingDep, budgetAbortSeen>>

(* Monotonic clock advances past remaining_ttl_ms in current boot -> pin cleanly expires *)
ExpireRetentionPinMonotonic ==
    /\ scenario = 3
    /\ ~pinExpired
    /\ newCommitRejected
    /\ crashed
    /\ wallClockJumped
    /\ monoTtlReached' = TRUE
    /\ pinExpired' = TRUE
    /\ IF gcPhase = "Swept" THEN
          /\ gcPhase' = "Idle"
          /\ gcVisited' = {}
          /\ gcStepsUsed' = 0
       ELSE UNCHANGED <<gcPhase, gcVisited, gcStepsUsed>>
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, dynamicLiveRefs, leasedRefs, rootGen, gcStartGen,
                   committedRefs, wallClockJumped, quotaFull, newCommitRejected,
                   crashed, gcMissingDep, budgetAbortSeen>>

Next ==
    \/ (\E r \in RecordsFor(scenario) :
           ReceiveCiphertext(r) \/ StageDurable(r) \/ AuthenticateOuter(r) \/ KernelAccept(r))
    \/ WriteAndLeaseRef5
    \/ CommitRef5AndReleaseLease
    \/ GcStartOrResumeMarkStep
    \/ GcResolveMissingDep
    \/ GcSweep
    \/ AttemptNewCommitUnderQuota
    \/ WallClockJump
    \/ CrashAndRestartS3
    \/ ExpireRetentionPinMonotonic

Fairness ==
    /\ WF_vars(GcResolveMissingDep)
    /\ WF_vars(GcStartOrResumeMarkStep)
    /\ WF_vars(GcSweep)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ scenario \in Scenarios
    /\ \A r \in RecordsFor(scenario) : recState[r] \in InboundStates
    /\ genesisInitialized \in BOOLEAN
    /\ storedRefs \subseteq AllRefs
    /\ dynamicLiveRefs \subseteq {5}
    /\ leasedRefs \subseteq {5}
    /\ committedRefs \subseteq AllRefs
    /\ gcPhase \in {"Idle", "Marking", "AbortedBudget", "MarkedComplete", "Swept"}

GenesisSpecImmutable ==
    scenario = 0 => recState["gBad"] # "Admitted"

GenesisReplayNeverResurrectsSupersededRef ==
    (scenario = 0 /\ ("gA" \in superseded)) => (1 \notin LiveCausalRefRoot)

ConcurrentFileBranchesKeepBothBlobs ==
    (scenario = 0 /\ recState["f1"] = "Admitted" /\ recState["f2"] = "Admitted" /\ recState["fm"] # "Admitted")
        => ({2, 3} \subseteq LiveCausalRefRoot)

FileMergeSupersedesBothBranches ==
    (scenario = 0 /\ recState["fm"] = "Admitted") => (LiveCausalRefRoot = {2})

ConcurrentDirRenameRemovePreservesTarget ==
    (scenario = 1 /\ recState["dRename"] = "Admitted" /\ recState["dRemoveConc"] = "Admitted" /\ recState["dRemoveSeq"] # "Admitted")
        => (1 \in LiveCausalRefRoot)

SequentialDirRemoveDropsTarget ==
    (scenario = 1 /\ recState["dRemoveSeq"] = "Admitted")
        => (1 \notin LiveCausalRefRoot)

DistinctLogSubkeysIndependent ==
    (scenario = 2 /\ recState["lEv1"] = "Admitted" /\ recState["lEv2"] = "Admitted" /\ recState["lRedact"] # "Admitted")
        => ({1, 2} \subseteq LiveCausalRefRoot)

LogRedactSupersedesOnlyOwnSubkey ==
    (scenario = 2 /\ recState["lEv2"] = "Admitted" /\ recState["lRedact"] = "Admitted")
        => (LiveCausalRefRoot = {2})

SubkeyAuthStrictlyEnforced ==
    scenario = 2 => recState["lSpoof"] # "Admitted"

LiveCausalRefRootExact ==
    scenario \in 0..2 =>
        LiveCausalRefRoot = UNION {
            IF \E q \in AdmittedSet : SameScopeSupersedes(q, r) THEN {}
            ELSE DeclaredRefs(r)
            : r \in AdmittedSet
        }

ConservativeBudgetAbortNeverDeletesLive ==
    scenario = 3 => ({1, 2} \subseteq storedRefs)

(* Stage 2A.5 P0-1: Concurrent commit or active ObjectLease during Mark->Sweep is NEVER deleted! *)
ConcurrentCommitDuringMarkNeverDeleted ==
    scenario = 3 => (dynamicLiveRefs \subseteq storedRefs)

LeasedBlobNeverDeleted ==
    scenario = 3 => (leasedRefs \subseteq storedRefs)

(* Assertion #11 + Stage 2A.5 P1-4.2: RetentionPin survives quota pressure, crash, and wall-clock jump! *)
CommittedAckRootSurvivesPressureAndCrash ==
    (scenario = 3 /\ ~pinExpired) => (3 \in storedRefs)

WallClockJumpNeverExpiresRetentionPin ==
    (scenario = 3 /\ wallClockJumped /\ ~monoTtlReached) => (~pinExpired /\ 3 \in storedRefs)

(* ==================== LIVENESS / PROGRESS ==================== *)

ResumableGcEventuallyCompletes ==
    scenario = 3 => <>(gcPhase = "Swept" /\ 4 \notin storedRefs)

=============================================================================
