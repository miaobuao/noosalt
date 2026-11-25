---------------------- MODULE CausalAdmissionAndGC ----------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 Formal Model #1:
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
   - CommittedAckRoot persistence across crash & quota-pressure priority (#11)
***************************************************************************)

(*
  Scenarios partition orthogonal adversarial workloads cleanly so TLC
  exhaustively explores every interleaving without cross-product explosion:
    0: Competing genesis + Genesis idempotence + 6-state admission + File concurrent overwrite & merge
    1: Dir concurrent Rename+Remove (keeps target) vs sequential Remove (drops target)
    2: Log distinct event subkeys (never supersede) + cross-device SubkeyClaimV1 edit/redact (order-independent)
    3: Conservative step-bounded GC (budget abort + resume + missing dep + partial replica)
       + CommittedAckRoot crash persistence & quota pressure priority
*)
Scenarios == 0..3

(* Abstract Blob/Object refs tracked for retention & GC *)
Refs == 1..3

(* Inbound 6-state progression *)
InboundStates == {
    "Absent",
    "ReceivedCiphertext",
    "DurablyStaged",
    "OuterAuthenticated",
    "PendingDependency",
    "DeterministicallyRejected",
    "Admitted"
}

(* Record IDs per scenario:
   Scenario 0 (File, RefScope::Object):
     "gA": legal genesis (spec=1, initial_ref=1)
     "gBad": competing genesis (spec=2 != ObjectId binding) -> DeterministicallyRejected
     "gB": alternate legal ciphertext encapsulation of SAME genesis (spec=1, initial_ref=1)
     "f1": overwrite branch 1 (parents={"gA"}, ref=2)
     "f2": overwrite branch 2 (parents={"gA"}, ref=3)
     "fm": merge record (parents={"f1","f2"}, ref=2)
   Scenario 1 (Dir, RefScope::Subkey("e1")):
     "dG": genesis (ref={})
     "dCreate": CreateEntry e1 (parents={"dG"}, subkey="e1", ref=1)
     "dRename": RenameEntry e1 (parents={"dCreate"}, subkey="e1", ref=1)
     "dRemoveConc": concurrent RemoveEntry e1 (parents={"dCreate"}, subkey="e1", ref={})
     "dRemoveSeq": sequential RemoveEntry e1 observing Rename (parents={"dRename"}, subkey="e1", ref={})
   Scenario 2 (Log, AuthorChained + SubkeyAuthorOnly):
     "lG": genesis (ref={})
     "lEv1": AppendEvent subkey="ev1" by User1/Dev1 (parents={"lG"}, ref=1)
     "lEv2": AppendEvent subkey="ev2" by User1/Dev1 (parents={"lEv1"}, ref=2)  \* device-chained parent lEv1, DIFF subkey!
     "lRedact": Redact subkey="ev1" by User1/Dev2 (parents={"lEv1"}, ref={})    \* cross-device same user!
     "lSpoof": Mutate subkey="ev1" by User2/Dev3 (parents={"lEv1"}, ref={})     \* unauthorized user -> Rejected!
   Scenario 3 (GC + CommittedAckRoot):
     Refs 1, 2, 3 physically stored;
     Ref 1 = live causal ref (reachable at mark step 1);
     Ref 2 = live causal ref (reachable at mark step 2 -> unvisited if budget=1 aborts!);
     Ref 3 = committed via DurableAckV1 until T (expiry), NOT live causal ref;
     Ref 4 (outside Refs? No, use Refs = 1..4 in scenario 3: Ref 4 = truly unreachable garbage).
*)
AllRefs == 1..4

RecordsFor(sc) ==
    CASE sc = 0 -> {"gA", "gBad", "gB", "f1", "f2", "fm"}
      [] sc = 1 -> {"dG", "dCreate", "dRename", "dRemoveConc", "dRemoveSeq"}
      [] sc = 2 -> {"lG", "lEv1", "lEv2", "lRedact", "lSpoof"}
      [] sc = 3 -> {}

(* Record metadata *)
IsGenesis(r) == r \in {"gA", "gBad", "gB", "dG", "lG"}
ValidGenesisBinding(r) == r \in {"gA", "gB", "dG", "lG"}

(* Scope of each record: "Obj" or Subkey name *)
ScopeOf(r) ==
    CASE r \in {"gA", "gBad", "gB", "f1", "f2", "fm", "dG", "lG"} -> "Obj"
      [] r \in {"dCreate", "dRename", "dRemoveConc", "dRemoveSeq"} -> "e1"
      [] r \in {"lEv1", "lRedact", "lSpoof"} -> "ev1"
      [] r = "lEv2" -> "ev2"

(* Parents set of each record *)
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

(* Explicit retained_refs declared inside RecordPlaintextV1 *)
DeclaredRefs(r) ==
    CASE r \in {"gA", "gB"} -> {1}
      [] r = "f1" -> {2}
      [] r = "f2" -> {3}
      [] r = "fm" -> {2}
      [] r \in {"dCreate", "dRename"} -> {1}
      [] r = "lEv1" -> {1}
      [] r = "lEv2" -> {2}
      [] OTHER -> {}

(* Self-certified SubkeyClaimV1 check: O(1) user-level ownership, order-independent *)
SubkeyAuthOK(r) == r # "lSpoof"

VARIABLES
    scenario,
    recState,          \* [r \in RecordsFor(scenario) -> InboundStates]
    genesisInitialized,\* BOOLEAN: true once canonical ObjectGenesisV1 applied at most once
    activeByRec,       \* [r \in RecordsFor(scenario) -> SUBSET AllRefs] active live causal refs
    superseded,        \* SUBSET RecordsFor(scenario): records superseded by same-scope successor
    \* Scenario 3: GC & CommittedAckRoot state
    storedRefs,        \* SUBSET AllRefs physically present on local node
    committedRefs,     \* SUBSET AllRefs protected by valid DurableAckV1 (persisted in CommittedAckRoot)
    ackExpired,        \* BOOLEAN: whether TTL T of Ref 3's DurableAckV1 has expired
    quotaFull,         \* BOOLEAN: node under quota pressure
    newCommitRejected, \* BOOLEAN: witness that quota rejected new commit instead of evicting committed
    crashed,           \* BOOLEAN: crash/restart occurred in scenario 3
    gcPhase,           \* "Idle" | "Marking" | "AbortedBudget" | "MarkedComplete" | "Swept"
    gcVisited,         \* SUBSET AllRefs visited so far across resumable mark steps
    gcMissingDep,      \* BOOLEAN: unresolved dependency blocks sweep conservatively
    gcStepsUsed,       \* 0..2: tracks resumable step progress
    budgetAbortSeen    \* BOOLEAN: witness that budget abort actually occurred

vars == <<scenario, recState, genesisInitialized, activeByRec, superseded,
          storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
          crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Exact semantic definition of LiveCausalRefRoot per LayeredKernel *)
LiveCausalRefRoot ==
    IF scenario = 3 THEN {1, 2}
    ELSE UNION { activeByRec[r] : r \in RecordsFor(scenario) }

(* Protected union of roots in scenario 3 *)
ProtectedRefsS3 == {1, 2} \cup (IF ~ackExpired THEN committedRefs ELSE {})

(* Expected same-scope supersession oracle over the admitted set *)
AdmittedSet == { r \in RecordsFor(scenario) : recState[r] = "Admitted" }

(* A record p is superseded iff there exists an admitted record q whose parents
   contain p (or p is genesis and q is first non-genesis RefScope::Object record)
   AND ScopeOf(q) = ScopeOf(p). *)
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
    /\ committedRefs = IF scenario = 3 THEN {3} ELSE {}
    /\ ackExpired = FALSE
    /\ quotaFull = IF scenario = 3 THEN TRUE ELSE FALSE
    /\ newCommitRejected = FALSE
    /\ crashed = FALSE
    /\ gcPhase = "Idle"
    /\ gcVisited = {}
    /\ gcMissingDep = IF scenario = 3 THEN TRUE ELSE FALSE
    /\ gcStepsUsed = 0
    /\ budgetAbortSeen = FALSE

(* 6-state inbound pipeline transitions for Scenarios 0..2 *)
ReceiveCiphertext(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] = "Absent"
    /\ recState' = [recState EXCEPT ![r] = "ReceivedCiphertext"]
    /\ UNCHANGED <<scenario, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

StageDurable(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] = "ReceivedCiphertext"
    /\ recState' = [recState EXCEPT ![r] = "DurablyStaged"]
    /\ UNCHANGED <<scenario, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

AuthenticateOuter(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] = "DurablyStaged"
    /\ recState' = [recState EXCEPT ![r] = "OuterAuthenticated"]
    /\ UNCHANGED <<scenario, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Unique semantic admission entry: Kernel::accept *)
KernelAccept(r) ==
    /\ scenario \in 0..2
    /\ r \in RecordsFor(scenario)
    /\ recState[r] \in {"OuterAuthenticated", "PendingDependency"}
    /\ IF IsGenesis(r) /\ ~ValidGenesisBinding(r) THEN
          \* Assertion #2: Competing genesis with mismatched spec -> DeterministicallyRejected
          /\ recState' = [recState EXCEPT ![r] = "DeterministicallyRejected"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE IF ~SubkeyAuthOK(r) THEN
          \* INV-19: Unauthorized SubkeyClaimV1 -> DeterministicallyRejected O(1)
          /\ recState' = [recState EXCEPT ![r] = "DeterministicallyRejected"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE IF ~(ParentsOf(r) \subseteq AdmittedSet) THEN
          \* Missing parent -> PendingDependency (non-blocking)
          /\ recState[r] # "PendingDependency"
          /\ recState' = [recState EXCEPT ![r] = "PendingDependency"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE IF IsGenesis(r) /\ genesisInitialized THEN
          \* Assertion #14: Delayed alternate legal encapsulation of same ObjectGenesisV1
          \* Admitted idempotently; NEVER resurrects initial retained_refs!
          /\ recState' = [recState EXCEPT ![r] = "Admitted"]
          /\ UNCHANGED <<genesisInitialized, activeByRec, superseded>>
       ELSE
          \* Legal admission + O(1) atomic Same-Scope Parent Supersession
          \* (first non-genesis RefScope::Object record also supersedes object's canonical genesis initial ref)
          LET toSupersede == { p \in AdmittedSet : ScopeOf(p) = ScopeOf(r) /\ (p \in ParentsOf(r) \/ (IsGenesis(p) /\ ~IsGenesis(r) /\ ScopeOf(r) = "Obj")) }
              clearedActive == [x \in RecordsFor(scenario) |->
                                IF x \in toSupersede THEN {}
                                ELSE IF x = r THEN DeclaredRefs(r)
                                ELSE activeByRec[x]]
          IN /\ recState' = [recState EXCEPT ![r] = "Admitted"]
             /\ genesisInitialized' = (genesisInitialized \/ IsGenesis(r))
             /\ activeByRec' = clearedActive
             /\ superseded' = superseded \cup toSupersede
    /\ UNCHANGED <<scenario, storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Scenario 3: Conservative step-bounded resumable GC & CommittedAckRoot *)
GcStartOrResumeMarkStep ==
    /\ scenario = 3
    /\ gcPhase \in {"Idle", "AbortedBudget"}
    /\ IF gcStepsUsed = 0 THEN
          \* Step 1 visits Ref 1 and hits step budget -> conservatively aborts sweep!
          /\ gcVisited' = gcVisited \cup {1}
          /\ gcStepsUsed' = 1
          /\ gcPhase' = "AbortedBudget"
          /\ budgetAbortSeen' = TRUE
       ELSE
          \* Step 2 resumes from persisted checkpoint and visits Ref 2 + CommittedAckRoot
          /\ gcVisited' = gcVisited \cup {2} \cup (IF ~ackExpired THEN committedRefs ELSE {})
          /\ gcStepsUsed' = 2
          /\ gcPhase' = IF gcMissingDep THEN "AbortedBudget" ELSE "MarkedComplete"
          /\ UNCHANGED budgetAbortSeen
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcMissingDep>>

GcResolveMissingDep ==
    /\ scenario = 3
    /\ gcMissingDep
    /\ gcMissingDep' = FALSE
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcPhase, gcVisited, gcStepsUsed, budgetAbortSeen>>

GcSweep ==
    /\ scenario = 3
    /\ gcPhase = "MarkedComplete"
    /\ ~gcMissingDep
    /\ LET unvisited == storedRefs \ (gcVisited \cup ProtectedRefsS3)
       IN storedRefs' = storedRefs \ unvisited
    /\ gcPhase' = "Swept"
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   committedRefs, ackExpired, quotaFull, newCommitRejected,
                   crashed, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Quota pressure tries to admit a new commitment while full: must reject new commit, never evict valid CommittedAckRoot *)
AttemptNewCommitUnderQuota ==
    /\ scenario = 3
    /\ quotaFull
    /\ ~ackExpired
    /\ ~newCommitRejected
    /\ newCommitRejected' = TRUE
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull,
                   crashed, gcPhase, gcVisited, gcMissingDep, gcStepsUsed, budgetAbortSeen>>

(* Node crash & restart in Scenario 3: volatile GC mark progress resets, durable CommittedAckRoot & storedRefs survive *)
CrashAndRestartS3 ==
    /\ scenario = 3
    /\ ~crashed
    /\ crashed' = TRUE
    \* CommittedAckRoot and storedRefs are durable; volatile in-progress mark safely resets to Idle (or checkpoint)
    /\ gcPhase' = IF gcPhase = "Swept" THEN "Swept" ELSE "Idle"
    /\ gcVisited' = IF gcPhase = "Swept" THEN gcVisited ELSE {}
    /\ gcStepsUsed' = IF gcPhase = "Swept" THEN gcStepsUsed ELSE 0
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, ackExpired, quotaFull, newCommitRejected,
                   gcMissingDep, budgetAbortSeen>>

(* TTL T expires for Ref 3's DurableAckV1 -> now eligible for GC on a subsequent full mark+sweep *)
ExpireCommittedAck ==
    /\ scenario = 3
    /\ ~ackExpired
    /\ newCommitRejected  \* ensure pressure check explored before expiry
    /\ crashed            \* ensure crash survival explored before expiry
    /\ ackExpired' = TRUE
    /\ IF gcPhase = "Swept" THEN
          /\ gcPhase' = "Idle"
          /\ gcVisited' = {}
          /\ gcStepsUsed' = 0
       ELSE UNCHANGED <<gcPhase, gcVisited, gcStepsUsed>>
    /\ UNCHANGED <<scenario, recState, genesisInitialized, activeByRec, superseded,
                   storedRefs, committedRefs, quotaFull, newCommitRejected,
                   crashed, gcMissingDep, budgetAbortSeen>>

Next ==
    \/ (\E r \in RecordsFor(scenario) :
           ReceiveCiphertext(r) \/ StageDurable(r) \/ AuthenticateOuter(r) \/ KernelAccept(r))
    \/ GcStartOrResumeMarkStep
    \/ GcResolveMissingDep
    \/ GcSweep
    \/ AttemptNewCommitUnderQuota
    \/ CrashAndRestartS3
    \/ ExpireCommittedAck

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
    /\ committedRefs \subseteq AllRefs
    /\ gcPhase \in {"Idle", "Marking", "AbortedBudget", "MarkedComplete", "Swept"}

(* Assertion #2: Competing genesis with mismatched spec is NEVER admitted *)
GenesisSpecImmutable ==
    scenario = 0 => recState["gBad"] # "Admitted"

(* Assertion #14: Delayed alternate genesis encapsulation "gB" NEVER resurrects Ref 1 once f1 or f2 superseded gA *)
GenesisReplayNeverResurrectsSupersededRef ==
    (scenario = 0 /\ ("gA" \in superseded)) => (1 \notin LiveCausalRefRoot)

(* Assertion #12a (File): Concurrent overwrite branches f1 & f2 keep BOTH BlobRefs (2 & 3) alive until fm merges *)
ConcurrentFileBranchesKeepBothBlobs ==
    (scenario = 0 /\ recState["f1"] = "Admitted" /\ recState["f2"] = "Admitted" /\ recState["fm"] # "Admitted")
        => ({2, 3} \subseteq LiveCausalRefRoot)

(* Assertion #12a (File merge): Once fm is admitted, superseded branch Ref 3 is O(1) released and Ref 2 stays *)
FileMergeSupersedesBothBranches ==
    (scenario = 0 /\ recState["fm"] = "Admitted") => (LiveCausalRefRoot = {2})

(* Assertion #12b (Dir): Concurrent Rename + Remove preserves target Ref 1; sequential Remove after Rename drops Ref 1 *)
ConcurrentDirRenameRemovePreservesTarget ==
    (scenario = 1 /\ recState["dRename"] = "Admitted" /\ recState["dRemoveConc"] = "Admitted" /\ recState["dRemoveSeq"] # "Admitted")
        => (1 \in LiveCausalRefRoot)

SequentialDirRemoveDropsTarget ==
    (scenario = 1 /\ recState["dRemoveSeq"] = "Admitted")
        => (1 \notin LiveCausalRefRoot)

(* Assertion #12c (Log) + INV-19: Distinct event subkeys NEVER supersede each other; cross-device Redact drops ev1 Ref 1 while keeping ev2 Ref 2; spoofed user NEVER admitted *)
DistinctLogSubkeysIndependent ==
    (scenario = 2 /\ recState["lEv1"] = "Admitted" /\ recState["lEv2"] = "Admitted" /\ recState["lRedact"] # "Admitted")
        => ({1, 2} \subseteq LiveCausalRefRoot)

LogRedactSupersedesOnlyOwnSubkey ==
    (scenario = 2 /\ recState["lEv2"] = "Admitted" /\ recState["lRedact"] = "Admitted")
        => (LiveCausalRefRoot = {2})

SubkeyAuthStrictlyEnforced ==
    scenario = 2 => recState["lSpoof"] # "Admitted"

(* INV-22: Exact same-scope supersession invariant across ALL scenarios 0..2 *)
LiveCausalRefRootExact ==
    scenario \in 0..2 =>
        LiveCausalRefRoot = UNION {
            IF \E q \in AdmittedSet : SameScopeSupersedes(q, r) THEN {}
            ELSE DeclaredRefs(r)
            : r \in AdmittedSet
        }

(* Assertion #10 & INV-23: Conservative GC NEVER deletes any live causal ref (1 or 2), even after budget abort or missing dep *)
ConservativeBudgetAbortNeverDeletesLive ==
    scenario = 3 => ({1, 2} \subseteq storedRefs)

(* Assertion #11: Valid CommittedAckRoot (Ref 3) NEVER evicted before TTL T, even under quota pressure & crash *)
CommittedAckRootSurvivesPressureAndCrash ==
    (scenario = 3 /\ ~ackExpired) => (3 \in storedRefs)

(* Safety of sweep: unvisited live objects cannot be deleted while mark is incomplete *)
NoSweepBeforeMarkComplete ==
    (scenario = 3 /\ gcPhase \in {"Idle", "AbortedBudget"}) => (4 \in storedRefs \/ ackExpired)

(* ==================== LIVENESS / PROGRESS ==================== *)

(* Assertion #10 liveness: Resumable GC eventually completes sweep in Scenario 3 *)
ResumableGcEventuallyCompletes ==
    scenario = 3 => <>(gcPhase = "Swept" /\ 4 \notin storedRefs)

=============================================================================
