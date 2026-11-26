------------------- MODULE CausalDagAndConcurrentGC -------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 Core Kernel Protocol Model #2:
 True non-scripted state-space model of:
   1. Arbitrary-order Causal DAG admission (`Object` vs `Subkey` supersession,
      exact Genesis `retained_refs` equality bound to `ObjectId` [P0-1],
      & delayed alternate Genesis encapsulation replay idempotence);
   2. Concurrent step-bounded resumable conservative GC racing against:
      - concurrent new blob writes + `ObjectLease`,
      - `RetentionPin` under untrusted wall-clock jumps vs real monotonic TTL,
      - unresolved `PendingDependency` records,
      - `IndeterminateCommit` latch on `flush_durable` failure after `commit_batch` [P1-5],
      - crash & restart / store recovery.
 ***************************************************************************)

(* Records in causal DAG:
     "gA", "gB" : two legal encapsulations of the SAME ObjectGenesisV1 (exact blob {1})
     "gBad"     : forged same-ObjectId Genesis smuggling extra retained_ref blob 7 (MUST BE REJECTED, P0-1)
     "o1"       : Object-scoped update on gA (declares blob 2, supersedes genesis ref 1)
     "s1a"      : Subkey k1 record on gA (declares blob 3)
     "s2a"      : Subkey k2 record on gA (declares blob 4)
     "s1b"      : Subkey k1 successor of s1a (declares nothing -> drops blob 3, keeps blob 4!)
*)
Records == {"gA", "gB", "gBad", "o1", "s1a", "s2a", "s1b"}
AllBlobs == {1, 2, 3, 4, 5, 6, 7, 8}
\* Blobs 1..4: DAG records; Blob 5: dynamically written+leased+committed during Mark;
\* Blob 6: pinned-only chunk; Blob 7: illegal extra genesis ref;
\* Blob 8: committed to store by commit_batch before flush_durable failed (P1-5)

IsGenesis(r) == r \in {"gA", "gB", "gBad"}
ExpectedGenesisBlobs == {1}

ScopeOf(r) ==
    CASE r \in {"gA", "gB", "gBad", "o1"} -> "Obj"
      [] r \in {"s1a", "s1b"} -> "k1"
      [] r = "s2a" -> "k2"

ParentsOf(r) ==
    CASE r \in {"gA", "gB", "gBad"} -> {}
      [] r \in {"o1", "s1a", "s2a"} -> {"gA"}
      [] r = "s1b" -> {"s1a", "s2a"}

BlobOf(r) ==
    CASE r \in {"gA", "gB"} -> {1}
      [] r = "gBad" -> {1, 7}
      [] r = "o1" -> {2}
      [] r = "s1a" -> {3}
      [] r = "s2a" -> {4}
      [] r = "s1b" -> {}

\* P0-1: Exact equality check binding Genesis retained_refs to ObjectGenesisV1.initial_content_root
GenesisRefsExact(r) ==
    ~IsGenesis(r) \/ BlobOf(r) = ExpectedGenesisBlobs

VARIABLES
    \* DAG admission state (records arrive in ANY permutation!)
    admitted,            \* SUBSET Records
    pending,             \* SUBSET Records (arrived before parents)
    genesisApplied,      \* BOOLEAN
    activeRefs,          \* [Records -> SUBSET AllBlobs]
    \* Physical blob store & concurrent runtime retention roots
    storedBlobs,         \* SUBSET AllBlobs
    leasedBlobs,         \* SUBSET {5}
    dynamicCommitted,    \* SUBSET {5, 8}
    diskCommittedOnly,   \* SUBSET {8} (written to store by commit_batch, flush_durable failed!)
    commitIndeterminate, \* BOOLEAN (P1-5 latch blocking writes & GC Sweep until RecoverFromStore)
    pinActive,           \* BOOLEAN (protects blob 6)
    monoTickExpired,     \* BOOLEAN (true only when monotonic clock actually reached TTL)
    wallClockJumped,     \* BOOLEAN
    \* Generation-linearized step-bounded resumable GC
    rootGen,             \* Nat
    gcPhase,             \* "Idle" | "Marking" | "MarkedComplete"
    gcStartGen,          \* Nat
    gcVisited,           \* SUBSET AllBlobs
    gcMarkIdx,           \* 0..2 (resumable mark progress across steps)
    crashed              \* BOOLEAN

vars == <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
          leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
          pinActive, monoTickExpired, wallClockJumped,
          rootGen, gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

LiveCausalBlobs ==
    (UNION { activeRefs[r] : r \in admitted }) \cup dynamicCommitted

ActivePinnedBlobs ==
    IF pinActive THEN {6} ELSE {}

AllProtectedBlobs ==
    LiveCausalBlobs \cup leasedBlobs \cup ActivePinnedBlobs

Init ==
    /\ admitted = {}
    /\ pending = {}
    /\ genesisApplied = FALSE
    /\ activeRefs = [r \in Records |-> {}]
    /\ storedBlobs = {6}
    /\ leasedBlobs = {}
    /\ dynamicCommitted = {}
    /\ diskCommittedOnly = {}
    /\ commitIndeterminate = FALSE
    /\ pinActive = TRUE
    /\ monoTickExpired = FALSE
    /\ wallClockJumped = FALSE
    /\ rootGen = 0
    /\ gcPhase = "Idle"
    /\ gcStartGen = 0
    /\ gcVisited = {}
    /\ gcMarkIdx = 0
    /\ crashed = FALSE

(* ==================== ARBITRARY-ORDER DAG ARRIVAL & ADMISSION ==================== *)

(* Record arrives before its parents -> staged in PendingDependency *)
ArriveMissingParent(r) ==
    /\ ~commitIndeterminate
    /\ r \in Records
    /\ r \notin admitted
    /\ r \notin pending
    /\ ~(ParentsOf(r) \subseteq admitted)
    /\ pending' = pending \cup {r}
    /\ UNCHANGED <<admitted, genesisApplied, activeRefs, storedBlobs, leasedBlobs,
                   dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped, rootGen,
                   gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

(* Record admitted once parents are satisfied (works for direct arrival or pending retry) *)
AdmitRecord(r) ==
    /\ ~commitIndeterminate
    /\ r \in Records
    /\ r \notin admitted
    /\ ParentsOf(r) \subseteq admitted
    \* P0-1: Reject any Genesis whose retained_refs does not exactly match ObjectGenesisV1 commitment!
    /\ GenesisRefsExact(r)
    /\ IF IsGenesis(r) /\ genesisApplied THEN
          \* Alternate legal encapsulation of same Genesis: idempotent, NEVER resurrects BlobOf(r)!
          /\ admitted' = admitted \cup {r}
          /\ pending' = pending \ {r}
          /\ UNCHANGED <<genesisApplied, activeRefs, storedBlobs, rootGen>>
       ELSE
          LET toSupersede == { p \in admitted :
                                ScopeOf(p) = ScopeOf(r) /\
                                (p \in ParentsOf(r) \/ (IsGenesis(p) /\ ~IsGenesis(r) /\ ScopeOf(r) = "Obj")) }
              nextRefs == [x \in Records |->
                            IF x \in toSupersede THEN {}
                            ELSE IF x = r THEN BlobOf(r)
                            ELSE activeRefs[x]]
          IN /\ admitted' = admitted \cup {r}
             /\ pending' = pending \ {r}
             /\ genesisApplied' = (genesisApplied \/ IsGenesis(r))
             /\ activeRefs' = nextRefs
             /\ storedBlobs' = storedBlobs \cup BlobOf(r)
             /\ rootGen' = rootGen + 1
    /\ UNCHANGED <<leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped, gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

(* ==================== CONCURRENT BLOB WRITE + OBJECT LEASE ==================== *)

WriteAndLeaseBlob5 ==
    /\ ~commitIndeterminate
    /\ 5 \notin storedBlobs
    /\ 5 \notin dynamicCommitted
    /\ storedBlobs' = storedBlobs \cup {5}
    /\ leasedBlobs' = {5}
    /\ rootGen' = rootGen + 1
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, dynamicCommitted,
                   diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped, gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

CommitBlob5ReleaseLease ==
    /\ ~commitIndeterminate
    /\ 5 \in leasedBlobs
    /\ dynamicCommitted' = dynamicCommitted \cup {5}
    /\ leasedBlobs' = {}
    /\ rootGen' = rootGen + 1
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped, gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

(* ==================== P1-5: INDETERMINATE COMMIT AFTER FLUSH_DURABLE FAILURE ==================== *)

(* Models commit_batch succeeding (blob 8 + WAL entry written to store) followed by
   flush_durable returning an error: in-memory kernel stays at old state S, while
   commitIndeterminate latches TRUE to block all subsequent writes and GC Sweep! *)
FlushDurableFailAfterCommit ==
    /\ ~commitIndeterminate
    /\ 8 \notin storedBlobs
    /\ 8 \notin dynamicCommitted
    /\ 8 \notin diskCommittedOnly
    /\ storedBlobs' = storedBlobs \cup {8}
    /\ diskCommittedOnly' = {8}
    /\ commitIndeterminate' = TRUE
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, leasedBlobs,
                   dynamicCommitted, pinActive, monoTickExpired, wallClockJumped,
                   rootGen, gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

(* Explicit LocalNode::recover_from_store(): re-verifies storage & replays WAL to
   reconcile memory with diskCommittedOnly before unblocking writes and GC Sweep! *)
RecoverFromStore ==
    /\ commitIndeterminate
    /\ dynamicCommitted' = dynamicCommitted \cup diskCommittedOnly
    /\ diskCommittedOnly' = {}
    /\ commitIndeterminate' = FALSE
    /\ rootGen' = rootGen + 1
    /\ gcPhase' = "Idle"
    /\ gcVisited' = {}
    /\ gcMarkIdx' = 0
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, pinActive, monoTickExpired, wallClockJumped, gcStartGen, crashed>>

(* ==================== WALL-CLOCK JUMP vs MONOTONIC PIN & CRASH ==================== *)

WallClockJump ==
    /\ ~wallClockJumped
    /\ wallClockJumped' = TRUE
    \* Untrusted wall clock jump MUST NEVER expire a monotonic RetentionPin!
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, rootGen,
                   gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

MonotonicPinExpire ==
    /\ pinActive
    /\ ~monoTickExpired
    /\ monoTickExpired' = TRUE
    /\ pinActive' = FALSE
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   wallClockJumped, rootGen,
                   gcPhase, gcStartGen, gcVisited, gcMarkIdx, crashed>>

CrashRestart ==
    /\ ~crashed
    /\ crashed' = TRUE
    \* Ephemeral runtime lease & in-flight GC mark reset; durable DAG, storedBlobs, pinActive survive!
    \* Replaying WAL on restart also reconciles any diskCommittedOnly entries!
    /\ leasedBlobs' = {}
    /\ dynamicCommitted' = dynamicCommitted \cup diskCommittedOnly
    /\ diskCommittedOnly' = {}
    /\ commitIndeterminate' = FALSE
    /\ gcPhase' = "Idle"
    /\ gcVisited' = {}
    /\ gcMarkIdx' = 0
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   pinActive, monoTickExpired, wallClockJumped, rootGen, gcStartGen>>

(* ==================== CONCURRENT STEP-BOUNDED CONSERVATIVE GC ==================== *)

GcStartMark ==
    /\ ~commitIndeterminate
    /\ gcPhase = "Idle"
    /\ pending = {}
    /\ gcPhase' = "Marking"
    /\ gcStartGen' = rootGen
    /\ gcVisited' = {}
    /\ gcMarkIdx' = 0
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped, rootGen, crashed>>

GcMarkStep ==
    /\ ~commitIndeterminate
    /\ gcPhase = "Marking"
    /\ IF pending # {} THEN
          \* Conservative abort if unresolved PendingDependency appeared mid-Mark
          /\ gcPhase' = "Idle"
          /\ gcVisited' = {}
          /\ gcMarkIdx' = 0
       ELSE IF gcMarkIdx = 0 THEN
          /\ gcVisited' = gcVisited \cup LiveCausalBlobs
          /\ gcMarkIdx' = 1
          /\ UNCHANGED gcPhase
       ELSE
          /\ gcVisited' = gcVisited \cup leasedBlobs \cup ActivePinnedBlobs
          /\ gcMarkIdx' = 2
          /\ gcPhase' = "MarkedComplete"
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, storedBlobs,
                   leasedBlobs, dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped,
                   rootGen, gcStartGen, crashed>>

(* Real L2 Write/Sweep Gate: blocked while commitIndeterminate; when rootGen advanced
   during Mark, MUST merge live AllProtectedBlobs! *)
GcSweep ==
    /\ ~commitIndeterminate
    /\ gcPhase = "MarkedComplete"
    /\ pending = {}
    /\ LET effectiveProtected ==
             IF rootGen # gcStartGen THEN gcVisited \cup AllProtectedBlobs
             ELSE gcVisited
       IN storedBlobs' = storedBlobs \cap effectiveProtected
    /\ gcPhase' = "Idle"
    /\ gcVisited' = {}
    /\ gcMarkIdx' = 0
    /\ UNCHANGED <<admitted, pending, genesisApplied, activeRefs, leasedBlobs,
                   dynamicCommitted, diskCommittedOnly, commitIndeterminate,
                   pinActive, monoTickExpired, wallClockJumped, rootGen, gcStartGen, crashed>>

Next ==
    \/ (\E r \in Records : ArriveMissingParent(r))
    \/ (\E r \in Records : AdmitRecord(r))
    \/ WriteAndLeaseBlob5
    \/ CommitBlob5ReleaseLease
    \/ FlushDurableFailAfterCommit
    \/ RecoverFromStore
    \/ WallClockJump
    \/ MonotonicPinExpire
    \/ CrashRestart
    \/ GcStartMark
    \/ GcMarkStep
    \/ GcSweep

Spec == Init /\ [][Next]_vars

(* ==================== FALSIFIABLE SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ admitted \subseteq Records
    /\ pending \subseteq Records
    /\ storedBlobs \subseteq AllBlobs
    /\ gcPhase \in {"Idle", "Marking", "MarkedComplete"}
    /\ commitIndeterminate \in BOOLEAN

(* INV-1: GC NEVER deletes any live causal blob (even under concurrent writes & step-bounded mark) *)
NoLiveCausalBlobDeleted ==
    LiveCausalBlobs \subseteq storedBlobs

(* INV-2: GC NEVER deletes any actively ObjectLeased uncommitted blob *)
NoLeasedBlobDeleted ==
    leasedBlobs \subseteq storedBlobs

(* INV-3: GC NEVER deletes any blob protected by an active monotonic RetentionPin *)
NoActivePinnedBlobDeleted ==
    ActivePinnedBlobs \subseteq storedBlobs

(* INV-4 (P0-1): Genesis retained_refs exact-equality — extra refs NEVER admitted regardless of arrival order *)
GenesisRefsOrderIndependent ==
    /\ 7 \notin LiveCausalBlobs
    /\ \A r \in admitted : IsGenesis(r) => BlobOf(r) = ExpectedGenesisBlobs

(* INV-5: Delayed alternate Genesis replay (gB after o1) NEVER resurrects superseded initial blob 1 *)
GenesisReplayNeverResurrectsSupersededRef ==
    ("o1" \in admitted) => (1 \notin LiveCausalBlobs)

(* INV-6: Subkey k1 supersession (s1b after s1a) NEVER drops independent Subkey k2 ref (blob 4) *)
DistinctSubkeysIndependent ==
    ("s2a" \in admitted) => (4 \in LiveCausalBlobs)

(* INV-7: Untrusted wall-clock jump NEVER expires a monotonic RetentionPin *)
WallClockJumpNeverExpiresPin ==
    ~monoTickExpired => (pinActive /\ 6 \in storedBlobs)

(* INV-8 (P1-5): GC Sweep NEVER deletes a disk-committed blob while commit state is indeterminate *)
NoDiskCommittedBlobDeleted ==
    diskCommittedOnly \subseteq storedBlobs

=============================================================================
