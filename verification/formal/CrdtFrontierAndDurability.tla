------------------- MODULE CrdtFrontierAndDurability -------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 Formal Model #5:
 Covers L4/L5 CRDT Delta WAL + Periodic Snapshot + Ephemeral semantics:
   - Assertion #6: After CRDT snapshot publishes with explicit CausalFrontierV1
     (covering Author A's ops at storage_epoch=2), a late offline legal delta
     from Author B with an EARLIER storage_epoch=1 arrives -> client recovery
     computes `admitted_ops \ covered_ancestors(snapshot.causal_frontier)`
     and ALWAYS includes the earlier-epoch delta (unlike naive epoch cursor!).
   - INV-27: Durable Application Edits:
     * Every edit acknowledged as saved to the user is durably persisted in
       CausalObject / LocalWork and survives total loss of Ephemeral messages
       plus device crash/restart.
     * EphemeralClass::EditDelta strictly rejects read-only Viewer;
       EphemeralClass::Presence permits Viewer.
***************************************************************************)

(*
  Operations:
    "a1": Author A op at storage_epoch=1 (ancestor of a2)
    "a2": Author A op at storage_epoch=2 (included in snapshot frontier)
    "b1": Author B offline op at storage_epoch=1 (EARLIER epoch than a2, NOT in snapshot frontier!)
*)
Ops == {"a1", "a2", "b1"}
EpochOf(op) == IF op = "a2" THEN 2 ELSE 1
AncestorsOf(op) ==
    CASE op = "a1" -> {"a1"}
      [] op = "a2" -> {"a1", "a2"}
      [] op = "b1" -> {"b1"}

CoveredByFrontier(frontier) == UNION { AncestorsOf(op) : op \in frontier }

VARIABLES
    admittedOps,            \* SUBSET Ops durably admitted to core.log@1 ops AppendLog
    localWorkEdits,         \* SUBSET Ops durably saved in LocalWork before sync
    userAckedEdits,         \* SUBSET Ops confirmed saved to user
    snapshotPublished,      \* BOOLEAN
    snapshotFrontier,       \* SUBSET Ops: explicit CausalFrontierV1 embedded in snapshot
    snapshotEpoch,          \* 0..2: storage_epoch when snapshot was written
    ephemeralBuffer,        \* SUBSET Ops: transient Ephemeral(EditDelta) previews
    viewerEditAccepted,     \* BOOLEAN: MUST remain FALSE!
    viewerPresenceAccepted, \* BOOLEAN: allowed for Viewer
    crashed,                \* BOOLEAN
    recoveredOps,           \* SUBSET Ops computed by new client recovery
    recoveredBasis          \* SUBSET Ops: exact admittedOps present when recovery executed

vars == <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,
          snapshotEpoch, ephemeralBuffer, viewerEditAccepted, viewerPresenceAccepted,
          crashed, recoveredOps, recoveredBasis>>

Init ==
    /\ admittedOps = {"a1"}
    /\ localWorkEdits = {}
    /\ userAckedEdits = {"a1"}
    /\ snapshotPublished = FALSE
    /\ snapshotFrontier = {}
    /\ snapshotEpoch = 0
    /\ ephemeralBuffer = {}
    /\ viewerEditAccepted = FALSE
    /\ viewerPresenceAccepted = FALSE
    /\ crashed = FALSE
    /\ recoveredOps = {}
    /\ recoveredBasis = {}

(* Author A writes a2 at epoch 2: optional ephemeral preview, then durable admission + user ack *)
EmitEphemeralPreview(op) ==
    /\ op \in {"a2", "b1"}
    /\ op \notin ephemeralBuffer
    /\ ephemeralBuffer' = ephemeralBuffer \cup {op}
    \* INV-27: Ephemeral preview NEVER sets userAckedEdits!
    /\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,
                   snapshotEpoch, viewerEditAccepted, viewerPresenceAccepted, crashed, recoveredOps, recoveredBasis>>

(* Total loss of all transient Ephemeral messages *)
DropAllEphemeral ==
    /\ ephemeralBuffer # {}
    /\ ephemeralBuffer' = {}
    /\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,
                   snapshotEpoch, viewerEditAccepted, viewerPresenceAccepted, crashed, recoveredOps, recoveredBasis>>

(* Author A durably admits a2 (epoch 2) and acknowledges save *)
AdmitOpA2 ==
    /\ "a2" \notin admittedOps
    /\ admittedOps' = admittedOps \cup {"a2"}
    /\ userAckedEdits' = userAckedEdits \cup {"a2"}
    /\ UNCHANGED <<localWorkEdits, snapshotPublished, snapshotFrontier, snapshotEpoch,
                   ephemeralBuffer, viewerEditAccepted, viewerPresenceAccepted, crashed, recoveredOps, recoveredBasis>>

(* Author B creates offline op b1 at EARLIER epoch=1 in LocalWork, confirmed saved to user *)
AuthorBOfflineSaveB1 ==
    /\ "b1" \notin localWorkEdits
    /\ "b1" \notin admittedOps
    /\ localWorkEdits' = localWorkEdits \cup {"b1"}
    /\ userAckedEdits' = userAckedEdits \cup {"b1"}
    /\ UNCHANGED <<admittedOps, snapshotPublished, snapshotFrontier, snapshotEpoch,
                   ephemeralBuffer, viewerEditAccepted, viewerPresenceAccepted, crashed, recoveredOps, recoveredBasis>>

(* Snapshot published at epoch=2 covering frontier={"a2"} (before offline b1 arrives!) *)
PublishSnapshotAtEpoch2 ==
    /\ ~snapshotPublished
    /\ "a2" \in admittedOps
    /\ "b1" \notin admittedOps
    /\ snapshotPublished' = TRUE
    /\ snapshotFrontier' = {"a2"}
    /\ snapshotEpoch' = 2
    /\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, ephemeralBuffer,
                   viewerEditAccepted, viewerPresenceAccepted, crashed, recoveredOps, recoveredBasis>>

(* Offline b1 (epoch=1 < snapshotEpoch=2!) arrives AFTER snapshot was published *)
ArriveLateOfflineB1 ==
    /\ snapshotPublished
    /\ "b1" \in localWorkEdits
    /\ "b1" \notin admittedOps
    /\ admittedOps' = admittedOps \cup {"b1"}
    /\ localWorkEdits' = localWorkEdits \ {"b1"}
    /\ UNCHANGED <<userAckedEdits, snapshotPublished, snapshotFrontier, snapshotEpoch,
                   ephemeralBuffer, viewerEditAccepted, viewerPresenceAccepted, crashed, recoveredOps, recoveredBasis>>

(* Crash & restart: ephemeralBuffer wiped, durable admittedOps & localWorkEdits survive *)
DeviceCrashRestart ==
    /\ ~crashed
    /\ crashed' = TRUE
    /\ ephemeralBuffer' = {}
    /\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,
                   snapshotEpoch, viewerEditAccepted, viewerPresenceAccepted, recoveredOps, recoveredBasis>>

(* New client recovers state from snapshot + exact causal frontier set difference *)
RecoverClientFromSnapshot ==
    /\ snapshotPublished
    /\ LET covered == CoveredByFrontier(snapshotFrontier)
           replay == admittedOps \ covered
       IN /\ recoveredOps' = covered \cup replay
          /\ recoveredBasis' = admittedOps
    /\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,
                   snapshotEpoch, ephemeralBuffer, viewerEditAccepted, viewerPresenceAccepted, crashed>>

(* EphemeralClass authorization: Viewer allowed Presence, strictly rejected on EditDelta *)
ViewerSendsEphemeral(cls) ==
    /\ cls \in {"Presence", "EditDelta"}
    /\ IF cls = "Presence" THEN
          /\ viewerPresenceAccepted' = TRUE
          /\ UNCHANGED viewerEditAccepted
       ELSE
          \* Read-only Viewer HARD-REJECTED on EditDelta!
          /\ UNCHANGED <<viewerEditAccepted, viewerPresenceAccepted>>
    /\ UNCHANGED <<admittedOps, localWorkEdits, userAckedEdits, snapshotPublished, snapshotFrontier,
                   snapshotEpoch, ephemeralBuffer, crashed, recoveredOps, recoveredBasis>>

Next ==
    \/ (\E op \in {"a2", "b1"} : EmitEphemeralPreview(op))
    \/ DropAllEphemeral
    \/ AdmitOpA2
    \/ AuthorBOfflineSaveB1
    \/ PublishSnapshotAtEpoch2
    \/ ArriveLateOfflineB1
    \/ DeviceCrashRestart
    \/ RecoverClientFromSnapshot
    \/ (\E c \in {"Presence", "EditDelta"} : ViewerSendsEphemeral(c))

Fairness ==
    /\ WF_vars(AdmitOpA2)
    /\ WF_vars(AuthorBOfflineSaveB1)
    /\ WF_vars(PublishSnapshotAtEpoch2)
    /\ WF_vars(ArriveLateOfflineB1)
    /\ WF_vars(RecoverClientFromSnapshot)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ admittedOps \subseteq Ops
    /\ localWorkEdits \subseteq Ops
    /\ userAckedEdits \subseteq Ops
    /\ recoveredOps \subseteq Ops
    /\ recoveredBasis \subseteq Ops
    /\ snapshotEpoch \in 0..2

(* INV-27: Every edit acknowledged to the user is durably persisted in admittedOps or localWorkEdits, NEVER Ephemeral-only *)
AcknowledgedEditAlwaysDurable ==
    userAckedEdits \subseteq (admittedOps \cup localWorkEdits)

(* Assertion #6: Whenever recovery runs over an admitted set containing b1 (earlier epoch=1), recoveredOps MUST include b1 and equal recoveredBasis *)
FrontierRecoveryIncludesEarlierEpochDelta ==
    (recoveredOps # {}) =>
        (recoveredOps = recoveredBasis /\ ("b1" \in recoveredBasis => "b1" \in recoveredOps))

(* EphemeralClass::EditDelta strictly blocks read-only Viewer *)
ViewerBlockedFromEditDelta ==
    ~viewerEditAccepted

(* ==================== LIVENESS ==================== *)

LateEarlierEpochOpEventuallyRecovered ==
    <>(snapshotPublished /\ "b1" \in admittedOps /\ recoveredOps = Ops)

=============================================================================
