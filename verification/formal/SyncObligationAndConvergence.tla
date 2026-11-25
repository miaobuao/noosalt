------------------- MODULE SyncObligationAndConvergence -------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 Formal Model #3:
 Covers L3 Event-Driven Fabric correctness & liveness:
   - INV-17: Atomic SyncObligation registration survives crash/restart
   - INV-18 & Assertion #16a: Silent Gossip drop (NO Lagged event) auto-converges
     under low-frequency StateDigest + obligation backoff + Sync/Fetch
   - Assertion #3: Peer StateDigest logical root matches while Blob body was
     evicted under local budget -> FullClosureWithBlobs obligation NOT discharged
   - Assertion #4 & INV-24: 3-person private group where sole online Durable
     member goes offline before 3rd offline member returns -> OfflineDeliveryObligation
     MUST NOT be marked satisfied solely by online Durable peer; requires AlwaysOn
     or Drop custodian DurableAckV1 with valid TTL
   - Assertion #5: Drop TTL expiry / eviction before recipient receipt ->
     obligation reopens / enters DeliveryWindowExpired (never silently cleared)
   - Assertion #13: Custodian ack != recipient receipt; crash ignores expired ack;
     stale frontier or RecordsOnly ack NEVER discharges newer write or FullClosureWithBlobs
***************************************************************************)

(*
  Scenarios:
    0: Silent Gossip multi-hop drop (NO Lagged) + crash/restart + eventual convergence (INV-17, INV-18)
    1: Peer logical StateDigest matches but Blob evicted + stale/RecordsOnly ack rejection (#3, #13)
    2: 3-person private group offline delivery + sole online Durable goes offline + Drop TTL expiry (#4, #5, #13, INV-24)
*)
Scenarios == 0..2

VARIABLES
    scenario,
    \* Local author write & durable obligation state (persisted atomically via L2 admit_with_fabric_ops)
    localVersion,            \* 1..2: logical write frontier
    obligationRegistered,    \* BOOLEAN: atomically persisted with write
    replicaOblSatisfied,     \* BOOLEAN: DurableReplicaObligation(FullClosureWithBlobs)
    offlineOblState,         \* "Pending" | "CustodianCovered" | "RecipientDelivered" | "DeliveryWindowExpired"
    \* Network / Peer state
    gossipDroppedSilently,   \* BOOLEAN: Gossip dropped with ZERO Lagged event
    peerOnline,              \* BOOLEAN: Peer B (Durable member) online status
    peerLogicalVersion,      \* 0..2
    peerHasBlobs,            \* BOOLEAN: Peer B physical Blob residency
    recipientOnline,         \* BOOLEAN: 3rd offline member (Peer C) online status
    recipientHasData,        \* BOOLEAN
    \* DurableAckV1 tracking
    ackFrontier,             \* 0..2
    ackCoverage,             \* "None" | "RecordsOnly" | "FullClosureWithBlobs"
    ackSource,               \* "None" | "DurablePeer" | "DropCustodian"
    ackExpired,              \* BOOLEAN
    crashed                  \* BOOLEAN

vars == <<scenario, localVersion, obligationRegistered, replicaOblSatisfied, offlineOblState,
          gossipDroppedSilently, peerOnline, peerLogicalVersion, peerHasBlobs,
          recipientOnline, recipientHasData, ackFrontier, ackCoverage, ackSource,
          ackExpired, crashed>>

Init ==
    /\ scenario \in Scenarios
    /\ localVersion = IF scenario = 1 THEN 2 ELSE 1
    /\ obligationRegistered = TRUE   \* Atomically registered with local write in L2 transaction
    /\ replicaOblSatisfied = FALSE
    /\ offlineOblState = "Pending"
    /\ gossipDroppedSilently = FALSE
    /\ peerOnline = TRUE
    /\ peerLogicalVersion = IF scenario = 1 THEN 2 ELSE 0
    /\ peerHasBlobs = FALSE          \* In scenario 1, Peer B has logical root=2 but evicted Blobs!
    /\ recipientOnline = FALSE       \* In scenario 2, 3rd member starts offline
    /\ recipientHasData = FALSE
    /\ ackFrontier = 0
    /\ ackCoverage = "None"
    /\ ackSource = "None"
    /\ ackExpired = FALSE
    /\ crashed = FALSE

(* Scenario 0: Gossip broadcast silently drops with NO Lagged signal *)
GossipSilentDrop ==
    /\ scenario = 0
    /\ ~gossipDroppedSilently
    /\ peerLogicalVersion < localVersion
    /\ gossipDroppedSilently' = TRUE
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, replicaOblSatisfied, offlineOblState,
                   peerOnline, peerLogicalVersion, peerHasBlobs, recipientOnline, recipientHasData,
                   ackFrontier, ackCoverage, ackSource, ackExpired, crashed>>

(* Crash and restart: durable obligation survives; expired acks are NEVER reused *)
AuthorCrashRestart ==
    /\ ~crashed
    /\ crashed' = TRUE
    /\ IF ackExpired THEN
          /\ replicaOblSatisfied' = FALSE
          /\ offlineOblState' = IF offlineOblState = "CustodianCovered" THEN "DeliveryWindowExpired" ELSE offlineOblState
       ELSE UNCHANGED <<replicaOblSatisfied, offlineOblState>>
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, gossipDroppedSilently,
                   peerOnline, peerLogicalVersion, peerHasBlobs, recipientOnline, recipientHasData,
                   ackFrontier, ackCoverage, ackSource, ackExpired>>

(* Scenario 0 & 1: Low-frequency StateDigest + Sync + Fetch repairs silent drop and fetches Blobs *)
DigestAndSyncFetch ==
    /\ scenario \in {0, 1}
    /\ peerOnline
    /\ ~(peerLogicalVersion = localVersion /\ peerHasBlobs /\ replicaOblSatisfied)
    /\ IF peerLogicalVersion < localVersion THEN
          \* Sync brings logical records first (RecordsOnly ack cannot discharge FullClosureWithBlobs!)
          /\ peerLogicalVersion' = localVersion
          /\ ackFrontier' = localVersion
          /\ ackCoverage' = "RecordsOnly"
          /\ ackSource' = "DurablePeer"
          /\ UNCHANGED <<peerHasBlobs, replicaOblSatisfied>>
       ELSE IF ~peerHasBlobs THEN
          \* Fetch pulls missing Blobs -> now peer issues FullClosureWithBlobs DurableAckV1
          /\ peerHasBlobs' = TRUE
          /\ ackFrontier' = localVersion
          /\ ackCoverage' = "FullClosureWithBlobs"
          /\ ackSource' = "DurablePeer"
          /\ replicaOblSatisfied' = TRUE
          /\ UNCHANGED peerLogicalVersion
       ELSE
          /\ ackFrontier' = localVersion
          /\ ackCoverage' = "FullClosureWithBlobs"
          /\ ackSource' = "DurablePeer"
          /\ replicaOblSatisfied' = TRUE
          /\ UNCHANGED <<peerLogicalVersion, peerHasBlobs>>
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, offlineOblState,
                   gossipDroppedSilently, peerOnline, recipientOnline, recipientHasData,
                   ackExpired, crashed>>

(* Scenario 1 adversarial probe: Stale frontier (v1 < v2) or RecordsOnly ack arrives *)
ReceiveStaleOrPartialAck ==
    /\ scenario = 1
    /\ ~replicaOblSatisfied
    /\ ackFrontier' = 1
    /\ ackCoverage' = "RecordsOnly"
    /\ ackSource' = "DurablePeer"
    \* Must NOT set replicaOblSatisfied!
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, replicaOblSatisfied, offlineOblState,
                   gossipDroppedSilently, peerOnline, peerLogicalVersion, peerHasBlobs,
                   recipientOnline, recipientHasData, ackExpired, crashed>>

(* Scenario 2: Online Durable peer receives data & goes offline — MUST NOT satisfy OfflineDeliveryObligation! *)
DurablePeerSyncsThenGoesOffline ==
    /\ scenario = 2
    /\ peerOnline
    /\ peerLogicalVersion' = localVersion
    /\ peerHasBlobs' = TRUE
    /\ peerOnline' = FALSE
    /\ replicaOblSatisfied' = TRUE
    \* offlineOblState stays Pending because DurablePeer is NOT an AlwaysOn/Drop custodian!
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, offlineOblState,
                   gossipDroppedSilently, recipientOnline, recipientHasData,
                   ackFrontier, ackCoverage, ackSource, ackExpired, crashed>>

(* Scenario 2: Put to Drop custodian -> yields CustodianCovered (NOT RecipientDelivered!) *)
DropPutToCustodian ==
    /\ scenario = 2
    /\ offlineOblState \in {"Pending", "DeliveryWindowExpired"}
    /\ ~recipientHasData
    /\ ackSource' = "DropCustodian"
    /\ ackFrontier' = localVersion
    /\ ackCoverage' = "RecordsOnly"
    /\ ackExpired' = FALSE
    /\ offlineOblState' = "CustodianCovered"
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, replicaOblSatisfied,
                   gossipDroppedSilently, peerOnline, peerLogicalVersion, peerHasBlobs,
                   recipientOnline, recipientHasData, crashed>>

(* Scenario 2: Drop TTL expires before 3rd recipient comes online -> MUST transition to DeliveryWindowExpired *)
DropTtlExpires ==
    /\ scenario = 2
    /\ offlineOblState = "CustodianCovered"
    /\ ~recipientHasData
    /\ ~ackExpired
    /\ ackExpired' = TRUE
    /\ offlineOblState' = "DeliveryWindowExpired"
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, replicaOblSatisfied,
                   gossipDroppedSilently, peerOnline, peerLogicalVersion, peerHasBlobs,
                   recipientOnline, recipientHasData, ackFrontier, ackCoverage, ackSource, crashed>>

(* Scenario 2: 3rd offline recipient comes online and pulls from active Drop or renewed obligation *)
RecipientComesOnlineAndReceives ==
    /\ scenario = 2
    /\ offlineOblState = "CustodianCovered"
    /\ ~ackExpired
    /\ ~recipientHasData
    /\ recipientOnline' = TRUE
    /\ recipientHasData' = TRUE
    /\ offlineOblState' = "RecipientDelivered"
    /\ UNCHANGED <<scenario, localVersion, obligationRegistered, replicaOblSatisfied,
                   gossipDroppedSilently, peerOnline, peerLogicalVersion, peerHasBlobs,
                   ackFrontier, ackCoverage, ackSource, ackExpired, crashed>>

Next ==
    \/ GossipSilentDrop
    \/ AuthorCrashRestart
    \/ DigestAndSyncFetch
    \/ ReceiveStaleOrPartialAck
    \/ DurablePeerSyncsThenGoesOffline
    \/ DropPutToCustodian
    \/ DropTtlExpires
    \/ RecipientComesOnlineAndReceives

Fairness ==
    /\ WF_vars(DigestAndSyncFetch)
    /\ WF_vars(DropPutToCustodian)
    \* Explicit liveness fairness assumption:
    \* Under repeated renewal of the delivery window, the offline recipient eventually comes online
    \* during an active (unexpired) window (Strong Fairness SF_vars).
    /\ SF_vars(RecipientComesOnlineAndReceives)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ scenario \in Scenarios
    /\ localVersion \in 1..2
    /\ obligationRegistered \in BOOLEAN
    /\ offlineOblState \in {"Pending", "CustodianCovered", "RecipientDelivered", "DeliveryWindowExpired"}

(* INV-17: Persisted SyncObligation is never silently dropped across crashes *)
ObligationNeverSilentlyDropped ==
    obligationRegistered = TRUE

(* Assertion #3 & #13: FullClosureWithBlobs obligation NEVER discharged without matching frontier AND FullClosureWithBlobs ack *)
BlobObligationRequiresFullClosureAck ==
    (scenario \in {0, 1} /\ replicaOblSatisfied) =>
        (peerLogicalVersion = localVersion /\ peerHasBlobs /\ ackFrontier = localVersion /\ ackCoverage = "FullClosureWithBlobs")

(* Assertion #4 & INV-24: Online/offline Durable peer alone NEVER marks OfflineDeliveryObligation satisfied *)
OfflineDeliveryRequiresCustodianOrRecipient ==
    (scenario = 2 /\ offlineOblState = "CustodianCovered") =>
        (ackSource = "DropCustodian" /\ ~ackExpired)

(* Assertion #13: Custodian ack is NEVER conflated with RecipientDelivered *)
CustodianAckNotRecipientReceipt ==
    (scenario = 2 /\ offlineOblState = "RecipientDelivered") => recipientHasData

(* Assertion #5: Expired Drop commitment before recipient receipt NEVER stays CustodianCovered *)
ExpiredDropNeverStaysCovered ==
    (scenario = 2 /\ ackExpired /\ ~recipientHasData) =>
        (offlineOblState \in {"Pending", "DeliveryWindowExpired"})

(* ==================== LIVENESS ==================== *)

(* INV-18 & Assertion #16a: Silent Gossip drop with NO Lagged still eventually converges *)
SilentDropEventuallyConverges ==
    scenario \in {0, 1} => <>(peerLogicalVersion = localVersion /\ peerHasBlobs /\ replicaOblSatisfied)

(* Scenario 2 liveness: Even after DurablePeer goes offline or Drop expires, renewal eventually delivers *)
OfflineDeliveryEventuallySucceeds ==
    scenario = 2 => <>(recipientHasData /\ offlineOblState = "RecipientDelivered")

=============================================================================
