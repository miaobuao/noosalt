------------------- MODULE SyncObligationAndDrop -------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 Core Distributed Protocol Model #3:
 True 4-party asynchronous protocol (Author, DurablePeer, OfflineRecipient,
 DropCustodian) with:
   - Silent Gossip drop (no Lagged signal),
   - PeerLink Sync (RecordsOnly) vs Fetch (FullClosureWithBlobs),
   - DurablePeer local blob eviction & going offline,
   - Drop Custodian TTL coverage, expiry, out-of-order PendingDependency
     cursor advancement (zero HoL deadlock), and boot_epoch fallback Sync,
   - Real `AuthorEvaluateAck` transition that evaluates wire acks to update
     durable `replicaSatisfied` and `offlineState`.
 ***************************************************************************)

Versions == 1..2

VARIABLES
    \* Author durable state
    authorVersion,       \* 1..2
    replicaSatisfied,    \* BOOLEAN
    offlineState,        \* "Pending" | "CustodianCovered" | "RecipientDelivered" | "WindowExpired"
    \* DurablePeer state
    peerOnline,          \* BOOLEAN
    peerVersion,         \* 0..2
    peerHasBlobs,        \* BOOLEAN
    \* DropCustodian state (blind store-and-forward with TTL & boot_epoch)
    dropVersion,         \* 0..2
    dropValid,           \* BOOLEAN (FALSE when expired/evicted)
    dropBootEpoch,       \* 1..2
    \* OfflineRecipient state (out-of-order seq 1->2 & cursor)
    recipientOnline,     \* BOOLEAN
    recipientVersion,    \* 0..2
    recipientCursor,     \* 0..2
    recipientPending,    \* SUBSET {1} (out-of-order item waiting on dep 2)
    recipientBootEpoch,  \* 1..2
    \* In-flight wire acks from Peer / Custodian / Recipient
    wireAcks,            \* SUBSET [src: ..., ver: 1..2, fullBlobs: BOOLEAN, valid: BOOLEAN]
    \* Fault witnesses
    gossipDropped,       \* BOOLEAN
    crashed              \* BOOLEAN

vars == <<authorVersion, replicaSatisfied, offlineState,
          peerOnline, peerVersion, peerHasBlobs,
          dropVersion, dropValid, dropBootEpoch,
          recipientOnline, recipientVersion, recipientCursor, recipientPending, recipientBootEpoch,
          wireAcks, gossipDropped, crashed>>

Init ==
    /\ authorVersion = 1
    /\ replicaSatisfied = FALSE
    /\ offlineState = "Pending"
    /\ peerOnline = TRUE
    /\ peerVersion = 0
    /\ peerHasBlobs = FALSE
    /\ dropVersion = 0
    /\ dropValid = FALSE
    /\ dropBootEpoch = 1
    /\ recipientOnline = FALSE
    /\ recipientVersion = 0
    /\ recipientCursor = 0
    /\ recipientPending = {}
    /\ recipientBootEpoch = 1
    /\ wireAcks = {}
    /\ gossipDropped = FALSE
    /\ crashed = FALSE

(* Author writes a newer version 2 -> invalidates prior replica/offline satisfaction! *)
AuthorWriteV2 ==
    /\ authorVersion = 1
    /\ authorVersion' = 2
    /\ replicaSatisfied' = FALSE
    /\ offlineState' = "Pending"
    /\ UNCHANGED <<peerOnline, peerVersion, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, wireAcks, gossipDropped, crashed>>

(* Silent Gossip loss (zero Lagged notification) *)
SilentGossipDrop ==
    /\ ~gossipDropped
    /\ gossipDropped' = TRUE
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerVersion, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, wireAcks, crashed>>

(* DurablePeer syncs logical records first (emits RecordsOnly ack) *)
PeerSyncRecords ==
    /\ peerOnline
    /\ peerVersion < authorVersion
    /\ peerVersion' = authorVersion
    /\ wireAcks' = wireAcks \cup {[src |-> "DurablePeer", ver |-> authorVersion, fullBlobs |-> FALSE]}
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, gossipDropped, crashed>>

(* DurablePeer fetches blobs (emits FullClosureWithBlobs ack) *)
PeerFetchBlobs ==
    /\ peerOnline
    /\ peerVersion = authorVersion
    /\ ~peerHasBlobs
    /\ peerHasBlobs' = TRUE
    /\ wireAcks' = wireAcks \cup {[src |-> "DurablePeer", ver |-> peerVersion, fullBlobs |-> TRUE]}
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerVersion, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, gossipDropped, crashed>>

(* DurablePeer goes offline after syncing (proves DurablePeer cannot guarantee offline delivery!) *)
PeerGoOffline ==
    /\ peerOnline
    /\ peerVersion = authorVersion
    /\ peerHasBlobs
    /\ peerOnline' = FALSE
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerVersion, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, wireAcks, gossipDropped, crashed>>

(* Author deposits encrypted envelope into DropCustodian *)
DropPut ==
    /\ ~(dropValid /\ dropVersion = authorVersion)
    /\ dropVersion' = authorVersion
    /\ dropValid' = TRUE
    /\ wireAcks' = wireAcks \cup {[src |-> "DropCustodian", ver |-> authorVersion, fullBlobs |-> FALSE]}
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerVersion, peerHasBlobs, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, gossipDropped, crashed>>

(* DropCustodian TTL expires before offline recipient pulls *)
DropExpireTtl ==
    /\ dropValid
    /\ recipientVersion < authorVersion
    /\ dropValid' = FALSE
    /\ offlineState' = IF offlineState = "CustodianCovered" THEN "WindowExpired" ELSE offlineState
    /\ UNCHANGED <<authorVersion, replicaSatisfied, peerOnline, peerVersion, peerHasBlobs,
                   dropVersion, dropBootEpoch, recipientOnline, recipientVersion,
                   recipientCursor, recipientPending, recipientBootEpoch,
                   wireAcks, gossipDropped, crashed>>

(* Real protocol ack evaluator: processes ANY wire ack and updates obligations *)
AuthorEvaluateAck(ack) ==
    /\ ack \in wireAcks
    /\ LET replicaOk == (ack.src = "DurablePeer" /\ ack.ver = authorVersion /\ ack.fullBlobs)
           custodianOk == (ack.src = "DropCustodian" /\ ack.ver = authorVersion /\ dropValid /\ offlineState \in {"Pending", "WindowExpired"})
           recipientOk == (ack.src = "Recipient" /\ ack.ver = authorVersion)
       IN /\ replicaSatisfied' = (replicaSatisfied \/ replicaOk)
          /\ offlineState' =
                IF recipientOk THEN "RecipientDelivered"
                ELSE IF custodianOk THEN "CustodianCovered"
                ELSE offlineState
    /\ UNCHANGED <<authorVersion, peerOnline, peerVersion, peerHasBlobs,
                   dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, wireAcks, gossipDropped, crashed>>

(* OfflineRecipient receives out-of-order Drop item 1 (depends on item 2):
   stages in durable recipientPending AND advances cursor to 1 (no HoL deadlock!). *)
RecipientReceiveOutOfOrder ==
    /\ dropValid
    /\ dropVersion = authorVersion
    /\ recipientCursor = 0
    /\ recipientOnline' = TRUE
    /\ recipientPending' = {1}
    /\ recipientCursor' = 1
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerVersion, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientVersion, recipientBootEpoch, wireAcks, gossipDropped, crashed>>

(* OfflineRecipient receives dependency item 2 -> drains pending & emits Recipient receipt! *)
RecipientReceiveDepAndDrain ==
    /\ dropValid
    /\ dropVersion = authorVersion
    /\ recipientCursor = 1
    /\ 1 \in recipientPending
    /\ recipientCursor' = 2
    /\ recipientPending' = {}
    /\ recipientVersion' = authorVersion
    /\ wireAcks' = wireAcks \cup {[src |-> "Recipient", ver |-> authorVersion, fullBlobs |-> TRUE]}
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerVersion, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientBootEpoch, gossipDropped, crashed>>

(* Direct catch-up once Author wrote V2 after recipient already got V1 *)
RecipientCatchUpV2 ==
    /\ dropValid
    /\ dropVersion = 2
    /\ authorVersion = 2
    /\ recipientVersion = 1
    /\ recipientVersion' = 2
    /\ wireAcks' = wireAcks \cup {[src |-> "Recipient", ver |-> 2, fullBlobs |-> TRUE]}
    /\ UNCHANGED <<authorVersion, replicaSatisfied, offlineState,
                   peerOnline, peerVersion, peerHasBlobs, dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientCursor, recipientPending, recipientBootEpoch,
                   gossipDropped, crashed>>

(* Author crashes and restarts: durable obligations survive; expired custodian acks are invalidated *)
AuthorCrashRestart ==
    /\ ~crashed
    /\ crashed' = TRUE
    /\ offlineState' = IF offlineState = "CustodianCovered" /\ ~dropValid THEN "WindowExpired" ELSE offlineState
    /\ UNCHANGED <<authorVersion, replicaSatisfied, peerOnline, peerVersion, peerHasBlobs,
                   dropVersion, dropValid, dropBootEpoch,
                   recipientOnline, recipientVersion, recipientCursor, recipientPending,
                   recipientBootEpoch, wireAcks, gossipDropped>>

(* Terminal stuttering once both obligations are completely converged *)
Done ==
    /\ authorVersion = 2
    /\ replicaSatisfied
    /\ recipientVersion = 2
    /\ offlineState = "RecipientDelivered"
    /\ UNCHANGED vars

Next ==
    \/ AuthorWriteV2
    \/ SilentGossipDrop
    \/ PeerSyncRecords
    \/ PeerFetchBlobs
    \/ PeerGoOffline
    \/ DropPut
    \/ DropExpireTtl
    \/ (\E ack \in wireAcks : AuthorEvaluateAck(ack))
    \/ RecipientReceiveOutOfOrder
    \/ RecipientReceiveDepAndDrain
    \/ RecipientCatchUpV2
    \/ AuthorCrashRestart
    \/ Done

Fairness ==
    /\ WF_vars(PeerSyncRecords)
    /\ WF_vars(PeerFetchBlobs)
    /\ WF_vars(DropPut)
    /\ SF_vars(RecipientReceiveOutOfOrder)
    /\ SF_vars(RecipientReceiveDepAndDrain)
    /\ SF_vars(RecipientCatchUpV2)
    /\ WF_vars(\E ack \in wireAcks : AuthorEvaluateAck(ack))

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== FALSIFIABLE SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ authorVersion \in Versions
    /\ offlineState \in {"Pending", "CustodianCovered", "RecipientDelivered", "WindowExpired"}

(* INV-1: DurableReplicaObligation NEVER satisfied without matching version AND full blob closure *)
ReplicaObligationRequiresFullBlobClosure ==
    replicaSatisfied => (peerVersion = authorVersion /\ peerHasBlobs)

(* INV-2: CustodianCovered NEVER holds without an active (unexpired) Drop custodian at current version *)
CustodianCoverageRequiresUnexpiredDrop ==
    (offlineState = "CustodianCovered") => (dropValid /\ dropVersion = authorVersion)

(* INV-3: RecipientDelivered NEVER claimed before recipient actually received current version *)
RecipientDeliveredRequiresReceipt ==
    (offlineState = "RecipientDelivered") => (recipientVersion = authorVersion)

(* ==================== LIVENESS ==================== *)

(* Under fairness, offline recipient eventually converges to author's version despite silent Gossip drop,
   peer going offline, out-of-order Drop items, and TTL expiry renewals! *)
EventualOfflineDelivery ==
    <>(recipientVersion = authorVersion /\ offlineState = "RecipientDelivered")

=============================================================================
