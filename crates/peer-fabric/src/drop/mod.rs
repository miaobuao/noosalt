//! Isolated Self-Certifying `BlindDrop` Store-and-Forward Subsystem.
//!
//! Unified Space-agnostic blind store-and-forward inside `peer-fabric`:
//! - Self-certifying mailboxes: `mailbox_id = BLAKE3("spacekernel/blind-mailbox/v1" || write_vk || read_vk)`
//!   with outer XChaCha20-Poly1305 AEAD (`BlindCipherEnvelopeV1`) so custodians learn zero Space IDs,
//!   domain topologies, member rosters, or payload types.
//! - One primitive serves in-Space offline deltas (`drop-domain`), HPKE targeted user inboxes
//!   (`drop-user`), and offline invitation claims/admissions over dedicated `ConnectionPreambleV1::BlindDrop`.
//! - First-write BLAKE3 PoW on empty mailboxes, 16 MiB per-mailbox FIFO ring eviction, bounded
//!   global LRU cache eviction (or strict non-evicting commitment quota), monotonic retention pins,
//!   and `Off | Active | Draining` custodian lifecycle.
//! - Equal-peer Blind Kademlia DHT (`DhtPing` / `DhtFindNode`) with S/Kademlia 16-bit static PoW,
//!   `/24` & `/48` subnet anti-eclipse enforcement, strict server vs client-only role separation,
//!   long-lived challenge-authenticated `BlindDrop::Subscribe` push streams with RAII cleanup, and
//!   durable receiver cursors coupled with `Admitted | PendingDependency | DeterministicallyRejected`.

mod bucket;
mod chunks;
mod client_runtime;
mod custodian;
mod custodian_runtime;
mod dht;
mod envelope;
mod obligations;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
mod wire;

use std::num::NonZeroU32;

pub use bucket::{
    BlindMailboxKeys, DelegatedMailboxWatch, DelegatedMailboxWatchWire, DropBucketId,
    compute_blind_pow_hash, derive_blind_mailbox_id, derive_domain_blind_mailbox,
    derive_domain_drop_bucket, derive_domain_notify_watch, derive_invite_claim_mailbox_reader,
    derive_invite_claim_mailbox_writer, derive_notify_blind_mailbox, derive_notify_drop_bucket,
    derive_user_blind_mailbox, derive_user_drop_bucket, derive_user_inbox_watch,
    solve_first_write_pow, verify_first_write_pow,
};
pub use chunks::{
    ADAPTIVE_POW_WINDOW_MS, AdaptivePowController, BlindAccessTokenInfo, BlindAccessTokenRecord,
    BlindAccessTokenScope, BlindAdmissionError, BlindChunkEnvelopeV1, BlindChunkKey,
    BlindChunkKeys, BlindChunkOwner, BlindChunkPutDecision, BlindChunkStoredMeta,
    IssuedBlindAccessToken, VerifiedBlindCaller, compute_blind_chunk_pow_hash,
    derive_blind_chunk_key, derive_blind_chunk_keys, derive_blind_chunk_pin_id,
    solve_blind_chunk_pow, verify_blind_chunk_pow,
};
pub(crate) use chunks::{
    BlindChunkStore, MAX_CONCURRENT_BLIND_CHUNK_UPLOADS, blind_op_digest_drop_put,
    blind_op_digest_subscribe,
};
pub(crate) use client_runtime::BlindDropSubControlCmd;
pub use client_runtime::{
    COLD_PATROL_PULL_TOTAL_TIMEOUT_MS, DomainNotifyWatchEntry, ExternalBlindDropEvent,
    ExternalBlindObserverControl, ExternalBlindObserverHandle, ExternalBlindWatchSpec,
    MAX_COLD_PATROL_ITEMS_PER_PULL,
};
pub use custodian::{DropPutDecision, verify_drop_put_ack};
pub(crate) use custodian::{
    DropSubsystemState, decode_seq_u64, drop_cursor_kv_key, drop_item_kv_key, drop_seq_kv_key,
    encode_seq_u64, expired_item_delete_ops,
};
pub use custodian_runtime::{LocalObserverControl, LocalObserverHandle};
pub(crate) use dht::DhtSubsystemState;
pub use dht::{
    BlindDhtNodeCardV1, ClientDhtCache, DEFAULT_DHT_ID_POW_BITS, DHT_ALPHA,
    DHT_DEFAULT_REPLICATION_K, DHT_K, DhtContact, DhtFindNodeReq, DhtFindNodeResp, DhtIngestAction,
    DhtNodeId, DhtPingReq, DhtPingResp, KademliaRoutingTable, MAX_CLIENT_DHT_CACHE,
    MAX_CONTACTS_PER_SUBNET_GLOBAL, MAX_CONTACTS_PER_SUBNET_PER_BUCKET, MAX_DHT_CARD_ADDR_BYTES,
    MAX_DHT_CARD_ADDRS, MAX_DHT_CARD_BYTES, MAX_LOOKUP_QUERIES, MAX_LOOKUP_ROUNDS,
    MAX_UNVERIFIED_CLIENT_DHT_CACHE, MAX_UNVERIFIED_SUBNET_PER_BUCKET, PURPOSE_BLIND_DHT_CARD_SIG,
    PURPOSE_BLIND_DHT_ID_POW, PURPOSE_BLIND_DHT_NODE_ID, PersistedDhtContactV1,
    compute_dht_id_pow_hash, derive_dht_node_id, effective_contact_subnet, solve_dht_id_pow,
    verify_dht_id_pow,
};
pub use envelope::{
    BlindCipherEnvelopeV1, BlindPayloadV1, DropEnvelopeV1, DropUserEnvelopeV1,
    MAX_OFFLINE_INVITE_PAGES, OfflineInviteAdmissionV1, OfflineInviteClaimV1, UserDropPayloadV1,
};
pub use wire::{
    BlindAccessTokenPair, BlindAccessTokenProofV1, BlindAccountDeviceProofV1,
    BlindAdmissionCredentialV1, BlindChunkEffectiveLimits, BlindChunkGetReq, BlindChunkGetResp,
    BlindChunkPutReq, BlindChunkPutResp, BlindChunkQuotaPolicy, BlindClientRoutingPolicy,
    BlindCustodianAccessPolicy, BlindCustodianPolicy, BlindCustodianStats, BlindDropCustodianMode,
    BlindDropPutReq, BlindDropPutResp, BlindDropStreamKind, BlindDropSubChallenge,
    BlindDropSubControlFrame, BlindDropSubReq, BlindMailboxSubAuth, CustodianCoverage,
    DedicatedBlindNodeConfig, DropBucketRange, DropBucketWatermark, DropCursorState,
    DropPendingEntry, DropQuotaPolicy, DropStoredMeta, DropStreamFrame, DropSubDeliveryMode,
    DropSubscribeCursor, OfflineDeliveryObligation, OfflineDeliveryState, blind_admission_message,
    compute_blind_access_token_tag,
};

/// Hard cap for a single blind Drop envelope.
pub const MAX_DROP_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap for a single opaque notification hint payload inside `BlindPayloadV1::NotifyHint`.
pub const MAX_BLIND_NOTIFY_HINT_BYTES: usize = 1024;
/// Hard cap for a single client -> custodian incremental `BlindDropSubControlFrame`.
pub const MAX_DROP_SUB_CONTROL_FRAME_BYTES: usize = 128 * 1024;
/// Hard cap for a single outer blind-encrypted file chunk ciphertext (fits any valid `CipherObjectV1` + outer tag).
pub const MAX_BLIND_CHUNK_CIPHERTEXT_BYTES: usize =
    node_substrate::MAX_DETACHED_AEAD_CIPHERTEXT_BYTES;
/// Default Drop retention TTL (24h monotonic).
pub const DEFAULT_DROP_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum permitted Drop retention TTL (7 days monotonic).
pub const MAX_DROP_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Default custodian disk floor (4 GiB).
pub const DEFAULT_DROP_DISK_FLOOR_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default per-mailbox FIFO ring cap (16 MiB).
pub const DEFAULT_BLIND_MAILBOX_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum user-configured per-mailbox FIFO ring cap (1 MiB).
pub const MIN_BLIND_MAILBOX_MAX_BYTES: u64 = 1024 * 1024;
/// Default global BlindDrop custodian message pool cap (512 MiB).
pub const DEFAULT_BLIND_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Default global BlindChunk file chunk pool cap (2 GiB).
pub const DEFAULT_BLIND_CHUNK_POOL_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default per-source fair-share cap for public file chunk uploads (64 MiB).
pub const DEFAULT_BLIND_CHUNK_PER_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum user-configured per-source fair-share cap for file chunk hosting (8 MiB).
pub const MIN_BLIND_CHUNK_PER_SOURCE_BYTES: u64 = 8 * 1024 * 1024;
/// Default baseline dynamic PoW difficulty for public chunk uploads (12 leading zero bits).
pub const DEFAULT_BLIND_CHUNK_BASE_POW_BITS: u8 = 12;
/// Default upper dynamic PoW difficulty ceiling for public chunk uploads (24 leading zero bits).
pub const DEFAULT_BLIND_CHUNK_MAX_POW_BITS: u8 = 24;
/// Default first-write BLAKE3 PoW difficulty on empty mailboxes (12 leading zero bits).
pub const DEFAULT_BLIND_POW_DIFFICULTY_BITS: u8 = 12;
/// Maximum dynamic PoW difficulty a client will willingly solve for a remote custodian (anti-CPU-DoS).
pub const MAX_CLIENT_BLIND_POW_BITS: u8 = 22;
/// Maximum first-write PoW difficulty a client will willingly solve for a remote custodian.
pub const MAX_BLIND_POW_DIFFICULTY_BITS: u8 = MAX_CLIENT_BLIND_POW_BITS;
/// Default automatic background blind file upload threshold (64 MiB).
pub const DEFAULT_AUTO_BLIND_FILE_MAX_MB: u32 = 64;
/// Replication factor for `ManifestBranch` tree skeleton chunks in blind file hosting.
pub const BLIND_MANIFEST_REPLICATION_K: usize = 3;
/// Replication factor for leaf `DataChunk`s in blind file hosting.
pub const BLIND_DATA_CHUNK_REPLICATION_K: usize = 2;
/// Canonical copyable connection URI prefix for dedicated blind custodians.
pub const BLIND_CONNECTION_URI_PREFIX: &str = "blind://v1/";
/// Hard cap on configured dedicated blind custodian nodes per client.
pub const MAX_DEDICATED_BLIND_NODES: usize = 32;
/// Hard cap on transport address hints inside a dedicated blind node config.
pub const MAX_DEDICATED_NODE_ADDRS: usize = 8;
/// Hard UTF-8 byte cap for each transport address hint in a dedicated blind node config.
pub const MAX_DEDICATED_NODE_ADDR_BYTES: usize = 256;
/// Hard UTF-8 byte cap for a dedicated blind node display label.
pub const MAX_DEDICATED_NODE_LABEL_BYTES: usize = 128;
/// Hard byte cap for a `blind://v1/...` connection URI string.
pub const MAX_BLIND_CONNECTION_URI_BYTES: usize = 4096;
/// Hard cap on issued whitelist Access Tokens persisted per custodian node.
pub const MAX_BLIND_ACCESS_TOKENS: usize = 256;
/// Hard UTF-8 byte cap for a whitelist Access Token label.
pub const MAX_BLIND_TOKEN_LABEL_BYTES: usize = 128;
/// Hard cap on active items retained in a single mailbox on a custodian.
pub const MAX_DROP_ITEMS_PER_BUCKET: usize = 4_096;
/// Hard cap on total active items retained across all mailboxes on a custodian.
pub const MAX_DROP_ITEMS_TOTAL: usize = 65_536;
/// Hard cap on total active file chunks retained in Pool 2 on a custodian.
pub const MAX_BLIND_CHUNKS_TOTAL: usize = 131_072;
/// Periodic interval for background Drop expiry sweep, obligation refresh, and subscription reconcile.
pub(crate) const DROP_MAINTENANCE_INTERVAL_MS: u64 = 30_000;
/// Hard bound on receiver durable `PendingDependency` queue.
pub const MAX_PENDING_DEP_QUEUE: usize = 2048;
/// Bounded per-subscriber live push queue depth (prevents slow-client OOM).
const SUBSCRIBER_CHANNEL_CAPACITY: usize = 256;
/// Maximum HPKE device slots per `DropUserEnvelopeV1` (each DEK ciphertext is 48B).
const MAX_USER_DROP_DEVICE_SLOTS: usize = 64;
const MAX_DEK_SLOT_CIPHERTEXT_BYTES: usize = 64;

const SCAN_PAGE_LIMIT: NonZeroU32 = match NonZeroU32::new(256) {
    Some(v) => v,
    None => unreachable!(),
};

const PURPOSE_BLIND_MAILBOX_ID: &[u8] = b"spacekernel/blind-mailbox/v1";
const PURPOSE_BLIND_DOMAIN_WRITE: &[u8] = b"spacekernel/blind-domain-write/v1";
const PURPOSE_BLIND_DOMAIN_READ: &[u8] = b"spacekernel/blind-domain-read/v1";
const PURPOSE_BLIND_DOMAIN_AEAD: &[u8] = b"spacekernel/blind-domain-aead/v1";
const PURPOSE_BLIND_USER_WRITE: &[u8] = b"spacekernel/blind-user-write/v1";
const PURPOSE_BLIND_USER_READ: &[u8] = b"spacekernel/blind-user-read/v1";
const PURPOSE_BLIND_USER_AEAD: &[u8] = b"spacekernel/blind-user-aead/v1";
pub const PURPOSE_BLIND_NOTIFY_WRITE: &[u8] = b"spacekernel/blind-notify-write/v1";
pub const PURPOSE_BLIND_NOTIFY_READ: &[u8] = b"spacekernel/blind-notify-read/v1";
pub const PURPOSE_BLIND_NOTIFY_AEAD: &[u8] = b"spacekernel/blind-notify-aead/v1";
const PURPOSE_BLIND_INVITE_CLAIM_WRITE: &[u8] = b"spacekernel/blind-invite-claim-write/v1";
const PURPOSE_BLIND_INVITE_CLAIM_AEAD: &[u8] = b"spacekernel/blind-invite-claim-aead/v1";
const PURPOSE_BLIND_ENVELOPE_AAD: &[u8] = b"spacekernel/blind-envelope-aad/v1";
const PURPOSE_BLIND_ENVELOPE_NONCE: &[u8] = b"spacekernel/blind-envelope-nonce/v1";
const PURPOSE_BLIND_ENVELOPE_SIG: &[u8] = b"spacekernel/blind-envelope-sig/v1";
const PURPOSE_BLIND_SUB_AUTH: &[u8] = b"spacekernel/blind-sub-auth/v1";
const PURPOSE_BLIND_POW: &[u8] = b"spacekernel/blind-pow/v1";
const PURPOSE_DROP_PIN_ID: &[u8] = b"spacekernel/drop-pin/v1";
const PURPOSE_DROP_USER_SIG: &[u8] = b"spacekernel/drop-user-sig/v1";
const PURPOSE_DROP_USER_SLOT_INFO: &[u8] = b"spacekernel/drop-user-slot-info/v1";
const PURPOSE_DROP_USER_SLOT_AAD: &[u8] = b"spacekernel/drop-user-slot-aad/v1";
const PURPOSE_DROP_USER_BODY_AAD: &[u8] = b"spacekernel/drop-user-body-aad/v1";

pub const PURPOSE_BLIND_CHUNK_WRITE: &[u8] = b"spacekernel/blind-chunk-write/v1";
pub const PURPOSE_BLIND_CHUNK_KEY: &[u8] = b"spacekernel/blind-chunk-key/v1";
pub const PURPOSE_BLIND_CHUNK_AEAD: &[u8] = b"spacekernel/blind-chunk-aead/v1";
pub const PURPOSE_BLIND_CHUNK_AAD: &[u8] = b"spacekernel/blind-chunk-aad/v1";
pub const PURPOSE_BLIND_CHUNK_NONCE: &[u8] = b"spacekernel/blind-chunk-nonce/v1";
pub const PURPOSE_BLIND_CHUNK_SIG: &[u8] = b"spacekernel/blind-chunk-sig/v1";
pub const PURPOSE_BLIND_CHUNK_POW: &[u8] = b"spacekernel/blind-chunk-pow/v1";
pub const PURPOSE_BLIND_CHUNK_PIN_ID: &[u8] = b"spacekernel/blind-chunk-pin/v1";
pub const PURPOSE_BLIND_ADMISSION_ACCOUNT: &[u8] = b"spacekernel/blind-admission-account/v1";
pub const PURPOSE_BLIND_ADMISSION_TOKEN: &[u8] = b"spacekernel/blind-admission-token/v1";
