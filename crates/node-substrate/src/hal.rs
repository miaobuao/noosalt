//! Four domain-agnostic HAL ports.
//! Peripheral drivers (`driver-iroh`, `driver-storage`, `driver-keyhost`) may ONLY import
//! `node_substrate::hal::*` and know nothing about `Identity`, `AccessDomain`, or `CausalObject`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
pub use replica_kernel::{
    BlobChunkId, CanonicalSubnetPrefix, EndpointId, STORAGE_VERSION_V1, StorageGateAction,
    StorageGateError, StorageVersionDecision, TopicId, check_storage_version,
    decode_storage_version, encode_storage_version, evaluate_numeric_storage_gate,
    evaluate_storage_gate, extract_public_ip_from_addrs, extract_public_ip_from_socket_addr,
    is_non_public_ip, is_non_public_ipv4, is_non_public_ipv6, normalize_ip,
};
use zeroize::Zeroizing;

pub type HalFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HalError {
    Net(String),
    Store(String),
    DiskFull(String),
    Corrupt(String),
    Busy(String),
    Key(String),
    VersionTooNew {
        found: Option<NonZeroU64>,
        supported: NonZeroU64,
    },
    Closed,
}

/// Converts a pure [`StorageGateError`] into a domain-agnostic [`HalError`], preserving typed
/// downgrade detection (`VersionTooNew`) and marking missing/malformed headers as corrupt.
pub fn storage_gate_error_to_hal(context: &str, err: StorageGateError) -> HalError {
    match err {
        StorageGateError::TooNew { found, supported } => HalError::VersionTooNew {
            found: Some(found),
            supported,
        },
        StorageGateError::MissingVersionOnNonEmptyStore
        | StorageGateError::CorruptVersionHeader => HalError::Corrupt(format!("{context}: {err}")),
    }
}

impl fmt::Display for HalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HalError {}

/// Validated non-empty TLS/QUIC ALPN identifier (`1..=255` bytes per RFC 7301).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AlpnId(Vec<u8>);

impl AlpnId {
    pub const MAX_LEN: usize = 255;

    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, HalError> {
        if bytes.is_empty() || bytes.len() > Self::MAX_LEN {
            return Err(HalError::Net(format!(
                "invalid ALPN length {} (expected 1..={})",
                bytes.len(),
                Self::MAX_LEN
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Framed bidirectional raw byte stream (length-delimited messages over QUIC / in-memory pipe).
pub trait ByteStream: Send + Sync {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>>;
    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>>;

    /// Reads the next length-delimited frame while enforcing an explicit upper bound of
    /// `max_bytes`. Transport implementations that read length prefixes prior to allocation may
    /// override this method to reject oversize frames before allocating the payload.
    fn recv_frame_bounded(
        &self,
        max_bytes: usize,
    ) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let received = self.recv_frame().await?;
            if let Some(ref frame) = received
                && frame.len() > max_bytes
            {
                return Err(HalError::Corrupt(format!(
                    "frame length {} exceeds limit {max_bytes}",
                    frame.len()
                )));
            }
            Ok(received)
        })
    }

    fn close(&self) -> HalFuture<'_, ()>;
}

/// Bidirectional multiplexed transport connection to a single remote endpoint.
/// Both endpoints may symmetrically call `open_bi` and `accept_bi` over the same connection.
pub trait RawConnection: Send + Sync {
    fn peer(&self) -> EndpointId;
    fn alpn(&self) -> &AlpnId;
    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>>;
    fn accept_bi(&self) -> HalFuture<'_, Option<Box<dyn ByteStream>>>;
    fn close(&self) -> HalFuture<'_, ()>;
    fn is_closed(&self) -> bool;

    /// Returns the observed direct remote socket IP for this connection when available
    /// (`None` for relay-only connections, Web/WASM, or unspecified in-memory links).
    fn remote_ip(&self) -> Option<std::net::IpAddr> {
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MeshEvent {
    Message {
        topic: TopicId,
        from: EndpointId,
        frame: Bytes,
    },
    NeighborUp {
        topic: TopicId,
        peer: EndpointId,
    },
    NeighborDown {
        topic: TopicId,
        peer: EndpointId,
    },
    Lagged {
        topic: TopicId,
    },
    NetworkChanged,
}

/// 1. Raw byte stream & pure-bytes E2EE topic mesh port (zero identity/handshake/domain semantics).
pub trait RawNetPort: Send + Sync {
    fn local_endpoint_id(&self) -> EndpointId;
    fn max_mesh_frame_bytes(&self) -> usize;

    /// Returns currently dialable transport addresses (direct socket addrs and/or relay URLs).
    fn local_addrs(&self) -> Vec<String> {
        Vec::new()
    }

    /// Returns currently connected/discovered relay URLs (empty when offline or relay disabled).
    fn local_relay_urls(&self) -> Vec<String> {
        Vec::new()
    }

    /// Best-effort bounded wait for dialable local addresses (e.g., an iroh home relay URL)
    /// before minting or dialing out-of-band ceremony bundles. Implementations with immediate
    /// addresses return right away.
    fn wait_local_addrs_ready(&self, _timeout: std::time::Duration) -> HalFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Registers dialable transport address hints for a remote endpoint.
    fn add_peer_addrs(&self, _peer: EndpointId, _addrs: Vec<String>) {}

    fn join_topic(
        &self,
        topic: TopicId,
        bootstrap_peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>>;
    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>>;
    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>>;
    fn next_mesh_event(&self) -> HalFuture<'_, Option<MeshEvent>>;

    fn connect(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Arc<dyn RawConnection>, HalError>>;
    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>>;
    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()>;
}

/// Strict namespace separation:
/// - `Kernel(u8)` is owned exclusively by `LocalNode` (substrate internal buckets).
/// - `Fabric(u8)` is owned exclusively by `peer-fabric` (`FabricBucket`).
/// - `TransportSecret` is isolated for sealed transport endpoint seeds so bootstrap code can
///   never collide with `Kernel` or `Fabric` buckets.
/// - `Service(u8)` is owned exclusively by pluggable node service components (`ServiceKv`),
///   isolated from both `Kernel` and `Fabric` namespaces.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum KvNamespace {
    Kernel(u8),
    Fabric(u8),
    TransportSecret,
    Service(u8),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KvWriteOp {
    Put {
        ns: KvNamespace,
        key: Vec<u8>,
        value: Bytes,
    },
    Delete {
        ns: KvNamespace,
        key: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScanDirection {
    #[default]
    Forward,
    Backward,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeyRange {
    pub prefix: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageCursor(pub Vec<u8>);

/// Ordered KV scan page: `next_cursor` is derived solely from `entries.last()` when `has_more`,
/// making empty pages with dangling cursors (infinite pagination loops) unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KvPage {
    entries: Vec<(Vec<u8>, Bytes)>,
    next_cursor: Option<PageCursor>,
}

impl KvPage {
    pub fn new(entries: Vec<(Vec<u8>, Bytes)>, has_more: bool) -> Self {
        let next_cursor = if has_more {
            entries.last().map(|(k, _)| PageCursor(k.clone()))
        } else {
            None
        };
        Self {
            entries,
            next_cursor,
        }
    }

    pub fn entries(&self) -> &[(Vec<u8>, Bytes)] {
        &self.entries
    }

    pub fn next_cursor(&self) -> Option<&PageCursor> {
        self.next_cursor.as_ref()
    }

    pub fn into_parts(self) -> (Vec<(Vec<u8>, Bytes)>, Option<PageCursor>) {
        (self.entries, self.next_cursor)
    }
}

/// Ordered blob chunk scan page: `next_cursor` is derived solely from `entries.last()` when
/// `has_more`, making empty pages with dangling cursors unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobChunkPage {
    entries: Vec<(BlobChunkId, u64)>,
    next_cursor: Option<BlobChunkId>,
}

impl BlobChunkPage {
    pub fn new(entries: Vec<(BlobChunkId, u64)>, has_more: bool) -> Self {
        let next_cursor = if has_more {
            entries.last().map(|(id, _)| *id)
        } else {
            None
        };
        Self {
            entries,
            next_cursor,
        }
    }

    pub fn entries(&self) -> &[(BlobChunkId, u64)] {
        &self.entries
    }

    pub fn next_cursor(&self) -> Option<BlobChunkId> {
        self.next_cursor
    }

    pub fn into_parts(self) -> (Vec<(BlobChunkId, u64)>, Option<BlobChunkId>) {
        (self.entries, self.next_cursor)
    }
}

/// 2. Domain-agnostic transactional ordered KV + flat content-addressed Blob chunk store.
pub trait RawStorePort: Send + Sync {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>>;
    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>>;

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>>;
    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>>;
    fn scan_range(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        self.scan_range_dir(ns, range, ScanDirection::Forward, cursor, limit)
    }

    fn scan_range_dir(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        direction: ScanDirection,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>>;

    /// Deletes all keys in `ns` satisfying `start_inclusive <= key <= end_inclusive`.
    /// Returns the number of deleted keys.
    fn delete_range(
        &self,
        ns: KvNamespace,
        start_inclusive: Vec<u8>,
        end_inclusive: Vec<u8>,
    ) -> HalFuture<'_, Result<u64, HalError>> {
        Box::pin(async move {
            if start_inclusive > end_inclusive {
                return Ok(0);
            }
            let mut deleted: u64 = 0;
            let mut cursor: Option<PageCursor> = None;
            let page_limit = NonZeroU32::MIN.saturating_add(255);
            loop {
                let page = self
                    .scan_range(ns, KeyRange::default(), cursor, page_limit)
                    .await?;
                let (entries, next_cursor) = page.into_parts();
                let mut ops = Vec::new();
                let mut passed_end = false;
                for (k, _) in entries {
                    if k < start_inclusive {
                        continue;
                    }
                    if k > end_inclusive {
                        passed_end = true;
                        break;
                    }
                    ops.push(KvWriteOp::Delete { ns, key: k });
                }
                if !ops.is_empty() {
                    deleted = deleted.saturating_add(ops.len() as u64);
                    self.commit_batch(ops).await?;
                }
                if passed_end {
                    break;
                }
                match next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            Ok(deleted)
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>>;
    /// Batched content-addressed blob chunk write (default falls back to sequential writes).
    fn put_blob_chunks(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            for (id, bytes) in chunks {
                self.put_blob_chunk(id, bytes).await?;
            }
            Ok(())
        })
    }
    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>>;
    /// Returns the exact subset of `ids` currently present in storage.
    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>>;
    /// Returns physical byte lengths for the subset of `ids` currently present in storage
    /// without reading blob payloads where supported.
    fn blob_chunk_sizes(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeMap<BlobChunkId, u64>, HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            let mut out = BTreeMap::new();
            for id in ids_owned {
                if let Some(raw) = self.get_blob_chunk(id).await? {
                    out.insert(id, raw.len() as u64);
                }
            }
            Ok(out)
        })
    }
    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>>;
    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>>;
    /// Lists stored blob chunk IDs together with their physical byte lengths without reading payloads.
    fn list_blob_chunk_sizes(&self) -> HalFuture<'_, Result<Vec<(BlobChunkId, u64)>, HalError>> {
        Box::pin(async move {
            let ids = self.list_blob_chunk_ids().await?;
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(raw) = self.get_blob_chunk(id).await? {
                    out.push((id, raw.len() as u64));
                }
            }
            Ok(out)
        })
    }

    /// Paginated enumeration of stored blob chunks `(id, physical_byte_len)` strictly greater than
    /// `cursor` in ascending `BlobChunkId` order.
    fn list_blob_chunks_page(
        &self,
        cursor: Option<BlobChunkId>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<BlobChunkPage, HalError>> {
        Box::pin(async move {
            let mut all = self.list_blob_chunk_sizes().await?;
            all.sort_unstable_by_key(|(id, _)| *id);
            let max = usize::try_from(limit.get()).unwrap_or(usize::MAX);
            let mut entries = Vec::new();
            let mut has_more = false;
            for (id, sz) in all {
                if let Some(after) = cursor
                    && id <= after
                {
                    continue;
                }
                if entries.len() < max {
                    entries.push((id, sz));
                } else {
                    has_more = true;
                    break;
                }
            }
            Ok(BlobChunkPage::new(entries, has_more))
        })
    }

    /// O(1) probe reporting whether at least one blob chunk exists in storage.
    fn has_any_blob_chunks(&self) -> HalFuture<'_, Result<bool, HalError>> {
        Box::pin(async move {
            let page = self.list_blob_chunks_page(None, NonZeroU32::MIN).await?;
            Ok(!page.entries().is_empty())
        })
    }

    /// Returns currently available storage bytes on the underlying volume / browser storage quota,
    /// if observable by the driver (used by Drop elastic quota: `1/4` above a 4 GiB floor).
    fn available_storage_bytes(&self) -> HalFuture<'_, Option<u64>> {
        Box::pin(async { None })
    }

    /// Reclaims free KV pages and truncates write-ahead journals back to disk after storage GC.
    fn checkpoint_storage(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyHostSecurityTier {
    SoftwareMemory,
    FileProtected,
    BrowserSubtleCrypto,
    OsKeychain,
    HardwareBacked,
}

impl KeyHostSecurityTier {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SoftwareMemory => "software_memory",
            Self::FileProtected => "file_protected",
            Self::BrowserSubtleCrypto => "browser_subtle_crypto",
            Self::OsKeychain => "os_keychain",
            Self::HardwareBacked => "hardware_backed",
        }
    }
}

/// 3. Installation master key protection port.
pub trait KeyPort: Send + Sync {
    fn security_tier(&self) -> KeyHostSecurityTier;
    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>>;
    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>>;
}

/// 4. Controllable nondeterminism environment port (real clock/CSPRNG in prod; virtual clock/seeded PRNG in DST).
pub trait EnvPort: Send + Sync {
    fn monotonic_ms(&self) -> u64;
    fn wall_clock_ms(&self) -> u64;
    fn fill_random(&self, dst: &mut [u8]);
    fn sleep_ms(&self, ms: u64) -> HalFuture<'_, ()>;
}
