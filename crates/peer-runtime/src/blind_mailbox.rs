//! General-purpose local ciphertext storage and elastic quota engine for the
//! homogeneous `BlindDepot` (`ReplicaStreamScope::BlindDepot`) custody network.
//!
//! No sender, recipient, or application identity is ever persisted alongside stored ciphertext files.

use std::collections::BTreeMap;

use protocol_types::AccessDomainId;
use protocol_types::DeviceId;
use protocol_types::blind_mailbox::{
    BlindEnvelopeHeaderV1, BlindEnvelopeId, BlindEnvelopeV1, BlindRejectReason,
    DEFAULT_BLIND_TTL_SECS, MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES, MAX_BLIND_PULL_BATCH,
    StorageClass,
};
use protocol_types::codec::WireValue;

use crate::actor::RuntimeError;

#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_BLIND_MAILBOX_MAX_QUOTA_BYTES: u64 = 64 * 1024 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_BLIND_MAILBOX_MIN_DISK_FREE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_BLIND_MAILBOX_FALLBACK_QUOTA_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[cfg(target_arch = "wasm32")]
pub const DEFAULT_BLIND_MAILBOX_MAX_QUOTA_BYTES: u64 = 256 * 1024 * 1024;
#[cfg(target_arch = "wasm32")]
pub const DEFAULT_BLIND_MAILBOX_MIN_DISK_FREE_BYTES: u64 = 0;
#[cfg(target_arch = "wasm32")]
pub const DEFAULT_BLIND_MAILBOX_FALLBACK_QUOTA_BYTES: u64 = 256 * 1024 * 1024;

/// Computes an elastic disk quota from available filesystem bytes (`min(avail / 4, max_quota)`)
/// while reserving at least `min_disk_free_bytes` of free space on the host volume.
pub fn compute_elastic_quota(
    avail_bytes: u64,
    used_bytes: u64,
    max_quota_bytes: u64,
    min_disk_free_bytes: u64,
) -> u64 {
    let target = (avail_bytes / 4).min(max_quota_bytes);
    let max_additional = avail_bytes.saturating_sub(min_disk_free_bytes);
    target.min(used_bytes.saturating_add(max_additional))
}

/// Configuration governing each device's local BlindDepot custody store and capability class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindMailboxConfig {
    #[cfg(not(target_arch = "wasm32"))]
    pub storage_dir: Option<std::path::PathBuf>,
    /// Optional explicit quota override (`None` = elastic quota, `Some(0)` = disabled).
    pub quota_bytes: Option<u64>,
    pub max_quota_bytes: u64,
    pub min_disk_free_bytes: u64,
    pub default_ttl_secs: u64,
    /// Optional persistence tier override on native disk-backed stores (`None` => `Durable`).
    pub storage_class: Option<StorageClass>,
}

impl Default for BlindMailboxConfig {
    fn default() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            storage_dir: None,
            quota_bytes: None,
            max_quota_bytes: DEFAULT_BLIND_MAILBOX_MAX_QUOTA_BYTES,
            min_disk_free_bytes: DEFAULT_BLIND_MAILBOX_MIN_DISK_FREE_BYTES,
            default_ttl_secs: DEFAULT_BLIND_TTL_SECS,
            storage_class: None,
        }
    }
}

impl BlindMailboxConfig {
    /// Returns the truthful `StorageClass` advertised by this device over `PeerCaps` and `Gossip`.
    ///
    /// Browser (`wasm32`), memory-only (`storage_dir: None`), and zero-quota stores always report
    /// `StorageClass::Ephemeral` and are excluded from the custody ring.
    pub fn local_storage_class(&self) -> StorageClass {
        #[cfg(target_arch = "wasm32")]
        {
            StorageClass::Ephemeral
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.storage_dir.is_none() || self.quota_bytes == Some(0) {
                return StorageClass::Ephemeral;
            }
            self.storage_class.unwrap_or(StorageClass::Durable)
        }
    }
}

/// Live storage utilization metrics for the local BlindDepot custodian store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindMailboxStats {
    pub envelope_count: usize,
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub boot_epoch: u64,
    pub storage_class: StorageClass,
    pub is_durable_custody: bool,
}

impl Default for BlindMailboxStats {
    fn default() -> Self {
        Self {
            envelope_count: 0,
            used_bytes: 0,
            quota_bytes: 0,
            boot_epoch: 1,
            storage_class: StorageClass::Ephemeral,
            is_durable_custody: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoredEnvelopeReceipt {
    pub id: [u8; 32],
    pub boot_epoch: u64,
    pub seq: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PendingHeadersPage {
    pub headers: Vec<BlindEnvelopeHeaderV1>,
    pub boot_epoch: u64,
    pub earliest_available_seq: u64,
    pub next_seq: u64,
    pub has_more: bool,
}

struct StoredEnvelopeEntry {
    header: BlindEnvelopeHeaderV1,
    parent_domain: AccessDomainId,
    retain_until_ms: u64,
    size_bytes: u64,
    uploader: Option<DeviceId>,
    inline_bytes: Option<Vec<u8>>,
}

pub(crate) struct BlindMailboxStore {
    config: BlindMailboxConfig,
    boot_epoch: u64,
    envelopes: BTreeMap<BlindEnvelopeId, StoredEnvelopeEntry>,
    domain_seqs: BTreeMap<AccessDomainId, BTreeMap<u64, BlindEnvelopeId>>,
    domain_evicted_through: BTreeMap<AccessDomainId, u64>,
    next_seq: u64,
    used_bytes: u64,
}

impl BlindMailboxStore {
    pub(crate) fn open(config: BlindMailboxConfig, now_ms: u64) -> Result<Self, RuntimeError> {
        #[cfg_attr(
            target_arch = "wasm32",
            expect(
                unused_mut,
                reason = "only native mutates store during disk epoch/reload"
            )
        )]
        let mut store = Self {
            config,
            boot_epoch: 1,
            envelopes: BTreeMap::new(),
            domain_seqs: BTreeMap::new(),
            domain_evicted_through: BTreeMap::new(),
            next_seq: 1,
            used_bytes: 0,
        };
        #[cfg(not(target_arch = "wasm32"))]
        {
            if store.is_durable_custody() {
                store.boot_epoch = store.bump_disk_boot_epoch()?;
                store.reload_from_disk(now_ms)?;
            }
        }
        #[cfg(target_arch = "wasm32")]
        let _ = now_ms;
        Ok(store)
    }

    pub(crate) fn storage_class(&self) -> StorageClass {
        self.config.local_storage_class()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn boot_epoch(&self) -> u64 {
        self.boot_epoch
    }

    /// True only when custody envelopes are durably persisted on disk and storage class is non-ephemeral.
    pub(crate) fn is_durable_custody(&self) -> bool {
        self.config.local_storage_class() != StorageClass::Ephemeral
    }

    pub(crate) fn effective_quota_bytes(&self) -> u64 {
        if let Some(explicit) = self.config.quota_bytes {
            return explicit;
        }
        #[cfg(all(not(target_arch = "wasm32"), unix))]
        if let Some(ref root) = self.config.storage_dir
            && let Ok(stat) = rustix::fs::statvfs(root)
        {
            let avail = stat.f_bavail.saturating_mul(stat.f_frsize);
            return compute_elastic_quota(
                avail,
                self.used_bytes,
                self.config.max_quota_bytes,
                self.config.min_disk_free_bytes,
            );
        }
        DEFAULT_BLIND_MAILBOX_FALLBACK_QUOTA_BYTES.min(self.config.max_quota_bytes)
    }

    pub(crate) fn stats(&self) -> BlindMailboxStats {
        BlindMailboxStats {
            envelope_count: self.envelopes.len(),
            used_bytes: self.used_bytes,
            quota_bytes: self.effective_quota_bytes(),
            boot_epoch: self.boot_epoch,
            storage_class: self.storage_class(),
            is_durable_custody: self.is_durable_custody(),
        }
    }

    fn earliest_available_seq(&self, parent_domain: AccessDomainId) -> u64 {
        self.domain_evicted_through
            .get(&parent_domain)
            .copied()
            .map_or(1, |evicted| evicted.saturating_add(1))
    }

    fn compute_retain_until_ms(
        &self,
        wire_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<u64, BlindRejectReason> {
        if wire_expires_at_ms == 0 || wire_expires_at_ms <= now_ms {
            return Err(BlindRejectReason::InvalidEnvelope);
        }
        let max_retain = now_ms.saturating_add(self.config.default_ttl_secs.saturating_mul(1000));
        let retain_until_ms = wire_expires_at_ms.min(max_retain);
        if retain_until_ms <= now_ms {
            return Err(BlindRejectReason::InvalidEnvelope);
        }
        Ok(retain_until_ms)
    }

    pub(crate) fn store_envelope(
        &mut self,
        envelope: BlindEnvelopeV1,
        uploader: Option<DeviceId>,
        now_ms: u64,
    ) -> Result<StoredEnvelopeReceipt, BlindRejectReason> {
        if !self.is_durable_custody() {
            return Err(BlindRejectReason::NotCustodian);
        }
        if envelope.ciphertext.len() > MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES {
            return Err(BlindRejectReason::PayloadTooLarge);
        }
        self.sweep_expired(now_ms);
        if let Some(existing) = self.envelopes.get(&envelope.envelope_id) {
            return Ok(StoredEnvelopeReceipt {
                id: *envelope.envelope_id.as_bytes(),
                boot_epoch: self.boot_epoch,
                seq: existing.header.seq,
                expires_at_ms: existing.retain_until_ms,
            });
        }
        // IMPORTANT: never mutate `envelope.expires_at_ms` because it is bound inside the AEAD/HPKE AAD.
        let retain_until_ms = self.compute_retain_until_ms(envelope.expires_at_ms, now_ms)?;

        let canonical = envelope.to_canonical_bytes();
        let entry_size =
            u64::try_from(canonical.len()).map_err(|_| BlindRejectReason::PayloadTooLarge)?;
        self.ensure_capacity_for(entry_size)?;

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let header = envelope.header(seq);
        let inline_bytes = self.persist_bytes(envelope.envelope_id.as_bytes(), &canonical)?;

        self.domain_seqs
            .entry(envelope.parent_domain)
            .or_default()
            .insert(seq, envelope.envelope_id);
        self.envelopes.insert(
            envelope.envelope_id,
            StoredEnvelopeEntry {
                header,
                parent_domain: envelope.parent_domain,
                retain_until_ms,
                size_bytes: entry_size,
                uploader,
                inline_bytes,
            },
        );
        self.used_bytes = self.used_bytes.saturating_add(entry_size);
        Ok(StoredEnvelopeReceipt {
            id: *envelope.envelope_id.as_bytes(),
            boot_epoch: self.boot_epoch,
            seq,
            expires_at_ms: retain_until_ms,
        })
    }

    pub(crate) fn list_pending_headers(
        &mut self,
        parent_domain: AccessDomainId,
        after_seq: u64,
        limit: u16,
        now_ms: u64,
    ) -> Result<PendingHeadersPage, BlindRejectReason> {
        if !self.is_durable_custody() {
            return Err(BlindRejectReason::NotCustodian);
        }
        self.sweep_expired(now_ms);
        let earliest_available_seq = self.earliest_available_seq(parent_domain);
        let max_items = usize::from(limit).clamp(1, MAX_BLIND_PULL_BATCH);
        let Some(seqs) = self.domain_seqs.get(&parent_domain) else {
            return Ok(PendingHeadersPage {
                headers: Vec::new(),
                boot_epoch: self.boot_epoch,
                earliest_available_seq,
                next_seq: after_seq,
                has_more: false,
            });
        };
        let mut headers = Vec::new();
        let mut last_seq = after_seq;
        let mut has_more = false;
        let start = after_seq.saturating_add(1);
        for (&seq, &env_id) in seqs.range(start..) {
            let Some(entry) = self.envelopes.get(&env_id) else {
                continue;
            };
            if headers.len() >= max_items {
                has_more = true;
                break;
            }
            headers.push(entry.header.clone());
            last_seq = seq;
        }
        Ok(PendingHeadersPage {
            headers,
            boot_epoch: self.boot_epoch,
            earliest_available_seq,
            next_seq: last_seq,
            has_more,
        })
    }

    pub(crate) fn envelope_domain(&self, id: &BlindEnvelopeId) -> Option<AccessDomainId> {
        self.envelopes.get(id).map(|e| e.parent_domain)
    }

    pub(crate) fn get_envelope(
        &mut self,
        id: BlindEnvelopeId,
        now_ms: u64,
    ) -> Result<Option<BlindEnvelopeV1>, BlindRejectReason> {
        if !self.is_durable_custody() {
            return Err(BlindRejectReason::NotCustodian);
        }
        self.sweep_expired(now_ms);
        let Some(entry) = self.envelopes.get(&id) else {
            return Ok(None);
        };
        let Some(bytes) = self.load_bytes(id.as_bytes(), entry.inline_bytes.as_deref()) else {
            return Ok(None);
        };
        Ok(BlindEnvelopeV1::from_canonical_bytes(&bytes).ok())
    }

    pub(crate) fn sweep_expired(&mut self, now_ms: u64) {
        let expired_envs: Vec<BlindEnvelopeId> = self
            .envelopes
            .iter()
            .filter(|(_, e)| e.retain_until_ms <= now_ms)
            .map(|(id, _)| *id)
            .collect();
        for id in expired_envs {
            self.remove_envelope(id);
        }
    }

    fn ensure_capacity_for(&mut self, needed: u64) -> Result<(), BlindRejectReason> {
        let quota = self.effective_quota_bytes();
        if quota == 0 || needed > quota {
            return Err(BlindRejectReason::QuotaExceeded);
        }
        while self.used_bytes.saturating_add(needed) > quota {
            let Some(victim) = self.pick_eviction_victim() else {
                return Err(BlindRejectReason::QuotaExceeded);
            };
            self.remove_envelope(victim);
        }
        Ok(())
    }

    fn pick_eviction_victim(&self) -> Option<BlindEnvelopeId> {
        let mut bucket_bytes: BTreeMap<(AccessDomainId, Option<DeviceId>), u64> = BTreeMap::new();
        for entry in self.envelopes.values() {
            let bucket = bucket_bytes
                .entry((entry.parent_domain, entry.uploader))
                .or_insert(0);
            *bucket = bucket.saturating_add(entry.size_bytes);
        }
        let (target_bucket, _) = bucket_bytes
            .into_iter()
            .max_by(|(k1, v1), (k2, v2)| v1.cmp(v2).then_with(|| k1.cmp(k2)))?;

        self.envelopes
            .iter()
            .filter(|(_, e)| (e.parent_domain, e.uploader) == target_bucket)
            .min_by_key(|(_, e)| (e.retain_until_ms, e.header.seq))
            .map(|(id, _)| *id)
    }

    fn remove_envelope(&mut self, id: BlindEnvelopeId) {
        if let Some(entry) = self.envelopes.remove(&id) {
            self.used_bytes = self.used_bytes.saturating_sub(entry.size_bytes);
            let evicted = self
                .domain_evicted_through
                .entry(entry.parent_domain)
                .or_insert(0);
            *evicted = (*evicted).max(entry.header.seq);
            if let Some(seqs) = self.domain_seqs.get_mut(&entry.parent_domain) {
                seqs.remove(&entry.header.seq);
                if seqs.is_empty() {
                    self.domain_seqs.remove(&entry.parent_domain);
                }
            }
            self.delete_disk_file(id.as_bytes());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn bump_disk_boot_epoch(&self) -> Result<u64, RuntimeError> {
        use std::io::Write;
        let Some(ref root) = self.config.storage_dir else {
            return Ok(1);
        };
        std::fs::create_dir_all(root)?;
        let epoch_path = root.join("boot_epoch");
        let tmp_path = root.join("boot_epoch.tmp");
        let prev = std::fs::read_to_string(&epoch_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let next = prev.saturating_add(1).max(1);
        let mut file = std::fs::File::create(&tmp_path)?;
        file.write_all(next.to_string().as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, &epoch_path)?;
        Ok(next)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn reload_from_disk(&mut self, now_ms: u64) -> Result<(), RuntimeError> {
        let Some(ref root) = self.config.storage_dir else {
            return Ok(());
        };
        let env_dir = root.join("env");
        std::fs::create_dir_all(&env_dir)?;
        let max_retain = now_ms.saturating_add(self.config.default_ttl_secs.saturating_mul(1000));

        for item in std::fs::read_dir(&env_dir)? {
            let Ok(entry) = item else {
                continue;
            };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("bin") {
                if path.extension().and_then(|e| e.to_str()) == Some("tmp") {
                    remove_if_exists(&path);
                }
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(env) = BlindEnvelopeV1::from_canonical_bytes(&bytes) else {
                remove_if_exists(&path);
                continue;
            };
            let expected_name = format!("{}.bin", encode_hex_32(env.envelope_id.as_bytes()));
            let retain_until_ms = env.expires_at_ms.min(max_retain);
            if path.file_name().and_then(|n| n.to_str()) != Some(expected_name.as_str())
                || retain_until_ms <= now_ms
            {
                remove_if_exists(&path);
                continue;
            }
            let size_bytes = bytes.len() as u64;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.domain_seqs
                .entry(env.parent_domain)
                .or_default()
                .insert(seq, env.envelope_id);
            self.envelopes.insert(
                env.envelope_id,
                StoredEnvelopeEntry {
                    header: env.header(seq),
                    parent_domain: env.parent_domain,
                    retain_until_ms,
                    size_bytes,
                    uploader: None,
                    inline_bytes: None,
                },
            );
            self.used_bytes = self.used_bytes.saturating_add(size_bytes);
        }
        Ok(())
    }

    fn persist_bytes(
        &self,
        id: &[u8; 32],
        bytes: &[u8],
    ) -> Result<Option<Vec<u8>>, BlindRejectReason> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref root) = self.config.storage_dir {
            use std::io::Write;
            let dir = root.join("env");
            std::fs::create_dir_all(&dir).map_err(|_| BlindRejectReason::QuotaExceeded)?;
            let hex_id = encode_hex_32(id);
            let tmp = dir.join(format!("{hex_id}.tmp"));
            let dst = dir.join(format!("{hex_id}.bin"));
            let mut file =
                std::fs::File::create(&tmp).map_err(|_| BlindRejectReason::QuotaExceeded)?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| BlindRejectReason::QuotaExceeded)?;
            std::fs::rename(&tmp, &dst).map_err(|_| BlindRejectReason::QuotaExceeded)?;
            return Ok(None);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = id;
        Ok(Some(bytes.to_vec()))
    }

    fn load_bytes(&self, id: &[u8; 32], inline: Option<&[u8]>) -> Option<Vec<u8>> {
        if let Some(bytes) = inline {
            return Some(bytes.to_vec());
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref root) = self.config.storage_dir {
            let path = root.join("env").join(format!("{}.bin", encode_hex_32(id)));
            return std::fs::read(path).ok();
        }
        #[cfg(target_arch = "wasm32")]
        let _ = id;
        None
    }

    fn delete_disk_file(&self, id: &[u8; 32]) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref root) = self.config.storage_dir {
            let path = root.join("env").join(format!("{}.bin", encode_hex_32(id)));
            remove_if_exists(&path);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = id;
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn encode_hex_32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in bytes {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing formatted hex byte into in-memory String cannot fail"
        )]
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(not(target_arch = "wasm32"))]
fn remove_if_exists(path: &std::path::Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup of expired, evicted, or malformed blind depot cache file"
    )]
    let _ = std::fs::remove_file(path);
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use protocol_crypto::{
        DeviceSigningKey, EntropySource, EntropyUnavailable, HpkeReceivingKey, PhaseSecret,
        derive_domain_blind_bucket_key, open_blind_envelope, open_group_blind_envelope,
        seal_blind_envelope, seal_group_blind_envelope,
    };
    use protocol_types::UserId;
    use protocol_types::blind_mailbox::{
        BlindEnvelopeAccessV1, BlindNamespaceV1, BlindPayloadV1, SYS_TOPIC_DOMAIN_DELTA_CAPSULE,
        SealedEnvelopeKeySlotV1,
    };

    use sha2::{Digest, Sha256};

    use super::*;

    struct TestEntropy(u64);

    impl EntropySource for TestEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            self.0 += 1;
            let mut hasher = Sha256::new();
            hasher.update(b"blind-store-test-entropy");
            hasher.update(self.0.to_le_bytes());
            output.copy_from_slice(&hasher.finalize());
            Ok(())
        }
    }

    fn mk_env(id_byte: u8, domain_byte: u8, expires_at_ms: u64, size: usize) -> BlindEnvelopeV1 {
        BlindEnvelopeV1 {
            envelope_id: BlindEnvelopeId::from_bytes([id_byte; 32]),
            parent_domain: AccessDomainId::from_bytes([domain_byte; 32]),
            access: BlindEnvelopeAccessV1::KeySlots(vec![SealedEnvelopeKeySlotV1 {
                encapsulated: [1; 32],
                wrapped_dek: [2; 48],
            }]),
            created_at_ms: 1_000,
            expires_at_ms,
            nonce: [3; 24],
            ciphertext: vec![0x42; size],
        }
    }

    #[test]
    fn elastic_quota_respects_25_percent_cap_and_free_space_floor() {
        let gib = 1024 * 1024 * 1024;
        assert_eq!(
            compute_elastic_quota(500 * gib, 0, 64 * gib, 4 * gib),
            64 * gib
        );
        assert_eq!(
            compute_elastic_quota(40 * gib, 0, 64 * gib, 4 * gib),
            10 * gib
        );
        assert_eq!(compute_elastic_quota(5 * gib, 0, 64 * gib, 4 * gib), gib);
        assert_eq!(
            compute_elastic_quota(3 * gib, 512 * 1024 * 1024, 64 * gib, 4 * gib),
            512 * 1024 * 1024
        );
    }

    #[test]
    fn local_ttl_cap_preserves_wire_expires_at_ms_and_aead_validity() {
        let mut entropy = TestEntropy(1);
        let sender_signer = DeviceSigningKey::generate(&mut entropy).expect("signer");
        let recipient_key = HpkeReceivingKey::generate(&mut entropy).expect("recipient");
        let domain = AccessDomainId::from_bytes([0x12; 32]);
        let conv_domain = AccessDomainId::from_bytes([0x34; 32]);
        let env = seal_blind_envelope(
            domain,
            UserId::from_bytes([0x01; 32]),
            &sender_signer,
            UserId::from_bytes([0x02; 32]),
            &[recipient_key.public_key()],
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.chat".into()),
                topic: "dm".into(),
                data: b"aad-intact".to_vec(),
            },
            10_000,
            60_000,
            &mut entropy,
        )
        .expect("seal");
        let bucket_key =
            derive_domain_blind_bucket_key(conv_domain, &PhaseSecret::from_bytes([0x55; 32]));
        let group_env = seal_group_blind_envelope(
            domain,
            conv_domain,
            UserId::from_bytes([0x01; 32]),
            &sender_signer,
            &bucket_key,
            1,
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::System,
                topic: SYS_TOPIC_DOMAIN_DELTA_CAPSULE.into(),
                data: b"group-aad-intact".to_vec(),
            },
            10_000,
            60_000,
            &mut entropy,
        )
        .expect("seal group");

        let dir = tempfile_dir("aad-ttl");
        let cfg = BlindMailboxConfig {
            storage_dir: Some(dir.clone()),
            quota_bytes: Some(1024 * 1024),
            max_quota_bytes: 1024 * 1024,
            min_disk_free_bytes: 0,
            default_ttl_secs: 5,
            storage_class: None,
        };
        let mut store = BlindMailboxStore::open(cfg, 10_000).expect("open");
        assert_eq!(store.boot_epoch(), 1);
        assert_eq!(store.storage_class(), StorageClass::Durable);

        let receipt = store
            .store_envelope(env.clone(), None, 10_000)
            .expect("store");
        assert_eq!(receipt.expires_at_ms, 15_000);
        assert_eq!(receipt.boot_epoch, 1);
        assert_eq!(receipt.seq, 1);
        let group_receipt = store
            .store_envelope(group_env.clone(), None, 10_000)
            .expect("store group");
        assert_eq!(group_receipt.expires_at_ms, 15_000);
        assert_eq!(group_receipt.seq, 2);

        let retrieved = store
            .get_envelope(env.envelope_id, 12_000)
            .expect("get")
            .expect("still retained");
        assert_eq!(retrieved.expires_at_ms, env.expires_at_ms);
        let opened = open_blind_envelope(&recipient_key, &retrieved).expect("AEAD must still pass");
        assert_eq!(opened.body.envelope_id, env.envelope_id);

        let retrieved_group = store
            .get_envelope(group_env.envelope_id, 12_000)
            .expect("get group")
            .expect("group retained");
        assert_eq!(retrieved_group.expires_at_ms, group_env.expires_at_ms);
        let opened_group = open_group_blind_envelope(conv_domain, &bucket_key, 1, &retrieved_group)
            .expect("group AEAD must still pass");
        assert_eq!(opened_group.body.envelope_id, group_env.envelope_id);

        // Once local retain_until passes, custodian sweeps them and advances earliest_available_seq.
        assert_eq!(store.get_envelope(env.envelope_id, 15_000), Ok(None));
        assert_eq!(store.get_envelope(group_env.envelope_id, 15_000), Ok(None));
        let page = store
            .list_pending_headers(domain, 0, 10, 15_000)
            .expect("list");
        assert_eq!(page.earliest_available_seq, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_store_increments_boot_epoch_reloads_and_expires_by_ttl() {
        let dir = tempfile_dir("ttl-reload");
        let cfg = BlindMailboxConfig {
            storage_dir: Some(dir.clone()),
            quota_bytes: Some(1024 * 1024),
            max_quota_bytes: 1024 * 1024,
            min_disk_free_bytes: 0,
            default_ttl_secs: DEFAULT_BLIND_TTL_SECS,
            storage_class: Some(StorageClass::AlwaysOn),
        };
        let env = mk_env(0x11, 0x22, 100_000, 128);
        let env_id = env.envelope_id;
        let domain = env.parent_domain;

        let mut store = BlindMailboxStore::open(cfg.clone(), 5_000).expect("open");
        assert_eq!(store.boot_epoch(), 1);
        assert_eq!(store.storage_class(), StorageClass::AlwaysOn);
        store
            .store_envelope(env.clone(), Some(DeviceId::from_bytes([0x99; 32])), 5_000)
            .expect("store");
        assert_eq!(store.stats().envelope_count, 1);

        let mut reopened = BlindMailboxStore::open(cfg, 6_000).expect("reopen");
        assert_eq!(reopened.boot_epoch(), 2);
        assert_eq!(reopened.stats().envelope_count, 1);
        assert_eq!(reopened.get_envelope(env_id, 6_000), Ok(Some(env)));

        let disk_file = dir
            .join("env")
            .join(format!("{}.bin", encode_hex_32(env_id.as_bytes())));
        assert!(disk_file.exists());

        // TTL expiry sweeps both in-memory index and physical `.bin` file.
        let page = reopened
            .list_pending_headers(domain, 0, 10, 100_000)
            .expect("headers");
        assert!(page.headers.is_empty());
        assert_eq!(page.boot_epoch, 2);
        assert_eq!(page.earliest_available_seq, 2);
        assert_eq!(reopened.stats().envelope_count, 0);
        assert_eq!(reopened.stats().used_bytes, 0);
        assert!(!disk_file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pressure_eviction_targets_largest_uploader_and_tracks_earliest_seq() {
        let dir = tempfile_dir("evict-heavy");
        let heavy_peer = Some(DeviceId::from_bytes([0xaa; 32]));
        let normal_peer = Some(DeviceId::from_bytes([0xbb; 32]));
        let cfg = BlindMailboxConfig {
            storage_dir: Some(dir.clone()),
            quota_bytes: Some(1400),
            max_quota_bytes: 1400,
            min_disk_free_bytes: 0,
            default_ttl_secs: DEFAULT_BLIND_TTL_SECS,
            storage_class: None,
        };
        let mut store = BlindMailboxStore::open(cfg, 1_000).expect("open");
        let small = mk_env(1, 0x10, 50_000, 128);
        let big1 = mk_env(2, 0x10, 50_000, 450);
        let big2 = mk_env(3, 0x10, 60_000, 450);

        store
            .store_envelope(small.clone(), normal_peer, 1_000)
            .expect("small");
        store
            .store_envelope(big1.clone(), heavy_peer, 1_000)
            .expect("big1");
        store
            .store_envelope(big2.clone(), heavy_peer, 1_000)
            .expect("big2");
        assert!(
            store
                .get_envelope(small.envelope_id, 1_000)
                .expect("get small")
                .is_some()
        );
        assert!(
            store
                .get_envelope(big1.envelope_id, 1_000)
                .expect("get big1")
                .is_none()
        );
        assert!(
            store
                .get_envelope(big2.envelope_id, 1_000)
                .expect("get big2")
                .is_some()
        );
        // big1 (seq = 2) was evicted so earliest_available_seq advanced to 3.
        let page = store
            .list_pending_headers(AccessDomainId::from_bytes([0x10; 32]), 0, 10, 1_000)
            .expect("page");
        assert_eq!(page.earliest_available_seq, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_durable_store_rejects_custody_with_not_custodian() {
        let cfg = BlindMailboxConfig {
            storage_dir: None,
            quota_bytes: Some(1024 * 1024),
            max_quota_bytes: 1024 * 1024,
            min_disk_free_bytes: 0,
            default_ttl_secs: DEFAULT_BLIND_TTL_SECS,
            storage_class: None,
        };
        let mut store = BlindMailboxStore::open(cfg, 1_000).expect("open");
        assert!(!store.is_durable_custody());
        assert_eq!(store.storage_class(), StorageClass::Ephemeral);
        let env = mk_env(9, 0x10, 50_000, 64);
        assert_eq!(
            store.store_envelope(env.clone(), None, 1_000),
            Err(BlindRejectReason::NotCustodian)
        );
        assert_eq!(
            store.list_pending_headers(env.parent_domain, 0, 10, 1_000),
            Err(BlindRejectReason::NotCustodian)
        );
        assert_eq!(
            store.get_envelope(env.envelope_id, 1_000),
            Err(BlindRejectReason::NotCustodian)
        );
    }

    fn tempfile_dir(label: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        path.push(format!("noosalt-blind-{label}-{nanos}"));
        path
    }
}
