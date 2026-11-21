use std::collections::BTreeMap;

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{FactId, FileFetchId, ResourceRef};
use replica_kernel::Subject;

use crate::{IntentError, ReplicaBodyRound, ReplicaBodySelection};

mod pending;
use pending::PendingFetches;
mod changes;
pub(crate) use changes::FetchChanges;
pub use changes::FileFetchChanged;

/// A fixed private wish, not permission to obtain metadata, secrets or bodies.
/// Reopening must independently qualify this exact version and selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileFetchIntent {
    pub target: ResourceRef,
    pub version: FactId,
    pub selection: ReplicaBodySelection,
}

impl FileFetchIntent {
    fn consistent(&self) -> bool {
        !matches!(&self.selection, ReplicaBodySelection::Range(range) if range.start > range.end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileFetchPhase {
    Pending,
    /// This selection passed the original body validator and publication path
    /// in the past. Cache bytes may since have been evicted or lost. This is
    /// not current availability, a saved original or an offline/backup promise.
    Acquired,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileFetchStatus {
    pub id: FileFetchId,
    pub intent: FileFetchIntent,
    pub phase: FileFetchPhase,
}

/// Runtime ownership only. All object work uses the original receiver round;
/// dropping it releases runtime demand/leases, not the durable wish. No body
/// credentials, keys, connections or traversal state are serialized.
#[must_use = "finish or drop the runtime round; cancel the intent separately"]
pub struct FileFetchRound<'a> {
    pub(crate) id: FileFetchId,
    pub(crate) round: ReplicaBodyRound<'a>,
}

impl<'a> FileFetchRound<'a> {
    pub fn id(&self) -> FileFetchId {
        self.id
    }

    pub fn round(&self) -> &ReplicaBodyRound<'a> {
        &self.round
    }

    pub fn round_mut(&mut self) -> &mut ReplicaBodyRound<'a> {
        &mut self.round
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FetchBinding {
    pub subject: Subject,
    pub status: FileFetchStatus,
}

impl WireValue for FetchBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.status.id.encode(encoder);
        self.status.intent.target.encode(encoder);
        self.status.intent.version.encode(encoder);
        self.status.intent.selection.encode(encoder);
        encoder.unsigned(match self.status.phase {
            FileFetchPhase::Pending => 0,
            FileFetchPhase::Acquired => 1,
            FileFetchPhase::Cancelled => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let binding = Self {
            subject: Subject::decode(decoder)?,
            status: FileFetchStatus {
                id: FileFetchId::decode(decoder)?,
                intent: FileFetchIntent {
                    target: ResourceRef::decode(decoder)?,
                    version: FactId::decode(decoder)?,
                    selection: ReplicaBodySelection::decode(decoder)?,
                },
                phase: match decoder.unsigned()? {
                    0 => FileFetchPhase::Pending,
                    1 => FileFetchPhase::Acquired,
                    2 => FileFetchPhase::Cancelled,
                    _ => return Err(DecodeError::UnsupportedProfile),
                },
            },
        };
        Ok(binding)
    }
}

/// Rebuilt only from the authenticated session journal, not a second task log
/// or an object-presence index. Pending enumeration touches no completed work.
#[derive(Default)]
pub(crate) struct FetchIndex {
    entries: BTreeMap<Subject, BTreeMap<FileFetchId, FileFetchStatus>>,
    pending: BTreeMap<Subject, PendingFetches>,
}

impl FetchIndex {
    pub fn get(&self, subject: Subject, id: FileFetchId) -> Option<&FileFetchStatus> {
        self.entries.get(&subject)?.get(&id)
    }

    pub fn apply(&mut self, binding: &FetchBinding) -> Result<(), IntentError> {
        let new = &binding.status;
        if !new.intent.consistent()
            || match self.get(binding.subject, new.id) {
                None => new.phase != FileFetchPhase::Pending,
                Some(old) => {
                    old.intent != new.intent
                        || old.phase != FileFetchPhase::Pending
                        || new.phase == FileFetchPhase::Pending
                }
            }
        {
            return Err(IntentError::InvalidFileFetch);
        }
        self.entries
            .entry(binding.subject)
            .or_default()
            .insert(new.id, new.clone());
        let pending = self.pending.entry(binding.subject).or_default();
        if new.phase == FileFetchPhase::Pending {
            pending.insert(new.id);
        } else {
            pending.remove(new.id);
        }
        Ok(())
    }

    pub fn statuses(&self, subject: Subject) -> impl Iterator<Item = &FileFetchStatus> {
        self.entries
            .get(&subject)
            .into_iter()
            .flat_map(|entries| entries.values())
    }

    pub fn pending(&self, subject: Subject) -> impl Iterator<Item = &FileFetchStatus> {
        self.pending
            .get(&subject)
            .into_iter()
            .flat_map(move |pending| pending.ids().map(move |id| self.get(subject, id).unwrap()))
    }

    pub fn pending_count(&self, subject: Subject) -> usize {
        self.pending.get(&subject).map_or(0, PendingFetches::len)
    }

    pub fn next(&mut self, subject: Subject) -> Option<&FileFetchStatus> {
        let id = self.pending.get_mut(&subject)?.next()?;
        Some(self.get(subject, id).expect("pending fetch status"))
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(2);
        let total: usize = self.entries.values().map(BTreeMap::len).sum();
        encoder.array(total as u64);
        for (&subject, entries) in &self.entries {
            for status in entries.values() {
                FetchBinding {
                    subject,
                    status: status.clone(),
                }
                .encode(encoder);
            }
        }
        let non_empty_pending: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(&subject, pf)| {
                let ids = pf.fifo_ids();
                (!ids.is_empty()).then_some((subject, ids))
            })
            .collect();
        encoder.array(non_empty_pending.len() as u64);
        for (subject, ids) in non_empty_pending {
            encoder.array(2);
            subject.encode(encoder);
            encoder.array(ids.len() as u64);
            for id in ids {
                id.encode(encoder);
            }
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let count = decoder.array_len()?;
        let mut entries: BTreeMap<Subject, BTreeMap<FileFetchId, FileFetchStatus>> =
            BTreeMap::new();
        let mut expected_pending: BTreeMap<Subject, std::collections::BTreeSet<FileFetchId>> =
            BTreeMap::new();
        for _ in 0..count {
            let binding = FetchBinding::decode(decoder)?;
            if !binding.status.intent.consistent() {
                return Err(DecodeError::InvalidValue);
            }
            let subject_entries = entries.entry(binding.subject).or_default();
            if subject_entries.contains_key(&binding.status.id) {
                return Err(DecodeError::InvalidValue);
            }
            if binding.status.phase == FileFetchPhase::Pending {
                expected_pending
                    .entry(binding.subject)
                    .or_default()
                    .insert(binding.status.id);
            }
            subject_entries.insert(binding.status.id, binding.status);
        }
        let pending_count = decoder.array_len()?;
        let mut pending: BTreeMap<Subject, PendingFetches> = BTreeMap::new();
        for _ in 0..pending_count {
            decoder.array(2)?;
            let subject = Subject::decode(decoder)?;
            if pending.contains_key(&subject) {
                return Err(DecodeError::InvalidValue);
            }
            let id_count = decoder.array_len()?;
            let mut pf = PendingFetches::default();
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..id_count {
                let id = FileFetchId::decode(decoder)?;
                if !seen.insert(id) {
                    return Err(DecodeError::InvalidValue);
                }
                pf.insert(id);
            }
            if expected_pending.remove(&subject).as_ref() != Some(&seen) {
                return Err(DecodeError::InvalidValue);
            }
            pending.insert(subject, pf);
        }
        if !expected_pending.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { entries, pending })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_types::{AccessDomainId, DeviceId, ObjectId, ResourceId, UserId};

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn canonical_fetch_binding_and_terminal_transitions_are_closed() {
        let mut binding = FetchBinding {
            subject: Subject {
                user: UserId::from_bytes([1; 32]),
                device: DeviceId::from_bytes([2; 32]),
            },
            status: FileFetchStatus {
                id: FileFetchId::from_bytes([3; 32]),
                intent: FileFetchIntent {
                    target: ResourceRef {
                        domain: AccessDomainId::from_bytes([4; 32]),
                        resource: ResourceId::from_bytes([5; 32]),
                    },
                    version: FactId::from_object_id(ObjectId::from_bytes([6; 32])),
                    selection: ReplicaBodySelection::Range(0..1),
                },
                phase: FileFetchPhase::Pending,
            },
        };
        let mut expected = vec![0x87, 1, 0x82];
        for seed in 1..=6 {
            if seed == 4 {
                expected.push(0x82);
            }
            expected.extend_from_slice(&[0x58, 0x20]);
            expected.extend_from_slice(&[seed; 32]);
        }
        expected.extend_from_slice(&[0x83, 1, 0, 1, 0]);
        assert_eq!(binding.to_canonical_bytes(), expected);
        assert_eq!(
            FetchBinding::from_canonical_bytes(&expected),
            Ok(binding.clone())
        );
        for end in 0..expected.len() {
            assert!(FetchBinding::from_canonical_bytes(&expected[..end]).is_err());
        }
        for (offset, byte) in [(1, 2), (expected.len() - 1, 3), (expected.len() - 2, 0xff)] {
            let mut invalid = expected.clone();
            invalid[offset] = byte;
            assert!(FetchBinding::from_canonical_bytes(&invalid).is_err());
        }
        for terminal in [FileFetchPhase::Acquired, FileFetchPhase::Cancelled] {
            let mut index = FetchIndex::default();
            let mut invalid = binding.clone();
            invalid.status.phase = terminal;
            assert_eq!(index.apply(&invalid), Err(IntentError::InvalidFileFetch));
            index.apply(&binding).unwrap();
            assert_eq!(index.apply(&binding), Err(IntentError::InvalidFileFetch));
            let mut changed = invalid.clone();
            changed.status.intent.selection = ReplicaBodySelection::Full;
            assert_eq!(index.apply(&changed), Err(IntentError::InvalidFileFetch));
            index.apply(&invalid).unwrap();
            assert_eq!(index.pending(binding.subject).count(), 0);
            for phase in [
                FileFetchPhase::Pending,
                FileFetchPhase::Acquired,
                FileFetchPhase::Cancelled,
            ] {
                invalid.status.phase = phase;
                assert_eq!(index.apply(&invalid), Err(IntentError::InvalidFileFetch));
            }
        }
        binding.status.intent.selection = ReplicaBodySelection::Full;
        assert_eq!(
            FetchBinding::from_canonical_bytes(&binding.to_canonical_bytes()),
            Ok(binding)
        );
    }
}
