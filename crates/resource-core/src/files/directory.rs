use std::collections::BTreeMap;

use resource_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use resource_types::{
    CanonicalSet, EntryId, EntryName, FactId, ResourceId, ResourceKind, ResourceRef,
};

use crate::RuleError;
use crate::authority::SealBasis;

use super::{OpenedResourceFact, ResourceHistory, ResourceMetadata};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectoryChange {
    Initialize,
    /// The entry ID is freshly random. Its target cannot be changed by a rename.
    Create {
        entry: EntryId,
        name: EntryName,
        target: ResourceRef,
    },
    /// Replace only the named versions observed in this fact's causal past.
    Rename {
        entry: EntryId,
        observed: CanonicalSet<FactId>,
        name: EntryName,
    },
    /// Remove only observed live name versions, never unknown concurrent ones.
    Remove {
        entry: EntryId,
        observed: CanonicalSet<FactId>,
    },
}

impl DirectoryChange {
    fn observed(&self) -> &[FactId] {
        match self {
            Self::Rename { observed, .. } | Self::Remove { observed, .. } => observed.as_slice(),
            _ => &[],
        }
    }
}

impl WireValue for DirectoryChange {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Initialize => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Create {
                entry,
                name,
                target,
            } => {
                encoder.array(4);
                encoder.unsigned(1);
                entry.encode(encoder);
                name.encode(encoder);
                target.encode(encoder);
            }
            Self::Rename {
                entry,
                observed,
                name,
            } => {
                encoder.array(4);
                encoder.unsigned(2);
                entry.encode(encoder);
                observed.encode(encoder);
                name.encode(encoder);
            }
            Self::Remove { entry, observed } => {
                encoder.array(3);
                encoder.unsigned(3);
                entry.encode(encoder);
                observed.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (1, 0) => Ok(Self::Initialize),
            (4, 1) => Ok(Self::Create {
                entry: EntryId::decode(decoder)?,
                name: EntryName::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
            }),
            (4, 2) => Ok(Self::Rename {
                entry: EntryId::decode(decoder)?,
                observed: CanonicalSet::decode(decoder)?,
                name: EntryName::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::Remove {
                entry: EntryId::decode(decoder)?,
                observed: CanonicalSet::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EntryLineage {
    entry: EntryId,
    creation: FactId,
    target: ResourceRef,
}

/// One entry creation, including its concurrent live names. Empty `versions`
/// means removed; its identity and target remain available for recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    lineage: EntryLineage,
    versions: BTreeMap<FactId, EntryName>,
}

impl DirectoryEntry {
    pub fn id(&self) -> EntryId {
        self.lineage.entry
    }

    pub fn creation(&self) -> FactId {
        self.lineage.creation
    }

    pub fn target(&self) -> ResourceRef {
        self.lineage.target
    }

    pub fn versions(&self) -> &BTreeMap<FactId, EntryName> {
        &self.versions
    }

    pub fn is_removed(&self) -> bool {
        self.versions.is_empty()
    }
}

/// Deterministic metadata only, including removed entries. Entries are ordered
/// by (EntryId, creation FactId), names by FactId; ordering selects no winner.
/// Neither this snapshot nor its references are capabilities to read targets.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirectoryView {
    entries: Vec<DirectoryEntry>,
}

impl DirectoryView {
    pub fn entries(&self) -> &[DirectoryEntry] {
        &self.entries
    }

    pub fn entry(&self, id: EntryId) -> Result<Option<&DirectoryEntry>, RuleError> {
        let start = self.entries.partition_point(|entry| entry.id() < id);
        let end = self.entries.partition_point(|entry| entry.id() <= id);
        match &self.entries[start..end] {
            [] => Ok(None),
            [entry] => Ok(Some(entry)),
            _ => Err(RuleError::AmbiguousEntry),
        }
    }

    pub fn resolve_name(&self, name: &EntryName) -> Result<Option<&DirectoryEntry>, RuleError> {
        let mut matches = self
            .entries
            .iter()
            .filter(|entry| entry.versions.values().any(|value| value == name));
        let first = matches.next();
        if matches.next().is_some() {
            return Err(RuleError::AmbiguousEntry);
        }
        Ok(first)
    }
}

impl ResourceHistory {
    pub(super) fn validate_directory(
        &self,
        fact: &OpenedResourceFact,
    ) -> Result<Option<EntryLineage>, RuleError> {
        let body = fact.body();
        let ResourceMetadata::Directory(change) = &body.metadata else {
            return Ok(None);
        };
        if matches!(change, DirectoryChange::Initialize) {
            return if body.is_genesis() {
                Ok(None)
            } else {
                Err(RuleError::InvalidDirectoryMetadata)
            };
        }
        if body.is_genesis() {
            return Err(RuleError::InvalidDirectoryMetadata);
        }
        let past = self.causal_past(&body.parents)?;
        if let DirectoryChange::Create { entry, target, .. } = change {
            // Looking only at declared ancestry avoids first-arrival wins when
            // two independent creations happen to reuse an entry ID.
            if past.iter().any(|id| {
                self.facts[id]
                    .entry
                    .is_some_and(|value| value.entry == *entry)
            }) {
                return Err(RuleError::InvalidDirectoryMetadata);
            }
            return Ok(Some(EntryLineage {
                entry: *entry,
                creation: fact.id(),
                target: *target,
            }));
        }
        let (DirectoryChange::Rename {
            entry, observed, ..
        }
        | DirectoryChange::Remove { entry, observed }) = change
        else {
            unreachable!()
        };
        if observed.as_slice().is_empty() {
            return Err(RuleError::InvalidDirectoryMetadata);
        }
        let mut lineage = None;
        for id in observed.as_slice() {
            if !past.contains(id) {
                return Err(RuleError::InvalidDirectoryMetadata);
            }
            let previous = &self.facts[id];
            if !matches!(
                previous.fact.body().metadata,
                ResourceMetadata::Directory(
                    DirectoryChange::Create { .. } | DirectoryChange::Rename { .. }
                )
            ) {
                return Err(RuleError::InvalidDirectoryMetadata);
            }
            let origin = previous.entry.unwrap();
            if origin.entry != *entry || lineage.is_some_and(|value| value != origin) {
                return Err(RuleError::InvalidDirectoryMetadata);
            }
            lineage = Some(origin);
        }
        if past.iter().any(|id| {
            let ResourceMetadata::Directory(previous) = &self.facts[id].fact.body().metadata else {
                return false;
            };
            previous
                .observed()
                .iter()
                .any(|id| observed.as_slice().binary_search(id).is_ok())
        }) {
            return Err(RuleError::InvalidDirectoryMetadata);
        }
        Ok(lineage)
    }

    pub(crate) fn directory_view(
        &self,
        resource: ResourceId,
        basis: SealBasis<'_>,
    ) -> Result<DirectoryView, RuleError> {
        let history = self.ordered_history(resource, ResourceKind::Directory, basis)?;
        let mut entries: BTreeMap<_, DirectoryEntry> = BTreeMap::new();
        for id in history {
            let validated = &self.facts[&id];
            let ResourceMetadata::Directory(change) = &validated.fact.body().metadata else {
                unreachable!()
            };
            if matches!(change, DirectoryChange::Initialize) {
                continue;
            }
            let lineage = validated.entry.unwrap();
            let entry = entries
                .entry((lineage.entry, lineage.creation))
                .or_insert_with(|| DirectoryEntry {
                    lineage,
                    versions: BTreeMap::new(),
                });
            for observed in change.observed() {
                entry.versions.remove(observed);
            }
            if let DirectoryChange::Create { name, .. } | DirectoryChange::Rename { name, .. } =
                change
            {
                entry.versions.insert(id, name.clone());
            }
        }
        Ok(DirectoryView {
            entries: entries.into_values().collect(),
        })
    }
}
