use std::collections::{BTreeMap, BTreeSet};

use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::{
    CanonicalSet, EntryId, EntryName, FactId, ProtocolProfileId, ResourceKind, ResourceRef, SpaceId,
};

use crate::RuleError;

use super::{OpenedResourceFact, ResourceHistory, ResourceHistoryBasis, ResourceMetadata};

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
    /// Bind a Space identifier and encrypted root name as genesis of `space.root_ref()`.
    InitializeSpace {
        space: SpaceId,
        name: EntryName,
    },
    /// Replace only observed live Space name versions in this root directory.
    RenameSpace {
        observed: CanonicalSet<FactId>,
        name: EntryName,
    },
}

impl DirectoryChange {
    fn observed(&self) -> &[FactId] {
        match self {
            Self::Rename { observed, .. }
            | Self::Remove { observed, .. }
            | Self::RenameSpace { observed, .. } => observed.as_slice(),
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
            Self::InitializeSpace { space, name } => {
                encoder.array(3);
                encoder.unsigned(4);
                space.encode(encoder);
                name.encode(encoder);
            }
            Self::RenameSpace { observed, name } => {
                encoder.array(3);
                encoder.unsigned(5);
                observed.encode(encoder);
                name.encode(encoder);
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
            (3, 4) => Ok(Self::InitializeSpace {
                space: SpaceId::decode(decoder)?,
                name: EntryName::decode(decoder)?,
            }),
            (3, 5) => Ok(Self::RenameSpace {
                observed: CanonicalSet::decode(decoder)?,
                name: EntryName::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Encrypted Space root header materialized from `InitializeSpace`/`RenameSpace`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceHeader {
    space: SpaceId,
    genesis: FactId,
    names: BTreeMap<FactId, EntryName>,
}

impl SpaceHeader {
    pub fn space(&self) -> SpaceId {
        self.space
    }

    pub fn genesis(&self) -> FactId {
        self.genesis
    }

    pub fn names(&self) -> &BTreeMap<FactId, EntryName> {
        &self.names
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EntryLineage {
    entry: EntryId,
    creation: FactId,
    target: ResourceRef,
}

/// One entry creation, including its concurrent live names. Empty `versions`
/// means removed; its identity, target and removed names remain available for recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    lineage: EntryLineage,
    versions: BTreeMap<FactId, EntryName>,
    removed_names: BTreeMap<FactId, EntryName>,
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

    pub fn removed_names(&self) -> &BTreeMap<FactId, EntryName> {
        &self.removed_names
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
    space: Option<SpaceHeader>,
    entries: Vec<DirectoryEntry>,
}

impl DirectoryView {
    pub fn space(&self) -> Option<&SpaceHeader> {
        self.space.as_ref()
    }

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
        genesis: FactId,
    ) -> Result<Option<EntryLineage>, RuleError> {
        let body = fact.body();
        let ResourceMetadata::Directory(change) = &body.metadata else {
            return Ok(None);
        };
        let target = ResourceRef {
            domain: body.domain,
            resource: body.resource,
        };
        self.validate_directory_change(target, genesis, Some(fact.id()), &body.parents, change)
    }

    pub(crate) fn validate_directory_proposal(
        &self,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: &CanonicalSet<FactId>,
        change: &DirectoryChange,
        basis: ResourceHistoryBasis<'_>,
    ) -> Result<(), RuleError> {
        if target.domain != basis.domain || target.resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        if parents.as_slice().is_empty() {
            if !matches!(
                change,
                DirectoryChange::Initialize | DirectoryChange::InitializeSpace { .. }
            ) {
                return Err(RuleError::InvalidDirectoryMetadata);
            }
            if let DirectoryChange::InitializeSpace { space, .. } = change
                && target != space.root_ref()
            {
                return Err(RuleError::InvalidDirectoryMetadata);
            }
            if self.contains_resource(target.domain, target.resource) {
                return Err(RuleError::ResourceAlreadyExists);
            }
            return Ok(());
        }
        let history = self.ordered_history(target.resource, ResourceKind::Directory, basis)?;
        for parent in parents.as_slice() {
            let previous = self.fact(*parent).ok_or(RuleError::MissingFact(*parent))?;
            let previous_body = previous.body();
            if previous_body.domain != target.domain || previous_body.resource != target.resource {
                return Err(RuleError::WrongScope);
            }
            if !matches!(previous_body.metadata, ResourceMetadata::Directory(_)) {
                return Err(RuleError::WrongResourceKind);
            }
            if !history.contains(parent) {
                return Err(RuleError::ClosedPhase);
            }
            if previous_body.profile != profile {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        let genesis = self.facts[&parents.as_slice()[0]].genesis;
        self.validate_directory_change(target, genesis, None, parents, change)?;
        Ok(())
    }

    fn validate_directory_change(
        &self,
        target: ResourceRef,
        genesis: FactId,
        creation_fact: Option<FactId>,
        parents: &CanonicalSet<FactId>,
        change: &DirectoryChange,
    ) -> Result<Option<EntryLineage>, RuleError> {
        let is_genesis = parents.as_slice().is_empty();
        match change {
            DirectoryChange::Initialize => {
                return if is_genesis {
                    Ok(None)
                } else {
                    Err(RuleError::InvalidDirectoryMetadata)
                };
            }
            DirectoryChange::InitializeSpace { space, .. } => {
                return if is_genesis && target == space.root_ref() {
                    Ok(None)
                } else {
                    Err(RuleError::InvalidDirectoryMetadata)
                };
            }
            _ if is_genesis => return Err(RuleError::InvalidDirectoryMetadata),
            _ => {}
        }
        let past = self.causal_past(parents)?;
        match change {
            DirectoryChange::Create { entry, target, .. } => {
                // Looking only at declared ancestry avoids first-arrival wins when
                // two independent creations happen to reuse an entry ID.
                if past.iter().any(|id| {
                    self.facts[id]
                        .entry
                        .is_some_and(|value| value.entry == *entry)
                }) {
                    return Err(RuleError::InvalidDirectoryMetadata);
                }
                Ok(creation_fact.map(|creation| EntryLineage {
                    entry: *entry,
                    creation,
                    target: *target,
                }))
            }
            DirectoryChange::RenameSpace { observed, .. } => {
                if observed.as_slice().is_empty() {
                    return Err(RuleError::InvalidDirectoryMetadata);
                }
                if !matches!(
                    self.facts[&genesis].fact.body().metadata,
                    ResourceMetadata::Directory(DirectoryChange::InitializeSpace { .. })
                ) {
                    return Err(RuleError::InvalidDirectoryMetadata);
                }
                for id in observed.as_slice() {
                    if !past.contains(id) {
                        return Err(RuleError::InvalidDirectoryMetadata);
                    }
                    let previous = &self.facts[id];
                    if previous.genesis != genesis
                        || !matches!(
                            previous.fact.body().metadata,
                            ResourceMetadata::Directory(
                                DirectoryChange::InitializeSpace { .. }
                                    | DirectoryChange::RenameSpace { .. }
                            )
                        )
                    {
                        return Err(RuleError::InvalidDirectoryMetadata);
                    }
                }
                self.ensure_unconsumed(&past, observed)?;
                Ok(None)
            }
            DirectoryChange::Rename {
                entry, observed, ..
            }
            | DirectoryChange::Remove { entry, observed } => {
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
                self.ensure_unconsumed(&past, observed)?;
                Ok(lineage)
            }
            DirectoryChange::Initialize | DirectoryChange::InitializeSpace { .. } => {
                unreachable!()
            }
        }
    }

    fn ensure_unconsumed(
        &self,
        past: &BTreeSet<FactId>,
        observed: &CanonicalSet<FactId>,
    ) -> Result<(), RuleError> {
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
        Ok(())
    }

    pub(crate) fn directory_view(&self, history: Vec<FactId>) -> DirectoryView {
        let mut space: Option<SpaceHeader> = None;
        let mut entries: BTreeMap<_, DirectoryEntry> = BTreeMap::new();
        for id in history {
            let validated = &self.facts[&id];
            let ResourceMetadata::Directory(change) = &validated.fact.body().metadata else {
                unreachable!()
            };
            match change {
                DirectoryChange::Initialize => continue,
                DirectoryChange::InitializeSpace {
                    space: space_id,
                    name,
                } => {
                    space = Some(SpaceHeader {
                        space: *space_id,
                        genesis: id,
                        names: BTreeMap::from([(id, name.clone())]),
                    });
                    continue;
                }
                DirectoryChange::RenameSpace { observed, name } => {
                    if let Some(header) = &mut space {
                        for obs in observed.as_slice() {
                            header.names.remove(obs);
                        }
                        header.names.insert(id, name.clone());
                    }
                    continue;
                }
                DirectoryChange::Create { .. }
                | DirectoryChange::Rename { .. }
                | DirectoryChange::Remove { .. } => {}
            }
            let lineage = validated.entry.unwrap();
            let entry = entries
                .entry((lineage.entry, lineage.creation))
                .or_insert_with(|| DirectoryEntry {
                    lineage,
                    versions: BTreeMap::new(),
                    removed_names: BTreeMap::new(),
                });
            match change {
                DirectoryChange::Create { name, .. } => {
                    entry.versions.insert(id, name.clone());
                }
                DirectoryChange::Rename { observed, name, .. } => {
                    for obs in observed.as_slice() {
                        entry.versions.remove(obs);
                        entry.removed_names.remove(obs);
                    }
                    entry.versions.insert(id, name.clone());
                }
                DirectoryChange::Remove { observed, .. } => {
                    for obs in observed.as_slice() {
                        if let Some(old_name) = entry.versions.remove(obs) {
                            entry.removed_names.insert(*obs, old_name);
                        }
                    }
                }
                DirectoryChange::Initialize
                | DirectoryChange::InitializeSpace { .. }
                | DirectoryChange::RenameSpace { .. } => unreachable!(),
            }
        }
        DirectoryView {
            space,
            entries: entries.into_values().collect(),
        }
    }
}
