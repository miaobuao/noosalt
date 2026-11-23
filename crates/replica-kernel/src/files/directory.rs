use std::collections::{BTreeMap, BTreeSet};

use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::{
    CanonicalSet, EntryId, EntryName, FactId, ProtocolProfileId, ResourceKind, ResourceRef,
    ResourceWritePolicy, SpaceId, UserId,
};

use crate::RuleError;
use crate::authority::Role;

use super::{OpenedResourceFact, ResourceHistory, ResourceHistoryBasis, ResourceMetadata};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectoryChange {
    Initialize {
        write_policy: ResourceWritePolicy,
    },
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
        write_policy: ResourceWritePolicy,
    },
    /// Replace only observed live Space name versions in this root directory.
    RenameSpace {
        observed: CanonicalSet<FactId>,
        name: EntryName,
    },
}

impl DirectoryChange {
    pub(super) fn observed(&self) -> &[FactId] {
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
            Self::Initialize { write_policy } => {
                encoder.array(2);
                encoder.unsigned(0);
                write_policy.encode(encoder);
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
            Self::InitializeSpace {
                space,
                name,
                write_policy,
            } => {
                encoder.array(4);
                encoder.unsigned(4);
                space.encode(encoder);
                name.encode(encoder);
                write_policy.encode(encoder);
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
            (2, 0) => Ok(Self::Initialize {
                write_policy: ResourceWritePolicy::decode(decoder)?,
            }),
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
            (4, 4) => Ok(Self::InitializeSpace {
                space: SpaceId::decode(decoder)?,
                name: EntryName::decode(decoder)?,
                write_policy: ResourceWritePolicy::decode(decoder)?,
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
pub(crate) struct EntryLineage {
    pub(super) entry: EntryId,
    pub(super) creation: FactId,
    pub(super) target: ResourceRef,
    pub(super) creator: UserId,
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

    pub fn creator(&self) -> UserId {
        self.lineage.creator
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
    write_policy: ResourceWritePolicy,
    creator: Option<UserId>,
    space: Option<SpaceHeader>,
    entries: Vec<DirectoryEntry>,
}

impl DirectoryView {
    pub fn write_policy(&self) -> ResourceWritePolicy {
        self.write_policy
    }

    pub fn creator(&self) -> Option<UserId> {
        self.creator
    }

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
        self.validate_directory_change(
            target,
            genesis,
            Some(fact.id()),
            body.author.subject.user,
            &body.parents,
            change,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub(crate) fn validate_directory_proposal(
        &self,
        target: ResourceRef,
        profile: ProtocolProfileId,
        parents: &CanonicalSet<FactId>,
        change: &DirectoryChange,
        basis: ResourceHistoryBasis<'_>,
        author_user: UserId,
        author_role: Role,
        has_valid_write_grant: bool,
    ) -> Result<(), RuleError> {
        if target.domain != basis.domain || target.resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        let metadata = ResourceMetadata::Directory(change.clone());
        let groups = basis.groups();
        let in_write_group =
            |policy| ResourceHistoryBasis::group_contains(groups, author_user, policy);
        if parents.as_slice().is_empty() {
            if !matches!(
                change,
                DirectoryChange::Initialize { .. } | DirectoryChange::InitializeSpace { .. }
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
            return self.authorize_metadata_write(
                true,
                &metadata,
                author_user,
                author_role,
                None,
                None,
                &in_write_group,
                has_valid_write_grant,
            );
        }
        let eligible_genesis =
            self.eligible_genesis(target.resource, ResourceKind::Directory, &basis)?;
        for parent in parents.as_slice() {
            let previous = self.fact(*parent).ok_or(RuleError::MissingFact(*parent))?;
            let previous_body = previous.body();
            if previous_body.domain != target.domain || previous_body.resource != target.resource {
                return Err(RuleError::WrongScope);
            }
            if !matches!(previous_body.metadata, ResourceMetadata::Directory(_)) {
                return Err(RuleError::WrongResourceKind);
            }
            let Some(expected_genesis) = eligible_genesis else {
                return Err(RuleError::ClosedPhase);
            };
            self.qualify_under_genesis(*parent, expected_genesis, &basis)?;
            if previous_body.profile != profile {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        let genesis = self.facts[&parents.as_slice()[0]].genesis;
        let entry =
            self.validate_directory_change(target, genesis, None, author_user, parents, change)?;
        self.authorize_metadata_write(
            false,
            &metadata,
            author_user,
            author_role,
            Some(genesis),
            entry,
            &in_write_group,
            has_valid_write_grant,
        )?;
        Ok(())
    }

    fn validate_directory_change(
        &self,
        target: ResourceRef,
        genesis: FactId,
        creation_fact: Option<FactId>,
        author_user: UserId,
        parents: &CanonicalSet<FactId>,
        change: &DirectoryChange,
    ) -> Result<Option<EntryLineage>, RuleError> {
        let is_genesis = parents.as_slice().is_empty();
        match change {
            DirectoryChange::Initialize { .. } => {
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
        let fast = (parents.as_slice().len() == 1)
            .then(|| {
                self.dir_index
                    .get(&(target.domain, target.resource))
                    .filter(|idx| idx.linear_tip == Some(parents.as_slice()[0]))
            })
            .flatten();
        let slow_past = if fast.is_none() {
            Some(self.causal_past(parents)?)
        } else {
            None
        };
        let past_contains = |id: &FactId| match (fast, &slow_past) {
            (Some(idx), _) => idx.chain_facts.contains(id),
            (None, Some(past)) => past.contains(id),
            (None, None) => unreachable!(),
        };
        match change {
            DirectoryChange::Create { entry, target, .. } => {
                // Looking only at declared ancestry avoids first-arrival wins when
                // two independent creations happen to reuse an entry ID.
                let duplicate = match (fast, &slow_past) {
                    (Some(idx), _) => idx.created_entries.contains(entry),
                    (None, Some(past)) => past.iter().any(|id| {
                        self.facts[id]
                            .entry
                            .is_some_and(|value| value.entry == *entry)
                    }),
                    (None, None) => unreachable!(),
                };
                if duplicate {
                    return Err(RuleError::InvalidDirectoryMetadata);
                }
                Ok(creation_fact.map(|creation| EntryLineage {
                    entry: *entry,
                    creation,
                    target: *target,
                    creator: author_user,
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
                    if !past_contains(id) {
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
                match (fast, &slow_past) {
                    (Some(idx), _) => {
                        if observed
                            .as_slice()
                            .iter()
                            .any(|id| idx.consumed_observed.contains(id))
                        {
                            return Err(RuleError::InvalidDirectoryMetadata);
                        }
                    }
                    (None, Some(past)) => self.ensure_unconsumed(past, observed)?,
                    (None, None) => unreachable!(),
                }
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
                    if !past_contains(id) {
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
                    let origin = previous.entry.ok_or(RuleError::InvalidDirectoryMetadata)?;
                    if origin.entry != *entry || lineage.is_some_and(|value| value != origin) {
                        return Err(RuleError::InvalidDirectoryMetadata);
                    }
                    lineage = Some(origin);
                }
                match (fast, &slow_past) {
                    (Some(idx), _) => {
                        if observed
                            .as_slice()
                            .iter()
                            .any(|id| idx.consumed_observed.contains(id))
                        {
                            return Err(RuleError::InvalidDirectoryMetadata);
                        }
                    }
                    (None, Some(past)) => self.ensure_unconsumed(past, observed)?,
                    (None, None) => unreachable!(),
                }
                Ok(lineage)
            }
            DirectoryChange::Initialize { .. } | DirectoryChange::InitializeSpace { .. } => {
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
        let mut write_policy = ResourceWritePolicy::default();
        let mut creator: Option<UserId> = None;
        let mut space: Option<SpaceHeader> = None;
        let mut entries: BTreeMap<_, DirectoryEntry> = BTreeMap::new();
        for id in history {
            let validated = &self.facts[&id];
            let author_user = validated.fact.body().author.subject.user;
            let ResourceMetadata::Directory(change) = &validated.fact.body().metadata else {
                unreachable!()
            };
            match change {
                DirectoryChange::Initialize {
                    write_policy: policy,
                } => {
                    write_policy = *policy;
                    creator = Some(author_user);
                    continue;
                }
                DirectoryChange::InitializeSpace {
                    space: space_id,
                    name,
                    write_policy: policy,
                } => {
                    write_policy = *policy;
                    creator = Some(author_user);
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
            let Some(lineage) = validated.entry else {
                continue;
            };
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
                DirectoryChange::Initialize { .. }
                | DirectoryChange::InitializeSpace { .. }
                | DirectoryChange::RenameSpace { .. } => unreachable!(),
            }
        }
        DirectoryView {
            write_policy,
            creator,
            space,
            entries: entries.into_values().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use protocol_types::{
        AccessDomainId, CanonicalSet, DeviceId, DomainControlId, EntryId, EntryName, FactId,
        ObjectId, ProtocolProfileId, ResourceId, ResourceRef, SpaceId, UserControlId, UserId,
    };

    use super::*;
    use crate::authority::WriterAuthorization;
    use crate::files::{ResourceFact, ResourceMetadata};
    use crate::{DeviceRef, Subject};

    fn make_fact(
        target: ResourceRef,
        parents: &[FactId],
        change: DirectoryChange,
        ordinal: u64,
    ) -> OpenedResourceFact {
        let body = ResourceFact {
            domain: target.domain,
            resource: target.resource,
            profile: ProtocolProfileId::from_bytes([3; 32]),
            author: DeviceRef {
                subject: Subject {
                    user: UserId::from_bytes([4; 32]),
                    device: DeviceId::from_bytes([5; 32]),
                },
                control: UserControlId::from_object_id(ObjectId::from_bytes([6; 32])),
            },
            policy: DomainControlId::from_object_id(ObjectId::from_bytes([1; 32])),
            parents: CanonicalSet::new(parents.to_vec()),
            metadata: ResourceMetadata::Directory(change),
            write_grant: None,
        };
        crate::files::fact::test_support::query_fact(body, ordinal)
    }

    fn writer(domain: AccessDomainId) -> WriterAuthorization {
        WriterAuthorization {
            domain,
            domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([1; 32])),
            policy: DomainControlId::from_object_id(ObjectId::from_bytes([1; 32])),
            phase: 0,
            device: DeviceRef {
                subject: Subject {
                    user: UserId::from_bytes([4; 32]),
                    device: DeviceId::from_bytes([5; 32]),
                },
                control: UserControlId::from_object_id(ObjectId::from_bytes([6; 32])),
            },
            role: Role::Owner,
            groups: std::collections::BTreeSet::new(),
            manager_users: std::collections::BTreeSet::from([UserId::from_bytes([4; 32])]),
            revoked_write_grants: crate::persistent_map::PersistentSet::default(),
        }
    }

    fn entry_id(index: u32) -> EntryId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&index.to_be_bytes());
        EntryId::from_bytes(bytes)
    }

    fn entry_name(label: &str) -> EntryName {
        EntryName::new(label).unwrap()
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn linear_fast_path_and_fork_merge_fallback_validate_identically() {
        let space = SpaceId::from_bytes([0x22; 32]);
        let target = space.root_ref();
        let auth = writer(target.domain);
        let child_target = ResourceRef {
            domain: target.domain,
            resource: ResourceId::from_bytes([0x33; 32]),
        };

        let mut history = ResourceHistory::default();
        let mut ordinal = 0u64;

        let genesis_fact = make_fact(
            target,
            &[],
            DirectoryChange::InitializeSpace {
                space,
                name: entry_name("Root"),
                write_policy: ResourceWritePolicy::DomainEditors,
            },
            ordinal,
        );
        ordinal += 1;
        let genesis = genesis_fact.id();
        let validated = history.validate(&genesis_fact, &auth).unwrap();
        history.retain(validated);
        assert_eq!(
            history.dir_index[&(target.domain, target.resource)].linear_tip,
            Some(genesis)
        );

        let mut tip = genesis;
        let mut space_name_fact = genesis;

        // 500+ linear directory ops: Space rename + Creates + Renames + Removes.
        let rename_space = make_fact(
            target,
            &[tip],
            DirectoryChange::RenameSpace {
                observed: CanonicalSet::new(vec![space_name_fact]),
                name: entry_name("Root-2"),
            },
            ordinal,
        );
        ordinal += 1;
        let validated = history.validate(&rename_space, &auth).unwrap();
        tip = rename_space.id();
        space_name_fact = tip;
        history.retain(validated);

        // Consuming already-consumed genesis space name is rejected on the fast-path.
        let stale_space_rename = make_fact(
            target,
            &[tip],
            DirectoryChange::RenameSpace {
                observed: CanonicalSet::new(vec![genesis]),
                name: entry_name("Stale"),
            },
            ordinal,
        );
        ordinal += 1;
        assert_eq!(
            history.validate(&stale_space_rename, &auth).err(),
            Some(RuleError::InvalidDirectoryMetadata)
        );

        let mut live_entries = Vec::new();
        for i in 0..200u32 {
            let id = entry_id(i);
            let create = make_fact(
                target,
                &[tip],
                DirectoryChange::Create {
                    entry: id,
                    name: entry_name(&format!("item-{i}")),
                    target: child_target,
                },
                ordinal,
            );
            ordinal += 1;
            let validated = history.validate(&create, &auth).unwrap();
            tip = create.id();
            history.retain(validated);

            let rename = make_fact(
                target,
                &[tip],
                DirectoryChange::Rename {
                    entry: id,
                    observed: CanonicalSet::new(vec![tip]),
                    name: entry_name(&format!("renamed-{i}")),
                },
                ordinal,
            );
            ordinal += 1;
            let validated = history.validate(&rename, &auth).unwrap();
            let create_fact = tip;
            tip = rename.id();
            history.retain(validated);

            if i % 2 == 0 {
                let remove = make_fact(
                    target,
                    &[tip],
                    DirectoryChange::Remove {
                        entry: id,
                        observed: CanonicalSet::new(vec![tip]),
                    },
                    ordinal,
                );
                ordinal += 1;
                let validated = history.validate(&remove, &auth).unwrap();
                tip = remove.id();
                history.retain(validated);
            } else {
                live_entries.push((id, create_fact, tip));
            }
        }
        assert!(history.fact_count() > 500);
        assert_eq!(
            history.dir_index[&(target.domain, target.resource)].linear_tip,
            Some(tip)
        );

        // Duplicate entry ID rejected on linear fast-path.
        let dup_create = make_fact(
            target,
            &[tip],
            DirectoryChange::Create {
                entry: entry_id(0),
                name: entry_name("dup"),
                target: child_target,
            },
            ordinal,
        );
        ordinal += 1;
        assert_eq!(
            history.validate(&dup_create, &auth).err(),
            Some(RuleError::InvalidDirectoryMetadata)
        );

        // Double-consumed observed fact rejected on linear fast-path.
        let (live_entry, consumed_create, live_rename) = live_entries[0];
        let double_consume = make_fact(
            target,
            &[tip],
            DirectoryChange::Rename {
                entry: live_entry,
                observed: CanonicalSet::new(vec![consumed_create]),
                name: entry_name("stale"),
            },
            ordinal,
        );
        ordinal += 1;
        assert_eq!(
            history.validate(&double_consume, &auth).err(),
            Some(RuleError::InvalidDirectoryMetadata)
        );

        // Now create a fork off `tip` to disable the linear fast-path and verify fallback matches.
        let fork_a = make_fact(
            target,
            &[tip],
            DirectoryChange::Rename {
                entry: live_entry,
                observed: CanonicalSet::new(vec![live_rename]),
                name: entry_name("branch-a"),
            },
            ordinal,
        );
        ordinal += 1;
        let validated = history.validate(&fork_a, &auth).unwrap();
        let fork_a_id = fork_a.id();
        history.retain(validated);
        assert_eq!(
            history.dir_index[&(target.domain, target.resource)].linear_tip,
            Some(fork_a_id)
        );

        let fork_b = make_fact(
            target,
            &[tip],
            DirectoryChange::Rename {
                entry: live_entry,
                observed: CanonicalSet::new(vec![live_rename]),
                name: entry_name("branch-b"),
            },
            ordinal,
        );
        ordinal += 1;
        let validated = history.validate(&fork_b, &auth).unwrap();
        let fork_b_id = fork_b.id();
        history.retain(validated);
        assert_eq!(
            history.dir_index[&(target.domain, target.resource)].linear_tip,
            None
        );

        // Duplicate entry ID rejected on forked/merged fallback path.
        let dup_on_merge = make_fact(
            target,
            &[fork_a_id, fork_b_id],
            DirectoryChange::Create {
                entry: entry_id(0),
                name: entry_name("dup-merge"),
                target: child_target,
            },
            ordinal,
        );
        ordinal += 1;
        assert_eq!(
            history.validate(&dup_on_merge, &auth).err(),
            Some(RuleError::InvalidDirectoryMetadata)
        );

        // Double-consumed observed fact rejected on forked/merged fallback path.
        let stale_on_merge = make_fact(
            target,
            &[fork_a_id, fork_b_id],
            DirectoryChange::Rename {
                entry: live_entry,
                observed: CanonicalSet::new(vec![live_rename]),
                name: entry_name("stale-merge"),
            },
            ordinal,
        );
        ordinal += 1;
        assert_eq!(
            history.validate(&stale_on_merge, &auth).err(),
            Some(RuleError::InvalidDirectoryMetadata)
        );

        // Valid resolution merge consuming both concurrent branch names succeeds.
        let resolve_merge = make_fact(
            target,
            &[fork_a_id, fork_b_id],
            DirectoryChange::Rename {
                entry: live_entry,
                observed: CanonicalSet::new(vec![fork_a_id, fork_b_id]),
                name: entry_name("merged"),
            },
            ordinal,
        );
        let validated = history.validate(&resolve_merge, &auth).unwrap();
        history.retain(validated);
        assert_eq!(space_name_fact, rename_space.id());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn linear_fast_path_ordered_history_tips_and_epoch_invalidation_match_slow_path() {
        use crate::authority::TestSealBasis;
        use crate::files::SettledEpoch;

        let space = SpaceId::from_bytes([0x44; 32]);
        let target = space.root_ref();
        let auth = writer(target.domain);
        let child_target = ResourceRef {
            domain: target.domain,
            resource: ResourceId::from_bytes([0x45; 32]),
        };
        let epoch0 = SettledEpoch {
            control: auth.policy,
            authority_generation: 0,
            identities_epoch: 0,
        };

        let mut history = ResourceHistory::default();
        let genesis_fact = make_fact(
            target,
            &[],
            DirectoryChange::InitializeSpace {
                space,
                name: entry_name("FastRoot"),
                write_policy: ResourceWritePolicy::DomainEditors,
            },
            0,
        );
        let genesis = genesis_fact.id();
        let validated = history.validate(&genesis_fact, &auth).unwrap();
        history.retain(validated);
        history.mark_ancestry_verified(target.domain, target.resource, epoch0, genesis);

        let mut tip = genesis;
        let mut expected_order = vec![genesis];
        for i in 1..=500_u64 {
            let create = make_fact(
                target,
                &[tip],
                DirectoryChange::Create {
                    entry: entry_id(u32::try_from(i).unwrap()),
                    name: entry_name(&format!("entry-{i}")),
                    target: child_target,
                },
                i,
            );
            let validated = history.validate(&create, &auth).unwrap();
            tip = create.id();
            expected_order.push(tip);
            history.retain(validated);
            history.mark_ancestry_verified(target.domain, target.resource, epoch0, tip);
        }

        let evidence = TestSealBasis::new(
            target.domain,
            target.resource,
            auth.policy,
            0,
            BTreeSet::from([auth.policy]),
            BTreeSet::new(),
        );
        let all_current = |_: Subject| true;
        let basis_cached =
            ResourceHistoryBasis::settled_with_epoch(evidence.basis(), epoch0, &all_current);
        assert_eq!(
            history.linear_directory_tip(target.resource, &basis_cached),
            Ok(Some((tip, &BTreeSet::from([auth.policy]))))
        );
        assert_eq!(
            history.ordered_history(
                target.resource,
                ResourceKind::Directory,
                ResourceHistoryBasis::settled_with_epoch(evidence.basis(), epoch0, &all_current)
            ),
            Ok(expected_order.clone())
        );

        // Slow path with no epoch yields identical ordered history.
        assert_eq!(
            history.ordered_history(
                target.resource,
                ResourceKind::Directory,
                ResourceHistoryBasis::settled(evidence.basis(), &all_current)
            ),
            Ok(expected_order)
        );

        // Bumping identities_epoch or authority_generation or control invalidates the cache.
        for bumped in [
            SettledEpoch {
                identities_epoch: 1,
                ..epoch0
            },
            SettledEpoch {
                authority_generation: 1,
                ..epoch0
            },
            SettledEpoch {
                control: DomainControlId::from_object_id(ObjectId::from_bytes([0x99; 32])),
                ..epoch0
            },
        ] {
            let basis_bumped =
                ResourceHistoryBasis::settled_with_epoch(evidence.basis(), bumped, &all_current);
            assert_eq!(
                history.linear_directory_tip(target.resource, &basis_bumped),
                Ok(None)
            );
            // With author retired after identities_epoch bump, proposal qualification must fail closed.
            let nobody_current = |_: Subject| false;
            let basis_retired =
                ResourceHistoryBasis::settled_with_epoch(evidence.basis(), bumped, &nobody_current);
            assert_eq!(
                history.validate_directory_proposal(
                    target,
                    ProtocolProfileId::from_bytes([3; 32]),
                    &CanonicalSet::new(vec![tip]),
                    &DirectoryChange::Create {
                        entry: entry_id(999),
                        name: entry_name("after-retire"),
                        target: child_target,
                    },
                    basis_retired,
                    auth.device.subject.user,
                    Role::Owner,
                    false,
                ),
                Err(RuleError::ClosedPhase)
            );
        }
    }
}
