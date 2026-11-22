use protocol_crypto::{ObjectBinding, ObjectKey};
use protocol_types::cipher::CipherKind;
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceId, DomainControlId, FactId, ObjectId, ProtocolProfileId,
    ResourceId, ResourceWritePolicy, UserControlId, UserId,
};

use super::{ResourceHistory, ValidatedResourceFact};
use crate::files::{FileContentRef, FileVersion, ResourceFact, ResourceMetadata};
use crate::objects::ManifestDescriptor;
use crate::{DeviceRef, Subject};

pub(in crate::files) fn template() -> ResourceFact {
    let domain = AccessDomainId::from_bytes([1; 32]);
    ResourceFact {
        domain,
        resource: ResourceId::from_bytes([2; 32]),
        profile: ProtocolProfileId::from_bytes([3; 32]),
        author: DeviceRef {
            subject: Subject {
                user: UserId::from_bytes([4; 32]),
                device: DeviceId::from_bytes([5; 32]),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([6; 32])),
        },
        policy: policy(0),
        parents: CanonicalSet::new(vec![]),
        metadata: ResourceMetadata::File(FileVersion {
            content: FileContentRef::new(
                ManifestDescriptor::new(
                    ObjectBinding {
                        object_id: ObjectId::from_bytes([7; 32]),
                        domain_id: domain,
                        kind: CipherKind::ManifestBranch,
                        plaintext_length: 3,
                    },
                    ObjectKey::from_bytes([8; 32]),
                    0,
                    0,
                )
                .unwrap(),
            )
            .unwrap(),
            adopted_from: None,
            write_policy: Some(ResourceWritePolicy::DomainEditors),
        }),
        write_grant: None,
    }
}

pub(in crate::files) fn policy(phase: u8) -> DomainControlId {
    DomainControlId::from_object_id(ObjectId::from_bytes([phase; 32]))
}

// Synthetic already-validated metadata isolates query work from signatures,
// body availability and IO.
pub(in crate::files) fn retain(
    history: &mut ResourceHistory,
    template: &ResourceFact,
    ordinal: u64,
    phase: u8,
    parents: &[FactId],
    genesis: Option<FactId>,
) -> FactId {
    let mut body = template.clone();
    body.policy = policy(phase);
    body.parents = CanonicalSet::new(parents.to_vec());
    if !parents.is_empty()
        && let ResourceMetadata::File(ref mut file) = body.metadata
    {
        file.write_policy = None;
    }
    let fact = crate::files::fact::test_support::query_fact(body, ordinal);
    let id = fact.id();
    history.retain(ValidatedResourceFact {
        fact,
        phase: u64::from(phase),
        genesis: genesis.unwrap_or(id),
        entry: None,
    });
    id
}
