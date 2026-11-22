use peer_workflows::{
    FileContentRef, FileIntentService, FileOperationStage, FileOperationStatus, FileReadStep,
    FileWriteIntent, IntentError, ResourceSession,
};
use protocol_types::{OperationId, ResourceId, ResourceRef};
use replica_kernel::Caller;
use replica_kernel::files::SignedResourceFact;
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::repository::{ObjectRepository, Repository};

use super::{DOMAIN, DeviceSigningKey, Entropy, NeverEntropy, PROFILE, Zeroizing};

pub(super) const CONTENT: &[u8] = b"cold platform file\0\xff\x80";
const OPERATION: OperationId = OperationId::from_bytes([0x66; 32]);
const TARGET: ResourceRef = ResourceRef {
    domain: DOMAIN,
    resource: ResourceId::from_bytes([0x67; 32]),
};

pub(super) struct CommittedFile {
    original: SignedResourceFact,
    status: FileOperationStatus,
    pub secrets: [Zeroizing<[u8; 32]>; 2],
}

pub(super) fn commit(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    signing: &DeviceSigningKey,
) -> Result<CommittedFile, IntentError> {
    let handle = session.kernel()?.open_domain_index_handle(caller, DOMAIN)?;
    let index = session.load_domain_index_key(caller, &handle)?;
    let mut entropy = Entropy(0x20);
    let chunk = seal_chunk(&index, CONTENT, &mut entropy)?;
    let chunk_key = Zeroizing::new(*chunk.descriptor.key().expose_secret());
    session.cache_object(objects, &chunk.object, &mut entropy)?;
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(vec![chunk.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )?;
    let root_key = Zeroizing::new(*root.descriptor.key().expose_secret());
    session.cache_object(objects, &root.object, &mut entropy)?;
    let mut files = FileIntentService::new();
    files.submit(
        session,
        caller,
        OPERATION,
        FileWriteIntent::Create {
            target: TARGET,
            profile: PROFILE,
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
            content: FileContentRef::new(root.descriptor)?,
        },
        &mut entropy,
    )?;
    files.prepare(session, caller, OPERATION, &mut entropy)?;
    let prepared = files.prepare_admission(session, caller, OPERATION, signing, &mut entropy)?;
    let original = prepared.fact().original().clone();
    let mut validation =
        files.begin_file_commit(session, objects, caller, OPERATION, prepared, &index)?;
    while files
        .advance_file_commit(session, objects, caller, &mut validation)?
        .is_some()
    {}
    let status = files.commit_validated_file(session, objects, caller, validation, &mut entropy)?;
    assert_eq!(status.stage, FileOperationStage::MetadataCommitted);
    assert_eq!(status.metadata, Some(original.id()));
    Ok(CommittedFile {
        original,
        status,
        secrets: [chunk_key, root_key],
    })
}

impl CommittedFile {
    pub fn check_reopened(
        &self,
        session: &mut ResourceSession<impl Repository>,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        signing: &DeviceSigningKey,
    ) -> Result<(), IntentError> {
        let files = FileIntentService::new();
        assert_eq!(files.observe(session, caller, OPERATION)?, self.status);
        let metadata = session
            .kernel()?
            .open_read(caller, TARGET.domain, TARGET.resource, &[])?;
        assert_eq!(
            session
                .kernel()?
                .read_fact(&metadata, self.original.id())?
                .original(),
            &self.original
        );
        let retry =
            files.prepare_admission(session, caller, OPERATION, signing, &mut NeverEntropy)?;
        assert_eq!(retry.fact().original(), &self.original);
        assert_eq!(
            files.commit(session, caller, OPERATION, retry, &mut NeverEntropy)?,
            self.status
        );
        let handle = session.kernel()?.open_domain_index_handle(caller, DOMAIN)?;
        let index = session.load_domain_index_key(caller, &handle)?;
        let mut stream = session.open_file_range(
            objects,
            caller,
            replica_kernel::FileReadRequest {
                target: TARGET,
                version: self.original.id(),
                proofs: &[],
            },
            &index,
            0..CONTENT.len() as u64,
        )?;
        let mut bytes = Zeroizing::new(Vec::new());
        loop {
            match session.read_file_range(objects, caller, &mut stream)? {
                FileReadStep::Progress(_) => {}
                FileReadStep::Fragment(fragment) => bytes.extend_from_slice(fragment.as_bytes()),
                FileReadStep::Complete => break,
            }
        }
        session.finish_file_range(objects, caller, stream)?;
        assert_eq!(bytes.as_slice(), CONTENT);
        Ok(())
    }
}
