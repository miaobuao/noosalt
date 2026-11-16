use std::collections::BTreeMap;

use resource_core::Caller;
use resource_core::keys::{DomainIndexBinding, PhaseSecretBinding};
use resource_core::repository::{ObjectRepository, Repository};
use resource_crypto::{DomainIndexKey, PhaseSecret};

use super::{FileBodyCheck, ValidatedFileContentClosure};
use crate::secrets::StoredPhaseSecret;
use crate::{IntentError, ResourceSession};

/// Original material for one exact signed distribution, shared by all content
/// facts that used it. This is secret data, not a continuing output capability.
pub struct FilePhaseRecoveryMaterial {
    binding: PhaseSecretBinding,
    secret: PhaseSecret,
}

impl FilePhaseRecoveryMaterial {
    pub fn binding(&self) -> &PhaseSecretBinding {
        &self.binding
    }

    pub fn secret(&self) -> &PhaseSecret {
        &self.secret
    }
}

/// Fresh checked content with the original keys needed to open its metadata
/// and selected body. Does not include control/identity evidence, older bodies,
/// device private keys, an installation key, or custodian authorization.
/// The host must protect these secrets and discard them at its lock boundary.
///
/// ```compile_fail
/// use resource_service::ValidatedFileRecoveryMaterial;
/// use resource_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> ValidatedFileRecoveryMaterial {
///     ValidatedFileRecoveryMaterial::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct ValidatedFileRecoveryMaterial {
    content: ValidatedFileContentClosure,
    index_binding: DomainIndexBinding,
    index: DomainIndexKey,
    phases: Vec<FilePhaseRecoveryMaterial>,
}

impl ValidatedFileRecoveryMaterial {
    pub fn content(&self) -> &ValidatedFileContentClosure {
        &self.content
    }

    pub fn index_binding(&self) -> &DomainIndexBinding {
        &self.index_binding
    }

    pub fn index(&self) -> &DomainIndexKey {
        &self.index
    }

    /// One entry per exact distribution, in canonical distribution-ID order.
    pub fn phases(&self) -> &[FilePhaseRecoveryMaterial] {
        &self.phases
    }
}

impl<R: Repository> ResourceSession<R> {
    /// Consume a fresh body check and collect only its exact content sources.
    /// All ancestry disclosure is checked before protected-material IO. Missing
    /// material fails atomically; nothing is generated, received or persisted.
    /// Consumes the original check and releases or queues its lease cleanup.
    /// Protected-store failure closes output until ordinary recovery.
    pub fn finish_file_recovery_material_check(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
    ) -> Result<ValidatedFileRecoveryMaterial, IntentError> {
        self.finish_file_body_check_with(objects, caller, check, |session, version, body| {
            let content = session.file_content_closure(version, body)?;
            let (kernel, store) = session.parts()?;
            let handle = kernel.open_domain_index_handle(caller, version.target().domain)?;
            let index_binding = kernel.domain_index_binding(&handle)?.clone();
            let mut sources = BTreeMap::new();
            for fact in content.facts() {
                let context = &fact.encrypted.header.context;
                let source =
                    kernel.historical_phase_secret_source(context.domain, context.policy)?;
                sources.entry(source.distribution).or_insert(source);
            }
            let index = session.load_domain_index_key(caller, &handle)?;
            let mut phases = Vec::with_capacity(sources.len());
            for source in sources.into_values() {
                let stored = StoredPhaseSecret::load(store, source)?
                    .ok_or(IntentError::UnknownPhaseSecret)?;
                phases.push(FilePhaseRecoveryMaterial {
                    binding: stored.binding,
                    secret: stored.secret,
                });
            }
            Ok(ValidatedFileRecoveryMaterial {
                content,
                index_binding,
                index,
                phases,
            })
        })
    }
}
