use std::collections::BTreeMap;

use resource_core::keys::{DomainIndexBinding, PhaseSecretBinding};
use resource_core::objects::ValidatedFileBodyClosure;
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{Caller, FileReadHandle};
use resource_crypto::{DomainIndexKey, PhaseSecret};

use super::{FileBodyCheck, ValidatedFileContentClosure};
use crate::secrets::StoredPhaseSecret;
use crate::{ControlEvidence, ControlEvidenceKey, IntentError, ResourceSession};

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

/// Fresh checked content, exact recovery key material, and the deduplicated
/// signed control and identity originals needed to re-verify authorship,
/// phase bindings, and the selected body from an empty kernel.
///
/// Ordered by original local observation sequence so historical device
/// signatures replay before any later device retirements. Excludes older
/// version bodies, local seal completions, device private keys, installation
/// keys, and custodian upload authorization.
///
/// ```compile_fail
/// use resource_service::ValidatedFileRecoveryClosure;
/// use resource_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> ValidatedFileRecoveryClosure {
///     ValidatedFileRecoveryClosure::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct ValidatedFileRecoveryClosure {
    material: ValidatedFileRecoveryMaterial,
    controls: Vec<ControlEvidence>,
}

impl ValidatedFileRecoveryClosure {
    pub fn material(&self) -> &ValidatedFileRecoveryMaterial {
        &self.material
    }

    pub fn content(&self) -> &ValidatedFileContentClosure {
        self.material.content()
    }

    /// Exact causal and identity-frontier originals in local observation order.
    pub fn controls(&self) -> &[ControlEvidence] {
        &self.controls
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
            session.file_recovery_material(caller, version, body)
        })
    }

    /// Consume a fresh body check and collect its exact content ancestry,
    /// recovery key material, and signed control/identity evidence closure.
    /// Qualification, full body authentication, and all source disclosure gates
    /// run before any protected-key or journal IO, and the runtime lease is
    /// always released.
    pub fn finish_file_recovery_closure_check(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
    ) -> Result<ValidatedFileRecoveryClosure, IntentError> {
        self.finish_file_body_check_with(objects, caller, check, |session, version, body| {
            let material = session.file_recovery_material(caller, version, body)?;
            let mut seeds = Vec::with_capacity(1 + material.content().facts().len() * 2);
            seeds.push(ControlEvidenceKey::Domain(
                material.index_binding().domain,
                material.index_binding().genesis,
            ));
            for fact in material.content().facts() {
                let context = &fact.encrypted.header.context;
                seeds.push(ControlEvidenceKey::Domain(context.domain, context.policy));
                seeds.push(ControlEvidenceKey::User(
                    context.author.subject.user,
                    context.author.control,
                ));
            }
            let Some(controls) = session.local_control_evidence_closure(seeds)? else {
                let (_, store) = session.parts()?;
                return Err(store.fail_session_state());
            };
            Ok(ValidatedFileRecoveryClosure { material, controls })
        })
    }

    fn file_recovery_material(
        &self,
        caller: &Caller,
        version: &FileReadHandle,
        body: ValidatedFileBodyClosure,
    ) -> Result<ValidatedFileRecoveryMaterial, IntentError> {
        let content = self.file_content_closure(version, body)?;
        let (kernel, store) = self.parts()?;
        let handle = kernel.open_domain_index_handle(caller, version.target().domain)?;
        let index_binding = kernel.domain_index_binding(&handle)?.clone();
        let mut sources = BTreeMap::new();
        for fact in content.facts() {
            let context = &fact.encrypted.header.context;
            let source = kernel.historical_phase_secret_source(context.domain, context.policy)?;
            sources.entry(source.distribution).or_insert(source);
        }
        let index = self.load_domain_index_key(caller, &handle)?;
        let mut phases = Vec::with_capacity(sources.len());
        for source in sources.into_values() {
            let stored =
                StoredPhaseSecret::load(store, source)?.ok_or(IntentError::UnknownPhaseSecret)?;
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
    }
}
