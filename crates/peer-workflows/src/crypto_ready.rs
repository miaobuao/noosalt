use protocol_types::envelope::KeyEnvelopeV1;
use protocol_types::{AccessDomainId, DomainControlId};
use replica_kernel::keys::{DomainIndexBinding, PhaseSecretBinding};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, KeyPublication, Subject};

use crate::{IntentError, ResourceSession};

/// Public source data only. Copying this binding cannot restore qualification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CryptoReadyBinding {
    pub policy: DomainControlId,
    pub phase: PhaseSecretBinding,
    pub index: DomainIndexBinding,
}

/// Current-phase output qualification after checking the original committed
/// control and both protected material effects. Holds no secret or persisted
/// readiness flag; reestablish it after recovery. Not a file-save, recipient
/// delivery, platform key-protection or backup receipt.
///
/// ```compile_fail
/// use peer_workflows::CryptoReady;
/// fn forge() -> CryptoReady { CryptoReady { publication: todo!(), binding: todo!() } }
/// ```
pub struct CryptoReady {
    publication: KeyPublication,
    binding: CryptoReadyBinding,
}

impl<R: Repository> ResourceSession<R> {
    /// Compose readiness from the sole verified control/material paths. This
    /// does not create missing keys, write a parallel state marker or require
    /// a receiving private key for already confirmed installation material.
    pub fn open_crypto_ready(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<CryptoReady, IntentError> {
        let kernel = self.kernel()?;
        let publication = kernel.open_key_publication(caller, domain)?;
        let phase_handle = publication.phase_secret_handle();
        let index_handle = kernel.open_domain_index_handle(caller, domain)?;
        self.load_phase_secret(caller, phase_handle)?;
        self.load_domain_index_key(caller, &index_handle)?;
        let binding = CryptoReadyBinding {
            policy: kernel.authority(domain)?.current_control()?,
            phase: kernel.phase_secret_binding(phase_handle)?.clone(),
            index: kernel.domain_index_binding(&index_handle)?.clone(),
        };
        Ok(CryptoReady {
            publication,
            binding,
        })
    }

    pub fn crypto_ready_binding<'a>(
        &self,
        ready: &'a CryptoReady,
    ) -> Result<&'a CryptoReadyBinding, IntentError> {
        self.kernel()?
            .phase_secret_binding(ready.publication.phase_secret_handle())?;
        Ok(&ready.binding)
    }

    /// Check the same scope marker before every fragment, without key-store
    /// IO, rescanning members or hashing the complete signed distribution.
    pub fn key_envelope<'a>(
        &self,
        ready: &'a CryptoReady,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, IntentError> {
        Ok(self.kernel()?.key_envelope(&ready.publication, recipient)?)
    }

    pub fn index_key_envelope<'a>(
        &self,
        ready: &'a CryptoReady,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, IntentError> {
        Ok(self
            .kernel()?
            .index_key_envelope(&ready.publication, recipient)?)
    }
}
