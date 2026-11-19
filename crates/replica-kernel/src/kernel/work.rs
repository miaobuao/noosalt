use protocol_crypto::DeviceSigner;
use protocol_types::FactId;

use crate::files::OpenedResourceFact;
use crate::{Caller, DeviceRef, Kernel, RuleError, Subject};

/// Access to this subject's private original work, not current shared authority.
/// A retired device can retain this scope without regaining member service.
///
/// ```compile_fail
/// use replica_kernel::{Kernel, LocalWorkHandle};
/// use protocol_types::{AccessDomainId, ResourceId};
/// fn shared_read(kernel: &Kernel, local: &LocalWorkHandle,
///                domain: AccessDomainId, resource: ResourceId) {
///     kernel.open_read(local, domain, resource, &[]).unwrap();
/// }
/// ```
pub struct LocalWorkHandle {
    subject: Subject,
    instance: [u8; 32],
    lock: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkDisposition {
    Confirmed,
    ConfirmedBranch,
    Unconfirmed,
    /// Publish new metadata with current qualification and legal parents.
    NeedsRepublication,
    LocalOnly,
    WaitingControl,
    NeedsDependencies,
    NeedsReview,
}

impl Kernel {
    pub fn open_local_work(&self, caller: &Caller) -> Result<LocalWorkHandle, RuleError> {
        self.check_caller_local(caller)?;
        Ok(self.local_work_handle(caller.subject))
    }

    /// Reopen private work using known historical registration and a fresh
    /// signer proof. No shared API accepts the resulting handle.
    pub fn authenticate_local_work(
        &self,
        reference: DeviceRef,
        signer: &impl DeviceSigner,
    ) -> Result<LocalWorkHandle, RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        self.identity(reference.subject.user)?
            .historical_device(reference)?;
        self.prove_signer(reference.subject, signer)?;
        Ok(self.local_work_handle(reference.subject))
    }

    pub fn local_work_subject(&self, handle: &LocalWorkHandle) -> Result<Subject, RuleError> {
        self.check_local_session(handle.instance, handle.lock)?;
        Ok(handle.subject)
    }

    fn local_work_handle(&self, subject: Subject) -> LocalWorkHandle {
        LocalWorkHandle {
            subject,
            instance: self.instance,
            lock: self.lock_generation,
        }
    }

    /// Retired/removed authors may still keep their own already-authored work.
    /// In-memory retention is intentionally not called "saved successfully".
    pub fn preserve_work(
        &mut self,
        handle: &LocalWorkHandle,
        fact: &OpenedResourceFact,
    ) -> Result<FactId, RuleError> {
        self.local_work_subject(handle)?;
        if handle.subject.user != fact.body().author.subject.user {
            return Err(RuleError::WrongSubject);
        }
        if handle.subject.device != fact.body().author.subject.device {
            self.current_subject(handle.subject)?;
            self.identity(handle.subject.user)?
                .historical_device(fact.body().author)?;
        }
        self.work.entry(fact.id()).or_insert_with(|| fact.clone());
        Ok(fact.id())
    }

    pub fn work(
        &self,
        handle: &LocalWorkHandle,
        id: FactId,
    ) -> Result<&OpenedResourceFact, RuleError> {
        self.local_work_subject(handle)?;
        let work = self.work.get(&id).ok_or(RuleError::MissingFact(id))?;
        if work.body().author.subject.user != handle.subject.user {
            return Err(RuleError::NotAuthorized);
        }
        if work.body().author.subject.device != handle.subject.device {
            self.current_subject(handle.subject)?;
        }
        Ok(work)
    }

    pub fn work_disposition(
        &self,
        handle: &LocalWorkHandle,
        id: FactId,
    ) -> Result<WorkDisposition, RuleError> {
        let work = self.work(handle, id)?;
        let authority = self.authority(work.body().domain)?;
        let policy = match authority.current_control() {
            Ok(policy) => policy,
            Err(RuleError::ControlFork | RuleError::WaitingSeal) => {
                return Ok(WorkDisposition::WaitingControl);
            }
            Err(error) => return Err(error),
        };
        let basis = authority.seal_basis(policy, work.body().resource)?;
        if basis.is_confirmed(&id) {
            return Ok(WorkDisposition::Confirmed);
        }
        if authority.is_confirmed(id) {
            return Ok(WorkDisposition::ConfirmedBranch);
        }
        match self
            .identity(handle.subject.user)?
            .current_device(handle.subject.device)
        {
            Ok(_) => {}
            Err(RuleError::ControlFork) => return Ok(WorkDisposition::WaitingControl),
            Err(RuleError::DeviceRetired | RuleError::NotAuthorized) => {
                return Ok(WorkDisposition::LocalOnly);
            }
            Err(error) => return Err(error),
        }
        match authority.can_edit(handle.subject.user) {
            Ok(()) => {}
            Err(
                RuleError::ManagementHostUnavailable
                | RuleError::ControlFork
                | RuleError::WaitingSeal,
            ) => return Ok(WorkDisposition::WaitingControl),
            Err(RuleError::NotAuthorized) => return Ok(WorkDisposition::LocalOnly),
            Err(error) => return Err(error),
        }
        if work.body().author.subject.device != handle.subject.device {
            return Ok(WorkDisposition::NeedsRepublication);
        }
        let current_author = |subject| self.current_subject(subject).is_ok();
        match self.files.validate_current_ancestry(
            work,
            crate::files::ResourceHistoryBasis::settled(basis, &current_author),
        ) {
            Ok(()) => {}
            Err(RuleError::ClosedPhase) => return Ok(WorkDisposition::NeedsRepublication),
            Err(RuleError::MissingFact(_)) => return Ok(WorkDisposition::NeedsDependencies),
            Err(error) => return Err(error),
        }
        match self.validate_historical(work) {
            Ok(_) => {}
            Err(RuleError::MissingFact(_)) => return Ok(WorkDisposition::NeedsDependencies),
            Err(_) => return Ok(WorkDisposition::NeedsReview),
        }
        Ok(WorkDisposition::Unconfirmed)
    }
}
