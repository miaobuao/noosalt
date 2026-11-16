use resource_core::RuleError;
use resource_core::repository::Repository;
use resource_types::local::{LocalRecordPurpose, RecordRevision};

use super::ResourceSession;
use crate::control_evidence::ControlEvidenceIndex;
use crate::journal::{SessionEntry, SessionEvent};
use crate::{ControlEvidence, ControlEvidenceKey, IntentError};

impl<R: Repository> ResourceSession<R> {
    /// Read one committed original for the trusted local host. This is not a
    /// peer-output API: possession of a key or original grants no disclosure,
    /// bootstrap approval, membership or seal-completion qualification.
    /// Lookup is logarithmic and reads one encrypted journal entry.
    pub fn local_control_evidence(
        &self,
        key: ControlEvidenceKey,
    ) -> Result<Option<ControlEvidence>, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let Some(location) = self.control_evidence.get(key) else {
            return Ok(None);
        };
        let record_key = self.store.record_key(
            LocalRecordPurpose::SessionEntry,
            &location.sequence.to_be_bytes(),
        )?;
        let (entry, record) = self
            .store
            .read::<SessionEntry>(record_key, LocalRecordPurpose::SessionEntry)?
            .ok_or(IntentError::InvalidSessionState)?;
        if record.revision != RecordRevision::FIRST || entry.id() != location.entry {
            return Err(IntentError::InvalidSessionState);
        }
        let SessionEvent::Control(transition) = entry.event else {
            return Err(IntentError::InvalidSessionState);
        };
        if !ControlEvidenceIndex::matches(key, &transition) {
            return Err(IntentError::InvalidSessionState);
        }
        ControlEvidence::from_transition(transition)
            .map(Some)
            .ok_or(IntentError::InvalidSessionState)
    }
}
