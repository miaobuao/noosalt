use resource_types::local::LocalPrivateKeyId;

use super::Kernel;
use crate::{RuleError, Subject};

impl Kernel {
    /// Validate a material observation at its original replay position, not a
    /// credential. Management keys may be prepared before appointment; their
    /// existence never grants the authority to sign a control transition.
    pub fn check_private_key_observation(
        &self,
        subject: Subject,
        key: LocalPrivateKeyId,
    ) -> Result<(), RuleError> {
        let device = self.current_subject(subject)?;
        match key {
            LocalPrivateKeyId::DeviceSigning(id) if id != subject.device => {
                Err(RuleError::WrongSubject)
            }
            LocalPrivateKeyId::Receiving(public)
                if public != device.registration().receiving_public_key =>
            {
                Err(RuleError::WrongSubject)
            }
            _ => Ok(()),
        }
    }
}
