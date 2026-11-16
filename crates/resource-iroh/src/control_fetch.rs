use resource_service::{ReplicaUserControlRoundInput, ReplicaUserControlStep};
use resource_types::UserControlId;

use crate::TransportError;

pub(crate) enum FetchPhase<Req, Resp> {
    Local,
    Network(Req),
    Response { request: Req, response: Resp },
    Unavailable,
    Complete,
}

impl<Req: Copy, Resp> FetchPhase<Req, Resp> {
    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        if !matches!(self, Self::Unavailable) {
            return Err(TransportError::WrongProtocol);
        }
        *self = Self::Local;
        Ok(())
    }

    pub fn take_network(&mut self) -> Result<Req, TransportError> {
        match self {
            Self::Network(request) => Ok(*request),
            _ => Err(TransportError::WrongProtocol),
        }
    }

    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

pub(crate) fn map_supply_progress<P>(
    input: ReplicaUserControlRoundInput,
    id: UserControlId,
    staged: impl FnOnce(UserControlId) -> P,
    retained: impl FnOnce(UserControlId) -> P,
    unavailable: impl FnOnce(UserControlId) -> P,
) -> (bool, P) {
    match input {
        ReplicaUserControlRoundInput::Staged => (false, staged(id)),
        ReplicaUserControlRoundInput::Retained => (false, retained(id)),
        ReplicaUserControlRoundInput::Unavailable => (true, unavailable(id)),
    }
}

pub(crate) fn step_local<Req: Copy, Resp, P>(
    phase: &mut FetchPhase<Req, Resp>,
    step: ReplicaUserControlStep,
    into_request: impl FnOnce(UserControlId) -> Req,
    needs_network: impl FnOnce(Req) -> P,
    retained: impl FnOnce(UserControlId) -> P,
    unavailable: impl FnOnce(UserControlId) -> P,
    complete: P,
) -> P {
    match step {
        ReplicaUserControlStep::Fetch(id) => {
            if matches!(phase, FetchPhase::Unavailable) {
                return unavailable(id);
            }
            let request = into_request(id);
            *phase = FetchPhase::Network(request);
            needs_network(request)
        }
        ReplicaUserControlStep::Retained(id) => {
            *phase = FetchPhase::Local;
            retained(id)
        }
        ReplicaUserControlStep::Complete => {
            *phase = FetchPhase::Complete;
            complete
        }
    }
}
