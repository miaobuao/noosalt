use std::fmt;

use net_transport::NetError;
use protocol_types::codec::DecodeError;
use replica_kernel::RuleError;

#[derive(Debug)]
pub enum SessionError {
    Net(NetError),
    Rule(RuleError),
    Decode(DecodeError),
}

impl From<NetError> for SessionError {
    fn from(error: NetError) -> Self {
        Self::Net(error)
    }
}

impl From<RuleError> for SessionError {
    fn from(error: RuleError) -> Self {
        Self::Rule(error)
    }
}

impl From<DecodeError> for SessionError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Net(error) => write!(f, "transport: {error}"),
            Self::Rule(error) => write!(f, "kernel qualification: {error}"),
            Self::Decode(error) => write!(f, "wire value: {error}"),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Net(error) => Some(error),
            Self::Rule(error) => Some(error),
            Self::Decode(error) => Some(error),
        }
    }
}
