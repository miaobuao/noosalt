use std::collections::TryReserveError;
use std::fmt;

use device_session::SessionError;
use iroh::endpoint::{
    BindError, ClosedStream, ConnectError, ConnectingError, ConnectionError, ReadError,
    ReadExactError, ReadToEndError, WriteError,
};
use net_transport::NetError;
use peer_workflows::IntentError;
use protocol_types::codec::DecodeError;
use replica_kernel::RuleError;

/// Local diagnostics only; these errors are never encoded as peer replies.
#[derive(Debug)]
pub enum TransportError {
    Bind(BindError),
    Connect(ConnectError),
    Accept(ConnectingError),
    Connection(ConnectionError),
    Write(WriteError),
    ReadExact(ReadExactError),
    Read(ReadError),
    ReadToEnd(ReadToEndError),
    Finish(ClosedStream),
    Decode(DecodeError),
    Rule(RuleError),
    Service(IntentError),
    ReceiveBudget { declared: u64, maximum: usize },
    Allocation(TryReserveError),
    UnexpectedEnd,
    UnexpectedReply,
    Finished,
    WriteZero,
    WrongProtocol,
}

impl From<IntentError> for TransportError {
    fn from(error: IntentError) -> Self {
        Self::Service(error)
    }
}

impl From<RuleError> for TransportError {
    fn from(error: RuleError) -> Self {
        Self::Rule(error)
    }
}

impl From<DecodeError> for TransportError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<NetError> for TransportError {
    fn from(error: NetError) -> Self {
        match error {
            NetError::Bind(e) => Self::Bind(e),
            NetError::Connect(e) => Self::Connect(e),
            NetError::Accept(e) => Self::Accept(e),
            NetError::Connection(e) => Self::Connection(e),
            NetError::Write(e) => Self::Write(e),
            NetError::ReadExact(e) => Self::ReadExact(e),
            NetError::Read(e) => Self::Read(e),
            NetError::ReadToEnd(e) => Self::ReadToEnd(e),
            NetError::Finish(e) => Self::Finish(e),
            NetError::ReceiveBudget { declared, maximum } => {
                Self::ReceiveBudget { declared, maximum }
            }
            NetError::Allocation(e) => Self::Allocation(e),
            NetError::UnexpectedEnd => Self::UnexpectedEnd,
            NetError::Finished => Self::Finished,
            NetError::WriteZero => Self::WriteZero,
            NetError::WrongProtocol | NetError::ProtocolRejected => Self::WrongProtocol,
        }
    }
}

impl From<SessionError> for TransportError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Net(e) => Self::from(e),
            SessionError::Rule(e) => Self::Rule(e),
            SessionError::Decode(e) => Self::Decode(e),
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(error) => write!(f, "endpoint bind: {error}"),
            Self::Connect(error) => write!(f, "outgoing connection: {error}"),
            Self::Accept(error) => write!(f, "incoming connection: {error}"),
            Self::Connection(error) => write!(f, "connection: {error}"),
            Self::Write(error) => write!(f, "stream write: {error}"),
            Self::ReadExact(error) => write!(f, "stream read: {error}"),
            Self::Read(error) => write!(f, "stream read: {error}"),
            Self::ReadToEnd(error) => write!(f, "stream end: {error}"),
            Self::Finish(error) => write!(f, "stream finish: {error}"),
            Self::Decode(error) => write!(f, "wire value: {error}"),
            Self::Rule(error) => write!(f, "kernel qualification: {error}"),
            Self::Service(error) => write!(f, "resource service: {error}"),
            Self::ReceiveBudget { declared, maximum } => write!(
                f,
                "frame length {declared} exceeds local receive budget {maximum}"
            ),
            Self::Allocation(error) => write!(f, "frame buffer: {error}"),
            Self::UnexpectedEnd => f.write_str("stream ended before its expected frame"),
            Self::UnexpectedReply => f.write_str("unexpected reply for the current command"),
            Self::Finished => f.write_str("stream operation was already consumed"),
            Self::WriteZero => f.write_str("stream made no write progress"),
            Self::WrongProtocol => f.write_str("unexpected application protocol"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Accept(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Write(error) => Some(error),
            Self::ReadExact(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::ReadToEnd(error) => Some(error),
            Self::Finish(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::Rule(error) => Some(error),
            Self::Service(error) => Some(error),
            Self::Allocation(error) => Some(error),
            Self::ReceiveBudget { .. }
            | Self::UnexpectedEnd
            | Self::UnexpectedReply
            | Self::Finished
            | Self::WriteZero => None,
            Self::WrongProtocol => None,
        }
    }
}
