use std::collections::TryReserveError;
use std::fmt;

use iroh::endpoint::{
    BindError, ClosedStream, ConnectError, ConnectingError, ConnectionError, ReadError,
    ReadExactError, ReadToEndError, WriteError,
};

#[derive(Debug)]
pub enum NetError {
    Bind(BindError),
    Connect(ConnectError),
    Accept(ConnectingError),
    Connection(ConnectionError),
    Write(WriteError),
    ReadExact(ReadExactError),
    Read(ReadError),
    ReadToEnd(ReadToEndError),
    Finish(ClosedStream),
    ReceiveBudget { declared: u64, maximum: usize },
    Allocation(TryReserveError),
    UnexpectedEnd,
    Finished,
    WriteZero,
    WrongProtocol,
    ProtocolRejected,
}

impl fmt::Display for NetError {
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
            Self::ReceiveBudget { declared, maximum } => write!(
                f,
                "frame length {declared} exceeds local receive budget {maximum}"
            ),
            Self::Allocation(error) => write!(f, "frame buffer: {error}"),
            Self::UnexpectedEnd => f.write_str("stream ended before its expected frame"),
            Self::Finished => f.write_str("stream operation was already consumed"),
            Self::WriteZero => f.write_str("stream made no write progress"),
            Self::WrongProtocol => f.write_str("unexpected application protocol"),
            Self::ProtocolRejected => f.write_str("unsupported application protocol"),
        }
    }
}

impl std::error::Error for NetError {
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
            Self::Allocation(error) => Some(error),
            Self::ReceiveBudget { .. }
            | Self::UnexpectedEnd
            | Self::Finished
            | Self::WriteZero
            | Self::WrongProtocol
            | Self::ProtocolRejected => None,
        }
    }
}
