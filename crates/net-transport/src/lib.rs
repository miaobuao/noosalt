#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Pure QUIC/iroh endpoint, framing, and ALPN router without identity,
//! authorization, or replication protocol semantics.

mod connection;
mod error;
mod framing;
mod router;

pub use connection::{NetConnection, NetEndpoint, NetIncoming};
pub use error::NetError;
pub use framing::{FrameWrite, StreamPair, read_frame, write_frame};
pub use router::{NetProtocolHandler, NetRouter, NetRouterBuilder, ScopedFuture};
