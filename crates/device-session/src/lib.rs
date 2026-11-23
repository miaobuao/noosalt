//! Generic mutually-authenticated device sessions and kernel-lifetime
//! invalidation barriers layered directly above [`net_transport`].
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

mod error;
mod handshake;
mod observed;

pub use error::SessionError;
pub use handshake::{
    DeviceConnection, DeviceHandshake, DeviceHello, DeviceProof, PeerProof, SessionStream,
};
pub use observed::{ConnectionWatcher, ObservedConnection};
