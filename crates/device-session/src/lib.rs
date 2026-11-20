//! Generic mutually-authenticated device sessions and kernel-lifetime
//! invalidation barriers layered directly above [`net_transport`].

mod error;
mod handshake;
mod observed;

pub use error::SessionError;
pub use handshake::{
    DeviceConnection, DeviceHandshake, DeviceHello, DeviceProof, PeerProof, SessionStream,
};
pub use observed::{ConnectionWatcher, ObservedConnection};
