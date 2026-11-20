//! Zero-host-filesystem virtual POSIX-subset shell executing strictly against
//! a capability-scoped `space_vfs::Namespace`.

pub mod builtins;
pub mod eval;
pub mod lexer;
pub mod parser;

pub use eval::{ShellOutput, ShellSession};
