//! Typed resource metadata. File bytes are opaque; directory references grant
//! no authority. Both kinds share signing, resource binding and history seals.

mod basis;
mod content;
mod directory;
mod eligibility;
mod fact;
mod history;
mod linear;
mod log;
mod proposal;

pub(crate) use basis::{ResourceHistoryBasis, SettledEpoch};
pub use content::FileContentRef;
pub use directory::{DirectoryChange, DirectoryEntry, DirectoryView, SpaceHeader};
pub use fact::{
    FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata, SignedResourceFact,
};
pub(crate) use history::{
    ResourceBinding, ResourceHistory, ValidatedResourceFact, ValidatedResourcePath,
};
pub use history::{ValidatedResourceSeal, ValidatedResourceSealChain, ValidatedSeal};
pub use linear::LinearFileHistory;
pub use log::{LogBodyRef, LogFact, LogHistory, LogSegment};
pub use proposal::FileVersionProposal;
