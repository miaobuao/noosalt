//! Typed resource metadata. File bytes are opaque; directory references grant
//! no authority. Both kinds share signing, resource binding and history seals.

mod content;
mod directory;
mod eligibility;
mod fact;
mod history;
mod linear;
mod proposal;

pub use content::FileContentRef;
pub use directory::{DirectoryChange, DirectoryEntry, DirectoryView};
pub use fact::{
    FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata, SignedResourceFact,
};
pub(crate) use history::{ResourceHistory, ValidatedResourceFact};
pub use history::{ValidatedResourceSeal, ValidatedResourceSealChain, ValidatedSeal};
pub use linear::LinearFileHistory;
pub use proposal::FileVersionProposal;
