//! Initial installation workflow storage, not an authorization or key host.

use protocol_types::local::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1};
use protocol_types::{LocalBootstrapPlanId, LocalStoreId};

use super::{Repository, RepositoryError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallationDatabaseState {
    Absent,
    Existing,
    Open,
}

/// Public workflow evidence. Missing fields never prove a new installation;
/// the service validates phase ordering before platform calls or formatting.
#[derive(Default)]
pub struct BootstrapSnapshot {
    pub intent: Option<LocalBootstrapIntentV1>,
    pub plan: Option<Vec<u8>>,
    pub completion: Option<LocalBootstrapCompletionV1>,
}

/// Own the same physical writer through discovery, platform tasks, format
/// preparation and opaque-record IO. Unsupported platforms must not simulate
/// this port with volatile storage and claim a durable startup.
pub trait InstallationRepository: Repository {
    fn database_state(&self) -> InstallationDatabaseState;
    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError>;
    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError>;

    /// Exact size of the caller's fixed canonical plan format, not a capacity
    /// limit. Reject a different file size before allocating its contents.
    fn bootstrap_snapshot(
        &mut self,
        expected_plan_length: usize,
    ) -> Result<BootstrapSnapshot, RepositoryError>;

    /// Explicit first-creation only. No existing binding, database or other
    /// installation evidence may be overwritten or interpreted as unused.
    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError>;

    /// Preserve the exact opaque plan before any database can be formatted.
    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError>;

    /// Trusted service calls only after authenticating the original initial
    /// session transaction. Ok includes the immutable metadata barriers.
    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError>;

    /// Explicitly prepare the original database, retaining ownership on every
    /// error. Ordinary recover on an absent database must never format it.
    fn prepare_database(&mut self) -> Result<(), RepositoryError>;
}
