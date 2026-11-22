use std::collections::BTreeMap;

use protocol_types::replication::{DomainSyncIndex, DomainSyncItem, DomainSyncKey};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{AccessDomainId, DomainControlId, ResourceId, ResourceRef};

use super::AuthenticatedConnection;
use crate::files::SignedResourceFact;
use crate::{DeviceSession, Kernel, RuleError, Subject};

impl Kernel {
    /// Qualify an authenticated peer to participate in RBSR domain sync on `domain`.
    pub fn check_replica_domain_sync_scope(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<Subject, RuleError> {
        self.check_replica_domain_catalog_scope(session, connection, domain)
    }

    fn collect_domain_sync_index(
        &self,
        subject: Subject,
        domain: AccessDomainId,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> DomainSyncIndex {
        let mut items = Vec::new();
        for resource in self.files.domain_resources_after(domain, None) {
            let proofs = proofs_for(resource);
            let Ok(handle) = self.open_subject_read(subject, domain, resource, &proofs) else {
                continue;
            };
            let Ok(Some(kind)) = self.resource_kind(&handle) else {
                continue;
            };
            if let Ok(history) = self.readable_history(&handle, kind) {
                for fact in history {
                    items.push(DomainSyncItem {
                        key: DomainSyncKey { resource, fact },
                        kind,
                    });
                }
            }
        }
        DomainSyncIndex::new(domain, items)
    }

    /// Build a canonical RBSR index covering every readable history fact in
    /// `domain` authorized for disclosure to the authenticated `connection` peer.
    pub fn build_domain_sync_index_with_proofs(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<DomainSyncIndex, RuleError> {
        let peer = self.check_replica_domain_sync_scope(session, connection, domain)?;
        Ok(self.collect_domain_sync_index(peer, domain, proofs_for))
    }

    /// Build a canonical RBSR index covering every locally readable history fact
    /// in `domain` for `session.local_subject()`, gated by the active `connection`.
    pub fn build_local_domain_sync_index_with_proofs(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<DomainSyncIndex, RuleError> {
        self.check_replica_domain_sync_scope(session, connection, domain)?;
        Ok(self.collect_domain_sync_index(session.local_subject(), domain, proofs_for))
    }

    /// Fetch signed resource facts authorized for `connection` in `domain`.
    /// Unreadable or missing keys are skipped cleanly without leaking existence.
    pub fn domain_sync_fetch_facts_with_proofs(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        keys: &[DomainSyncKey],
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<Vec<SignedResourceFact>, RuleError> {
        self.check_replica_domain_sync_scope(session, connection, domain)?;
        let mut views = BTreeMap::new();
        let mut out = Vec::new();
        for key in keys {
            let entry = views.entry(key.resource).or_insert_with(|| {
                let target = ResourceRef {
                    domain,
                    resource: key.resource,
                };
                let proofs = proofs_for(key.resource);
                self.open_replica_view(session, connection, target, &proofs)
                    .ok()
            });
            let Some(view) = entry.as_ref() else {
                continue;
            };
            if let Ok(original) = self.replica_fact(view, connection, key.fact) {
                out.push(original.clone());
            }
        }
        Ok(out)
    }
}
