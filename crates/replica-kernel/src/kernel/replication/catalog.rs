use protocol_types::seal::ResourceSealProof;
use protocol_types::{AccessDomainId, DomainControlId, ResourceId, ResourceRef, UserId};

use super::AuthenticatedConnection;
use crate::replication::{
    DisclosedResourceEntry, ReplicaDomainCatalogResponse, ReplicaUserCatalogResponse,
    UserDomainAnchor,
};
use crate::{DeviceSession, Kernel, RuleError, Subject};

impl Kernel {
    /// Qualify a same-user device session to list readable domain genesis anchors.
    pub fn check_replica_user_catalog_scope(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
    ) -> Result<Subject, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        if session.local_subject().user != user || peer.user != user {
            return Err(RuleError::NotAuthorized);
        }
        Ok(peer)
    }

    /// Project the authenticated user's locally known readable domain genesis anchors.
    pub fn replica_user_catalog(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
    ) -> Result<ReplicaUserCatalogResponse, RuleError> {
        self.replica_user_catalog_page(session, connection, user, None, usize::MAX)
    }

    /// Project one bounded ascending page of readable domain genesis anchors.
    pub fn replica_user_catalog_page(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
        after: Option<AccessDomainId>,
        limit: usize,
    ) -> Result<ReplicaUserCatalogResponse, RuleError> {
        self.check_replica_user_catalog_scope(session, connection, user)?;
        if limit == 0 {
            return Err(RuleError::InvalidChange);
        }
        let mut domain_ids = self.domain_ids();
        domain_ids.sort();
        let mut domains = Vec::new();
        let mut has_more = false;
        for domain in domain_ids {
            if after.is_some_and(|cursor| domain <= cursor) {
                continue;
            }
            let authority = self.authority(domain)?;
            if authority.can_read_content(user).is_ok() {
                if domains.len() == limit {
                    has_more = true;
                    break;
                }
                let genesis = authority.domain_index_binding().genesis;
                domains.push(UserDomainAnchor { domain, genesis });
            }
        }
        Ok(ReplicaUserCatalogResponse { domains, has_more })
    }

    /// Qualify an authenticated peer to query disclosed resources in `domain`.
    pub fn check_replica_domain_catalog_scope(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<Subject, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        let authority = self.authority(domain)?;
        authority.can_read_content(session.local_subject().user)?;
        authority.can_read_content(peer.user)?;
        Ok(peer)
    }

    /// Project only resources in `domain` with readable non-empty history for the peer.
    pub fn replica_domain_catalog(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<ReplicaDomainCatalogResponse, RuleError> {
        self.replica_domain_catalog_with_proofs(session, connection, domain, &|_| Vec::new())
    }

    /// Project disclosed readable resources using caller-supplied per-resource seal proofs.
    pub fn replica_domain_catalog_with_proofs(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<ReplicaDomainCatalogResponse, RuleError> {
        self.replica_domain_catalog_page_with_proofs(
            session,
            connection,
            domain,
            None,
            usize::MAX,
            proofs_for,
        )
    }

    /// Project one bounded ascending page of disclosed readable resources.
    pub fn replica_domain_catalog_page_with_proofs(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        after: Option<ResourceId>,
        limit: usize,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<ReplicaDomainCatalogResponse, RuleError> {
        let peer = self.check_replica_domain_catalog_scope(session, connection, domain)?;
        if limit == 0 {
            return Err(RuleError::InvalidChange);
        }
        let mut resources = Vec::new();
        let mut has_more = false;
        for resource in self.files.domain_resources_after(domain, after) {
            let proofs = proofs_for(resource);
            let Ok(handle) = self.open_subject_read(peer, domain, resource, &proofs) else {
                continue;
            };
            if let Ok(Some(kind)) = self.resource_kind(&handle) {
                if resources.len() == limit {
                    has_more = true;
                    break;
                }
                resources.push(DisclosedResourceEntry { resource, kind });
            }
        }
        Ok(ReplicaDomainCatalogResponse {
            resources,
            has_more,
        })
    }

    /// Convenience helper resolving `ResourceRef` inside catalog filtering.
    pub fn has_readable_resource(
        &self,
        peer: Subject,
        target: ResourceRef,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> bool {
        let Ok(handle) = self.open_subject_read(peer, target.domain, target.resource, proofs)
        else {
            return false;
        };
        matches!(self.resource_kind(&handle), Ok(Some(_)))
    }
}
