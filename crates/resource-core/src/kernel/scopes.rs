use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use resource_types::{AccessDomainId, UserId};

/// Runtime-only identity barrier. Live handles keep old allocations alive, so
/// an invalidated marker cannot compare equal again through address reuse.
#[derive(Clone, Debug)]
pub(super) struct IdentityRevision(Arc<()>);

impl IdentityRevision {
    fn new() -> Self {
        Self(Arc::new(()))
    }
}

impl PartialEq for IdentityRevision {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for IdentityRevision {}

struct Scope {
    users: BTreeSet<UserId>,
    revision: IdentityRevision,
}

/// Derived dependencies, never membership or authorization evidence. Unknown
/// identities are indexed too, so their first arrival invalidates old handles.
#[derive(Default)]
pub(super) struct ScopeDependencies {
    scopes: BTreeMap<AccessDomainId, Scope>,
    dependents: BTreeMap<UserId, BTreeSet<AccessDomainId>>,
}

impl ScopeDependencies {
    pub fn bind(&mut self, domain: AccessDomainId, users: BTreeSet<UserId>) {
        if let Some(previous) = self.scopes.get(&domain) {
            if previous.users == users {
                return;
            }
            for user in previous.users.difference(&users) {
                let domains = self.dependents.get_mut(user).unwrap();
                domains.remove(&domain);
                if domains.is_empty() {
                    self.dependents.remove(user);
                }
            }
            for user in users.difference(&previous.users) {
                self.dependents.entry(*user).or_default().insert(domain);
            }
        } else {
            for user in &users {
                self.dependents.entry(*user).or_default().insert(domain);
            }
        }
        self.scopes.insert(
            domain,
            Scope {
                users,
                revision: IdentityRevision::new(),
            },
        );
    }

    pub fn revision(&self, domain: AccessDomainId) -> Option<&IdentityRevision> {
        self.scopes.get(&domain).map(|scope| &scope.revision)
    }

    pub fn affected(&self, user: UserId) -> impl Iterator<Item = AccessDomainId> + '_ {
        self.dependents.get(&user).into_iter().flatten().copied()
    }

    pub fn invalidate(&mut self, user: UserId) {
        if let Some(domains) = self.dependents.get(&user) {
            for domain in domains {
                self.scopes.get_mut(domain).unwrap().revision = IdentityRevision::new();
            }
        }
    }
}

#[cfg(test)]
mod tests;
