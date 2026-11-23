use std::collections::{BTreeMap, BTreeSet};

use protocol_types::{AccessDomainId, UserId};

use crate::lifetime::Lifetime;
pub(super) use crate::lifetime::Revision as IdentityRevision;

struct Scope {
    users: BTreeSet<UserId>,
    revision: Lifetime,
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
                if let Some(domains) = self.dependents.get_mut(user) {
                    domains.remove(&domain);
                    if domains.is_empty() {
                        self.dependents.remove(user);
                    }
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
                revision: Lifetime::default(),
            },
        );
    }

    pub fn add_user(&mut self, domain: AccessDomainId, user: UserId) {
        if let Some(scope) = self.scopes.get_mut(&domain) {
            if scope.users.insert(user) {
                self.dependents.entry(user).or_default().insert(domain);
                scope.revision = Lifetime::default();
            }
        } else {
            self.bind(domain, BTreeSet::from([user]));
        }
    }

    pub fn remove_user(&mut self, domain: AccessDomainId, user: UserId) {
        if let Some(scope) = self.scopes.get_mut(&domain)
            && scope.users.remove(&user)
        {
            if let Some(domains) = self.dependents.get_mut(&user) {
                domains.remove(&domain);
                if domains.is_empty() {
                    self.dependents.remove(&user);
                }
            }
            scope.revision = Lifetime::default();
        }
    }

    #[cfg(test)]
    pub fn users(&self, domain: AccessDomainId) -> Option<&BTreeSet<UserId>> {
        self.scopes.get(&domain).map(|scope| &scope.users)
    }

    pub fn revision(&self, domain: AccessDomainId) -> Option<&IdentityRevision> {
        self.scopes
            .get(&domain)
            .map(|scope| scope.revision.revision())
    }

    pub fn affected(&self, user: UserId) -> impl Iterator<Item = AccessDomainId> + '_ {
        self.dependents.get(&user).into_iter().flatten().copied()
    }

    pub fn invalidate(&mut self, user: UserId) {
        if let Some(domains) = self.dependents.get(&user) {
            for domain in domains {
                if let Some(scope) = self.scopes.get_mut(domain) {
                    scope.revision = Lifetime::default();
                }
            }
        }
    }

    pub fn invalidate_domain(&mut self, domain: AccessDomainId) {
        if let Some(scope) = self.scopes.get_mut(&domain) {
            scope.revision = Lifetime::default();
        }
    }
}

#[cfg(test)]
mod tests;
