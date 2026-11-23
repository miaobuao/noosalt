//! Disposable absence observations for active, as-yet-unbound snapshots.
//! Never resource existence, an authority index or persistent history.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use protocol_types::{AccessDomainId, ResourceId, ResourceRef};

use crate::lifetime::{Invalidated, Lifetime, Revision};

#[derive(Default)]
pub(super) struct MissingBindings(Arc<Registry>);

#[derive(Default)]
struct Registry(Mutex<BTreeMap<(AccessDomainId, ResourceId), Weak<MissingBinding>>>);

pub(crate) enum ResourceBinding {
    Present(Revision),
    Missing(Arc<MissingBinding>),
}

impl ResourceBinding {
    pub(crate) fn matches(&self, current: Option<&Revision>) -> bool {
        match (self, current) {
            (Self::Present(previous), Some(current)) => previous == current,
            (Self::Missing(_), None) => true,
            _ => false,
        }
    }

    pub(crate) fn invalidated(&self) -> Invalidated {
        match self {
            Self::Present(revision) => revision.closed(),
            Self::Missing(binding) => binding.lifetime.closed(),
        }
    }
}

/// Only active absent snapshots own this registration. A bare notification
/// cannot keep it alive; dropping the last snapshot conservatively closes it.
pub(crate) struct MissingBinding {
    registry: Weak<Registry>,
    target: ResourceRef,
    lifetime: Lifetime,
}

impl MissingBindings {
    pub(super) fn observe(&self, target: ResourceRef) -> ResourceBinding {
        let mut waiting = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (target.domain, target.resource);
        let binding = waiting
            .get(&key)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let binding = Arc::new(MissingBinding {
                    registry: Arc::downgrade(&self.0),
                    target,
                    lifetime: Lifetime::default(),
                });
                waiting.insert(key, Arc::downgrade(&binding));
                binding
            });
        ResourceBinding::Missing(binding)
    }

    pub(super) fn retained(&self, target: ResourceRef) {
        let binding = self
            .0
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(target.domain, target.resource));
        // No waker callbacks, including cancellation/reentry, under the map lock.
        if let Some(binding) = binding.and_then(|binding| binding.upgrade()) {
            binding.lifetime.close();
        }
    }
}

impl Drop for MissingBinding {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut waiting = registry.0.lock().unwrap_or_else(PoisonError::into_inner);
            let key = (self.target.domain, self.target.resource);
            if waiting
                .get(&key)
                .is_some_and(|current| std::ptr::eq(current.as_ptr(), self))
            {
                waiting.remove(&key);
            }
        }
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let waiting = std::mem::take(self.0.get_mut().unwrap_or_else(PoisonError::into_inner));
        for binding in waiting
            .into_values()
            .filter_map(|binding| binding.upgrade())
        {
            binding.lifetime.close();
        }
    }
}

#[cfg(test)]
mod tests;
