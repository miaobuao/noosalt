use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use protocol_types::ObjectId;

mod wait;
use crate::notification::{Notification, notify_all};
pub use wait::ReplicaBodyWait;

type Registry = Mutex<BTreeMap<ObjectId, Entry>>;

struct Request {
    object: ObjectId,
}

struct Entry {
    request: Weak<Request>,
    transferring: bool,
    // Change identity avoids a wrapping counter or sticky cache-state bit.
    publication: Arc<()>,
    waiting: BTreeMap<usize, Weak<Notification>>,
}

/// One session's disposable scheduling index. Neither the index nor a transfer
/// contains access credentials, ciphertext, completion or persistent work.
#[derive(Default)]
pub(crate) struct BodyDemands(Arc<Registry>);

pub(super) struct BodyInterest {
    registry: Weak<Registry>,
    object: ObjectId,
    request: Option<Arc<Request>>,
    publication: Weak<()>,
}

/// Exclusive scheduling responsibility for one currently shared object demand.
/// It is not a provider permission, read capability or retention receipt. Keep
/// it through publication; dropping it permits another waiter to retry. It
/// never keeps any consumer, device session or installation session alive.
///
/// ```compile_fail
/// use peer_workflows::ReplicaBodyTransfer;
/// fn copy(transfer: &ReplicaBodyTransfer) -> ReplicaBodyTransfer { transfer.clone() }
/// ```
#[must_use = "keep the transfer while its network/publication work is in flight"]
pub struct ReplicaBodyTransfer {
    registry: Weak<Registry>,
    request: Weak<Request>,
    object: ObjectId,
}

impl ReplicaBodyTransfer {
    pub fn object_id(&self) -> ObjectId {
        self.object
    }

    /// Registered work remains, not proof that any peer is still authorized.
    /// The host must cancel failed/revoked rounds; every response still passes
    /// the receiving round's original qualification and object validation.
    pub fn is_needed(&self) -> bool {
        let Some(registry) = self.registry.upgrade() else {
            return false;
        };
        let registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
        registry.get(&self.object).is_some_and(|entry| {
            Weak::ptr_eq(&entry.request, &self.request) && entry.request.strong_count() > 0
        })
    }
}

impl BodyDemands {
    pub(super) fn subscribe(&self, object: ObjectId) -> BodyInterest {
        let mut registry = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (request, publication) = if let Some(entry) = registry.get(&object)
            && let Some(request) = entry.request.upgrade()
        {
            (request, Arc::downgrade(&entry.publication))
        } else {
            let request = Arc::new(Request { object });
            let publication = Arc::new(());
            let weak_publication = Arc::downgrade(&publication);
            registry.insert(
                object,
                Entry {
                    request: Arc::downgrade(&request),
                    transferring: false,
                    publication,
                    waiting: BTreeMap::new(),
                },
            );
            (request, weak_publication)
        };
        BodyInterest {
            registry: Arc::downgrade(&self.0),
            object,
            request: Some(request),
            publication,
        }
    }

    pub(crate) fn published(&self, object: ObjectId) {
        let waiting = {
            let mut registry = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            registry
                .get_mut(&object)
                .map(|entry| {
                    entry.publication = Arc::new(());
                    std::mem::take(&mut entry.waiting)
                })
                .unwrap_or_default()
        };
        notify_all(waiting.into_values());
    }
}

impl Drop for BodyDemands {
    fn drop(&mut self) {
        let entries = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        notify_all(
            entries
                .into_values()
                .flat_map(|entry| entry.waiting.into_values()),
        );
    }
}

impl BodyInterest {
    pub fn observe(&mut self) {
        let Some(request) = self.request.as_ref() else {
            return;
        };
        if let Some(registry) = self.registry.upgrade() {
            let registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = registry.get(&request.object)
                && Weak::ptr_eq(&entry.request, &Arc::downgrade(request))
            {
                self.publication = Arc::downgrade(&entry.publication);
            }
        }
    }

    pub fn claim(&self) -> Option<ReplicaBodyTransfer> {
        let request = self.request.as_ref()?;
        let registry = self.registry.upgrade()?;
        let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = registry.get_mut(&request.object)?;
        if !Weak::ptr_eq(&entry.request, &Arc::downgrade(request)) || entry.transferring {
            return None;
        }
        entry.transferring = true;
        Some(ReplicaBodyTransfer {
            registry: self.registry.clone(),
            request: Arc::downgrade(request),
            object: request.object,
        })
    }

    pub fn wait(&self) -> ReplicaBodyWait {
        ReplicaBodyWait::new(
            &self.registry,
            self.object,
            self.request.as_ref(),
            &self.publication,
        )
    }
}

impl Drop for BodyInterest {
    fn drop(&mut self) {
        let Some(request) = self.request.take() else {
            return;
        };
        let waiting = if let Some(registry) = self.registry.upgrade() {
            let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            // Only subscribers hold strong request references outside this
            // lock. Last cancellation removes the entry in O(log active work),
            // even when a transport still owns its weak scheduling guard.
            let waiting = if Arc::strong_count(&request) == 1 {
                registry.remove(&request.object).map(|entry| entry.waiting)
            } else {
                None
            };
            drop(request);
            waiting
        } else {
            drop(request);
            None
        };
        notify_all(waiting.unwrap_or_default().into_values());
    }
}

impl Drop for ReplicaBodyTransfer {
    fn drop(&mut self) {
        let waiting = if let Some(registry) = self.registry.upgrade() {
            let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = registry.get_mut(&self.object)
                && Weak::ptr_eq(&entry.request, &self.request)
            {
                entry.transferring = false;
                Some(std::mem::take(&mut entry.waiting))
            } else {
                None
            }
        } else {
            None
        };
        notify_all(waiting.unwrap_or_default().into_values());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn requests_merge_without_owning_consumers_and_old_guards_cannot_release_new_requests() {
        let demands = BodyDemands::default();
        let id = ObjectId::from_bytes([1; 32]);
        let first = demands.subscribe(id);
        let second = demands.subscribe(id);
        let transfer = first.claim().unwrap();
        assert!(second.claim().is_none());
        drop(first);
        assert!(transfer.is_needed());
        drop(second);
        assert!(!transfer.is_needed());
        assert!(demands.0.lock().unwrap().is_empty());
        let fresh = demands.subscribe(id);
        let active = fresh.claim().unwrap();
        drop(transfer);
        assert!(fresh.claim().is_none(), "old guard released new request");
        drop(active);
        let active = fresh.claim().unwrap();
        drop(demands);
        assert!(!active.is_needed());
        assert!(fresh.claim().is_none());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn concurrent_last_drops_remove_the_request_before_unlocking_the_registry() {
        let demands = BodyDemands::default();
        let object = ObjectId::from_bytes([2; 32]);
        let interests = [demands.subscribe(object), demands.subscribe(object)];
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for interest in interests {
                scope.spawn(|| {
                    barrier.wait();
                    drop(interest);
                });
            }
        });
        assert!(demands.0.lock().unwrap().is_empty());
    }
}
