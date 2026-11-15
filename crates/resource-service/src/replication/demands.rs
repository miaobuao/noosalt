use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use resource_types::ObjectId;

type Registry = Mutex<BTreeMap<ObjectId, Weak<Request>>>;

struct Request {
    object: ObjectId,
    transferring: AtomicBool,
}

/// One session's disposable scheduling index. Neither the index nor a transfer
/// contains access credentials, ciphertext, completion or persistent work.
#[derive(Default)]
pub(crate) struct BodyDemands(Arc<Registry>);

pub(super) struct BodyInterest {
    registry: Weak<Registry>,
    request: Option<Arc<Request>>,
}

/// Exclusive scheduling responsibility for one currently shared object demand.
/// It is not a provider permission, read capability or retention receipt. Keep
/// it through publication; dropping it permits another waiter to retry. It
/// never keeps any consumer, device session or installation session alive.
///
/// ```compile_fail
/// use resource_service::ReplicaBodyTransfer;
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
        let registry = registry.lock().expect("body-demand index poisoned");
        registry.get(&self.object).is_some_and(|request| {
            Weak::ptr_eq(request, &self.request) && request.strong_count() > 0
        })
    }
}

impl BodyDemands {
    pub(super) fn subscribe(&self, object: ObjectId) -> BodyInterest {
        let mut registry = self.0.lock().expect("body-demand index poisoned");
        let request = registry
            .get(&object)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let request = Arc::new(Request {
                    object,
                    transferring: AtomicBool::new(false),
                });
                registry.insert(object, Arc::downgrade(&request));
                request
            });
        BodyInterest {
            registry: Arc::downgrade(&self.0),
            request: Some(request),
        }
    }
}

impl BodyInterest {
    pub fn claim(&self) -> Option<ReplicaBodyTransfer> {
        let request = self.request.as_ref()?;
        let registry = self.registry.upgrade()?;
        let registry = registry.lock().expect("body-demand index poisoned");
        if !registry
            .get(&request.object)
            .is_some_and(|registered| Weak::ptr_eq(registered, &Arc::downgrade(request)))
            || request.transferring.swap(true, Ordering::Relaxed)
        {
            return None;
        }
        Some(ReplicaBodyTransfer {
            registry: self.registry.clone(),
            request: Arc::downgrade(request),
            object: request.object,
        })
    }
}

impl Drop for BodyInterest {
    fn drop(&mut self) {
        let request = self.request.take().expect("live body interest");
        if let Some(registry) = self.registry.upgrade() {
            let mut registry = registry.lock().expect("body-demand index poisoned");
            // Only subscribers hold strong request references outside this
            // lock. Last cancellation removes the entry in O(log active work),
            // even when a transport still owns its weak scheduling guard.
            if Arc::strong_count(&request) == 1 {
                registry.remove(&request.object);
            }
            drop(request);
        }
    }
}

impl Drop for ReplicaBodyTransfer {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let registry = registry.lock().expect("body-demand index poisoned");
            if let Some(request) = registry.get(&self.object)
                && Weak::ptr_eq(request, &self.request)
                && let Some(request) = request.upgrade()
            {
                request.transferring.store(false, Ordering::Relaxed);
            }
        }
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
