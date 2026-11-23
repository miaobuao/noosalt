use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, Weak};
use std::task::{Context, Poll};

use protocol_types::ObjectId;

use super::{Registry, Request};
use crate::notification::Notification;

/// One disposable change notification for an already requested object. Ready
/// means retry the original receiver step, never that data exists, is valid,
/// was retained, or that this consumer may claim the next transfer. It holds
/// neither a consumer nor its session alive; dropping unregisters the wait.
#[must_use = "await or drop the notification before requesting another wait"]
pub struct ReplicaBodyWait {
    registry: Weak<Registry>,
    request: Weak<Request>,
    object: ObjectId,
    notification: Arc<Notification>,
}

impl ReplicaBodyWait {
    pub(super) fn new(
        registry: &Weak<Registry>,
        object: ObjectId,
        request: Option<&Arc<Request>>,
        publication: &Weak<()>,
    ) -> Self {
        let wait = Self {
            registry: registry.clone(),
            request: request.map(Arc::downgrade).unwrap_or_default(),
            object,
            notification: Arc::default(),
        };
        let registered = if request.is_some()
            && let Some(registry) = registry.upgrade()
        {
            let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = registry.get_mut(&wait.object)
                && Weak::ptr_eq(&entry.request, &wait.request)
                && entry.transferring
                && Weak::ptr_eq(publication, &Arc::downgrade(&entry.publication))
            {
                entry
                    .waiting
                    .insert(wait.key(), Arc::downgrade(&wait.notification));
                true
            } else {
                false
            }
        } else {
            false
        };
        if !registered {
            wait.notification.notify();
        }
        wait
    }

    pub fn object_id(&self) -> ObjectId {
        self.object
    }

    fn key(&self) -> usize {
        // Live allocation identity, never persisted or used for authorization.
        Arc::as_ptr(&self.notification) as usize
    }
}

impl Future for ReplicaBodyWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.registry.strong_count() == 0 || self.request.strong_count() == 0 {
            return Poll::Ready(());
        }
        self.notification.poll(cx)
    }
}

impl Drop for ReplicaBodyWait {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = registry.get_mut(&self.object)
                && Weak::ptr_eq(&entry.request, &self.request)
            {
                entry.waiting.remove(&self.key());
            }
        }
    }
}

#[cfg(test)]
mod tests;
