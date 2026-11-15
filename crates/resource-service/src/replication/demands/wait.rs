use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use resource_types::ObjectId;

use super::{Registry, Request};

#[derive(Default)]
pub(super) struct Notification(Mutex<NotificationState>);

#[derive(Default)]
struct NotificationState {
    ready: bool,
    waker: Option<Waker>,
}

impl Notification {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        // Waker callbacks, including clone/drop, must run outside our locks.
        let replacement = cx.waker().clone();
        let previous = {
            let mut state = self.0.lock().expect("body-demand notification poisoned");
            if state.ready {
                return Poll::Ready(());
            }
            state.waker.replace(replacement)
        };
        drop(previous);
        Poll::Pending
    }

    fn notify(&self) {
        let waker = {
            let mut state = self.0.lock().expect("body-demand notification poisoned");
            state.ready = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

pub(super) fn notify_all(waiting: impl IntoIterator<Item = Weak<Notification>>) {
    for notification in waiting {
        if let Some(notification) = notification.upgrade() {
            notification.notify();
        }
    }
}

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
        request: &Arc<Request>,
        publication: &Weak<()>,
    ) -> Self {
        let wait = Self {
            registry: registry.clone(),
            request: Arc::downgrade(request),
            object: request.object,
            notification: Arc::default(),
        };
        let registered = if let Some(registry) = registry.upgrade() {
            let mut registry = registry.lock().expect("body-demand index poisoned");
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
            let mut registry = registry.lock().expect("body-demand index poisoned");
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
