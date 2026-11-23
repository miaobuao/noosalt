use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};

use replica_kernel::Subject;

use crate::notification::{Notification, notify_all};

type Waiters = BTreeMap<usize, Weak<Notification>>;
type Registry = Mutex<BTreeMap<Subject, Waiters>>;

/// Active observers only, never a task list, state snapshot or durable clock.
#[derive(Default)]
pub(crate) struct FetchChanges(Arc<Registry>);

impl FetchChanges {
    pub(crate) fn subscribe(&self, subject: Subject) -> FileFetchChanged {
        let wait = FileFetchChanged {
            registry: Arc::downgrade(&self.0),
            subject,
            notification: Arc::default(),
        };
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(subject)
            .or_default()
            .insert(wait.key(), Arc::downgrade(&wait.notification));
        wait
    }

    pub(crate) fn changed(&self, subject: Subject) {
        let waiting = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&subject)
            .unwrap_or_default();
        notify_all(waiting.into_values());
    }
}

impl Drop for FetchChanges {
    fn drop(&mut self) {
        let waiting = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        notify_all(waiting.into_values().flat_map(BTreeMap::into_values));
    }
}

/// One weak, one-shot hint to recheck private wishes through the service.
/// Register before inspecting pending work, then await only if the host has
/// no work to drive. A change before first poll remains observable.
///
/// Ready may mean a request/terminal transition, an uncertain write, locking,
/// recovery or session destruction. It proves no durable result, availability
/// or authority. It does not observe arbitrary storage failures, metadata
/// arrival, sources or network progress. It keeps no session or handle alive.
#[must_use = "register before inspecting work, then await or drop the hint"]
pub struct FileFetchChanged {
    registry: Weak<Registry>,
    subject: Subject,
    notification: Arc<Notification>,
}

impl FileFetchChanged {
    fn key(&self) -> usize {
        Arc::as_ptr(&self.notification) as usize
    }
}

impl Future for FileFetchChanged {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.registry.strong_count() == 0 {
            return Poll::Ready(());
        }
        self.notification.poll(cx)
    }
}

impl Drop for FileFetchChanged {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(waiters) = registry.get_mut(&self.subject) {
                waiters.remove(&self.key());
                if waiters.is_empty() {
                    registry.remove(&self.subject);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
