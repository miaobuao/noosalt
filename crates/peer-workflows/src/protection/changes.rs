use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};

use protocol_types::UserId;

use crate::notification::{Notification, notify_all};

type Waiters = BTreeMap<usize, Weak<Notification>>;
type Registry = Mutex<BTreeMap<UserId, Waiters>>;

/// Active observers only, never a task list, state snapshot or durable clock.
#[derive(Default)]
pub(crate) struct ProtectionChanges(Arc<Registry>);

impl ProtectionChanges {
    pub(crate) fn subscribe(&self, user: UserId) -> ProtectionChanged {
        let wait = ProtectionChanged {
            registry: Arc::downgrade(&self.0),
            user,
            notification: Arc::default(),
        };
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(user)
            .or_default()
            .insert(wait.key(), Arc::downgrade(&wait.notification));
        wait
    }

    pub(crate) fn changed(&self, user: UserId) {
        let waiting = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&user)
            .unwrap_or_default();
        notify_all(waiting.into_values());
    }

    pub(crate) fn changed_all(&self) {
        let waiting = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        notify_all(waiting.into_values().flat_map(BTreeMap::into_values));
    }
}

impl Drop for ProtectionChanges {
    fn drop(&mut self) {
        self.changed_all();
    }
}

/// One weak, one-shot hint to recheck file protection and custody tasks through
/// the service. Register before inspecting pending work, then await only if the
/// host has no work to drive. A change before first poll remains observable.
///
/// Ready may mean a target approval/revocation, protection plan preparation,
/// custody receipt/verification/failure, file admission, user device
/// retirement/recovery, an uncertain write, locking, recovery or session
/// destruction. It proves no durable result, availability or authority. It keeps
/// no session or handle alive.
#[must_use = "register before inspecting work, then await or drop the hint"]
pub struct ProtectionChanged {
    registry: Weak<Registry>,
    user: UserId,
    notification: Arc<Notification>,
}

impl ProtectionChanged {
    fn key(&self) -> usize {
        Arc::as_ptr(&self.notification) as usize
    }
}

impl Future for ProtectionChanged {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.registry.strong_count() == 0 {
            return Poll::Ready(());
        }
        self.notification.poll(cx)
    }
}

impl Drop for ProtectionChanged {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(waiters) = registry.get_mut(&self.user) {
                waiters.remove(&self.key());
                if waiters.is_empty() {
                    registry.remove(&self.user);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
