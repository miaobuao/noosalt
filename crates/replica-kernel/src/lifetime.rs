//! Disposable runtime invalidation. Never an authority, journal or wire value.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

/// Only the owner closes this context. Snapshots and waits cannot prolong it.
pub(crate) struct Lifetime(Revision);

impl Default for Lifetime {
    fn default() -> Self {
        Self(Revision(Arc::new(State::default())))
    }
}

impl Lifetime {
    pub(crate) fn is_open(&self) -> bool {
        self.0.0.is_open()
    }

    pub(crate) fn close(&self) {
        self.0.0.close();
    }

    pub(crate) fn revision(&self) -> &Revision {
        &self.0
    }

    pub(crate) fn closed(&self) -> Invalidated {
        self.0.closed()
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.close();
    }
}

/// Keeping the old allocation alive prevents revision ABA, not invalidation.
#[derive(Clone)]
pub(crate) struct Revision(Arc<State>);

impl Revision {
    pub(crate) fn closed(&self) -> Invalidated {
        Invalidated::new(Arc::downgrade(&self.0))
    }

    #[cfg(test)]
    pub(crate) fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}

impl PartialEq for Revision {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Revision {}

impl fmt::Debug for Revision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Revision").finish_non_exhaustive()
    }
}

struct State {
    open: AtomicBool,
    waiting: Mutex<BTreeMap<usize, Weak<Notification>>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            open: AtomicBool::new(true),
            waiting: Mutex::default(),
        }
    }
}

impl State {
    fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    fn close(&self) {
        if !self.open.swap(false, Ordering::AcqRel) {
            return;
        }
        let waiting = std::mem::take(
            &mut *self
                .waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for notification in waiting.into_values().filter_map(|wait| wait.upgrade()) {
            notification.notify();
        }
    }
}

#[derive(Default)]
struct Notification(Mutex<NotificationState>);

#[derive(Default)]
struct NotificationState {
    ready: bool,
    waker: Option<Waker>,
}

impl Notification {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        // All waker callbacks, including clone/drop, stay outside our locks.
        let replacement = cx.waker().clone();
        let previous = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.ready = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// One weak notification that its original runtime context was invalidated.
/// Ready grants no authority, accepted data or durable result. Dropping only
/// unregisters this wait; it cannot close, prolong or recreate the context.
#[must_use = "await or drop this disposable invalidation notification"]
pub struct Invalidated {
    state: Weak<State>,
    notification: Arc<Notification>,
}

impl Invalidated {
    pub(crate) fn expired() -> Self {
        Self::new(Weak::new())
    }

    fn new(state: Weak<State>) -> Self {
        let closed = Self {
            state,
            notification: Arc::default(),
        };
        if let Some(binding) = closed.state.upgrade() {
            let mut waiting = binding
                .waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if binding.is_open() {
                waiting.insert(closed.key(), Arc::downgrade(&closed.notification));
            }
        }
        closed
    }

    fn key(&self) -> usize {
        // Live allocation identity, never an authority or persistent sequence.
        Arc::as_ptr(&self.notification) as usize
    }
}

impl Future for Invalidated {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if !self
            .state
            .upgrade()
            .is_some_and(|binding| binding.is_open())
        {
            return Poll::Ready(());
        }
        self.notification.poll(cx)
    }
}

impl Drop for Invalidated {
    fn drop(&mut self) {
        if let Some(binding) = self.state.upgrade() {
            binding
                .waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.key());
        }
    }
}

#[cfg(test)]
mod tests;
