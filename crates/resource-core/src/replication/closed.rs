use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use super::ConnectionBinding;

pub(super) struct Closure {
    open: AtomicBool,
    waiting: Mutex<BTreeMap<usize, Weak<Notification>>>,
}

impl Default for Closure {
    fn default() -> Self {
        Self {
            open: AtomicBool::new(true),
            waiting: Mutex::default(),
        }
    }
}

impl Closure {
    pub(super) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        if !self.open.swap(false, Ordering::AcqRel) {
            return;
        }
        let waiting = std::mem::take(&mut *self.waiting.lock().expect("connection waits poisoned"));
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
            let mut state = self.0.lock().expect("connection notification poisoned");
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
            let mut state = self.0.lock().expect("connection notification poisoned");
            state.ready = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Passive closure of one original trusted connection observation, not a
/// device-session, identity or domain-control watch. A fresh connection with
/// the same endpoints cannot reset or trigger this notification. It owns
/// neither the connection nor the transport's cancellation guard.
#[must_use = "await or drop this disposable connection notification"]
pub struct ConnectionClosed {
    binding: Weak<ConnectionBinding>,
    notification: Arc<Notification>,
}

impl ConnectionClosed {
    pub(super) fn new(binding: Weak<ConnectionBinding>) -> Self {
        let closed = Self {
            binding,
            notification: Arc::default(),
        };
        if let Some(binding) = closed.binding.upgrade() {
            let mut waiting = binding
                .closure
                .waiting
                .lock()
                .expect("connection waits poisoned");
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

impl Future for ConnectionClosed {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if !self
            .binding
            .upgrade()
            .is_some_and(|binding| binding.is_open())
        {
            return Poll::Ready(());
        }
        self.notification.poll(cx)
    }
}

impl Drop for ConnectionClosed {
    fn drop(&mut self) {
        if let Some(binding) = self.binding.upgrade() {
            binding
                .closure
                .waiting
                .lock()
                .expect("connection waits poisoned")
                .remove(&self.key());
        }
    }
}

#[cfg(test)]
mod tests;
