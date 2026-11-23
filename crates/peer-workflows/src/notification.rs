use std::sync::{Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

#[derive(Default)]
pub(crate) struct Notification(Mutex<NotificationState>);

#[derive(Default)]
struct NotificationState {
    ready: bool,
    waker: Option<Waker>,
}

impl Notification {
    pub(crate) fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        // Waker callbacks, including clone/drop, must run outside our locks.
        let replacement = cx.waker().clone();
        let previous = {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if state.ready {
                return Poll::Ready(());
            }
            state.waker.replace(replacement)
        };
        drop(previous);
        Poll::Pending
    }

    pub(crate) fn notify(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            state.ready = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_unlocked(&self) -> bool {
        self.0.try_lock().is_ok()
    }
}

pub(crate) fn notify_all(waiting: impl IntoIterator<Item = Weak<Notification>>) {
    for notification in waiting {
        if let Some(notification) = notification.upgrade() {
            notification.notify();
        }
    }
}
