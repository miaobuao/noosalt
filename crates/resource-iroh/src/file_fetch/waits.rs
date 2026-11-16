use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use futures_util::Stream;
use futures_util::stream::FuturesUnordered;
use resource_types::FileFetchId;

use crate::resource::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

use super::FileFetchAttempt;

type Outcome<'a> = Result<FileFetchAttempt<'a, 'a>, TransportError>;

#[cfg(not(target_arch = "wasm32"))]
type NetworkWait<'a> = Pin<Box<dyn Future<Output = Outcome<'a>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type NetworkWait<'a> = Pin<Box<dyn Future<Output = Outcome<'a>> + 'a>>;

/// One completed network wait, identified even when it failed and consumed
/// the attempt. The connection identifies its exact source instance; it grants
/// no current qualification. Successful owners still need ordinary advancement.
#[must_use = "advance the returned attempt or handle its failure"]
pub struct FileFetchReady<'a> {
    pub id: FileFetchId,
    result: Outcome<'a>,
    connection: ConnectionOwner<'a>,
}

impl<'a> FileFetchReady<'a> {
    pub fn connection(&self) -> &DeviceConnection {
        &self.connection
    }

    /// Consume the diagnostic source owner along with the result wrapper.
    pub fn into_result(self) -> Outcome<'a> {
        self.result
    }
}

struct WaitingState<'a> {
    id: FileFetchId,
    connection: ConnectionOwner<'a>,
    future: NetworkWait<'a>,
}

struct Waiting<'a> {
    state: Option<WaitingState<'a>>,
    waker: Option<Waker>,
}

impl<'a> Future for Waiting<'a> {
    type Output = Option<FileFetchReady<'a>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(None);
        };
        match state.future.as_mut().poll(cx) {
            Poll::Pending => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(result) => {
                let state = self.state.take().unwrap();
                self.waker = None;
                Poll::Ready(Some(FileFetchReady {
                    id: state.id,
                    connection: state.connection,
                    result,
                }))
            }
        }
    }
}

/// Own independent network/shared waits without borrowing the resource
/// session or object store. Readiness follows actual wakeups, not a scan of
/// every sleeping attempt. No background tasks or concurrency limit are added.
///
/// The host drives local steps separately, enqueues only NeedsNetwork or
/// WaitingForShared owners, and awaits next while also observing private wish
/// changes. Dropping a next future leaves all attempts here; explicit cancel
/// or dropping this container releases them immediately. Other connection
/// owners remain independent; dropping the last owner may close its connection.
/// Cancellation never cancels a durable wish or records acquisition.
///
/// Handles and index keys retain their original borrowed lifetimes. This is
/// wait multiplexing, not provider discovery, retry policy or a complete host.
#[must_use = "poll next to drive waits; cancel or drop to abandon them"]
#[derive(Default)]
pub struct FileFetchWaits<'a> {
    waiting: FuturesUnordered<Waiting<'a>>,
    active: usize,
}

impl<'a> FileFetchWaits<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.active
    }

    pub fn is_empty(&self) -> bool {
        self.active == 0
    }

    /// Move an owner into its original stream-open or request/reply wait.
    pub fn exchange(&mut self, attempt: FileFetchAttempt<'a, 'a>) {
        let id = attempt.id();
        let connection = attempt.owner.clone();
        self.push(id, connection, Box::pin(attempt.exchange()));
    }

    /// Move an owner into its original shared-body/qualification wait.
    pub fn wait_for_shared(&mut self, attempt: FileFetchAttempt<'a, 'a>) {
        let id = attempt.id();
        let connection = attempt.owner.clone();
        self.push(id, connection, Box::pin(attempt.wait_for_shared()));
    }

    fn push(&mut self, id: FileFetchId, connection: ConnectionOwner<'a>, future: NetworkWait<'a>) {
        self.waiting.push(Waiting {
            state: Some(WaitingState {
                id,
                connection,
                future,
            }),
            waker: None,
        });
        self.active += 1;
    }

    /// Complete any ready wait. Cancelling this borrowed future never
    /// discards its owners. None means the container currently has no waits;
    /// later insertions are allowed. Errors affect only their original owner.
    pub async fn next(&mut self) -> Option<FileFetchReady<'a>> {
        poll_fn(|cx| {
            loop {
                match Pin::new(&mut self.waiting).poll_next(cx) {
                    Poll::Ready(Some(Some(ready))) => {
                        self.active -= 1;
                        return Poll::Ready(Some(ready));
                    }
                    Poll::Ready(Some(None)) => {}
                    Poll::Ready(None) => return Poll::Ready(None),
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
    }

    /// Drop all waiting owners for this wish, including their buffered
    /// network state, demand/lease and admission slots, before returning.
    /// Ready attempts already returned to the host must be dropped separately.
    /// Explicit cancellation scans the current waits; normal wakeup does not.
    pub fn cancel(&mut self, id: FileFetchId) -> usize {
        self.cancel_where(|state| state.id == id)
    }

    /// Cancel only this exact connection instance, preserving replacements
    /// to the same endpoint. This does not remove it from a source schedule.
    pub fn cancel_connection(&mut self, connection: &DeviceConnection) -> usize {
        self.cancel_where(|state| std::ptr::eq(&*state.connection, connection))
    }

    fn cancel_where(&mut self, matches: impl Fn(&WaitingState<'a>) -> bool) -> usize {
        let mut cancelled = 0;
        for wait in self.waiting.iter_mut() {
            if wait.state.as_ref().is_some_and(&matches) {
                drop(wait.state.take());
                if let Some(waker) = wait.waker.take() {
                    waker.wake();
                }
                cancelled += 1;
            }
        }
        self.active -= cancelled;
        if self.active == 0 {
            // Remove inert queue nodes even if the host will not poll again.
            self.waiting = FuturesUnordered::new();
        }
        cancelled
    }
}
