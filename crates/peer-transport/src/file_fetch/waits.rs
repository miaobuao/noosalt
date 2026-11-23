use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use futures_util::Stream;
use futures_util::stream::FuturesUnordered;
use peer_workflows::{FileFetchChanged, FileFetchPhase, IntentError, ResourceSession};
use protocol_types::FileFetchId;
use replica_kernel::LocalWorkHandle;
use replica_kernel::repository::Repository;

use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

use super::FileFetchAttempt;

type Outcome<'a> = Result<FileFetchAttempt<'a, 'a>, TransportError>;

#[cfg(not(target_arch = "wasm32"))]
type OwnerWait<'a> = Pin<Box<dyn Future<Output = Outcome<'a>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type OwnerWait<'a> = Pin<Box<dyn Future<Output = Outcome<'a>> + 'a>>;

/// One ready owner or completed wait, identified even when a wait
/// failed and consumed the attempt. The connection identifies its exact source
/// instance; it grants no current qualification. Owners need ordinary advancement.
#[must_use = "advance the returned attempt or handle its failure"]
pub struct FileFetchReady<'a> {
    pub id: FileFetchId,
    pub(super) result: Outcome<'a>,
    pub(super) connection: ConnectionOwner<'a>,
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

/// One host wake. A private-wish notification asks for original service
/// rechecks; a ready owner still needs ordinary advancement or cleanup.
#[must_use = "recheck changed wishes or dispatch the ready owner"]
#[expect(
    clippy::large_enum_variant,
    reason = "keep the original ready owner inline without allocating for every dispatch"
)]
pub enum FileFetchEvent<'a> {
    Changed,
    Ready(FileFetchReady<'a>),
}

struct WaitingState<'a> {
    id: FileFetchId,
    handle: &'a LocalWorkHandle,
    connection: ConnectionOwner<'a>,
    future: OwnerWait<'a>,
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
                let Some(state) = self.state.take() else {
                    return Poll::Ready(None);
                };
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

/// Own independent network/shared/delay waits and yielded local owners without
/// borrowing the resource session or object store. Wait readiness follows
/// actual wakeups, not a scan of every sleeping attempt. Local owners rotate
/// FIFO; when both kinds are ready, each gets every other dispatch.
///
/// The host drives one original advance per dispatch, then uses exchange,
/// wait_for_shared or resume as appropriate. Unavailable owners and errors
/// need an explicit host retry decision; blindly resuming them can spin.
/// Observe private wish changes and other host events between dispatches.
/// Dropping a next future leaves all attempts here; explicit cancel or
/// dropping this container releases them immediately. Other connection
/// owners remain independent; dropping the last owner may close its connection.
/// Cancellation never cancels a durable wish or records acquisition.
///
/// Handles and index keys retain their original borrowed lifetimes. This is
/// readiness scheduling, not provider discovery, retry policy or a complete
/// host. No background tasks, persistent state or concurrency limit are added.
#[must_use = "poll next to drive waits; cancel or drop to abandon them"]
#[derive(Default)]
pub struct FileFetchWaits<'a> {
    waiting: FuturesUnordered<Waiting<'a>>,
    active_waits: usize,
    local: VecDeque<FileFetchAttempt<'a, 'a>>,
    prefer_local: bool,
}

impl<'a> FileFetchWaits<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.active_waits + self.local.len()
    }

    pub fn is_empty(&self) -> bool {
        self.active_waits == 0 && self.local.is_empty()
    }

    /// Yield a locally runnable owner to the FIFO tail after one advance.
    /// No advance, validation, IO or future allocation happens here. Readiness
    /// is only a scheduling hint; the next advance rechecks current eligibility.
    /// Do not resume Complete, Unavailable or failed owners without handling
    /// their original finish, source/retry or recovery decision first.
    pub fn resume(&mut self, attempt: FileFetchAttempt<'a, 'a>) {
        self.local.push_back(attempt);
    }

    /// Park an owner until the host's wake future completes. The host chooses
    /// retry classification, delay and jitter using its platform's timer.
    /// No IO or advancement happens here; the original admission slot stays
    /// occupied, so another source remains independently runnable.
    ///
    /// Waking only returns the owner. The host must still handle unavailable
    /// state explicitly and advance through the original eligibility checks.
    /// For a consuming failure, begin a fresh attempt before deferring it.
    /// Cancel/drop releases both the wake future and owner immediately.
    /// Known closure or original qualification invalidation ends the attempt
    /// before a simultaneous timer wake. The host still cancels individual
    /// wishes explicitly; this wait does not subscribe to their changes.
    /// An already terminated driver returns Finished without waiting.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn resume_after(
        &mut self,
        attempt: FileFetchAttempt<'a, 'a>,
        wake: impl Future<Output = ()> + Send + 'a,
    ) {
        let id = attempt.id();
        let handle = attempt.handle;
        let connection = attempt.owner.clone();
        self.push(id, handle, connection, Box::pin(delay(attempt, wake)));
    }

    /// Park an owner until the host's platform wake future completes, keeping
    /// its admission slot. The host chooses retry classification, delay and
    /// jitter. Waking performs no IO or advancement and grants no eligibility;
    /// handle unavailable state explicitly before original advancement.
    /// A consuming failure needs a fresh attempt before deferral.
    /// Cancel/drop releases the timer and owner immediately. Known closure or
    /// original qualification invalidation ends the attempt before a
    /// simultaneous timer wake. Cancel individual wishes separately.
    /// An already terminated driver returns Finished without waiting.
    #[cfg(target_arch = "wasm32")]
    pub fn resume_after(
        &mut self,
        attempt: FileFetchAttempt<'a, 'a>,
        wake: impl Future<Output = ()> + 'a,
    ) {
        let id = attempt.id();
        let handle = attempt.handle;
        let connection = attempt.owner.clone();
        self.push(id, handle, connection, Box::pin(delay(attempt, wake)));
    }

    /// Move an owner into its original stream-open or request/reply wait.
    pub fn exchange(&mut self, attempt: FileFetchAttempt<'a, 'a>) {
        let id = attempt.id();
        let handle = attempt.handle;
        let connection = attempt.owner.clone();
        self.push(id, handle, connection, Box::pin(attempt.exchange()));
    }

    /// Move an owner into its original shared-body/qualification wait.
    pub fn wait_for_shared(&mut self, attempt: FileFetchAttempt<'a, 'a>) {
        let id = attempt.id();
        let handle = attempt.handle;
        let connection = attempt.owner.clone();
        self.push(id, handle, connection, Box::pin(attempt.wait_for_shared()));
    }

    fn push(
        &mut self,
        id: FileFetchId,
        handle: &'a LocalWorkHandle,
        connection: ConnectionOwner<'a>,
        future: OwnerWait<'a>,
    ) {
        self.waiting.push(Waiting {
            state: Some(WaitingState {
                id,
                handle,
                connection,
                future,
            }),
            waker: None,
        });
        self.active_waits += 1;
    }

    /// Dispatch one local owner or completed wait, alternating preference
    /// when both are runnable. Cancelling this borrowed future never discards
    /// its owners. None means the container is currently empty; later
    /// insertions are allowed. Errors affect only their original owner.
    pub async fn next(&mut self) -> Option<FileFetchReady<'a>> {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    /// Wait for either a private-wish notification or one ready owner. An
    /// empty container stays pending instead of waking an idle host in a loop.
    /// The notification wins when both are ready, so the host can clean up
    /// ended wishes before dispatching another owner.
    ///
    /// Subscribe before checking/cleaning/scanning work. After Changed, rearm
    /// before rechecking original service state. This borrowed observation
    /// preserves both queued owners and the subscription when cancelled;
    /// Ready does not consume a pending notification. The host still selects
    /// independent source, key, recovery and platform events and yields between
    /// dispatches. This method does not subscribe or change durable work.
    pub async fn next_or_changed(&mut self, changed: &mut FileFetchChanged) -> FileFetchEvent<'a> {
        poll_fn(|cx| {
            if Pin::new(&mut *changed).poll(cx).is_ready() {
                return Poll::Ready(FileFetchEvent::Changed);
            }
            match self.poll_next(cx) {
                Poll::Ready(Some(ready)) => Poll::Ready(FileFetchEvent::Ready(ready)),
                Poll::Ready(None) | Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    pub(super) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<FileFetchReady<'a>>> {
        if self.prefer_local
            && let Some(ready) = self.pop_local()
        {
            return Poll::Ready(Some(ready));
        }
        loop {
            match Pin::new(&mut self.waiting).poll_next(cx) {
                Poll::Ready(Some(Some(ready))) => {
                    self.active_waits -= 1;
                    self.prefer_local = true;
                    return Poll::Ready(Some(ready));
                }
                Poll::Ready(Some(None)) => {}
                Poll::Ready(None) => return Poll::Ready(self.pop_local()),
                Poll::Pending => {
                    return self
                        .pop_local()
                        .map_or(Poll::Pending, |ready| Poll::Ready(Some(ready)));
                }
            }
        }
    }

    fn pop_local(&mut self) -> Option<FileFetchReady<'a>> {
        let attempt = self.local.pop_front()?;
        self.prefer_local = false;
        Some(FileFetchReady {
            id: attempt.id(),
            connection: attempt.owner.clone(),
            result: Ok(attempt),
        })
    }

    /// Drop all waiting owners for this wish, including their buffered
    /// network state, demand/lease and admission slots, before returning.
    /// Ready attempts already returned to the host must be dropped separately.
    /// Explicit cancellation scans the current waits; normal wakeup does not.
    pub fn cancel(&mut self, id: FileFetchId) -> usize {
        self.cancel_where(|candidate, _, _| candidate == id)
    }

    /// Cancel only this exact connection instance, preserving replacements
    /// to the same endpoint. This does not remove it from a source schedule.
    pub fn cancel_connection(&mut self, connection: &DeviceConnection) -> usize {
        self.cancel_where(|_, candidate, _| std::ptr::eq(candidate, connection))
    }

    /// Recheck original service state after a private-wish change and drop
    /// ended wishes for this exact work-handle instance. Subscribe before
    /// inspecting work to avoid a lost wake; the notification proves no result.
    ///
    /// Only active owners are inspected, not the historical task list. Each
    /// distinct wish is queried once, even with multiple source owners. All
    /// lookups must succeed before any owner is cancelled; locking, recovery
    /// or a stale handle leaves this container unchanged for explicit host
    /// cleanup. No repository IO, entropy or durable mutation is performed.
    /// Owners already returned to the host remain its responsibility.
    pub fn cancel_finished<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        handle: &LocalWorkHandle,
    ) -> Result<usize, IntentError> {
        session.pending_file_fetch_count(handle)?;
        let mut ended = BTreeMap::new();
        let mut consider = |candidate_handle: &LocalWorkHandle, id: FileFetchId| {
            if std::ptr::eq(candidate_handle, handle)
                && let Entry::Vacant(entry) = ended.entry(id)
            {
                entry.insert(
                    session.file_fetch_status(handle, id)?.phase != FileFetchPhase::Pending,
                );
            }
            Ok::<_, IntentError>(())
        };
        for wait in self.waiting.iter() {
            if let Some(state) = &wait.state {
                consider(state.handle, state.id)?;
            }
        }
        for attempt in &self.local {
            consider(attempt.handle, attempt.id())?;
        }
        if !ended.values().any(|ended| *ended) {
            return Ok(0);
        }
        Ok(self.cancel_where(|id, _, candidate_handle| {
            std::ptr::eq(candidate_handle, handle) && ended.get(&id) == Some(&true)
        }))
    }

    pub(super) fn cancel_for(&mut self, handle: &LocalWorkHandle, id: FileFetchId) -> usize {
        self.cancel_where(|candidate, _, candidate_handle| {
            candidate == id && std::ptr::eq(candidate_handle, handle)
        })
    }

    fn cancel_where(
        &mut self,
        matches: impl Fn(FileFetchId, &DeviceConnection, &LocalWorkHandle) -> bool,
    ) -> usize {
        let mut cancelled = 0;
        for wait in self.waiting.iter_mut() {
            if wait
                .state
                .as_ref()
                .is_some_and(|state| matches(state.id, &state.connection, state.handle))
            {
                drop(wait.state.take());
                if let Some(waker) = wait.waker.take() {
                    waker.wake();
                }
                cancelled += 1;
            }
        }
        self.active_waits -= cancelled;
        if self.active_waits == 0 {
            // Remove inert queue nodes even if the host will not poll again.
            self.waiting = FuturesUnordered::new();
        }
        let local_before = self.local.len();
        self.local
            .retain(|attempt| !matches(attempt.id(), &attempt.owner, attempt.handle));
        cancelled + local_before - self.local.len()
    }
}

async fn delay<'a>(
    attempt: FileFetchAttempt<'a, 'a>,
    wake: impl Future<Output = ()>,
) -> Outcome<'a> {
    attempt
        .owner
        .while_current(attempt.invalidated()?, async {
            wake.await;
            Ok(())
        })
        .await?;
    Ok(attempt)
}
