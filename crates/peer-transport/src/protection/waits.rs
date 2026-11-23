use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use futures_util::Stream;
use futures_util::stream::FuturesUnordered;
use peer_workflows::{CustodyTaskKey, IntentError, ProtectionChanged, ResourceSession};
use protocol_types::RecoveryTargetId;
use replica_kernel::Caller;
use replica_kernel::repository::Repository;

use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

use super::ProtectionAttempt;

type Outcome<'a> = Result<ProtectionAttempt<'a, 'a>, TransportError>;

#[cfg(not(target_arch = "wasm32"))]
type OwnerWait<'a> = Pin<Box<dyn Future<Output = Outcome<'a>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type OwnerWait<'a> = Pin<Box<dyn Future<Output = Outcome<'a>> + 'a>>;

/// One ready protection attempt or failed wait, tagged with its exact
/// `CustodyTaskKey` and destination `DeviceConnection`.
#[must_use = "advance the returned attempt or handle its failure"]
pub struct ProtectionReady<'a> {
    pub key: CustodyTaskKey,
    pub(super) result: Outcome<'a>,
    pub(super) connection: ConnectionOwner<'a>,
}

impl<'a> ProtectionReady<'a> {
    pub fn connection(&self) -> &DeviceConnection {
        &self.connection
    }

    pub fn into_result(self) -> Outcome<'a> {
        self.result
    }
}

#[must_use = "recheck changed protection state or dispatch the ready attempt"]
#[expect(
    clippy::large_enum_variant,
    reason = "keep the ready owner inline without allocating per dispatch"
)]
pub enum ProtectionEvent<'a> {
    Changed,
    Ready(ProtectionReady<'a>),
}

struct WaitingState<'a> {
    key: CustodyTaskKey,
    recheck: bool,
    caller: &'a Caller,
    connection: ConnectionOwner<'a>,
    future: OwnerWait<'a>,
}

struct Waiting<'a> {
    state: Option<WaitingState<'a>>,
    waker: Option<Waker>,
}

impl<'a> Future for Waiting<'a> {
    type Output = Option<ProtectionReady<'a>>;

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
                Poll::Ready(Some(ProtectionReady {
                    key: state.key,
                    connection: state.connection,
                    result,
                }))
            }
        }
    }
}

/// Own independent network and delay waits plus locally runnable custody
/// attempts without borrowing `ResourceSession` or `ObjectRepository`.
#[must_use = "poll next to drive waits; cancel or drop to abandon them"]
#[derive(Default)]
pub struct ProtectionWaits<'a> {
    waiting: FuturesUnordered<Waiting<'a>>,
    active_waits: usize,
    local: VecDeque<ProtectionAttempt<'a, 'a>>,
    prefer_local: bool,
}

impl<'a> ProtectionWaits<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.active_waits + self.local.len()
    }

    pub fn is_empty(&self) -> bool {
        self.active_waits == 0 && self.local.is_empty()
    }

    pub fn resume(&mut self, attempt: ProtectionAttempt<'a, 'a>) {
        self.local.push_back(attempt);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn resume_after(
        &mut self,
        attempt: ProtectionAttempt<'a, 'a>,
        wake: impl Future<Output = ()> + Send + 'a,
    ) {
        let key = attempt.key;
        let recheck = attempt.recheck;
        let caller = attempt.caller;
        let connection = attempt.owner.clone();
        self.push(
            key,
            recheck,
            caller,
            connection,
            Box::pin(delay(attempt, wake)),
        );
    }

    #[cfg(target_arch = "wasm32")]
    pub fn resume_after(
        &mut self,
        attempt: ProtectionAttempt<'a, 'a>,
        wake: impl Future<Output = ()> + 'a,
    ) {
        let key = attempt.key;
        let recheck = attempt.recheck;
        let caller = attempt.caller;
        let connection = attempt.owner.clone();
        self.push(
            key,
            recheck,
            caller,
            connection,
            Box::pin(delay(attempt, wake)),
        );
    }

    pub fn exchange(&mut self, attempt: ProtectionAttempt<'a, 'a>) {
        let key = attempt.key;
        let recheck = attempt.recheck;
        let caller = attempt.caller;
        let connection = attempt.owner.clone();
        self.push(
            key,
            recheck,
            caller,
            connection,
            Box::pin(attempt.exchange()),
        );
    }

    fn push(
        &mut self,
        key: CustodyTaskKey,
        recheck: bool,
        caller: &'a Caller,
        connection: ConnectionOwner<'a>,
        future: OwnerWait<'a>,
    ) {
        self.waiting.push(Waiting {
            state: Some(WaitingState {
                key,
                recheck,
                caller,
                connection,
                future,
            }),
            waker: None,
        });
        self.active_waits += 1;
    }

    pub async fn next(&mut self) -> Option<ProtectionReady<'a>> {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    pub async fn next_or_changed(
        &mut self,
        changed: &mut ProtectionChanged,
    ) -> ProtectionEvent<'a> {
        poll_fn(|cx| {
            if Pin::new(&mut *changed).poll(cx).is_ready() {
                return Poll::Ready(ProtectionEvent::Changed);
            }
            match self.poll_next(cx) {
                Poll::Ready(Some(ready)) => Poll::Ready(ProtectionEvent::Ready(ready)),
                Poll::Ready(None) | Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    pub(super) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<ProtectionReady<'a>>> {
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

    fn pop_local(&mut self) -> Option<ProtectionReady<'a>> {
        let attempt = self.local.pop_front()?;
        self.prefer_local = false;
        Some(ProtectionReady {
            key: attempt.key,
            connection: attempt.owner.clone(),
            result: Ok(attempt),
        })
    }

    pub fn cancel(&mut self, key: CustodyTaskKey) -> usize {
        self.cancel_where(|candidate, _, _| candidate == key)
    }

    pub fn cancel_destination(&mut self, destination: RecoveryTargetId) -> usize {
        self.cancel_where(|candidate, _, _| candidate.destination == destination)
    }

    pub fn cancel_connection(&mut self, connection: &DeviceConnection) -> usize {
        self.cancel_where(|_, candidate, _| std::ptr::eq(candidate, connection))
    }

    /// Cancel queued attempts whose target was revoked, peer device was
    /// retired, plan disappeared, or non-recheck task already reached
    /// `ReplicaVerified`.
    pub fn cancel_finished<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        caller: &Caller,
    ) -> Result<usize, IntentError> {
        session.pending_custody_tasks(caller)?;
        let mut ended = BTreeMap::new();
        let mut consider = |candidate_caller: &Caller, key: CustodyTaskKey, recheck: bool| {
            if std::ptr::eq(candidate_caller, caller)
                && let Entry::Vacant(entry) = ended.entry((key, recheck))
            {
                let finished = if recheck {
                    session.custody_recheck_task(caller, key)?.is_none()
                } else {
                    session.custody_task_for(caller, key)?.is_none()
                };
                entry.insert(finished);
            }
            Ok::<_, IntentError>(())
        };
        for wait in self.waiting.iter() {
            if let Some(state) = &wait.state {
                consider(state.caller, state.key, state.recheck)?;
            }
        }
        for attempt in &self.local {
            consider(attempt.caller, attempt.key, attempt.recheck)?;
        }
        if !ended.values().any(|ended| *ended) {
            return Ok(0);
        }
        let cancelled_waits = self.cancel_waits_where(|key, recheck, candidate_caller| {
            std::ptr::eq(candidate_caller, caller) && ended.get(&(key, recheck)) == Some(&true)
        });
        let local_before = self.local.len();
        self.local.retain(|attempt| {
            !(std::ptr::eq(attempt.caller, caller)
                && ended.get(&(attempt.key, attempt.recheck)) == Some(&true))
        });
        Ok(cancelled_waits + local_before - self.local.len())
    }

    fn cancel_waits_where(
        &mut self,
        matches: impl Fn(CustodyTaskKey, bool, &Caller) -> bool,
    ) -> usize {
        let mut cancelled = 0;
        for wait in self.waiting.iter_mut() {
            if wait
                .state
                .as_ref()
                .is_some_and(|state| matches(state.key, state.recheck, state.caller))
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
            self.waiting = FuturesUnordered::new();
        }
        cancelled
    }

    fn cancel_where(
        &mut self,
        matches: impl Fn(CustodyTaskKey, &DeviceConnection, &Caller) -> bool,
    ) -> usize {
        let mut cancelled = 0;
        for wait in self.waiting.iter_mut() {
            if wait
                .state
                .as_ref()
                .is_some_and(|state| matches(state.key, &state.connection, state.caller))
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
            self.waiting = FuturesUnordered::new();
        }
        let local_before = self.local.len();
        self.local
            .retain(|attempt| !matches(attempt.key, &attempt.owner, attempt.caller));
        cancelled + local_before - self.local.len()
    }
}

async fn delay<'a>(
    attempt: ProtectionAttempt<'a, 'a>,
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
