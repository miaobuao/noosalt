use std::collections::{BTreeMap, BTreeSet};

use protocol_types::ObjectId;
use replica_kernel::RuleError;

use crate::IntentError;

enum Frame<I> {
    Visit(I),
    Finish(I),
}

enum Entry<I, T> {
    Active {
        canonical: Vec<u8>,
        parents: Vec<I>,
        transition: T,
    },
    Ready(Vec<u8>),
}

/// Runtime traversal only. Validation and durable acceptance belong to callers.
pub(super) struct CausalStaging<I, T> {
    stack: Vec<Frame<I>>,
    entries: BTreeMap<I, Entry<I, T>>,
}

/// A delta over an unchanged staging graph; dropping it leaves the graph intact.
pub(super) struct StagingPlan<I, T> {
    id: I,
    incoming: Entry<I, T>,
    prefix_len: usize,
    pending: Vec<Frame<I>>,
    ready: Vec<I>,
}

impl<I: Copy + Ord, T> CausalStaging<I, T> {
    pub(super) fn new(seeds: impl IntoIterator<Item = I>) -> Self {
        Self {
            stack: seeds.into_iter().map(Frame::Visit).collect(),
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn matches(&self, id: I, canonical: &[u8]) -> bool {
        self.entries.get(&id).is_some_and(|entry| match entry {
            Entry::Active {
                canonical: bytes, ..
            }
            | Entry::Ready(bytes) => bytes == canonical,
        })
    }

    pub(super) fn next_missing(
        &mut self,
        mut known: impl FnMut(I) -> bool,
    ) -> Result<Option<I>, IntentError> {
        while let Some(frame) = self.stack.pop() {
            match frame {
                Frame::Visit(id) => {
                    if known(id) || matches!(self.entries.get(&id), Some(Entry::Ready(_))) {
                        continue;
                    }
                    if matches!(self.entries.get(&id), Some(Entry::Active { .. })) {
                        return Err(RuleError::InvalidChange.into());
                    }
                    return Ok(Some(id));
                }
                Frame::Finish(_) => return Err(IntentError::InvalidSessionState),
            }
        }
        Ok(None)
    }

    pub(super) fn prepare(
        &self,
        id: I,
        canonical: Vec<u8>,
        parents: Vec<I>,
        transition: T,
        mut known: impl FnMut(I) -> bool,
        object_id: impl Fn(I) -> ObjectId,
    ) -> Result<StagingPlan<I, T>, IntentError> {
        if parents.iter().any(|parent| {
            *parent == id || matches!(self.entries.get(parent), Some(Entry::Active { .. }))
        }) {
            return Err(RuleError::InvalidChange.into());
        }
        let mut pending = vec![Frame::Finish(id)];
        pending.extend(
            parents
                .iter()
                .rev()
                .copied()
                .filter(|parent| {
                    !known(*parent) && !matches!(self.entries.get(parent), Some(Entry::Ready(_)))
                })
                .map(Frame::Visit),
        );
        let incoming = Entry::Active {
            canonical,
            parents,
            transition,
        };
        let mut prefix_len = self.stack.len();
        let mut ready = Vec::new();
        let mut ready_ids = BTreeSet::new();
        // Inspect the new suffix followed by the existing stack without copying
        // either the old frontier or any signed originals.
        while let Some(frame) = pending
            .last()
            .or_else(|| prefix_len.checked_sub(1).map(|index| &self.stack[index]))
        {
            let resolved = match *frame {
                Frame::Finish(current) => {
                    let entry = if current == id {
                        Some(&incoming)
                    } else {
                        self.entries.get(&current)
                    };
                    let Some(Entry::Active { parents, .. }) = entry else {
                        return Err(IntentError::InvalidSessionState);
                    };
                    for parent in parents {
                        if !known(*parent)
                            && !ready_ids.contains(parent)
                            && !matches!(self.entries.get(parent), Some(Entry::Ready(_)))
                        {
                            return Err(RuleError::MissingControl(object_id(*parent)).into());
                        }
                    }
                    ready.push(current);
                    ready_ids.insert(current);
                    true
                }
                Frame::Visit(current) => {
                    known(current)
                        || ready_ids.contains(&current)
                        || matches!(self.entries.get(&current), Some(Entry::Ready(_)))
                }
            };
            if !resolved {
                break;
            }
            if pending.pop().is_none() {
                prefix_len -= 1;
            }
        }
        Ok(StagingPlan {
            id,
            incoming,
            prefix_len,
            pending,
            ready,
        })
    }

    pub(super) fn transitions<'a>(
        &'a self,
        plan: &'a StagingPlan<I, T>,
    ) -> impl Iterator<Item = &'a T> {
        plan.ready.iter().filter_map(|id| {
            let entry = if *id == plan.id {
                &plan.incoming
            } else {
                self.entries.get(id)?
            };
            match entry {
                Entry::Active { transition, .. } => Some(transition),
                Entry::Ready(_) => None,
            }
        })
    }

    /// Apply only after the caller's fallible preview succeeds. Originals and
    /// transitions move once; no historical payload needs Clone.
    pub(super) fn commit(&mut self, plan: StagingPlan<I, T>) -> Vec<(I, T)> {
        self.stack.truncate(plan.prefix_len);
        self.stack.extend(plan.pending);
        self.entries.insert(plan.id, plan.incoming);
        plan.ready
            .into_iter()
            .map(|id| {
                let Some(Entry::Active {
                    canonical,
                    transition,
                    ..
                }) = self.entries.remove(&id)
                else {
                    unreachable!("planned active ancestor");
                };
                self.entries.insert(id, Entry::Ready(canonical));
                (id, transition)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    // Deliberately not Clone: even a deep frontier must move its payloads.
    struct Payload(Vec<u8>);

    fn object_id(id: u32) -> ObjectId {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&id.to_be_bytes());
        ObjectId::from_bytes(bytes)
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn deep_chain_moves_originals_with_linear_dependency_queries() {
        const DEPTH: u32 = 4096;
        let mut staging = CausalStaging::new([DEPTH]);
        let queries = Cell::new(0);
        let known = |_| {
            queries.set(queries.get() + 1);
            false
        };
        let mut allocations = Vec::new();
        for id in (1..=DEPTH).rev() {
            assert_eq!(staging.next_missing(known).unwrap(), Some(id));
            let bytes = id.to_be_bytes().to_vec();
            allocations.push(bytes.as_ptr());
            let plan = staging
                .prepare(
                    id,
                    bytes.clone(),
                    if id == 1 { vec![] } else { vec![id - 1] },
                    Payload(bytes),
                    known,
                    object_id,
                )
                .unwrap();
            let ready = staging.commit(plan);
            if id > 1 {
                assert!(ready.is_empty());
            } else {
                assert_eq!(ready.len(), DEPTH as usize);
                for (index, (id, payload)) in ready.into_iter().enumerate() {
                    assert_eq!(id as usize, index + 1);
                    assert_eq!(payload.0.as_ptr(), allocations[DEPTH as usize - 1 - index]);
                }
            }
        }
        assert_eq!(staging.next_missing(known).unwrap(), None);
        assert!(queries.get() <= 4 * DEPTH);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn discarded_preview_and_cycle_leave_diamond_frontier_unchanged() {
        let mut staging = CausalStaging::new([4]);
        let prepare = |staging: &CausalStaging<u32, u32>, id, parents| {
            staging.prepare(
                id,
                vec![u8::try_from(id).unwrap()],
                parents,
                id,
                |_| false,
                object_id,
            )
        };
        assert_eq!(staging.next_missing(|_| false).unwrap(), Some(4));
        let plan = prepare(&staging, 4, vec![2, 3]).unwrap();
        assert!(staging.commit(plan).is_empty());
        assert_eq!(staging.next_missing(|_| false).unwrap(), Some(2));
        assert!(matches!(
            prepare(&staging, 2, vec![4]),
            Err(IntentError::Rule(RuleError::InvalidChange))
        ));
        let plan = prepare(&staging, 2, vec![1]).unwrap();
        assert!(staging.commit(plan).is_empty());
        assert_eq!(staging.next_missing(|_| false).unwrap(), Some(1));
        let plan = prepare(&staging, 1, vec![]).unwrap();
        assert_eq!(
            staging.transitions(&plan).copied().collect::<Vec<_>>(),
            [1, 2]
        );
        drop(plan); // A caller's validation failed; retry the same response.
        assert!(!staging.matches(1, &[1]));
        let plan = prepare(&staging, 1, vec![]).unwrap();
        assert_eq!(staging.commit(plan), [(1, 1), (2, 2)]);
        assert_eq!(staging.next_missing(|_| false).unwrap(), Some(3));
        let plan = prepare(&staging, 3, vec![1]).unwrap();
        assert_eq!(staging.commit(plan), [(3, 3), (4, 4)]);
        assert_eq!(staging.next_missing(|_| false).unwrap(), None);
        for id in 1_u32..=4 {
            assert!(staging.matches(id, &[u8::try_from(id).unwrap()]));
        }
    }
}
