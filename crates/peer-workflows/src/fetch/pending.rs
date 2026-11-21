use std::collections::BTreeMap;

use protocol_types::FileFetchId;

/// The original pending index, ordered as a circular FIFO. Rotation changes
/// only its head; insertion/removal are indexed, with no tombstones, scans,
/// ever-growing sequence numbers or allocation on selection. New wishes join
/// behind every existing waiter, including the just-selected wish.
#[derive(Default)]
pub(super) struct PendingFetches {
    links: BTreeMap<FileFetchId, Links>,
    head: Option<FileFetchId>,
}

struct Links {
    previous: FileFetchId,
    next: FileFetchId,
}

impl PendingFetches {
    pub(super) fn len(&self) -> usize {
        self.links.len()
    }

    pub(super) fn insert(&mut self, id: FileFetchId) {
        debug_assert!(!self.links.contains_key(&id));
        let links = if let Some(head) = self.head {
            let tail = self.links[&head].previous;
            self.links.get_mut(&tail).unwrap().next = id;
            self.links.get_mut(&head).unwrap().previous = id;
            Links {
                previous: tail,
                next: head,
            }
        } else {
            self.head = Some(id);
            Links {
                previous: id,
                next: id,
            }
        };
        self.links.insert(id, links);
    }

    pub(super) fn remove(&mut self, id: FileFetchId) {
        let links = self.links.remove(&id).expect("pending fetch link");
        if links.next == id {
            self.head = None;
        } else {
            self.links.get_mut(&links.previous).unwrap().next = links.next;
            self.links.get_mut(&links.next).unwrap().previous = links.previous;
            if self.head == Some(id) {
                self.head = Some(links.next);
            }
        }
    }

    pub(super) fn next(&mut self) -> Option<FileFetchId> {
        let id = self.head?;
        self.head = Some(self.links[&id].next);
        Some(id)
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = FileFetchId> + '_ {
        self.links.keys().copied()
    }

    pub(super) fn fifo_ids(&self) -> Vec<FileFetchId> {
        let Some(head) = self.head else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(self.links.len());
        let mut current = head;
        for _ in 0..self.links.len() {
            out.push(current);
            current = self.links[&current].next;
        }
        out
    }
}
