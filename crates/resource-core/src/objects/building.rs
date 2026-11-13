use std::collections::VecDeque;

use resource_types::AccessDomainId;
use resource_types::codec::WireValue;
use zeroize::Zeroizing;

use super::{
    ChunkDescriptor, MAX_MANIFEST_ENTRIES, MIN_MANIFEST_ENTRIES, ManifestDescriptor, ManifestNode,
    ManifestPosition, ObjectError, SealedManifest, open_manifest,
};

mod checkpoint;

/// An isolated node proposal, not an object publication or storage receipt.
pub struct PendingManifest {
    node: ManifestNode,
    position: ManifestPosition,
    level: usize,
}

impl PendingManifest {
    pub fn node(&self) -> &ManifestNode {
        &self.node
    }

    pub fn position(&self) -> ManifestPosition {
        self.position
    }
}

/// Append construction of the single B+ range-tree format. One delayed tail
/// per level permits final balancing without reopening a published full node.
/// All descriptors are private; no file-wide list of chunks is retained.
/// Its WireValue checkpoint is secret-bearing and belongs only in protected
/// local storage, never in shared facts or an authorization decision.
pub struct ManifestBuilder {
    domain: AccessDomainId,
    chunks: VecDeque<ChunkDescriptor>,
    branches: Vec<VecDeque<ManifestDescriptor>>,
    pending: Option<PendingManifest>,
    root: Option<ManifestDescriptor>,
    length: u64,
    finishing: bool,
}

impl ManifestBuilder {
    pub fn new(domain: AccessDomainId) -> Self {
        Self {
            domain,
            chunks: VecDeque::new(),
            branches: Vec::new(),
            pending: None,
            root: None,
            length: 0,
            finishing: false,
        }
    }

    pub fn content_length(&self) -> u64 {
        self.length
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn is_input_finished(&self) -> bool {
        self.finishing
    }

    pub fn pending_manifest(&self) -> Option<&PendingManifest> {
        self.pending.as_ref()
    }

    pub fn root(&self) -> Option<&ManifestDescriptor> {
        self.root.as_ref()
    }

    /// The caller retains the source object/key until its own durability
    /// barrier. This merely appends an expected private chunk reference.
    pub fn push_chunk(&mut self, chunk: ChunkDescriptor) -> Result<(), ObjectError> {
        if self.finishing {
            return Err(ObjectError::InputFinished);
        }
        if self.pending.is_some() {
            return Err(ObjectError::PendingOutput);
        }
        if chunk.binding().domain_id != self.domain {
            return Err(ObjectError::WrongDomain);
        }
        let length = self
            .length
            .checked_add(chunk.binding().plaintext_length)
            .ok_or(ObjectError::LengthOverflow)?;
        self.chunks.push_back(chunk);
        self.length = length;
        self.schedule_full(0);
        Ok(())
    }

    pub fn finish_input(&mut self) {
        self.finishing = true;
        if self.pending.is_none() && self.root.is_none() {
            self.schedule_tail();
        }
    }

    /// Accept exactly the pending node's authenticated plaintext. The host
    /// persists the object, key and its workflow checkpoint before calling;
    /// a failure does not replace or consume the pending proposal.
    pub fn accept_manifest(&mut self, sealed: SealedManifest) -> Result<(), ObjectError> {
        let pending = self.pending.as_ref().ok_or(ObjectError::NoPendingOutput)?;
        if sealed.descriptor.binding().domain_id != self.domain {
            return Err(ObjectError::WrongDomain);
        }
        let opened = open_manifest(&sealed.object, &sealed.descriptor, pending.position)?;
        let expected = Zeroizing::new(pending.node.to_canonical_bytes());
        let actual = Zeroizing::new(opened.node().to_canonical_bytes());
        if *expected != *actual {
            return Err(ObjectError::PreparationMismatch);
        }
        let pending = self.pending.take().unwrap();
        if pending.position == ManifestPosition::Root {
            debug_assert_eq!(sealed.descriptor.content_length(), self.length);
            self.root = Some(sealed.descriptor);
        } else {
            let next_level = pending.level + 1;
            if self.branches.len() < next_level {
                self.branches.push(VecDeque::new());
            }
            self.branches[next_level - 1].push_back(sealed.descriptor);
            self.schedule_full(next_level);
            if self.finishing && self.pending.is_none() {
                self.schedule_tail();
            }
        }
        Ok(())
    }

    /// A constructed descriptor only: descendants still require body
    /// validation and no durability, authorization or backup is implied.
    pub fn into_root(self) -> Result<ManifestDescriptor, ObjectError> {
        self.root.ok_or(ObjectError::IncompleteBuild)
    }

    fn count(&self, level: usize) -> usize {
        if level == 0 {
            self.chunks.len()
        } else {
            self.branches[level - 1].len()
        }
    }

    fn schedule_full(&mut self, level: usize) {
        debug_assert!(self.count(level) <= MAX_MANIFEST_ENTRIES + MIN_MANIFEST_ENTRIES);
        if self.count(level) == MAX_MANIFEST_ENTRIES + MIN_MANIFEST_ENTRIES {
            self.schedule(level, MAX_MANIFEST_ENTRIES, ManifestPosition::Child);
        }
    }

    fn schedule_tail(&mut self) {
        let highest = self
            .branches
            .iter()
            .rposition(|entries| !entries.is_empty())
            .map_or(0, |index| index + 1);
        let lowest = if !self.chunks.is_empty() {
            0
        } else {
            self.branches
                .iter()
                .position(|entries| !entries.is_empty())
                .map_or(0, |index| index + 1)
        };
        let count = self.count(lowest);
        if lowest == highest && count <= MAX_MANIFEST_ENTRIES {
            if lowest > 0 && count == 1 {
                self.root = self.branches[lowest - 1].pop_front();
            } else {
                self.schedule(lowest, count, ManifestPosition::Root);
            }
        } else {
            let count = if count > MAX_MANIFEST_ENTRIES {
                count.div_ceil(2)
            } else {
                count
            };
            self.schedule(lowest, count, ManifestPosition::Child);
        }
    }

    fn schedule(&mut self, level: usize, count: usize, position: ManifestPosition) {
        debug_assert!(
            position == ManifestPosition::Root
                || (MIN_MANIFEST_ENTRIES..=MAX_MANIFEST_ENTRIES).contains(&count)
        );
        let node = if level == 0 {
            if count == 0 {
                ManifestNode::EmptyRoot
            } else {
                ManifestNode::Leaf(self.chunks.drain(..count).collect())
            }
        } else {
            ManifestNode::Branch(self.branches[level - 1].drain(..count).collect())
        };
        self.pending = Some(PendingManifest {
            node,
            position,
            level,
        });
    }
}
