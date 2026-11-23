use std::sync::Arc;

use protocol_crypto::ObjectBinding;
use protocol_types::AccessDomainId;
use protocol_types::cipher::CipherObjectV1;

use super::request::ManifestInput;
use super::{
    ManifestConcat, ManifestDescriptor, ManifestNode, ManifestPosition, ObjectError,
    PendingManifest, SealedManifest, open_manifest,
};

mod checkpoint;

struct SplitRead {
    input: ManifestInput,
    offset: u64,
}

struct SplitFrame {
    before: Vec<ManifestDescriptor>,
    after: Vec<ManifestDescriptor>,
}

struct Attachment {
    edge: Arc<ManifestDescriptor>,
    prefix: bool,
}

enum Part {
    Ready(Arc<ManifestDescriptor>),
    Promoting {
        descriptor: ManifestDescriptor,
        attachment: Option<Attachment>,
    },
    Pending {
        manifest: PendingManifest,
        attachment: Option<Attachment>,
    },
    Joining(Box<ManifestConcat>),
}

impl Part {
    fn node(node: ManifestNode) -> Self {
        Self::Pending {
            manifest: PendingManifest {
                node,
                position: ManifestPosition::Root,
            },
            attachment: None,
        }
    }

    fn children(mut children: Vec<ManifestDescriptor>) -> Self {
        match children.len() {
            0 => Self::node(ManifestNode::EmptyRoot),
            1 => match children.pop() {
                Some(descriptor) => Self::Promoting {
                    descriptor,
                    attachment: None,
                },
                None => Self::node(ManifestNode::EmptyRoot),
            },
            _ => Self::node(ManifestNode::Branch(children)),
        }
    }

    fn attach(
        children: Vec<ManifestDescriptor>,
        edge: Arc<ManifestDescriptor>,
        prefix: bool,
    ) -> Self {
        if children.is_empty() {
            return Self::Ready(edge);
        }
        match Self::children(children) {
            Self::Promoting { descriptor, .. } => Self::Promoting {
                descriptor,
                attachment: Some(Attachment { edge, prefix }),
            },
            Self::Pending { manifest, .. } => Self::Pending {
                manifest,
                attachment: Some(Attachment { edge, prefix }),
            },
            Self::Joining(_) | Self::Ready(_) => unreachable!(),
        }
    }

    fn join(
        sibling: Arc<ManifestDescriptor>,
        edge: Arc<ManifestDescriptor>,
        prefix: bool,
    ) -> Result<Box<ManifestConcat>, ObjectError> {
        let (left, right) = if prefix {
            (sibling, edge)
        } else {
            (edge, sibling)
        };
        // All spans came from the same authenticated source node. Their sum
        // is bounded by that node, and child descriptors are valid as roots.
        Ok(Box::new(ManifestConcat::new(left, right)?))
    }

    fn pending_manifest(&self) -> Option<&PendingManifest> {
        match self {
            Self::Pending { manifest, .. } => Some(manifest),
            Self::Joining(joining) => joining.pending_manifest(),
            Self::Ready(_) | Self::Promoting { .. } => None,
        }
    }

    fn next_object(&self) -> Option<ObjectBinding> {
        match self {
            Self::Promoting { descriptor, .. } => Some(descriptor.binding()),
            Self::Joining(joining) => joining.next_object(),
            _ => None,
        }
    }

    fn settle(&mut self) {
        if let Self::Joining(joining) = self
            && let Some(root) = joining.root()
        {
            *self = Self::Ready(Arc::clone(root));
        }
    }
}

struct Parts {
    left: Part,
    right: Part,
}

impl Parts {
    fn active(&self) -> Option<&Part> {
        if !matches!(self.left, Part::Ready(_)) {
            Some(&self.left)
        } else if !matches!(self.right, Part::Ready(_)) {
            Some(&self.right)
        } else {
            None
        }
    }

    fn active_mut(&mut self) -> Option<&mut Part> {
        if !matches!(self.left, Part::Ready(_)) {
            Some(&mut self.left)
        } else if !matches!(self.right, Part::Ready(_)) {
            Some(&mut self.right)
        } else {
            None
        }
    }
}

/// Two constructed private roots, not evidence of body availability, caller
/// qualification, persistence, protection or FastCDC seam alignment.
pub struct SplitManifestRoots {
    left: Arc<ManifestDescriptor>,
    right: Arc<ManifestDescriptor>,
}

impl SplitManifestRoots {
    pub fn left(&self) -> &Arc<ManifestDescriptor> {
        &self.left
    }

    pub fn right(&self) -> &Arc<ManifestDescriptor> {
        &self.right
    }

    pub fn into_roots(self) -> (Arc<ManifestDescriptor>, Arc<ManifestDescriptor>) {
        (self.left, self.right)
    }
}

/// Split at an existing chunk boundary in the single B+ format. Interior byte
/// cuts report the surrounding logical chunk interval without changing state;
/// the byte-editing host must authenticate and rechunk that interval first.
/// Only a boundary path and its rebalancing nodes are opened or rewritten.
/// Checkpoints contain private descriptors, not capabilities or IO receipts.
pub struct ManifestSplit {
    source: Arc<ManifestDescriptor>,
    offset: u64,
    reading: Option<SplitRead>,
    frames: Vec<SplitFrame>,
    parts: Option<Parts>,
}

impl ManifestSplit {
    pub fn new(root: impl Into<Arc<ManifestDescriptor>>, offset: u64) -> Result<Self, ObjectError> {
        let root = root.into();
        root.validate_position(ManifestPosition::Root)?;
        if offset > root.content_length() {
            return Err(ObjectError::InvalidRange);
        }
        Ok(Self {
            source: Arc::clone(&root),
            offset,
            reading: Some(SplitRead {
                input: ManifestInput::Root(root),
                offset,
            }),
            frames: Vec::new(),
            parts: None,
        })
    }

    pub fn domain(&self) -> AccessDomainId {
        self.source.binding().domain_id
    }

    pub fn content_length(&self) -> u64 {
        self.source.content_length()
    }

    pub fn source(&self) -> &Arc<ManifestDescriptor> {
        &self.source
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn next_object(&self) -> Option<ObjectBinding> {
        if let Some(reading) = &self.reading {
            return Some(reading.input.expected().0.binding());
        }
        self.parts.as_ref()?.active()?.next_object()
    }

    pub fn pending_manifest(&self) -> Option<&PendingManifest> {
        self.parts.as_ref()?.active()?.pending_manifest()
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        if let Some(reading) = &self.reading {
            let (descriptor, position) = reading.input.expected();
            let node = open_manifest(object, descriptor, position)?.into_node();
            if self.offset == 0 || self.offset == self.content_length() {
                let Some(ManifestInput::Root(root)) = self.reading.take().map(|r| r.input) else {
                    unreachable!("endpoint cuts never descend")
                };
                self.parts = Some(if self.content_length() == 0 {
                    Parts {
                        left: Part::Ready(Arc::clone(&root)),
                        right: Part::Ready(root),
                    }
                } else if self.offset == 0 {
                    Parts {
                        left: Part::node(ManifestNode::EmptyRoot),
                        right: Part::Ready(root),
                    }
                } else {
                    Parts {
                        left: Part::Ready(root),
                        right: Part::node(ManifestNode::EmptyRoot),
                    }
                });
            } else {
                let step = self.partition(node, reading.offset)?;
                self.reading = None;
                match step {
                    Partition::Descend { frame, reading } => {
                        self.frames.push(frame);
                        self.reading = Some(reading);
                    }
                    Partition::Parts(parts) => self.parts = Some(parts),
                }
            }
        } else {
            let part = self
                .parts
                .as_mut()
                .and_then(Parts::active_mut)
                .ok_or(ObjectError::ValidationComplete)?;
            match part {
                Part::Promoting {
                    descriptor,
                    attachment,
                } => {
                    // Promoting a former child to a root must not silently
                    // weaken its original occupancy requirement.
                    open_manifest(object, descriptor, ManifestPosition::Child)?;
                    let next = attachment
                        .as_ref()
                        .map(|attachment| (Arc::clone(&attachment.edge), attachment.prefix));
                    let Part::Promoting { descriptor, .. } =
                        std::mem::replace(part, Part::node(ManifestNode::EmptyRoot))
                    else {
                        unreachable!()
                    };
                    let root = Arc::new(descriptor);
                    *part = if let Some((edge, prefix)) = next {
                        Part::Joining(Part::join(root, edge, prefix)?)
                    } else {
                        Part::Ready(root)
                    };
                }
                Part::Joining(joining) => {
                    joining.supply(object)?;
                    part.settle();
                }
                Part::Pending { .. } => return Err(ObjectError::PendingOutput),
                Part::Ready(_) => unreachable!(),
            }
        }
        self.settle();
        Ok(())
    }

    /// One isolated node per acceptance. Exact proposal validation is shared
    /// with construction and concatenation; failure keeps the step pending.
    pub fn accept_manifest(&mut self, sealed: SealedManifest) -> Result<(), ObjectError> {
        let domain = self.domain();
        let part = self
            .parts
            .as_mut()
            .and_then(Parts::active_mut)
            .ok_or(ObjectError::NoPendingOutput)?;
        match part {
            Part::Pending {
                manifest,
                attachment,
            } => {
                manifest.check_sealed(domain, &sealed)?;
                let root = Arc::new(sealed.descriptor);
                *part = if let Some(attachment) = attachment {
                    Part::Joining(Part::join(
                        root,
                        Arc::clone(&attachment.edge),
                        attachment.prefix,
                    )?)
                } else {
                    Part::Ready(root)
                };
            }
            Part::Joining(joining) => {
                joining.accept_manifest(sealed)?;
                part.settle();
            }
            Part::Promoting { .. } => return Err(ObjectError::NoPendingOutput),
            Part::Ready(_) => unreachable!(),
        }
        self.settle();
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.reading.is_none()
            && self.frames.is_empty()
            && self
                .parts
                .as_ref()
                .is_some_and(|parts| parts.active().is_none())
    }

    pub fn roots(&self) -> Option<SplitManifestRoots> {
        if !self.is_complete() {
            return None;
        }
        let Some(Parts {
            left: Part::Ready(left),
            right: Part::Ready(right),
        }) = self.parts.as_ref()
        else {
            return None;
        };
        Some(SplitManifestRoots {
            left: Arc::clone(left),
            right: Arc::clone(right),
        })
    }

    pub fn into_roots(self) -> Result<SplitManifestRoots, ObjectError> {
        if !self.is_complete() {
            return Err(ObjectError::IncompleteBuild);
        }
        let Some(Parts {
            left: Part::Ready(left),
            right: Part::Ready(right),
        }) = self.parts
        else {
            return Err(ObjectError::IncompleteBuild);
        };
        Ok(SplitManifestRoots { left, right })
    }

    fn partition(&self, node: ManifestNode, offset: u64) -> Result<Partition, ObjectError> {
        match node {
            ManifestNode::Leaf(mut chunks) => {
                let mut start = 0;
                let mut boundary = chunks.len();
                for (index, chunk) in chunks.iter().enumerate() {
                    if offset == start {
                        boundary = index;
                        break;
                    }
                    let end = start + chunk.binding().plaintext_length;
                    if offset < end {
                        let base = self.offset - offset;
                        return Err(ObjectError::UnalignedCut {
                            start: base + start,
                            end: base + end,
                        });
                    }
                    start = end;
                }
                let right = chunks.split_off(boundary);
                Ok(Partition::Parts(Parts {
                    left: Part::node(ManifestNode::Leaf(chunks)),
                    right: Part::node(ManifestNode::Leaf(right)),
                }))
            }
            ManifestNode::Branch(mut children) => {
                let mut start = 0;
                for index in 0..children.len() {
                    if offset == start {
                        let right = children.split_off(index);
                        return Ok(Partition::Parts(Parts {
                            left: Part::children(children),
                            right: Part::children(right),
                        }));
                    }
                    let end = start + children[index].content_length();
                    if offset < end {
                        let after = children.split_off(index + 1);
                        let Some(edge) = children.pop() else {
                            unreachable!("index < children.len() guarantees a non-empty prefix")
                        };
                        return Ok(Partition::Descend {
                            frame: SplitFrame {
                                before: children,
                                after,
                            },
                            reading: SplitRead {
                                input: ManifestInput::Child(edge),
                                offset: offset - start,
                            },
                        });
                    }
                    start = end;
                }
                unreachable!("an interior offset belongs to a validated positive span")
            }
            ManifestNode::EmptyRoot => unreachable!("an interior cut cannot target an empty tree"),
        }
    }

    fn settle(&mut self) {
        let Some(parts) = &self.parts else { return };
        if parts.active().is_some() || self.frames.is_empty() {
            return;
        }
        let Some(Parts {
            left: Part::Ready(left),
            right: Part::Ready(right),
        }) = self.parts.take()
        else {
            unreachable!()
        };
        let Some(frame) = self.frames.pop() else {
            unreachable!()
        };
        self.parts = Some(Parts {
            left: Part::attach(frame.before, left, true),
            right: Part::attach(frame.after, right, false),
        });
    }
}

enum Partition {
    Descend {
        frame: SplitFrame,
        reading: SplitRead,
    },
    Parts(Parts),
}
