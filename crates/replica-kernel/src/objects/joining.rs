use std::collections::VecDeque;
use std::sync::Arc;

use protocol_crypto::ObjectBinding;
use protocol_types::AccessDomainId;
use protocol_types::cipher::CipherObjectV1;

use super::request::ManifestInput as Input;
use super::{
    MAX_MANIFEST_ENTRIES, ManifestDescriptor, ManifestNode, ManifestPosition, ObjectError,
    PendingManifest, SealedManifest, open_manifest,
};

mod checkpoint;

enum Reading {
    IdentityEmpty {
        empty: Arc<ManifestDescriptor>,
        keep: Arc<ManifestDescriptor>,
    },
    IdentityKeep(Arc<ManifestDescriptor>),
    Left {
        left: Input,
        right: Input,
    },
    Right {
        left: Input,
        right: Input,
    },
    EqualRight {
        left: ManifestNode,
        right: Input,
    },
}

impl Reading {
    fn expected(&self) -> (&ManifestDescriptor, ManifestPosition) {
        match self {
            Self::IdentityEmpty { empty, .. } | Self::IdentityKeep(empty) => {
                (empty, ManifestPosition::Root)
            }
            Self::Left { left, .. } => left.expected(),
            Self::Right { right, .. } | Self::EqualRight { right, .. } => right.expected(),
        }
    }
}

struct JoinFrame {
    siblings: Vec<ManifestDescriptor>,
    prefix: bool,
}

struct OutputBatch {
    pending: VecDeque<PendingManifest>,
    accepted: Vec<ManifestDescriptor>,
}

/// Immutable concatenation in the single B+ manifest format. Only boundary
/// paths are opened and rewritten; descendants outside those paths keep their
/// original descriptors. Every supply/accept handles one actual object.
///
/// This edits references, not chunk bytes: it neither establishes FastCDC seam
/// alignment nor validates untouched descendants, availability, authority or
/// persistence. A host must protect sources and durably publish each proposal.
/// Its secret-bearing checkpoint belongs only in protected local storage;
/// decoding restores workflow data, never a capability or publication proof.
pub struct ManifestConcat {
    domain: AccessDomainId,
    length: u64,
    reading: Option<Reading>,
    frames: Vec<JoinFrame>,
    output: Option<OutputBatch>,
    root: Option<Arc<ManifestDescriptor>>,
}

impl ManifestConcat {
    pub fn new(
        left: impl Into<Arc<ManifestDescriptor>>,
        right: impl Into<Arc<ManifestDescriptor>>,
    ) -> Result<Self, ObjectError> {
        let left = left.into();
        let right = right.into();
        let domain = left.binding().domain_id;
        if right.binding().domain_id != domain {
            return Err(ObjectError::WrongDomain);
        }
        left.validate_position(ManifestPosition::Root)?;
        right.validate_position(ManifestPosition::Root)?;
        let length = left
            .content_length()
            .checked_add(right.content_length())
            .ok_or(ObjectError::LengthOverflow)?;
        let reading = if left.content_length() == 0 {
            Reading::IdentityEmpty {
                empty: left,
                keep: right,
            }
        } else if right.content_length() == 0 {
            Reading::IdentityEmpty {
                empty: right,
                keep: left,
            }
        } else if left.height() >= right.height() {
            Reading::Left {
                left: Input::Root(left),
                right: Input::Root(right),
            }
        } else {
            Reading::Right {
                left: Input::Root(left),
                right: Input::Root(right),
            }
        };
        Ok(Self {
            domain,
            length,
            reading: Some(reading),
            frames: Vec::new(),
            output: None,
            root: None,
        })
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn content_length(&self) -> u64 {
        self.length
    }

    pub fn next_object(&self) -> Option<ObjectBinding> {
        self.reading
            .as_ref()
            .map(|reading| reading.expected().0.binding())
    }

    pub fn pending_manifest(&self) -> Option<&PendingManifest> {
        self.output.as_ref()?.pending.front()
    }

    /// Authenticate the expected node and role before changing the frontier.
    /// A wrong object or private descriptor leaves the original step pending.
    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        let reading = self.reading.as_ref().ok_or(if self.output.is_some() {
            ObjectError::PendingOutput
        } else {
            ObjectError::ValidationComplete
        })?;
        let (descriptor, position) = reading.expected();
        let node = open_manifest(object, descriptor, position)?.into_node();
        let Some(reading) = self.reading.take() else {
            return Err(ObjectError::ValidationComplete);
        };
        match reading {
            Reading::IdentityEmpty { keep, .. } => {
                self.reading = Some(Reading::IdentityKeep(keep));
            }
            Reading::IdentityKeep(keep) => self.root = Some(keep),
            Reading::Left { left, right } if left.height() == right.height() => {
                self.reading = Some(Reading::EqualRight { left: node, right });
            }
            Reading::Left { right, .. } => {
                let ManifestNode::Branch(mut children) = node else {
                    unreachable!("a validated taller node is a branch")
                };
                let Some(edge) = children.pop() else {
                    unreachable!("a validated branch has children")
                };
                self.frames.push(JoinFrame {
                    siblings: children,
                    prefix: true,
                });
                self.descend(Input::Child(edge), right);
            }
            Reading::Right { left, .. } => {
                let ManifestNode::Branch(children) = node else {
                    unreachable!("a validated taller node is a branch")
                };
                let mut children = children.into_iter();
                let Some(edge) = children.next() else {
                    unreachable!("a validated branch has children")
                };
                self.frames.push(JoinFrame {
                    siblings: children.collect(),
                    prefix: false,
                });
                self.descend(left, Input::Child(edge));
            }
            Reading::EqualRight { left, .. } => {
                let node = match (left, node) {
                    (ManifestNode::EmptyRoot, right) => right,
                    (left, ManifestNode::EmptyRoot) => left,
                    (ManifestNode::Leaf(mut left), ManifestNode::Leaf(right)) => {
                        left.extend(right);
                        ManifestNode::Leaf(left)
                    }
                    (ManifestNode::Branch(mut left), ManifestNode::Branch(right)) => {
                        left.extend(right);
                        ManifestNode::Branch(left)
                    }
                    _ => unreachable!("validated equal-height nodes have the same entry kind"),
                };
                self.schedule(node);
            }
        }
        Ok(())
    }

    /// Reuse the same isolated proposal check as sequential construction. A
    /// failure cannot consume a node, change a source, or advance the frontier.
    pub fn accept_manifest(&mut self, sealed: SealedManifest) -> Result<(), ObjectError> {
        let pending = self
            .pending_manifest()
            .ok_or(ObjectError::NoPendingOutput)?;
        pending.check_sealed(self.domain, &sealed)?;
        if pending.position() == ManifestPosition::Root
            && sealed.descriptor.content_length() != self.length
        {
            return Err(ObjectError::PreparationMismatch);
        }
        let output = self.output.as_mut().ok_or(ObjectError::NoPendingOutput)?;
        output.pending.pop_front();
        output.accepted.push(sealed.descriptor);
        if !output.pending.is_empty() {
            return Ok(());
        }
        let accepted = self
            .output
            .take()
            .ok_or(ObjectError::NoPendingOutput)?
            .accepted;
        if let Some(frame) = self.frames.pop() {
            let children = if frame.prefix {
                frame.siblings.into_iter().chain(accepted).collect()
            } else {
                accepted.into_iter().chain(frame.siblings).collect()
            };
            self.schedule(ManifestNode::Branch(children));
        } else if accepted.len() == 1 {
            if let Some(root) = accepted.into_iter().next() {
                self.root = Some(Arc::new(root));
            }
        } else {
            self.schedule(ManifestNode::Branch(accepted));
        }
        Ok(())
    }

    pub fn root(&self) -> Option<&Arc<ManifestDescriptor>> {
        self.root.as_ref()
    }

    /// A constructed private root only, not a body-validity or save receipt.
    pub fn into_root(self) -> Result<Arc<ManifestDescriptor>, ObjectError> {
        self.root.ok_or(ObjectError::IncompleteBuild)
    }

    fn descend(&mut self, left: Input, right: Input) {
        self.reading = Some(if left.height() >= right.height() {
            Reading::Left { left, right }
        } else {
            Reading::Right { left, right }
        });
    }

    fn schedule(&mut self, node: ManifestNode) {
        let count = match &node {
            ManifestNode::EmptyRoot => 0,
            ManifestNode::Leaf(entries) => entries.len(),
            ManifestNode::Branch(entries) => entries.len(),
        };
        let pending = if count <= MAX_MANIFEST_ENTRIES {
            VecDeque::from([PendingManifest {
                node,
                position: if self.frames.is_empty() {
                    ManifestPosition::Root
                } else {
                    ManifestPosition::Child
                },
            }])
        } else {
            // Equal-height nodes contribute at most 256 entries; rebuilding
            // an ancestor contributes at most 129. Halves satisfy 64..=128.
            let (left, right) = match node {
                ManifestNode::Leaf(mut left) => {
                    let right = left.split_off(left.len().div_ceil(2));
                    (ManifestNode::Leaf(left), ManifestNode::Leaf(right))
                }
                ManifestNode::Branch(mut left) => {
                    let right = left.split_off(left.len().div_ceil(2));
                    (ManifestNode::Branch(left), ManifestNode::Branch(right))
                }
                ManifestNode::EmptyRoot => unreachable!(),
            };
            VecDeque::from([
                PendingManifest {
                    node: left,
                    position: ManifestPosition::Child,
                },
                PendingManifest {
                    node: right,
                    position: ManifestPosition::Child,
                },
            ])
        };
        self.output = Some(OutputBatch {
            pending,
            accepted: Vec::new(),
        });
    }
}
