//! Private, purpose-agnostic 256-bit sparse tree. Callers own leaf hashing,
//! wire types and the meaning of a verified claim, never this tree.

use crate::codec::DecodeError;

pub(crate) trait Hashing {
    type Hash: Copy + Eq;

    fn empty_leaf(&self) -> Self::Hash;
    fn branch(&self, depth: usize, left: Self::Hash, right: Self::Hash) -> Self::Hash;
}

pub(crate) struct Tree<H: Hashing> {
    hashing: H,
    empty: [H::Hash; 257],
    node: Option<Node<H::Hash>>,
    root: H::Hash,
}

// Unary paths are implicit. Child roots include their compressed edges, so
// inclusion proof extraction never repeats those branch hashes.
struct Node<Hash> {
    anchor: [u8; 32],
    depth: usize,
    root: Hash,
    children: Option<Box<Children<Hash>>>,
}

struct Children<Hash> {
    left: Node<Hash>,
    right: Node<Hash>,
    left_root: Hash,
    right_root: Hash,
}

struct Located<'a, Hash> {
    node: &'a Node<Hash>,
    edge_depth: usize,
    edge_root: Hash,
}

#[derive(Clone, Copy)]
pub(crate) struct Sibling<Hash> {
    pub depth: u8,
    pub root: Hash,
}

pub(crate) enum Subtree<Hash> {
    Empty,
    Leaf {
        key: [u8; 32],
    },
    Branch {
        key: [u8; 32],
        depth: usize,
        left: Hash,
        right: Hash,
    },
}

pub(crate) struct Proof<Hash> {
    pub subtree: Subtree<Hash>,
    pub siblings: Vec<Sibling<Hash>>,
}

pub(crate) fn empty_roots<H: Hashing>(hashing: &H) -> [H::Hash; 257] {
    let mut roots = [hashing.empty_leaf(); 257];
    for depth in (0..256).rev() {
        roots[depth] = hashing.branch(depth, roots[depth + 1], roots[depth + 1]);
    }
    roots
}

pub(crate) fn bit(key: &[u8; 32], depth: usize) -> bool {
    key[depth / 8] & (0x80 >> (depth % 8)) != 0
}

fn divergence(left: &[u8; 32], right: &[u8; 32]) -> usize {
    for (index, (left, right)) in left.iter().zip(right).enumerate() {
        let different = left ^ right;
        if different != 0 {
            return index * 8 + different.leading_zeros() as usize;
        }
    }
    256
}

pub(crate) fn fold<H: Hashing>(
    hashing: &H,
    empty: &[H::Hash; 257],
    key: &[u8; 32],
    mut root: H::Hash,
    from: usize,
    to: usize,
) -> H::Hash {
    for depth in (to..from).rev() {
        root = if bit(key, depth) {
            hashing.branch(depth, empty[depth + 1], root)
        } else {
            hashing.branch(depth, root, empty[depth + 1])
        };
    }
    root
}

impl<Hash: Copy> Node<Hash> {
    fn build<H: Hashing<Hash = Hash>>(
        hashing: &H,
        entries: &[([u8; 32], Hash)],
        empty: &[Hash; 257],
    ) -> Self {
        let Some(((anchor, root), last)) = entries.first().copied().zip(entries.last().copied())
        else {
            unreachable!("sparse tree nodes are built from non-empty entry slices");
        };
        if entries.len() == 1 {
            return Self {
                anchor,
                depth: 256,
                root,
                children: None,
            };
        }
        let depth = divergence(&anchor, &last.0);
        let middle = entries.partition_point(|(key, _)| !bit(key, depth));
        let left = Self::build(hashing, &entries[..middle], empty);
        let right = Self::build(hashing, &entries[middle..], empty);
        let left_root = left.at(hashing, depth + 1, empty);
        let right_root = right.at(hashing, depth + 1, empty);
        Self {
            anchor,
            depth,
            root: hashing.branch(depth, left_root, right_root),
            children: Some(Box::new(Children {
                left,
                right,
                left_root,
                right_root,
            })),
        }
    }

    fn at<H: Hashing<Hash = Hash>>(&self, hashing: &H, depth: usize, empty: &[Hash; 257]) -> Hash {
        fold(hashing, empty, &self.anchor, self.root, self.depth, depth)
    }

    fn subtree(&self) -> Subtree<Hash> {
        match &self.children {
            None => Subtree::Leaf { key: self.anchor },
            Some(children) => Subtree::Branch {
                key: self.anchor,
                depth: self.depth,
                left: children.left_root,
                right: children.right_root,
            },
        }
    }
}

impl<H: Hashing> Tree<H> {
    /// Private callers supply strictly byte-sorted unique keys and already
    /// purpose-separated nonempty leaf roots.
    pub fn new(hashing: H, entries: &[([u8; 32], H::Hash)]) -> Self {
        debug_assert!(entries.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let empty = empty_roots(&hashing);
        let node = (!entries.is_empty()).then(|| Node::build(&hashing, entries, &empty));
        let root = node
            .as_ref()
            .map_or(empty[0], |node| node.at(&hashing, 0, &empty));
        Self {
            hashing,
            empty,
            node,
            root,
        }
    }

    pub fn root(&self) -> H::Hash {
        self.root
    }

    /// A compressed node for the requested bit prefix, plus only nonempty
    /// ancestor siblings. Prefix validation belongs to the public value type.
    pub fn probe(&self, key: &[u8; 32], depth: usize) -> Proof<H::Hash> {
        let mut siblings = Vec::new();
        let subtree = self
            .lookup(key, depth, Some(&mut siblings))
            .map_or(Subtree::Empty, |located| located.node.subtree());
        Proof { subtree, siblings }
    }

    /// Trusted local comparison needs no proof allocation, empty-root rebuild
    /// or ancestor hashing. Cached edge endpoints need no hashing; only a
    /// query strictly inside an edge unfolds its necessary suffix.
    pub fn root_at(&self, key: &[u8; 32], depth: usize) -> H::Hash {
        self.lookup(key, depth, None)
            .map_or(self.empty[depth], |located| {
                if depth == located.edge_depth {
                    located.edge_root
                } else {
                    located.node.at(&self.hashing, depth, &self.empty)
                }
            })
    }

    fn lookup(
        &self,
        key: &[u8; 32],
        depth: usize,
        mut siblings: Option<&mut Vec<Sibling<H::Hash>>>,
    ) -> Option<Located<'_, H::Hash>> {
        assert!(depth <= 256);
        let mut node = self.node.as_ref()?;
        let mut edge_depth = 0;
        let mut edge_root = self.root;
        loop {
            let different = divergence(key, &node.anchor);
            if different < depth.min(node.depth) {
                if let Some(siblings) = siblings {
                    siblings.push(Sibling {
                        depth: u8::try_from(different).unwrap_or(u8::MAX),
                        root: node.at(&self.hashing, different + 1, &self.empty),
                    });
                }
                return None;
            }
            if depth <= node.depth {
                return Some(Located {
                    node,
                    edge_depth,
                    edge_root,
                });
            }
            let Some(children) = node.children.as_ref() else {
                unreachable!("internal sparse node must have children when depth > node.depth");
            };
            let (selected, selected_root, sibling_root) = if bit(key, node.depth) {
                (&children.right, children.right_root, children.left_root)
            } else {
                (&children.left, children.left_root, children.right_root)
            };
            if let Some(siblings) = &mut siblings {
                siblings.push(Sibling {
                    depth: u8::try_from(node.depth).unwrap_or(u8::MAX),
                    root: sibling_root,
                });
            }
            edge_depth = node.depth + 1;
            edge_root = selected_root;
            node = selected;
        }
    }

    #[cfg(test)]
    pub fn node_count(&self) -> usize {
        let mut pending: Vec<_> = self.node.iter().collect();
        let mut count = 0;
        while let Some(node) = pending.pop() {
            count += 1;
            if let Some(children) = &node.children {
                pending.extend([&children.left, &children.right]);
            }
        }
        count
    }
}

pub(crate) fn verify<H: Hashing>(
    hashing: &H,
    empty: &[H::Hash; 257],
    expected: H::Hash,
    key: &[u8; 32],
    depth: usize,
    subtree: impl FnOnce() -> Result<H::Hash, DecodeError>,
    siblings: impl DoubleEndedIterator<Item = Sibling<H::Hash>> + Clone,
) -> Result<H::Hash, DecodeError> {
    let mut previous = None;
    for sibling in siblings.clone() {
        if previous.is_some_and(|previous| previous >= sibling.depth)
            || usize::from(sibling.depth) >= depth
            || sibling.root == empty[usize::from(sibling.depth) + 1]
        {
            return Err(DecodeError::NonCanonical);
        }
        previous = Some(sibling.depth);
    }
    let subtree = subtree()?;
    let mut root = subtree;
    let mut siblings = siblings.rev().peekable();
    for level in (0..depth).rev() {
        let sibling = if let Some(sibling) =
            siblings.next_if(|sibling| usize::from(sibling.depth) == level)
        {
            sibling.root
        } else {
            empty[level + 1]
        };
        root = if bit(key, level) {
            hashing.branch(level, sibling, root)
        } else {
            hashing.branch(level, root, sibling)
        };
    }
    if root != expected {
        return Err(DecodeError::InvalidValue);
    }
    Ok(subtree)
}
