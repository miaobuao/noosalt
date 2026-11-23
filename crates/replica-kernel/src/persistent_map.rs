use std::fmt;
use std::iter::FusedIterator;
use std::sync::Arc;

use protocol_types::{
    AccessDomainId, DeviceId, DomainControlId, EntryId, FactId, GroupId, InvitationId,
    ManagementKeyId, ObjectId, ResourceId, UserControlId, UserId,
};

/// 32-byte key whose `Ord` ordering matches big-endian lexicographical byte order.
pub(crate) trait FixedKey32: Copy + Eq + Ord {
    fn key_bytes(&self) -> [u8; 32];
}

impl FixedKey32 for [u8; 32] {
    #[inline]
    fn key_bytes(&self) -> [u8; 32] {
        *self
    }
}

macro_rules! impl_fixed_key_as_bytes {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FixedKey32 for $ty {
                #[inline]
                fn key_bytes(&self) -> [u8; 32] {
                    *self.as_bytes()
                }
            }
        )+
    };
}

macro_rules! impl_fixed_key_object_id {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FixedKey32 for $ty {
                #[inline]
                fn key_bytes(&self) -> [u8; 32] {
                    *self.object_id().as_bytes()
                }
            }
        )+
    };
}

impl_fixed_key_as_bytes!(
    ObjectId,
    UserId,
    DeviceId,
    AccessDomainId,
    ResourceId,
    EntryId,
    GroupId,
    ManagementKeyId,
    InvitationId,
);

impl_fixed_key_object_id!(DomainControlId, UserControlId, FactId);

#[inline]
fn nibble_at(bytes: &[u8; 32], depth: u8) -> u8 {
    let byte = bytes[(depth >> 1) as usize];
    if depth & 1 == 0 {
        byte >> 4
    } else {
        byte & 0x0f
    }
}

#[inline]
fn first_diff_nibble(a: &[u8; 32], b: &[u8; 32]) -> Option<u8> {
    for (i, (&byte_a, &byte_b)) in (0_u8..32).zip(a.iter().zip(b.iter())) {
        let diff = byte_a ^ byte_b;
        if diff != 0 {
            let high = i << 1;
            return Some(if diff & 0xf0 != 0 { high } else { high | 1 });
        }
    }
    None
}

#[inline]
fn nibble_bit(nibble: u8) -> u16 {
    1u16 << nibble
}

#[inline]
fn child_index(bitmap: u16, nibble: u8) -> usize {
    (bitmap & ((1u16 << nibble) - 1)).count_ones() as usize
}

#[derive(Clone)]
enum Node<K, V> {
    Leaf {
        key: K,
        value: V,
    },
    Branch {
        /// Nibble index in `0..64` where children diverge.
        depth: u8,
        /// Representative key carrying shared nibbles `0..depth`.
        prefix: K,
        /// Populated child nibbles; invariant: `bitmap.count_ones() >= 2`.
        bitmap: u16,
        /// Children in strictly ascending nibble order (`children.len() == bitmap.count_ones()`).
        children: Vec<Arc<Node<K, V>>>,
    },
}

/// Path-compressed 16-way `Arc`-shared persistent radix trie for 32-byte keys.
///
/// `Clone`, `len`, and `is_empty` are `O(1)`. Iteration yields keys in exact
/// big-endian byte-lexicographical order identical to `BTreeMap`.
pub(crate) struct PersistentMap<K, V> {
    root: Option<Arc<Node<K, V>>>,
    len: usize,
}

impl<K, V> Default for PersistentMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> Clone for PersistentMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            len: self.len,
        }
    }
}

impl<K, V> PersistentMap<K, V> {
    pub(crate) fn new() -> Self {
        Self { root: None, len: 0 }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn clear(&mut self) {
        self.root = None;
        self.len = 0;
    }

    pub(crate) fn iter(&self) -> Iter<'_, K, V> {
        let mut stack = Vec::new();
        if let Some(root) = self.root.as_deref() {
            match root {
                Node::Leaf { key, value } => stack.push(IterFrame::Leaf(key, value)),
                Node::Branch { children, .. } => {
                    stack.push(IterFrame::Branch { children, next: 0 });
                }
            }
        }
        Iter {
            stack,
            remaining: self.len,
        }
    }

    pub(crate) fn keys(&self) -> Keys<'_, K, V> {
        Keys { inner: self.iter() }
    }

    pub(crate) fn values(&self) -> Values<'_, K, V> {
        Values { inner: self.iter() }
    }
}

impl<K: FixedKey32, V> PersistentMap<K, V> {
    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let key_bytes = key.key_bytes();
        let mut cur = self.root.as_deref()?;
        loop {
            match cur {
                Node::Leaf { key: k, value } => {
                    return (k == key).then_some(value);
                }
                Node::Branch {
                    depth,
                    prefix,
                    bitmap,
                    children,
                } => {
                    let prefix_bytes = prefix.key_bytes();
                    if first_diff_nibble(&key_bytes, &prefix_bytes).is_some_and(|d| d < *depth) {
                        return None;
                    }
                    let nib = nibble_at(&key_bytes, *depth);
                    let mask = nibble_bit(nib);
                    if (*bitmap & mask) == 0 {
                        return None;
                    }
                    cur = children[child_index(*bitmap, nib)].as_ref();
                }
            }
        }
    }

    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }
}

impl<K: FixedKey32, V: Clone> PersistentMap<K, V> {
    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if !self.contains_key(key) {
            return None;
        }
        let key_bytes = key.key_bytes();
        let mut cur = Arc::make_mut(self.root.as_mut()?);
        loop {
            match cur {
                Node::Leaf { key: k, value } => {
                    debug_assert!(*k == *key);
                    return Some(value);
                }
                Node::Branch {
                    depth,
                    bitmap,
                    children,
                    ..
                } => {
                    let nib = nibble_at(&key_bytes, *depth);
                    let idx = child_index(*bitmap, nib);
                    cur = Arc::make_mut(&mut children[idx]);
                }
            }
        }
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let key_bytes = key.key_bytes();
        let Some(root) = self.root.as_mut() else {
            self.root = Some(Arc::new(Node::Leaf { key, value }));
            self.len = 1;
            return None;
        };
        let previous = insert_node(root, key, &key_bytes, value);
        if previous.is_none() {
            self.len += 1;
        }
        previous
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        if !self.contains_key(key) {
            return None;
        }
        let key_bytes = key.key_bytes();
        let root_arc = self.root.as_mut()?;
        if matches!(root_arc.as_ref(), Node::Leaf { .. }) {
            let owned = self.root.take()?;
            self.len = 0;
            return Some(take_leaf_value(owned));
        }
        let removed = remove_from_branch(root_arc, &key_bytes);
        self.len -= 1;
        Some(removed)
    }

    pub(crate) fn retain(&mut self, mut predicate: impl FnMut(&K, &mut V) -> bool) {
        let Some(root) = self.root.as_mut() else {
            return;
        };
        let mut removed = 0;
        let keep = retain_node(root, &mut predicate, &mut removed);
        if !keep {
            self.root = None;
        }
        self.len -= removed;
    }
}

fn take_leaf_value<K, V: Clone>(leaf: Arc<Node<K, V>>) -> V {
    match Arc::try_unwrap(leaf) {
        Ok(Node::Leaf { value, .. }) => value,
        Err(arc) => match arc.as_ref() {
            Node::Leaf { value, .. } => value.clone(),
            Node::Branch { .. } => unreachable!(),
        },
        Ok(Node::Branch { .. }) => unreachable!(),
    }
}

fn insert_node<K: FixedKey32, V: Clone>(
    node_arc: &mut Arc<Node<K, V>>,
    key: K,
    key_bytes: &[u8; 32],
    value: V,
) -> Option<V> {
    match node_arc.as_ref() {
        Node::Leaf {
            key: existing_key, ..
        } => {
            if *existing_key == key {
                let Node::Leaf { value: slot, .. } = Arc::make_mut(node_arc) else {
                    unreachable!();
                };
                return Some(std::mem::replace(slot, value));
            }
            let existing_bytes = existing_key.key_bytes();
            let Some(diff) = first_diff_nibble(&existing_bytes, key_bytes) else {
                unreachable!("distinct keys must differ in at least one nibble");
            };
            let existing_nib = nibble_at(&existing_bytes, diff);
            let new_nib = nibble_at(key_bytes, diff);
            debug_assert_ne!(existing_nib, new_nib);
            let existing_arc = Arc::clone(node_arc);
            let new_arc = Arc::new(Node::Leaf { key, value });
            let bitmap = nibble_bit(existing_nib) | nibble_bit(new_nib);
            let children = if existing_nib < new_nib {
                vec![existing_arc, new_arc]
            } else {
                vec![new_arc, existing_arc]
            };
            *node_arc = Arc::new(Node::Branch {
                depth: diff,
                prefix: key,
                bitmap,
                children,
            });
            None
        }
        Node::Branch { depth, prefix, .. } => {
            let depth = *depth;
            let prefix_bytes = prefix.key_bytes();
            if let Some(diff) = first_diff_nibble(&prefix_bytes, key_bytes)
                && diff < depth
            {
                let branch_nib = nibble_at(&prefix_bytes, diff);
                let new_nib = nibble_at(key_bytes, diff);
                debug_assert_ne!(branch_nib, new_nib);
                let existing_branch = Arc::clone(node_arc);
                let new_leaf = Arc::new(Node::Leaf { key, value });
                let bitmap = nibble_bit(branch_nib) | nibble_bit(new_nib);
                let children = if branch_nib < new_nib {
                    vec![existing_branch, new_leaf]
                } else {
                    vec![new_leaf, existing_branch]
                };
                *node_arc = Arc::new(Node::Branch {
                    depth: diff,
                    prefix: key,
                    bitmap,
                    children,
                });
                return None;
            }
            let nib = nibble_at(key_bytes, depth);
            let mask = nibble_bit(nib);
            let Node::Branch {
                bitmap, children, ..
            } = Arc::make_mut(node_arc)
            else {
                unreachable!();
            };
            let idx = child_index(*bitmap, nib);
            if (*bitmap & mask) == 0 {
                *bitmap |= mask;
                children.insert(idx, Arc::new(Node::Leaf { key, value }));
                None
            } else {
                insert_node(&mut children[idx], key, key_bytes, value)
            }
        }
    }
}

/// Removes an existing key known to be inside `branch_arc`.
/// Preserves canonical path compression by collapsing any 1-child branch.
fn remove_from_branch<K: FixedKey32, V: Clone>(
    branch_arc: &mut Arc<Node<K, V>>,
    key_bytes: &[u8; 32],
) -> V {
    let Node::Branch {
        depth,
        bitmap,
        children,
        ..
    } = Arc::make_mut(branch_arc)
    else {
        unreachable!();
    };
    let nib = nibble_at(key_bytes, *depth);
    let idx = child_index(*bitmap, nib);
    if matches!(children[idx].as_ref(), Node::Leaf { .. }) {
        let removed_leaf = children.remove(idx);
        *bitmap &= !nibble_bit(nib);
        let value = take_leaf_value(removed_leaf);
        if children.len() == 1
            && let Some(sole_child) = children.pop()
        {
            *branch_arc = sole_child;
        }
        value
    } else {
        remove_from_branch(&mut children[idx], key_bytes)
    }
}

fn retain_node<K: FixedKey32, V: Clone>(
    node_arc: &mut Arc<Node<K, V>>,
    predicate: &mut impl FnMut(&K, &mut V) -> bool,
    removed: &mut usize,
) -> bool {
    let collapse = match Arc::make_mut(node_arc) {
        Node::Leaf { key, value } => {
            if predicate(key, value) {
                return true;
            }
            *removed += 1;
            return false;
        }
        Node::Branch {
            bitmap, children, ..
        } => {
            let old_bitmap = *bitmap;
            let mut new_bitmap = 0u16;
            let mut new_children = Vec::with_capacity(children.len());
            {
                let mut old_children = children.drain(..);
                for nib in 0..16u8 {
                    let mask = nibble_bit(nib);
                    if (old_bitmap & mask) != 0
                        && let Some(mut child) = old_children.next()
                        && retain_node(&mut child, predicate, removed)
                    {
                        new_bitmap |= mask;
                        new_children.push(child);
                    }
                }
                debug_assert!(old_children.next().is_none());
            }
            match new_children.len() {
                0 => return false,
                1 => new_children.pop(),
                _ => {
                    *bitmap = new_bitmap;
                    *children = new_children;
                    None
                }
            }
        }
    };
    if let Some(sole_child) = collapse {
        *node_arc = sole_child;
    }
    true
}

enum IterFrame<'a, K, V> {
    Leaf(&'a K, &'a V),
    Branch {
        children: &'a [Arc<Node<K, V>>],
        next: usize,
    },
}

pub(crate) struct Iter<'a, K, V> {
    stack: Vec<IterFrame<'a, K, V>>,
    remaining: usize,
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(top) = self.stack.last_mut() {
            match top {
                IterFrame::Leaf(key, value) => {
                    let pair = (*key, *value);
                    self.stack.pop();
                    self.remaining -= 1;
                    return Some(pair);
                }
                IterFrame::Branch { children, next } => {
                    if *next < children.len() {
                        let child = &children[*next];
                        *next += 1;
                        match child.as_ref() {
                            Node::Leaf { key, value } => {
                                self.remaining -= 1;
                                return Some((key, value));
                            }
                            Node::Branch { children, .. } => {
                                self.stack.push(IterFrame::Branch { children, next: 0 });
                            }
                        }
                    } else {
                        self.stack.pop();
                    }
                }
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for Iter<'_, K, V> {
    fn len(&self) -> usize {
        self.remaining
    }
}

impl<K, V> FusedIterator for Iter<'_, K, V> {}

pub(crate) struct Keys<'a, K, V> {
    inner: Iter<'a, K, V>,
}

impl<'a, K, V> Iterator for Keys<'a, K, V> {
    type Item = &'a K;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, _)| k)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for Keys<'_, K, V> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<K, V> FusedIterator for Keys<'_, K, V> {}

pub(crate) struct Values<'a, K, V> {
    inner: Iter<'a, K, V>,
}

impl<'a, K, V> Iterator for Values<'a, K, V> {
    type Item = &'a V;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for Values<'_, K, V> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<K, V> FusedIterator for Values<'_, K, V> {}

impl<'a, K, V> IntoIterator for &'a PersistentMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: FixedKey32, V: Clone, const N: usize> From<[(K, V); N]> for PersistentMap<K, V> {
    fn from(items: [(K, V); N]) -> Self {
        items.into_iter().collect()
    }
}

impl<K: FixedKey32, V: Clone> FromIterator<(K, V)> for PersistentMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (key, value) in iter {
            map.insert(key, value);
        }
        map
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for PersistentMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => true,
            _ => self.iter().eq(other.iter()),
        }
    }
}

impl<K: Eq, V: Eq> Eq for PersistentMap<K, V> {}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for PersistentMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// Path-compressed 16-way `Arc`-shared persistent radix trie set for 32-byte keys.
pub(crate) struct PersistentSet<K> {
    inner: PersistentMap<K, ()>,
}

impl<K> Default for PersistentSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> Clone for PersistentSet<K> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<K> PersistentSet<K> {
    pub(crate) fn new() -> Self {
        Self {
            inner: PersistentMap::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.inner.clear();
    }

    pub(crate) fn iter(&self) -> Keys<'_, K, ()> {
        self.inner.keys()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<K: FixedKey32> PersistentSet<K> {
    pub(crate) fn contains(&self, value: &K) -> bool {
        self.inner.contains_key(value)
    }

    pub(crate) fn insert(&mut self, value: K) -> bool {
        self.inner.insert(value, ()).is_none()
    }

    pub(crate) fn remove(&mut self, value: &K) -> bool {
        self.inner.remove(value).is_some()
    }
}

impl<'a, K> IntoIterator for &'a PersistentSet<K> {
    type Item = &'a K;
    type IntoIter = Keys<'a, K, ()>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: FixedKey32, const N: usize> From<[K; N]> for PersistentSet<K> {
    fn from(items: [K; N]) -> Self {
        items.into_iter().collect()
    }
}

impl<K: FixedKey32> FromIterator<K> for PersistentSet<K> {
    fn from_iter<T: IntoIterator<Item = K>>(iter: T) -> Self {
        let mut set = Self::new();
        for value in iter {
            set.insert(value);
        }
        set
    }
}

impl<'a, K: FixedKey32 + 'a> Extend<&'a K> for PersistentSet<K> {
    fn extend<T: IntoIterator<Item = &'a K>>(&mut self, iter: T) {
        for &value in iter {
            self.insert(value);
        }
    }
}

impl<K: PartialEq> PartialEq for PersistentSet<K> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<K: Eq> Eq for PersistentSet<K> {}

impl<K: fmt::Debug> fmt::Debug for PersistentSet<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    fn assert_trie_invariants<K: FixedKey32, V>(map: &PersistentMap<K, V>) {
        fn check_node<K: FixedKey32, V>(
            node: &Node<K, V>,
            min_depth: u8,
            parent_prefix: Option<&[u8; 32]>,
            expected_nibble: Option<(u8, u8)>,
        ) -> usize {
            match node {
                Node::Leaf { key, .. } => {
                    let bytes = key.key_bytes();
                    if let (Some(prefix), Some((d, nib))) = (parent_prefix, expected_nibble) {
                        if let Some(diff) = first_diff_nibble(&bytes, prefix) {
                            assert!(diff >= d, "leaf violated parent prefix");
                        }
                        assert_eq!(nibble_at(&bytes, d), nib, "leaf violated parent nibble");
                    }
                    1
                }
                Node::Branch {
                    depth,
                    prefix,
                    bitmap,
                    children,
                } => {
                    assert!(*depth < 64);
                    assert!(*depth >= min_depth);
                    assert!(
                        bitmap.count_ones() >= 2,
                        "branch must have >= 2 children for canonical path compression"
                    );
                    assert_eq!(children.len(), bitmap.count_ones() as usize);
                    let prefix_bytes = prefix.key_bytes();
                    if let (Some(pp), Some((d, nib))) = (parent_prefix, expected_nibble) {
                        if let Some(diff) = first_diff_nibble(&prefix_bytes, pp) {
                            assert!(diff >= d, "branch violated parent prefix");
                        }
                        assert_eq!(
                            nibble_at(&prefix_bytes, d),
                            nib,
                            "branch violated parent nibble"
                        );
                    }
                    let mut total = 0;
                    let mut child_idx = 0;
                    for nib in 0..16u8 {
                        if (*bitmap & nibble_bit(nib)) != 0 {
                            total += check_node(
                                children[child_idx].as_ref(),
                                *depth + 1,
                                Some(&prefix_bytes),
                                Some((*depth, nib)),
                            );
                            child_idx += 1;
                        }
                    }
                    assert_eq!(child_idx, children.len());
                    total
                }
            }
        }

        let counted = match map.root.as_deref() {
            None => 0,
            Some(root) => check_node(root, 0, None, None),
        };
        assert_eq!(counted, map.len());
    }

    fn key_with_nibble(mut base: [u8; 32], depth: u8, nibble: u8) -> [u8; 32] {
        let byte = &mut base[(depth >> 1) as usize];
        if depth & 1 == 0 {
            *byte = (*byte & 0x0f) | ((nibble & 0x0f) << 4);
        } else {
            *byte = (*byte & 0xf0) | (nibble & 0x0f);
        }
        base
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn adversarial_shared_prefixes_across_all_64_nibble_depths() {
        let mut map = PersistentMap::new();
        let mut model = BTreeMap::new();
        let base = [0x5a; 32];
        map.insert(base, 0usize);
        model.insert(base, 0usize);

        let mut seq = 1usize;
        for depth in 0..64u8 {
            for nib in [0u8, 1, 5, 10, 15] {
                let k = key_with_nibble(base, depth, nib);
                assert_eq!(map.insert(k, seq), model.insert(k, seq));
                seq += 1;
            }
        }
        assert_trie_invariants(&map);
        assert_eq!(map.len(), model.len());
        assert!(map.iter().eq(model.iter()));

        // Verify snapshot isolation before removing everything down to empty.
        let snapshot = map.clone();
        let keys: Vec<_> = model.keys().copied().collect();
        for (i, k) in keys.iter().enumerate() {
            if i % 2 == 0 {
                assert_eq!(map.remove(k), model.remove(k));
                assert_trie_invariants(&map);
            }
        }
        assert!(map.iter().eq(model.iter()));
        assert_eq!(snapshot.len(), keys.len());
        for k in &keys {
            assert!(snapshot.contains_key(k));
        }

        // Remove remaining keys down to empty.
        for (i, k) in keys.iter().enumerate() {
            if i % 2 == 1 {
                assert_eq!(map.remove(k), model.remove(k));
                assert_trie_invariants(&map);
            }
        }
        assert!(map.is_empty());
        assert_eq!(map.remove(&base), None);
        assert_eq!(snapshot.len(), keys.len());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn random_workload_matches_btreemap_including_get_mut_retain_and_snapshots() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut next_key = || {
            let mut bytes = [0u8; 32];
            for chunk in bytes.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&next_u64().to_be_bytes());
            }
            ObjectId::from_bytes(bytes)
        };

        let pool: Vec<_> = (0..512).map(|_| next_key()).collect();
        let mut map = PersistentMap::new();
        let mut model = BTreeMap::new();
        let mut snapshots = Vec::new();

        for step in 0..4_000usize {
            let key = pool[usize::try_from(next_u64() % (pool.len() as u64)).unwrap()];
            match next_u64() % 10 {
                0..=4 => {
                    assert_eq!(map.insert(key, step), model.insert(key, step));
                }
                5..=6 => {
                    assert_eq!(map.remove(&key), model.remove(&key));
                }
                7 => {
                    let a = map.get_mut(&key);
                    let b = model.get_mut(&key);
                    assert_eq!(a.as_deref(), b.as_deref());
                    if let (Some(av), Some(bv)) = (a, b) {
                        *av = av.wrapping_add(100_000);
                        *bv = bv.wrapping_add(100_000);
                    }
                }
                8 => {
                    assert_eq!(map.get(&key), model.get(&key));
                    assert_eq!(map.contains_key(&key), model.contains_key(&key));
                }
                _ => {
                    if step % 200 == 0 {
                        let threshold = step / 3;
                        map.retain(|_, v| {
                            if *v % 2 == 0 {
                                *v = v.wrapping_add(1);
                                true
                            } else {
                                *v >= threshold
                            }
                        });
                        model.retain(|_, v| {
                            if *v % 2 == 0 {
                                *v = v.wrapping_add(1);
                                true
                            } else {
                                *v >= threshold
                            }
                        });
                    }
                }
            }
            if step % 500 == 0 {
                assert_trie_invariants(&map);
                assert_eq!(map.len(), model.len());
                assert!(map.iter().eq(model.iter()));
                snapshots.push((map.clone(), model.clone()));
            }
        }

        assert_trie_invariants(&map);
        assert!(map.iter().eq(model.iter()));
        assert!(map.keys().eq(model.keys()));
        assert!(map.values().eq(model.values()));

        // Every historical snapshot must remain completely intact and equal to its model.
        for (snap, expected) in snapshots {
            assert_trie_invariants(&snap);
            assert_eq!(snap.len(), expected.len());
            assert!(snap.iter().eq(expected.iter()));
        }

        // Verify PersistentSet equivalence as well.
        let mut set = PersistentSet::new();
        let mut bset = BTreeSet::new();
        for &k in &pool {
            assert_eq!(set.insert(k), bset.insert(k));
        }
        assert_eq!(set.len(), bset.len());
        assert!(set.iter().eq(bset.iter()));
        let set_snap = set.clone();
        for &k in pool.iter().step_by(3) {
            assert_eq!(set.remove(&k), bset.remove(&k));
        }
        assert!(set.iter().eq(bset.iter()));
        assert_eq!(set_snap.len(), pool.len());
        assert_ne!(set, set_snap);
    }
}
