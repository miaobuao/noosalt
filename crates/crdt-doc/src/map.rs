use std::collections::BTreeMap;

use crate::id::OpId;
use crate::value::CrdtValue;

#[derive(Clone, Debug, Eq, PartialEq)]
struct LwwSlot {
    id: OpId,
    value: Option<CrdtValue>,
}

/// Causal Last-Writer-Wins map ordered strictly by `OpId` (`lamport, replica, seq`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LwwMap {
    slots: BTreeMap<String, LwwSlot>,
}

impl LwwMap {
    pub fn apply_set(&mut self, id: OpId, key: String, value: Option<CrdtValue>) -> bool {
        match self.slots.get(&key) {
            Some(existing) if existing.id >= id => false,
            _ => {
                self.slots.insert(key, LwwSlot { id, value });
                true
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&CrdtValue> {
        self.slots.get(key).and_then(|slot| slot.value.as_ref())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &CrdtValue)> {
        self.slots
            .iter()
            .filter_map(|(k, slot)| slot.value.as_ref().map(|v| (k.as_str(), v)))
    }

    pub fn to_map(&self) -> BTreeMap<String, CrdtValue> {
        self.iter()
            .map(|(k, v)| (k.to_owned(), v.clone()))
            .collect()
    }
}
