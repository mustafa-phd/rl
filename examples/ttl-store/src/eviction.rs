use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{BuildHasher, Hash, RandomState};

use hashbrown::HashTable;

#[derive(Debug, Clone)]
pub(crate) struct StoredEntry<K, V> {
    pub(crate) key: K,
    pub(crate) value: V,
    /// `None` تعني سجلًا دائمًا لا ينتهي بمرور الزمن.
    pub(crate) expires_at_unix: Option<u64>,
    pub(crate) generation: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpiryEntry {
    pub(crate) expires_at_unix: u64,
    pub(crate) generation: u64,
    pub(crate) slot: usize,
}

impl PartialEq for ExpiryEntry {
    fn eq(&self, other: &Self) -> bool {
        self.expires_at_unix == other.expires_at_unix && self.generation == other.generation
    }
}

impl Eq for ExpiryEntry {}

impl PartialOrd for ExpiryEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExpiryEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.expires_at_unix, self.generation).cmp(&(other.expires_at_unix, other.generation))
    }
}

#[inline]
pub(crate) fn hash_key<Q: Hash + ?Sized>(hasher: &RandomState, key: &Q) -> u64 {
    hasher.hash_one(key)
}

#[inline]
pub(crate) fn is_live_slot_expiry<K, V>(slots: &[StoredEntry<K, V>], item: &ExpiryEntry) -> bool {
    slots.get(item.slot).is_some_and(|rec| {
        rec.generation == item.generation && rec.expires_at_unix == Some(item.expires_at_unix)
    })
}

#[inline]
pub(crate) fn pop_soonest_live_slot_in<K, V>(
    slots: &[StoredEntry<K, V>],
    expiry_queue: &mut BinaryHeap<Reverse<ExpiryEntry>>,
) -> Option<usize> {
    while let Some(Reverse(candidate)) = expiry_queue.pop() {
        if is_live_slot_expiry(slots, &candidate) {
            return Some(candidate.slot);
        }
    }
    None
}

#[inline]
pub(crate) fn pop_stale_heap_top_in<K, V>(
    slots: &[StoredEntry<K, V>],
    expiry_queue: &mut BinaryHeap<Reverse<ExpiryEntry>>,
) {
    while let Some(Reverse(top)) = expiry_queue.peek() {
        if is_live_slot_expiry(slots, top) {
            break;
        }
        expiry_queue.pop();
    }
}

#[inline]
pub(crate) fn compact_expiry_queue_in<K, V>(
    slots: &[StoredEntry<K, V>],
    expiry_queue: &mut BinaryHeap<Reverse<ExpiryEntry>>,
    max_entries: usize,
) {
    let threshold = max_entries.saturating_mul(2).max(16);
    if expiry_queue.len() > threshold {
        expiry_queue.retain(|Reverse(item)| is_live_slot_expiry(slots, item));
    }
}

#[inline]
pub(crate) fn remove_index_entry_in<K, V>(
    index: &mut HashTable<usize>,
    hasher: &RandomState,
    slots: &[StoredEntry<K, V>],
    slot: usize,
) where
    K: Hash,
{
    let Some(rec) = slots.get(slot) else {
        return;
    };
    let hash = hash_key(hasher, &rec.key);
    if let Ok(occ) = index.find_entry(hash, |&s| s == slot) {
        let _ = occ.remove();
    }
}

/// حارس RAII صفريّ `unsafe` يعيد إدراج مدخلات كومة الانتهاء المؤجَّلة والمدخل قيد الفحص
/// إلى `expiry_queue` سواء عند الخروج الطبيعي أو عند فك المكدس (`unwind`) إثر هلع في `predicate`.
#[cfg(test)]
pub(crate) struct RestoreHeapGuard<'a> {
    pub(crate) expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    pub(crate) in_flight: Option<Reverse<ExpiryEntry>>,
    pub(crate) deferred: Vec<Reverse<ExpiryEntry>>,
}

#[cfg(test)]
impl<'a> RestoreHeapGuard<'a> {
    #[inline]
    pub(crate) fn new(expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>) -> Self {
        Self {
            expiry_queue,
            in_flight: None,
            deferred: Vec::new(),
        }
    }
}

#[cfg(test)]
impl Drop for RestoreHeapGuard<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.in_flight.take() {
            self.expiry_queue.push(entry);
        }
        self.expiry_queue.extend(self.deferred.drain(..));
    }
}

/// حارس RAII صفريّ `unsafe` يحافظ على ثابت قمة الكومة الحيّة (`live-heap-top`)
/// ويضغط كومة الانتهاء عند انكماش عدد الخانات سواء عند الخروج الطبيعي أو عند فك المكدس (`unwind`).
pub(crate) struct RepairExpiryGuard<'a, K, V> {
    pub(crate) slots: &'a mut Vec<StoredEntry<K, V>>,
    pub(crate) expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    max_entries: usize,
    initial_len: usize,
}

impl<'a, K, V> RepairExpiryGuard<'a, K, V> {
    #[inline]
    pub(crate) fn new(
        slots: &'a mut Vec<StoredEntry<K, V>>,
        expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
        max_entries: usize,
    ) -> Self {
        let initial_len = slots.len();
        Self {
            slots,
            expiry_queue,
            max_entries,
            initial_len,
        }
    }
}

impl<K, V> Drop for RepairExpiryGuard<'_, K, V> {
    fn drop(&mut self) {
        if self.slots.len() < self.initial_len {
            compact_expiry_queue_in(self.slots, self.expiry_queue, self.max_entries);
        }
        pop_stale_heap_top_in(self.slots, self.expiry_queue);
    }
}

#[inline]
pub(crate) fn swap_remove_slot<K, V>(
    index: &mut HashTable<usize>,
    hasher: &RandomState,
    slots: &mut Vec<StoredEntry<K, V>>,
    expiry_queue: &mut BinaryHeap<Reverse<ExpiryEntry>>,
    max_entries: usize,
    idx: usize,
) -> StoredEntry<K, V>
where
    K: Hash,
{
    let removed = slots.swap_remove(idx);
    if let Some(moved) = slots.get(idx) {
        let old_idx = slots.len();
        let moved_hash = hash_key(hasher, &moved.key);
        if let Some(slot_ref) = index.find_mut(moved_hash, |&s| s == old_idx) {
            *slot_ref = idx;
        }
        if let Some(exp) = moved.expires_at_unix {
            expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation: moved.generation,
                slot: idx,
            }));
            compact_expiry_queue_in(slots, expiry_queue, max_entries);
        }
    }
    removed
}
