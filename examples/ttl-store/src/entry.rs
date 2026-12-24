use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{Hash, RandomState};

use hashbrown::hash_table;

use crate::eviction::{
    ExpiryEntry, StoredEntry, compact_expiry_queue_in, pop_stale_heap_top_in, swap_remove_slot,
};
use crate::store::{BoundedTtlStore, CapacityExceeded};

/// مدخل أحادي الفحص في [`BoundedTtlStore`] (مشغول أو شاغر).
pub enum TtlEntry<'a, K, V> {
    /// المفتاح موجود مسبقًا في المخزن.
    Occupied(OccupiedTtlEntry<'a, K, V>),
    /// المفتاح غير موجود (أو أُزيل لانتهاء صلاحيته عند استخدام [`BoundedTtlStore::entry_live`]).
    Vacant(VacantTtlEntry<'a, K, V>),
}

/// مقبض لسجل مشغول في [`BoundedTtlStore`] يتيح القراءة والتعديل وتحديث الانتهاء والحذف بفحص واحد.
pub struct OccupiedTtlEntry<'a, K, V> {
    pub(crate) table_entry: hash_table::OccupiedEntry<'a, usize>,
    pub(crate) hasher: &'a RandomState,
    pub(crate) slots: &'a mut Vec<StoredEntry<K, V>>,
    pub(crate) expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    pub(crate) next_generation: &'a mut u64,
    pub(crate) max_entries: usize,
}

impl<K, V> OccupiedTtlEntry<'_, K, V> {
    #[inline]
    fn slot_index(&self) -> usize {
        *self.table_entry.get()
    }

    #[inline]
    fn record(&self) -> &StoredEntry<K, V> {
        &self.slots[self.slot_index()]
    }

    #[inline]
    fn record_mut(&mut self) -> &mut StoredEntry<K, V> {
        let idx = self.slot_index();
        &mut self.slots[idx]
    }

    /// يعيد مرجعًا للمفتاح المخزّن.
    pub fn key(&self) -> &K {
        &self.record().key
    }

    /// يعيد مرجعًا للقيمة المخزّنة.
    pub fn get(&self) -> &V {
        &self.record().value
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة.
    pub fn get_mut(&mut self) -> &mut V {
        &mut self.record_mut().value
    }

    /// يعيد وقت الانتهاء الاختياري (`None` للسجلات الدائمة).
    pub fn expires_at_unix(&self) -> Option<u64> {
        self.record().expires_at_unix
    }

    /// يعيد رقم الجيل (`generation`) الحالي للسجل.
    pub fn generation(&self) -> u64 {
        self.record().generation
    }

    /// يحدّث وقت انتهاء السجل في مكانه بفحص واحد ودون استنساخ المفتاح،
    /// مع الحفاظ على ثابت بقاء قمة كومة الانتهاء حيّة (`live-heap-top`).
    pub fn update_expiry(&mut self, new_expires_at: Option<u64>) -> u64 {
        let idx = self.slot_index();
        *self.next_generation = self.next_generation.wrapping_add(1);
        let generation = *self.next_generation;
        let rec = &mut self.slots[idx];
        rec.expires_at_unix = new_expires_at;
        rec.generation = generation;
        if let Some(exp) = new_expires_at {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                slot: idx,
            }));
            compact_expiry_queue_in(self.slots, self.expiry_queue, self.max_entries);
        }
        pop_stale_heap_top_in(self.slots, self.expiry_queue);
        generation
    }
}

impl<K, V> OccupiedTtlEntry<'_, K, V>
where
    K: Eq + Hash,
{
    /// يزيل السجل من المخزن فورًا ويعيد قيمته، مع الحفاظ على ثابت قمة الكومة الحيّة.
    pub fn remove(self) -> V {
        let (idx, vacant) = self.table_entry.remove();
        let table = vacant.into_table();
        let rec = swap_remove_slot(
            table,
            self.hasher,
            self.slots,
            self.expiry_queue,
            self.max_entries,
            idx,
        );
        pop_stale_heap_top_in(self.slots, self.expiry_queue);
        rec.value
    }
}

pub(crate) enum VacantInner<'a, K, V> {
    Direct {
        table_entry: hash_table::VacantEntry<'a, usize>,
        key: K,
        slots: &'a mut Vec<StoredEntry<K, V>>,
        expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
        next_generation: &'a mut u64,
        current_len: usize,
        max_entries: usize,
    },
    FullEvictSoonest {
        store: &'a mut BoundedTtlStore<K, V>,
        key: K,
    },
}

/// مقبض لمفتاح شاغر في [`BoundedTtlStore`] يتيح إدراج سجل مؤقت أو دائم بفحص واحد.
pub struct VacantTtlEntry<'a, K, V> {
    pub(crate) inner: VacantInner<'a, K, V>,
}

impl<K, V> VacantTtlEntry<'_, K, V>
where
    K: Eq + Hash,
{
    /// يعيد مرجعًا للمفتاح الشاغر.
    pub fn key(&self) -> &K {
        match &self.inner {
            VacantInner::Direct { key, .. } => key,
            VacantInner::FullEvictSoonest { key, .. } => key,
        }
    }

    /// يدرج سجلًا مؤقتًا ينتهي عند `expires_at_unix` ويعيد رقم الجيل الجديد.
    pub fn insert(self, value: V, expires_at_unix: u64) -> Result<u64, CapacityExceeded> {
        self.insert_with_expiry(value, Some(expires_at_unix))
    }

    /// يدرج سجلًا دائمًا لا ينتهي بمرور الزمن (`expires_at_unix = None`) ويعيد رقم الجيل الجديد.
    pub fn insert_permanent(self, value: V) -> Result<u64, CapacityExceeded> {
        self.insert_with_expiry(value, None)
    }

    fn insert_with_expiry(
        self,
        value: V,
        expires_at_unix: Option<u64>,
    ) -> Result<u64, CapacityExceeded> {
        match self.inner {
            VacantInner::Direct {
                table_entry,
                key,
                slots,
                expiry_queue,
                next_generation,
                current_len,
                max_entries,
            } => {
                if current_len >= max_entries {
                    return Err(CapacityExceeded);
                }
                *next_generation = next_generation.wrapping_add(1);
                let generation = *next_generation;
                let idx = slots.len();
                slots.push(StoredEntry {
                    key,
                    value,
                    expires_at_unix,
                    generation,
                });
                table_entry.insert(idx);
                if let Some(exp) = expires_at_unix {
                    expiry_queue.push(Reverse(ExpiryEntry {
                        expires_at_unix: exp,
                        generation,
                        slot: idx,
                    }));
                    compact_expiry_queue_in(slots, expiry_queue, max_entries);
                }
                pop_stale_heap_top_in(slots, expiry_queue);
                Ok(generation)
            }
            VacantInner::FullEvictSoonest { store, key } => {
                store.insert_without_prune(key, value, expires_at_unix)
            }
        }
    }
}
