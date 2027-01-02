use std::borrow::Borrow;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{Hash, RandomState};

use hashbrown::HashTable;
use hashbrown::hash_table::Entry as TableEntry;

use crate::entry::{
    OccupiedTtlEntry, TtlEntry, TtlEntryRef, VacantInner, VacantTtlEntry, VacantTtlEntryRef,
};
use crate::eviction::{
    ExpiryEntry, StoredEntry, compact_expiry_queue_in, hash_key, pop_stale_heap_top_in,
    remove_index_entry_in, swap_remove_slot,
};

/// سياسة التعامل مع امتلاء المخزن بعد تقليم السجلات المنتهية صلاحيتها.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowPolicy {
    /// رفض الإدراج الجديد بفشل مغلق (`Err(CapacityExceeded)`) دون المساس بالسجلات الحية.
    RejectOnFull,
    /// إخلاء السجل الحي الأقرب انتهاءً من كومة الانتهاء الصغرى لإفساح المجال للإدراج الجديد.
    EvictSoonest,
}

/// خطأ امتلاء السعة عند الإدراج في [`BoundedTtlStore`] تحت سياسة [`OverflowPolicy::RejectOnFull`]
/// (أو عندما تكون السعة القصوى `0` أو لا يوجد سجل قابل للإخلاء).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityExceeded;

/// مخزن مفاتيح/قيم محدود السعة بمهلة صلاحية (`TTL`) وكومة انتهاء صغرى (`BinaryHeap<Reverse<_>>`).
///
/// # ثوابت الأمان والأداء
/// - **تخزين أحادي النسخة للمفتاح (`K: Eq + Hash` فقط):** يُخزَّن كل مفتاح مرة واحدة داخل `slots`
///   مع فهرسة `hashbrown::HashTable<usize>` دون الحاجة إلى `K: Clone`.
/// - **تعقيد التقليم `O(k log n)`:** تُزال السجلات المنتهية فقط من قمة كومة الانتهاء الصغرى.
/// - **أمان ضد تراجع الساعة (Clock Rollback):** يتحقق التقليم من تطابق الجيل `generation`
///   وأن `expires_at_unix <= now_unix` في الخانة قبل الحذف، كما يُعامل أي سجل تجاوز وقت انتهائه
///   كمنتهٍ حتى قبل التقليم.
/// - **ضغط دوري للكومة:** عند تجاوز طول الكومة `max(max_entries * 2, 16)` تُحذف المدخلات المتقادمة
///   التي لم تعد تطابق الجيل الحالي في الخانة.
#[derive(Debug, Clone)]
pub struct BoundedTtlStore<K, V> {
    pub(crate) index: HashTable<usize>,
    pub(crate) hasher: RandomState,
    pub(crate) slots: Vec<StoredEntry<K, V>>,
    pub(crate) expiry_queue: BinaryHeap<Reverse<ExpiryEntry>>,
    pub(crate) next_generation: u64,
    pub(crate) max_entries: usize,
    pub(crate) overflow_policy: OverflowPolicy,
}

impl<K, V> BoundedTtlStore<K, V>
where
    K: Eq + Hash,
{
    /// ينشئ مخزن `TTL` محدود السعة بسقف `max_entries` وسياسة امتلاء صريحة.
    pub fn new(max_entries: usize, overflow_policy: OverflowPolicy) -> Self {
        Self {
            index: HashTable::new(),
            hasher: RandomState::new(),
            slots: Vec::new(),
            expiry_queue: BinaryHeap::new(),
            next_generation: 0,
            max_entries,
            overflow_policy,
        }
    }

    #[inline]
    pub(crate) fn find_slot<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        self.index
            .find(hash, |&idx| {
                self.slots.get(idx).is_some_and(|r| r.key.borrow() == key)
            })
            .copied()
    }

    #[inline]
    pub(crate) fn remove_index_entry(&mut self, slot: usize) {
        remove_index_entry_in(&mut self.index, &self.hasher, &self.slots, slot);
    }

    pub(crate) fn pop_stale_heap_top(&mut self) {
        pop_stale_heap_top_in(&self.slots, &mut self.expiry_queue);
    }

    pub(crate) fn compact_expiry_queue_if_needed(&mut self) {
        compact_expiry_queue_in(&self.slots, &mut self.expiry_queue, self.max_entries);
    }

    /// يعيد عدد السجلات المخزّنة حاليًا في الخريطة.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// يعيد `true` إذا كانت الخريطة فارغة.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// يعيد السقف الأقصى للسجلات المسموح بتخزينها.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// يعيد سياسة التعامل مع امتلاء المخزن.
    pub const fn overflow_policy(&self) -> OverflowPolicy {
        self.overflow_policy
    }

    /// يعيد طول كومة الانتهاء الداخلية (بما فيها المدخلات المتقادمة قبل الضغط الدوري).
    #[cfg(test)]
    pub(crate) fn expiry_queue_len(&self) -> usize {
        self.expiry_queue.len()
    }

    /// يفرغ جميع السجلات وكومة الانتهاء.
    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.expiry_queue.clear();
    }

    fn entry_inner(&mut self, key: K, live_now_unix: Option<u64>) -> TtlEntry<'_, K, V> {
        let current_len = self.slots.len();
        let max_entries = self.max_entries;
        let overflow_policy = self.overflow_policy;
        let hash = hash_key(&self.hasher, &key);
        let slots = &mut self.slots;
        let hasher = &self.hasher;
        let expiry_queue = &mut self.expiry_queue;
        let next_generation = &mut self.next_generation;

        match self.index.entry(
            hash,
            |&idx| slots.get(idx).is_some_and(|r| r.key == key),
            |&idx| slots.get(idx).map_or(0, |r| hash_key(hasher, &r.key)),
        ) {
            TableEntry::Occupied(table_entry) => {
                if let Some(now_unix) = live_now_unix
                    && slots
                        .get(*table_entry.get())
                        .is_some_and(|r| r.expires_at_unix.is_some_and(|exp| exp <= now_unix))
                {
                    let (idx, vacant) = table_entry.remove();
                    let index = vacant.into_table();
                    let _ = swap_remove_slot(index, hasher, slots, expiry_queue, max_entries, idx);
                    pop_stale_heap_top_in(slots, expiry_queue);
                    return TtlEntry::Vacant(VacantTtlEntry {
                        inner: VacantInner::InsertUnique {
                            index,
                            hasher,
                            slots,
                            expiry_queue,
                            next_generation,
                            max_entries,
                            key,
                            hash,
                        },
                        live_now_unix,
                    });
                }
                TtlEntry::Occupied(OccupiedTtlEntry {
                    table_entry,
                    hasher,
                    slots,
                    expiry_queue,
                    next_generation,
                    max_entries,
                })
            }
            TableEntry::Vacant(table_entry) => {
                if current_len >= max_entries && overflow_policy == OverflowPolicy::EvictSoonest {
                    let index = table_entry.into_table();
                    return TtlEntry::Vacant(VacantTtlEntry {
                        inner: VacantInner::FullEvictSoonest {
                            index,
                            hasher,
                            slots,
                            expiry_queue,
                            next_generation,
                            max_entries,
                            key,
                            hash,
                        },
                        live_now_unix,
                    });
                }
                TtlEntry::Vacant(VacantTtlEntry {
                    inner: VacantInner::Direct {
                        table_entry,
                        key,
                        slots,
                        expiry_queue,
                        next_generation,
                        current_len,
                        max_entries,
                    },
                    live_now_unix,
                })
            }
        }
    }

    fn entry_ref_inner<'a, Q>(
        &'a mut self,
        key: &'a Q,
        live_now_unix: Option<u64>,
    ) -> TtlEntryRef<'a, K, V, Q>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let current_len = self.slots.len();
        let max_entries = self.max_entries;
        let overflow_policy = self.overflow_policy;
        let hash = hash_key(&self.hasher, key);
        let slots = &mut self.slots;
        let hasher = &self.hasher;
        let expiry_queue = &mut self.expiry_queue;
        let next_generation = &mut self.next_generation;

        match self.index.entry(
            hash,
            |&idx| slots.get(idx).is_some_and(|r| r.key.borrow() == key),
            |&idx| slots.get(idx).map_or(0, |r| hash_key(hasher, &r.key)),
        ) {
            TableEntry::Occupied(table_entry) => {
                if let Some(now_unix) = live_now_unix
                    && slots
                        .get(*table_entry.get())
                        .is_some_and(|r| r.expires_at_unix.is_some_and(|exp| exp <= now_unix))
                {
                    let (idx, vacant) = table_entry.remove();
                    let index = vacant.into_table();
                    let _ = swap_remove_slot(index, hasher, slots, expiry_queue, max_entries, idx);
                    pop_stale_heap_top_in(slots, expiry_queue);
                    return TtlEntryRef::Vacant(VacantTtlEntryRef {
                        inner: VacantInner::InsertUnique {
                            index,
                            hasher,
                            slots,
                            expiry_queue,
                            next_generation,
                            max_entries,
                            key,
                            hash,
                        },
                        live_now_unix,
                    });
                }
                TtlEntryRef::Occupied(OccupiedTtlEntry {
                    table_entry,
                    hasher,
                    slots,
                    expiry_queue,
                    next_generation,
                    max_entries,
                })
            }
            TableEntry::Vacant(table_entry) => {
                if current_len >= max_entries && overflow_policy == OverflowPolicy::EvictSoonest {
                    let index = table_entry.into_table();
                    return TtlEntryRef::Vacant(VacantTtlEntryRef {
                        inner: VacantInner::FullEvictSoonest {
                            index,
                            hasher,
                            slots,
                            expiry_queue,
                            next_generation,
                            max_entries,
                            key,
                            hash,
                        },
                        live_now_unix,
                    });
                }
                TtlEntryRef::Vacant(VacantTtlEntryRef {
                    inner: VacantInner::Direct {
                        table_entry,
                        key,
                        slots,
                        expiry_queue,
                        next_generation,
                        current_len,
                        max_entries,
                    },
                    live_now_unix,
                })
            }
        }
    }

    /// يعيد مدخلًا أحادي الفحص (`TtlEntry`) للمفتاح `key` دون تقليم السجلات المنتهية.
    pub fn entry(&mut self, key: K) -> TtlEntry<'_, K, V> {
        self.entry_inner(key, None)
    }

    /// يعيد مدخلًا أحادي الفحص بمفتاح مُستعار (`&Q`) دون استنساخ أو تملّك إلا عند الإدراج الفعلي.
    pub fn entry_ref<'a, Q>(&'a mut self, key: &'a Q) -> TtlEntryRef<'a, K, V, Q>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entry_ref_inner(key, None)
    }

    /// يعيد مقبض [`OccupiedTtlEntry`] بفحص تجزئة واحد `O(1)` دون أخذ ملكية المفتاح أو استنساخه.
    pub fn occupied_entry<Q>(&mut self, key: &Q) -> Option<OccupiedTtlEntry<'_, K, V>>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        let slots = &mut self.slots;
        let table_entry = self
            .index
            .find_entry(hash, |&idx| {
                slots.get(idx).is_some_and(|r| r.key.borrow() == key)
            })
            .ok()?;
        Some(OccupiedTtlEntry {
            table_entry,
            hasher: &self.hasher,
            slots,
            expiry_queue: &mut self.expiry_queue,
            next_generation: &mut self.next_generation,
            max_entries: self.max_entries,
        })
    }

    /// يقلّم السجلات المنتهية عند `now_unix` مرة واحدة، ويخلي المفتاح المطابق في مكانه إن كان منتهيًا
    /// ضمن فحص جدول تجزئة واحد، ثم يعيد مدخلًا أحادي الفحص (`TtlEntry`).
    pub fn entry_live(&mut self, key: K, now_unix: u64) -> TtlEntry<'_, K, V> {
        self.prune_expired(now_unix);
        self.entry_inner(key, Some(now_unix))
    }

    /// يقلّم السجلات المنتهية عند `now_unix` مرة واحدة، ويعيد مدخلًا أحادي الفحص بمفتاح مُستعار (`&Q`)
    /// دون استنساخ المفتاح في مسارات التكرار أو التعارض أو امتلاء السعة.
    pub fn entry_live_ref<'a, Q>(
        &'a mut self,
        key: &'a Q,
        now_unix: u64,
    ) -> TtlEntryRef<'a, K, V, Q>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.prune_expired(now_unix);
        self.entry_ref_inner(key, Some(now_unix))
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        self.slots.get(idx).map(|r| &r.value)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live<Q>(&self, key: &Q, now_unix: u64) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        let entry = self.slots.get(idx)?;
        match entry.expires_at_unix {
            None => Some(&entry.value),
            Some(exp) if exp > now_unix => Some(&entry.value),
            Some(_) => None,
        }
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        self.slots.get_mut(idx).map(|r| &mut r.value)
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.slots.iter().map(|entry| &entry.value)
    }

    /// يعيد المفتاح الموجود في قمة كومة الانتهاء الصغرى (إن وجد).
    #[cfg(test)]
    pub(crate) fn peek_expiry_key(&self) -> Option<&K> {
        self.expiry_queue
            .peek()
            .and_then(|Reverse(e)| self.slots.get(e.slot).map(|rec| &rec.key))
    }

    /// يعيد أقرب وقت انتهاء (`expires_at_unix`) لسجل مؤقت حيّ في المخزن بزمن `O(1)`.
    ///
    /// يعتمد على ثابت بقاء قمة الكومة حيّة (`live-heap-top invariant`) بعد كل عملية تعديل،
    /// ولا يعيد السجلات الدائمة (`expires_at_unix == None`).
    pub fn earliest_live_expiry(&self) -> Option<u64> {
        self.expiry_queue
            .peek()
            .map(|Reverse(top)| top.expires_at_unix)
    }

    /// يعيد أقرب وقت انتهاء مع مرجع إلى قيمته لسجل مؤقت حيّ بزمن `O(1)` وفق ثابت قمة الكومة الحيّة.
    pub fn earliest_live_value(&self) -> Option<(u64, &V)> {
        self.expiry_queue.peek().and_then(|Reverse(top)| {
            self.slots
                .get(top.slot)
                .map(|rec| (top.expires_at_unix, &rec.value))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::hash::{Hash, Hasher};

    use super::*;
    use crate::entry::FutureDeadline;

    #[derive(Debug, PartialEq, Eq)]
    struct CountingKey<'a> {
        id: u64,
        hashes: &'a Cell<usize>,
    }

    impl Hash for CountingKey<'_> {
        fn hash<H: Hasher>(&self, state: &mut H) {
            self.hashes.set(self.hashes.get() + 1);
            self.id.hash(state);
        }
    }

    #[test]
    fn entry_live_hashes_key_once_for_hits_vacant_inserts_and_full_evict_soonest() {
        let hashes = Cell::new(0usize);
        let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);

        // Vacant non-full insert: exactly 1 hash computation on the lookup key
        hashes.set(0);
        match store.entry_live(
            CountingKey {
                id: 1,
                hashes: &hashes,
            },
            1_000,
        ) {
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(10u32, FutureDeadline::after(1_000, 100).unwrap())
                    .unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
        assert_eq!(hashes.get(), 1);

        // Occupied hit: exactly 1 hash computation
        hashes.set(0);
        match store.entry_live(
            CountingKey {
                id: 1,
                hashes: &hashes,
            },
            1_050,
        ) {
            TtlEntry::Occupied(occ) => assert_eq!(*occ.get(), 10),
            TtlEntry::Vacant(_) => panic!("expected occupied"),
        }
        assert_eq!(hashes.get(), 1);

        // Fill second slot
        store
            .insert(
                CountingKey {
                    id: 2,
                    hashes: &hashes,
                },
                20,
                1_200,
                1_050,
            )
            .unwrap();

        // Full EvictSoonest vacant insert: hashes the new key ONCE (1 for probe + 1 for evicting
        // the soonest key's index entry; never re-hashes the new key on insert_unique).
        let evicted_hashes = Cell::new(0usize);
        let new_hashes = Cell::new(0usize);
        let mut evict_store = BoundedTtlStore::new(1, OverflowPolicy::EvictSoonest);
        evict_store
            .insert(
                CountingKey {
                    id: 10,
                    hashes: &evicted_hashes,
                },
                1u32,
                1_100,
                1_000,
            )
            .unwrap();
        evicted_hashes.set(0);
        match evict_store.entry_live(
            CountingKey {
                id: 20,
                hashes: &new_hashes,
            },
            1_050,
        ) {
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(2u32, FutureDeadline::after(1_050, 100).unwrap())
                    .unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
        assert_eq!(
            new_hashes.get(),
            1,
            "new key must be hashed once even on FullEvictSoonest"
        );
        assert_eq!(evict_store.len(), 1);
    }

    #[test]
    fn compacts_stale_heap_entries_after_repeated_updates() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        for i in 0..100u64 {
            store
                .insert("hot-key".to_string(), i, 2_000 + i, 1_000)
                .unwrap();
        }
        assert!(
            store.expiry_queue_len() <= 16,
            "expected compacted expiry queue <= 16, got {}",
            store.expiry_queue_len()
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.get("hot-key"), Some(&99));
    }

    #[test]
    fn evict_soonest_matching_and_panic_safety_preserve_expiry_queue() {
        let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
        store.insert_permanent("perm".to_string(), 0u32).unwrap();
        store
            .insert("earliest".to_string(), 1u32, 1_010, 1_000)
            .unwrap();
        store
            .insert("second".to_string(), 2u32, 1_020, 1_000)
            .unwrap();
        store
            .insert("third".to_string(), 3u32, 1_030, 1_000)
            .unwrap();

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.evict_soonest_matching(|&v| match v {
                1 => false,
                2 => panic!("simulated predicate panic on second entry"),
                _ => true,
            });
        }));
        assert!(panic_res.is_err());
        assert_eq!(store.len(), 4);
        assert_eq!(
            store.peek_expiry_key().map(String::as_str),
            Some("earliest")
        );

        assert!(store.evict_soonest_matching(|&v| v == 1));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("second"));
        assert!(store.evict_one_soonest());
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("third"));
    }

    #[test]
    fn earliest_live_value_tracks_soonest_expiring_entry_in_o1() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        store.insert_permanent("p", 99u32).unwrap();
        assert_eq!(store.earliest_live_value(), None);
        store.insert("l", 20u32, 1_050, 1_000).unwrap();
        store.insert("e", 10u32, 1_010, 1_000).unwrap();
        assert_eq!(store.earliest_live_value(), Some((1_010, &10u32)));
        assert_eq!(store.remove("e"), Some(10u32));
        assert_eq!(store.earliest_live_value(), Some((1_050, &20u32)));
    }
}
