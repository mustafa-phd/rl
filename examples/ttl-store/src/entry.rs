use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::error::Error;
use std::fmt;
use std::hash::{Hash, RandomState};

use hashbrown::{HashTable, hash_table};

use crate::eviction::{
    ExpiryEntry, StoredEntry, compact_expiry_queue_in, hash_key, pop_soonest_live_slot_in,
    pop_stale_heap_top_in, remove_index_entry_in, swap_remove_slot,
};
use crate::store::CapacityExceeded;

/// خطأ امتلاء السعة عند الإدراج في مدخل شاغر؛ يعيد القيمة المرفوضة (`value: V`)
/// بالملكية إلى المستدعي حتى لا يضطر للاستنساخ المسبق على المسار السعيد.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityError<V> {
    value: V,
}

impl<V> CapacityError<V> {
    /// ينشئ خطأ سعة يحمل القيمة غير المدرَجة لإعادة ملكيتها إلى المستدعي.
    #[inline]
    pub const fn new(value: V) -> Self {
        Self { value }
    }

    /// يعيد مرجعًا مستعارًا للقيمة المرفوضة.
    #[inline]
    pub const fn value(&self) -> &V {
        &self.value
    }

    /// يستعيد القيمة المرفوضة بالملكية دون استنساخ.
    #[inline]
    pub fn into_value(self) -> V {
        self.value
    }

    /// يحوّل الخطأ إلى [`CapacityExceeded`] مع إسقاط القيمة المرفوضة.
    #[inline]
    pub fn into_capacity_exceeded(self) -> CapacityExceeded {
        CapacityExceeded
    }
}

impl<V> fmt::Display for CapacityError<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ttl store capacity exceeded")
    }
}

impl<V: fmt::Debug> Error for CapacityError<V> {}

impl<V> From<CapacityError<V>> for CapacityExceeded {
    #[inline]
    fn from(_: CapacityError<V>) -> Self {
        CapacityExceeded
    }
}

/// طابع انتهاء مستقبلي مُتحقَّق منه وقت البناء (`expires_at_unix > now_unix`) عبر `checked_add`.
///
/// يمنع قبول `ttl_secs == 0` أو فيضان `now_unix + ttl_secs` عند حافة `u64::MAX` قبل لمس المخزن
/// أو إخلاء أي سجل حيّ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FutureDeadline(u64);

impl FutureDeadline {
    /// يبني موعد انتهاء مستقبليًا بعد `ttl_secs` ثانية من `now_unix` عبر `checked_add`.
    ///
    /// يعيد `None` إذا كانت `ttl_secs == 0` أو فاض الجمع فوق `u64::MAX`.
    #[inline]
    pub const fn after(now_unix: u64, ttl_secs: u64) -> Option<Self> {
        if ttl_secs == 0 {
            return None;
        }
        match now_unix.checked_add(ttl_secs) {
            Some(expires_at_unix) => Some(Self(expires_at_unix)),
            None => None,
        }
    }

    /// يعيد الطابع الزمني للانتهاء بالثواني منذ `UNIX_EPOCH`.
    #[inline]
    pub const fn as_unix(self) -> u64 {
        self.0
    }

    /// يعيد رقم النبضة للانتهاء عند استخدام [`FutureDeadline`] مع [`crate::TickClock`].
    #[inline]
    pub const fn as_ticks(self) -> u64 {
        self.0
    }
}

/// مدخل أحادي الفحص في [`crate::BoundedTtlStore`] (مشغول أو شاغر).
pub enum TtlEntry<'a, K, V> {
    /// المفتاح موجود مسبقًا في المخزن.
    Occupied(OccupiedTtlEntry<'a, K, V>),
    /// المفتاح غير موجود (أو أُزيل لانتهاء صلاحيته عند استخدام [`crate::BoundedTtlStore::entry_live`]).
    Vacant(VacantTtlEntry<'a, K, V>),
}

/// مدخل أحادي الفحص بمفتاح مُستعار (`&Q`) يؤجّل استنساخ/تملّك المفتاح `K` حتى لحظة الإدراج الفعلي.
pub enum TtlEntryRef<'a, K, V, Q: ?Sized> {
    /// المفتاح موجود مسبقًا في المخزن (دون أي استنساخ للمفتاح).
    Occupied(OccupiedTtlEntry<'a, K, V>),
    /// المفتاح غير موجود (أو أُزيل لانتهاء صلاحيته عند استخدام [`crate::BoundedTtlStore::entry_live_ref`]).
    Vacant(VacantTtlEntryRef<'a, K, V, Q>),
}

/// مقبض لسجل مشغول في [`crate::BoundedTtlStore`] يتيح القراءة والتعديل وتحديث الانتهاء والحذف بفحص واحد.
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
        #[expect(
            clippy::indexing_slicing,
            reason = "OccupiedTtlEntry holds a live table entry whose slot index is always in bounds of self.slots"
        )]
        &self.slots[self.slot_index()]
    }

    #[inline]
    fn record_mut(&mut self) -> &mut StoredEntry<K, V> {
        let idx = self.slot_index();
        #[expect(
            clippy::indexing_slicing,
            reason = "OccupiedTtlEntry holds a live table entry whose slot index is always in bounds of self.slots"
        )]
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
        if let Some(rec) = self.slots.get_mut(idx) {
            rec.expires_at_unix = new_expires_at;
            rec.generation = generation;
        }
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

pub(crate) enum VacantInner<'a, K, V, P> {
    Direct {
        table_entry: hash_table::VacantEntry<'a, usize>,
        key: P,
        slots: &'a mut Vec<StoredEntry<K, V>>,
        expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
        next_generation: &'a mut u64,
        current_len: usize,
        max_entries: usize,
    },
    InsertUnique {
        index: &'a mut HashTable<usize>,
        hasher: &'a RandomState,
        slots: &'a mut Vec<StoredEntry<K, V>>,
        expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
        next_generation: &'a mut u64,
        max_entries: usize,
        key: P,
        hash: u64,
    },
    FullEvictSoonest {
        index: &'a mut HashTable<usize>,
        hasher: &'a RandomState,
        slots: &'a mut Vec<StoredEntry<K, V>>,
        expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
        next_generation: &'a mut u64,
        max_entries: usize,
        key: P,
        hash: u64,
    },
}

fn finish_vacant_insert<K, V, P, F>(
    inner: VacantInner<'_, K, V, P>,
    live_now_unix: Option<u64>,
    make_key: F,
    value: V,
    expires_at_unix: Option<u64>,
) -> Result<u64, CapacityError<V>>
where
    K: Eq + Hash,
    F: FnOnce(P) -> K,
{
    if let (Some(now), Some(exp)) = (live_now_unix, expires_at_unix)
        && exp <= now
    {
        return Ok(0);
    }

    match inner {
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
                return Err(CapacityError::new(value));
            }
            let owned_key = make_key(key);
            *next_generation = next_generation.wrapping_add(1);
            let generation = *next_generation;
            let idx = slots.len();
            slots.push(StoredEntry {
                key: owned_key,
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
        VacantInner::InsertUnique {
            index,
            hasher,
            slots,
            expiry_queue,
            next_generation,
            max_entries,
            key,
            hash,
        } => {
            if slots.len() >= max_entries {
                return Err(CapacityError::new(value));
            }
            let owned_key = make_key(key);
            *next_generation = next_generation.wrapping_add(1);
            let generation = *next_generation;
            let idx = slots.len();
            slots.push(StoredEntry {
                key: owned_key,
                value,
                expires_at_unix,
                generation,
            });
            index.insert_unique(hash, idx, |&s| {
                slots.get(s).map_or(0, |r| hash_key(hasher, &r.key))
            });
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
        VacantInner::FullEvictSoonest {
            index,
            hasher,
            slots,
            expiry_queue,
            next_generation,
            max_entries,
            key,
            hash,
        } => {
            if max_entries == 0 {
                return Err(CapacityError::new(value));
            }
            let Some(idx) = pop_soonest_live_slot_in(slots, expiry_queue) else {
                return Err(CapacityError::new(value));
            };
            let owned_key = make_key(key);
            // Overwrite the evicted slot in place using the precomputed `hash` so no other slot
            // index shifts, no key is re-hashed, and `index.find` is never called again.
            remove_index_entry_in(index, hasher, slots, idx);
            *next_generation = next_generation.wrapping_add(1);
            let generation = *next_generation;
            if let Some(slot) = slots.get_mut(idx) {
                *slot = StoredEntry {
                    key: owned_key,
                    value,
                    expires_at_unix,
                    generation,
                };
            }
            index.insert_unique(hash, idx, |&s| {
                slots.get(s).map_or(0, |r| hash_key(hasher, &r.key))
            });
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
    }
}

/// مقبض لمفتاح شاغر في [`crate::BoundedTtlStore`] يتيح إدراج سجل مؤقت أو دائم بفحص واحد.
pub struct VacantTtlEntry<'a, K, V> {
    pub(crate) inner: VacantInner<'a, K, V, K>,
    pub(crate) live_now_unix: Option<u64>,
}

impl<K, V> VacantTtlEntry<'_, K, V>
where
    K: Eq + Hash,
{
    /// يعيد مرجعًا للمفتاح الشاغر.
    pub fn key(&self) -> &K {
        match &self.inner {
            VacantInner::Direct { key, .. }
            | VacantInner::InsertUnique { key, .. }
            | VacantInner::FullEvictSoonest { key, .. } => key,
        }
    }

    /// يدرج سجلًا مؤقتًا ينتهي عند `expires_at_unix` ويعيد رقم الجيل الجديد، أو يعيد القيمة المرفوضة
    /// داخل [`CapacityError`] عند امتلاء السعة دون إجبار المستدعي على الاستنساخ المسبق.
    pub fn insert_or_return(self, value: V, expires_at_unix: u64) -> Result<u64, CapacityError<V>> {
        finish_vacant_insert(
            self.inner,
            self.live_now_unix,
            |key| key,
            value,
            Some(expires_at_unix),
        )
    }

    /// يدرج سجلًا مؤقتًا بموعد انتهاء مستقبلي مُتحقَّق منه ([`FutureDeadline`]) ويعيد القيمة عند امتلاء السعة.
    pub fn insert_deadline_or_return(
        self,
        value: V,
        deadline: FutureDeadline,
    ) -> Result<u64, CapacityError<V>> {
        self.insert_or_return(value, deadline.as_unix())
    }

    /// يدرج سجلًا دائمًا (`expires_at_unix = None`) ويعيد القيمة داخل [`CapacityError`] عند امتلاء السعة.
    pub fn insert_permanent_or_return(self, value: V) -> Result<u64, CapacityError<V>> {
        finish_vacant_insert(self.inner, self.live_now_unix, |key| key, value, None)
    }

    /// يدرج سجلًا مؤقتًا ينتهي عند `expires_at_unix` ويعيد رقم الجيل الجديد.
    ///
    /// إذا أُنشئ هذا المقبض عبر [`crate::BoundedTtlStore::entry_live`] وكان `expires_at_unix <= now_unix`،
    /// يعيد `Ok(0)` فورًا دون إدراج أو إخلاء أي سجل حيّ.
    pub fn insert(self, value: V, expires_at_unix: u64) -> Result<u64, CapacityExceeded> {
        self.insert_or_return(value, expires_at_unix)
            .map_err(CapacityError::into_capacity_exceeded)
    }

    /// يدرج سجلًا مؤقتًا بموعد انتهاء مستقبلي مُتحقَّق منه ([`FutureDeadline`]).
    pub fn insert_deadline(
        self,
        value: V,
        deadline: FutureDeadline,
    ) -> Result<u64, CapacityExceeded> {
        self.insert(value, deadline.as_unix())
    }

    /// يدرج سجلًا دائمًا لا ينتهي بمرور الزمن (`expires_at_unix = None`) ويعيد رقم الجيل الجديد.
    pub fn insert_permanent(self, value: V) -> Result<u64, CapacityExceeded> {
        self.insert_permanent_or_return(value)
            .map_err(CapacityError::into_capacity_exceeded)
    }
}

/// مقبض لمفتاح شاغر مُستعار (`&Q`) في [`crate::BoundedTtlStore`] يؤجّل تملّك المفتاح `K`
/// حتى التحقق من السعة وموعد الانتهاء، مما يلغي الاستنساخ تمامًا في مسارات التكرار والامتلاء.
pub struct VacantTtlEntryRef<'a, K, V, Q: ?Sized> {
    pub(crate) inner: VacantInner<'a, K, V, &'a Q>,
    pub(crate) live_now_unix: Option<u64>,
}

impl<'a, K, V, Q: ?Sized> VacantTtlEntryRef<'a, K, V, Q>
where
    K: Eq + Hash,
{
    /// يعيد مرجعًا للمفتاح الشاغر المُستعار.
    pub fn key(&self) -> &'a Q {
        match &self.inner {
            VacantInner::Direct { key, .. }
            | VacantInner::InsertUnique { key, .. }
            | VacantInner::FullEvictSoonest { key, .. } => key,
        }
    }

    /// يدرج سجلًا مؤقتًا بتملّك المفتاح عبر `Q::to_owned()` فقط بعد التحقق من السعة، ويعيد القيمة
    /// المرفوضة داخل [`CapacityError`] عند امتلاء السعة دون استنساخ المفتاح أو القيمة.
    pub fn insert_or_return(self, value: V, expires_at_unix: u64) -> Result<u64, CapacityError<V>>
    where
        Q: ToOwned<Owned = K>,
    {
        finish_vacant_insert(
            self.inner,
            self.live_now_unix,
            ToOwned::to_owned,
            value,
            Some(expires_at_unix),
        )
    }

    /// يدرج سجلًا مؤقتًا بموعد انتهاء مستقبلي ([`FutureDeadline`]) ويعيد القيمة عند امتلاء السعة.
    pub fn insert_deadline_or_return(
        self,
        value: V,
        deadline: FutureDeadline,
    ) -> Result<u64, CapacityError<V>>
    where
        Q: ToOwned<Owned = K>,
    {
        self.insert_or_return(value, deadline.as_unix())
    }

    /// يدرج سجلًا دائمًا بتملّك المفتاح عبر `Q::to_owned()` فقط بعد التحقق من السعة، ويعيد القيمة
    /// المرفوضة داخل [`CapacityError`] عند امتلاء السعة.
    pub fn insert_permanent_or_return(self, value: V) -> Result<u64, CapacityError<V>>
    where
        Q: ToOwned<Owned = K>,
    {
        finish_vacant_insert(
            self.inner,
            self.live_now_unix,
            ToOwned::to_owned,
            value,
            None,
        )
    }

    /// يدرج سجلًا مؤقتًا بتملّك المفتاح عبر `Q::to_owned()` فقط بعد التحقق من السعة وموعد الانتهاء.
    pub fn insert(self, value: V, expires_at_unix: u64) -> Result<u64, CapacityExceeded>
    where
        Q: ToOwned<Owned = K>,
    {
        self.insert_or_return(value, expires_at_unix)
            .map_err(CapacityError::into_capacity_exceeded)
    }

    /// يدرج سجلًا مؤقتًا بموعد انتهاء مستقبلي مُتحقَّق منه ([`FutureDeadline`]).
    pub fn insert_deadline(
        self,
        value: V,
        deadline: FutureDeadline,
    ) -> Result<u64, CapacityExceeded>
    where
        Q: ToOwned<Owned = K>,
    {
        self.insert(value, deadline.as_unix())
    }

    /// يدرج سجلًا دائمًا بتملّك المفتاح عبر `Q::to_owned()` فقط بعد التحقق من السعة.
    pub fn insert_permanent(self, value: V) -> Result<u64, CapacityExceeded>
    where
        Q: ToOwned<Owned = K>,
    {
        self.insert_permanent_or_return(value)
            .map_err(CapacityError::into_capacity_exceeded)
    }
}
