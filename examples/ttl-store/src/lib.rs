#![forbid(unsafe_code)]

//! مخزن `TTL` محدود السعة أحادي النسخة للمفاتيح تحت `#![forbid(unsafe_code)]` مع إخلاء كسول
//! بزمن `O(k log n)` عبر كومة انتهاء صغرى (`BinaryHeap<Reverse<_>>`)، وعدّادات جيل
//! (`generation`) للأمان ضد تراجع الساعة (`Clock Rollback`) وضغط دوري للكومة،
//! وواجهة إدخال أحادية الفحص (`TtlEntry`).
//!
//! يُستخدم هذا المخزن المشترك عبر مستويات الدورة لتوحيد ثوابت الذاكرة والانتهاء في:
//! - `IdempotencyState` (`level-05-web-db::rest_patterns`)
//! - `RevocationList` (`level-05-web-db::auth`)
//! - `LoginRateLimiter` (`level-06-web-security::auth`)
//! - `WebhookNonceState` (`level-06-web-security::protocol`)

#[cfg(feature = "keyed")]
pub mod keyed;

use std::borrow::Borrow;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{BuildHasher, Hash, RandomState};

use hashbrown::HashTable;
use hashbrown::hash_table::{self, Entry as TableEntry};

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

#[derive(Debug, Clone)]
struct StoredEntry<K, V> {
    key: K,
    value: V,
    /// `None` تعني سجلًا دائمًا لا ينتهي بمرور الزمن.
    expires_at_unix: Option<u64>,
    generation: u64,
}

#[derive(Debug, Clone, Copy)]
struct ExpiryEntry {
    expires_at_unix: u64,
    generation: u64,
    slot: usize,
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
fn hash_key<Q: Hash + ?Sized>(hasher: &RandomState, key: &Q) -> u64 {
    hasher.hash_one(key)
}

#[inline]
fn is_live_slot_expiry<K, V>(slots: &[StoredEntry<K, V>], item: &ExpiryEntry) -> bool {
    slots.get(item.slot).is_some_and(|rec| {
        rec.generation == item.generation && rec.expires_at_unix == Some(item.expires_at_unix)
    })
}

#[inline]
fn pop_stale_heap_top_in<K, V>(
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
fn compact_expiry_queue_in<K, V>(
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
fn remove_index_entry_in<K, V>(
    index: &mut HashTable<usize>,
    hasher: &RandomState,
    slots: &[StoredEntry<K, V>],
    slot: usize,
) where
    K: Hash,
{
    let hash = hash_key(hasher, &slots[slot].key);
    if let Ok(occ) = index.find_entry(hash, |&s| s == slot) {
        let _ = occ.remove();
    }
}

/// حارس RAII صفريّ `unsafe` يعيد إدراج مدخلات كومة الانتهاء المؤجَّلة والمدخل قيد الفحص
/// إلى `expiry_queue` سواء عند الخروج الطبيعي أو عند فك المكدس (`unwind`) إثر هلع في `predicate`.
struct RestoreHeapGuard<'a> {
    expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    in_flight: Option<Reverse<ExpiryEntry>>,
    deferred: Vec<Reverse<ExpiryEntry>>,
}

impl<'a> RestoreHeapGuard<'a> {
    #[inline]
    fn new(expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>) -> Self {
        Self {
            expiry_queue,
            in_flight: None,
            deferred: Vec::new(),
        }
    }
}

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
struct RepairExpiryGuard<'a, K, V> {
    slots: &'a mut Vec<StoredEntry<K, V>>,
    expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    max_entries: usize,
    initial_len: usize,
}

impl<'a, K, V> RepairExpiryGuard<'a, K, V> {
    #[inline]
    fn new(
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
fn swap_remove_slot<K, V>(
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
    if idx < slots.len() {
        let old_idx = slots.len();
        let moved_hash = hash_key(hasher, &slots[idx].key);
        if let Some(slot_ref) = index.find_mut(moved_hash, |&s| s == old_idx) {
            *slot_ref = idx;
        }
        if let Some(exp) = slots[idx].expires_at_unix {
            expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation: slots[idx].generation,
                slot: idx,
            }));
            compact_expiry_queue_in(slots, expiry_queue, max_entries);
        }
    }
    removed
}

/// مدخل أحادي الفحص في [`BoundedTtlStore`] (مشغول أو شاغر).
pub enum TtlEntry<'a, K, V> {
    /// المفتاح موجود مسبقًا في المخزن.
    Occupied(OccupiedTtlEntry<'a, K, V>),
    /// المفتاح غير موجود (أو أُزيل لانتهاء صلاحيته عند استخدام [`BoundedTtlStore::entry_live`]).
    Vacant(VacantTtlEntry<'a, K, V>),
}

/// مقبض لسجل مشغول في [`BoundedTtlStore`] يتيح القراءة والتعديل وتحديث الانتهاء والحذف بفحص واحد.
pub struct OccupiedTtlEntry<'a, K, V> {
    table_entry: hash_table::OccupiedEntry<'a, usize>,
    hasher: &'a RandomState,
    slots: &'a mut Vec<StoredEntry<K, V>>,
    expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    next_generation: &'a mut u64,
    max_entries: usize,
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

enum VacantInner<'a, K, V> {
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
    inner: VacantInner<'a, K, V>,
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
    index: HashTable<usize>,
    hasher: RandomState,
    slots: Vec<StoredEntry<K, V>>,
    expiry_queue: BinaryHeap<Reverse<ExpiryEntry>>,
    next_generation: u64,
    max_entries: usize,
    overflow_policy: OverflowPolicy,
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
    fn find_slot<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        self.index
            .find(hash, |&idx| self.slots[idx].key.borrow() == key)
            .copied()
    }

    #[inline]
    fn remove_index_entry(&mut self, slot: usize) {
        remove_index_entry_in(&mut self.index, &self.hasher, &self.slots, slot);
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

    /// يعيد طول كومة الانتهاء الداخلية (بما فيها المدخلات المتقادمة قبل الضغط الدوري).
    pub fn expiry_queue_len(&self) -> usize {
        self.expiry_queue.len()
    }

    /// يفرغ جميع السجلات وكومة الانتهاء.
    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.expiry_queue.clear();
    }

    /// يعيد مدخلًا أحادي الفحص (`TtlEntry`) للمفتاح `key` دون تقليم السجلات المنتهية.
    pub fn entry(&mut self, key: K) -> TtlEntry<'_, K, V> {
        let current_len = self.slots.len();
        let max_entries = self.max_entries;
        let hash = hash_key(&self.hasher, &key);
        if current_len >= max_entries
            && self.overflow_policy == OverflowPolicy::EvictSoonest
            && self
                .index
                .find(hash, |&idx| self.slots[idx].key == key)
                .is_none()
        {
            return TtlEntry::Vacant(VacantTtlEntry {
                inner: VacantInner::FullEvictSoonest { store: self, key },
            });
        }
        let slots = &mut self.slots;
        let hasher = &self.hasher;
        match self.index.entry(
            hash,
            |&idx| slots[idx].key == key,
            |&idx| hash_key(hasher, &slots[idx].key),
        ) {
            TableEntry::Occupied(table_entry) => TtlEntry::Occupied(OccupiedTtlEntry {
                table_entry,
                hasher,
                slots,
                expiry_queue: &mut self.expiry_queue,
                next_generation: &mut self.next_generation,
                max_entries,
            }),
            TableEntry::Vacant(table_entry) => TtlEntry::Vacant(VacantTtlEntry {
                inner: VacantInner::Direct {
                    table_entry,
                    key,
                    slots,
                    expiry_queue: &mut self.expiry_queue,
                    next_generation: &mut self.next_generation,
                    current_len,
                    max_entries,
                },
            }),
        }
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
            .find_entry(hash, |&idx| slots[idx].key.borrow() == key)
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

    /// يقلّم السجلات المنتهية عند `now_unix` مرة واحدة، ويخلي المفتاح المطابق في مكانه إن كان منتهيًا،
    /// ثم يعيد مدخلًا أحادي الفحص (`TtlEntry`).
    pub fn entry_live(&mut self, key: K, now_unix: u64) -> TtlEntry<'_, K, V> {
        self.prune_expired(now_unix);
        // Defensive check: if `key` is still present and expired (e.g. direct clock edge),
        // evict it in place so `entry_live` never yields an expired OccupiedTtlEntry.
        if let Some(idx) = self.find_slot(&key)
            && self.slots[idx]
                .expires_at_unix
                .is_some_and(|exp| exp <= now_unix)
        {
            self.remove_index_entry(idx);
            let _ = swap_remove_slot(
                &mut self.index,
                &self.hasher,
                &mut self.slots,
                &mut self.expiry_queue,
                self.max_entries,
                idx,
            );
            self.pop_stale_heap_top();
        }
        self.entry(key)
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        Some(&self.slots[idx].value)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live<Q>(&self, key: &Q, now_unix: u64) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        let entry = &self.slots[idx];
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
        Some(&mut self.slots[idx].value)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة فقط إذا كانت حية عند اللحظة `now_unix`
    /// (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live_mut<Q>(&mut self, key: &Q, now_unix: u64) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        let entry = &mut self.slots[idx];
        match entry.expires_at_unix {
            None => Some(&mut entry.value),
            Some(exp) if exp > now_unix => Some(&mut entry.value),
            Some(_) => None,
        }
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.slots.iter().map(|entry| &entry.value)
    }

    /// يعيد مكرّرًا على جميع القيم الحية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn values_live(&self, now_unix: u64) -> impl Iterator<Item = &V> {
        self.slots
            .iter()
            .filter_map(move |entry| match entry.expires_at_unix {
                None => Some(&entry.value),
                Some(exp) if exp > now_unix => Some(&entry.value),
                Some(_) => None,
            })
    }

    /// يعيد القيمة مع وقت الانتهاء الاختياري والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry<Q>(&self, key: &Q) -> Option<(&V, Option<u64>, u64)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        let entry = &self.slots[idx];
        Some((&entry.value, entry.expires_at_unix, entry.generation))
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة مع وقت الانتهاء والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry_mut<Q>(&mut self, key: &Q) -> Option<(&mut V, Option<u64>, u64)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        let entry = &mut self.slots[idx];
        Some((&mut entry.value, entry.expires_at_unix, entry.generation))
    }

    /// يعيد مرجعًا للمفتاح المخزّن وقيمته (مفيد للتحقق من مشاركة `Arc<str>` دون نسخ).
    pub fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        let entry = &self.slots[idx];
        Some((&entry.key, &entry.value))
    }

    /// يعيد المفتاح الموجود في قمة كومة الانتهاء الصغرى (إن وجد).
    pub fn peek_expiry_key(&self) -> Option<&K> {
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

    /// يقلّم جميع السجلات المؤقتة التي انقضى وقت انتهائها (`expires_at_unix <= now_unix`)
    /// بزمن `O(k log n)` ويعيد عدد السجلات الحية التي أُزيلت فعليًا.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.prune_expired_with(now_unix, |_, _| {})
    }

    /// يقلّم جميع السجلات المؤقتة المنتهية عند `now_unix` مع استدعاء `on_remove(&K, V)` لكل سجل مُزال
    /// لتحديث الفهارس الثانوية بذات التعقيد `O(k log n)`.
    ///
    /// آمن ضد الهلع (`panic-safe`): إذا هلع `on_remove` أثناء التقليم، يضغط [`RepairExpiryGuard`]
    /// كومة الانتهاء عند الحاجة ويزيل أي قمة قديمة (`pop_stale_heap_top_in`) أثناء فك المكدس.
    pub fn prune_expired_with<F>(&mut self, now_unix: u64, mut on_remove: F) -> usize
    where
        F: FnMut(&K, V),
    {
        let guard =
            RepairExpiryGuard::new(&mut self.slots, &mut self.expiry_queue, self.max_entries);
        let mut removed = 0;
        while let Some(Reverse(earliest)) = guard.expiry_queue.peek() {
            if earliest.expires_at_unix > now_unix {
                break;
            }
            let Some(Reverse(expired)) = guard.expiry_queue.pop() else {
                break;
            };
            let should_remove = guard.slots.get(expired.slot).is_some_and(|rec| {
                rec.generation == expired.generation
                    && rec.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            });
            if should_remove {
                remove_index_entry_in(&mut self.index, &self.hasher, guard.slots, expired.slot);
                let rec = swap_remove_slot(
                    &mut self.index,
                    &self.hasher,
                    guard.slots,
                    guard.expiry_queue,
                    self.max_entries,
                    expired.slot,
                );
                on_remove(&rec.key, rec.value);
                removed += 1;
            }
        }
        removed
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
    ///
    /// إذا كان السجل منتهيًا بالفعل (`expires_at_unix <= now_unix`) يُزال أي سجل قائم للمفتاح نفسه
    /// ويُعاد `Ok(0)` فورًا دون إضافة إلى المخزن أو كومة الانتهاء ودون إخلاء أي سجل حيّ.
    ///
    /// يعيد رقم الجيل (`generation`) الجديد عند النجاح، أو `Err(CapacityExceeded)` عند امتلاء
    /// السعة تحت سياسة [`OverflowPolicy::RejectOnFull`].
    pub fn insert(
        &mut self,
        key: K,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        self.prune_expired(now_unix);
        if expires_at_unix <= now_unix {
            self.remove(&key);
            return Ok(0);
        }
        self.insert_without_prune(key, value, Some(expires_at_unix))
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن (`expires_at_unix = None`).
    ///
    /// لا يُضاف السجل الدائم إلى كومة الانتهاء ولا يُزال عبر [`Self::prune_expired`].
    pub fn insert_permanent(&mut self, key: K, value: V) -> Result<u64, CapacityExceeded> {
        self.insert_without_prune(key, value, None)
    }

    /// يحدّث وقت انتهاء سجل قائم في مكانه بفحص واحد ودون استنساخ المفتاح، ويُرجع رقم الجيل الجديد.
    pub fn update_expiry<Q>(&mut self, key: &Q, new_expires_at: Option<u64>) -> Option<u64>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        let rec = &mut self.slots[idx];
        rec.expires_at_unix = new_expires_at;
        rec.generation = generation;
        if let Some(exp) = new_expires_at {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                slot: idx,
            }));
            self.compact_expiry_queue_if_needed();
        }
        self.pop_stale_heap_top();
        Some(generation)
    }

    /// يزيل المفتاح من الخريطة فورًا مع الحفاظ على ثابت بقاء قمة كومة الانتهاء حيّة.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        let slots = &self.slots;
        let occ = self
            .index
            .find_entry(hash, |&idx| slots[idx].key.borrow() == key)
            .ok()?;
        let (idx, _) = occ.remove();
        let rec = swap_remove_slot(
            &mut self.index,
            &self.hasher,
            &mut self.slots,
            &mut self.expiry_queue,
            self.max_entries,
            idx,
        );
        self.pop_stale_heap_top();
        Some(rec.value)
    }

    /// يزيل المفتاح من الخريطة فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`
    /// (دائمة أو `expires_at_unix > now_unix`) مع الحفاظ على ثابت بقاء قمة الكومة حيّة.
    pub fn remove_live<Q>(&mut self, key: &Q, now_unix: u64) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        let slots = &self.slots;
        let occ = self
            .index
            .find_entry(hash, |&idx| slots[idx].key.borrow() == key)
            .ok()?;
        let (idx, _) = occ.remove();
        let rec = swap_remove_slot(
            &mut self.index,
            &self.hasher,
            &mut self.slots,
            &mut self.expiry_queue,
            self.max_entries,
            idx,
        );
        self.pop_stale_heap_top();
        match rec.expires_at_unix {
            None => Some(rec.value),
            Some(exp) if exp > now_unix => Some(rec.value),
            Some(_) => None,
        }
    }

    /// يحتفظ فقط بالسجلات التي يحقق فيها المفتاح والقيمة الشرط `f(&K, &mut V) -> bool`،
    /// مع الحفاظ على ثابت بقاء قمة كومة الانتهاء حيّة وضغط الكومة عند الحاجة.
    ///
    /// آمن ضد الهلع (`panic-safe`): إذا هلع الشرط `f` بعد حذف سجل أو أكثر، يعيد [`RepairExpiryGuard`]
    /// إصلاح قمة الكومة وضغطها أثناء فك المكدس.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        let guard =
            RepairExpiryGuard::new(&mut self.slots, &mut self.expiry_queue, self.max_entries);
        let mut i = 0;
        while i < guard.slots.len() {
            let keep = {
                let rec = &mut guard.slots[i];
                f(&rec.key, &mut rec.value)
            };
            if keep {
                i += 1;
            } else {
                remove_index_entry_in(&mut self.index, &self.hasher, guard.slots, i);
                let _ = swap_remove_slot(
                    &mut self.index,
                    &self.hasher,
                    guard.slots,
                    guard.expiry_queue,
                    self.max_entries,
                    i,
                );
            }
        }
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    pub fn evict_one_soonest(&mut self) -> bool {
        while let Some(Reverse(candidate)) = self.expiry_queue.pop() {
            if is_live_slot_expiry(&self.slots, &candidate) {
                self.remove_index_entry(candidate.slot);
                let _ = swap_remove_slot(
                    &mut self.index,
                    &self.hasher,
                    &mut self.slots,
                    &mut self.expiry_queue,
                    self.max_entries,
                    candidate.slot,
                );
                self.pop_stale_heap_top();
                return true;
            }
        }
        false
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً الذي يطابق `predicate` (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    ///
    /// آمن ضد الهلع (`panic-safe`): إذا هلع `predicate` بعد سحب سجل أو أكثر من الكومة،
    /// يعيد [`RestoreHeapGuard`] المدخل قيد الفحص وجميع المدخلات المؤجَّلة إلى `expiry_queue`
    /// أثناء فك المكدس لمنع أي خانات يتيمة (`zombie slots`).
    pub fn evict_soonest_matching<F>(&mut self, mut predicate: F) -> bool
    where
        F: FnMut(&V) -> bool,
    {
        let mut evicted = false;

        {
            let mut guard = RestoreHeapGuard::new(&mut self.expiry_queue);

            while let Some(Reverse(candidate)) = guard.expiry_queue.pop() {
                let Some(rec) = self.slots.get(candidate.slot) else {
                    continue;
                };
                if rec.generation != candidate.generation
                    || rec.expires_at_unix != Some(candidate.expires_at_unix)
                {
                    continue;
                }
                guard.in_flight = Some(Reverse(candidate));
                if predicate(&rec.value) {
                    guard.in_flight = None;
                    remove_index_entry_in(
                        &mut self.index,
                        &self.hasher,
                        &self.slots,
                        candidate.slot,
                    );
                    let _ = swap_remove_slot(
                        &mut self.index,
                        &self.hasher,
                        &mut self.slots,
                        guard.expiry_queue,
                        self.max_entries,
                        candidate.slot,
                    );
                    evicted = true;
                    break;
                }
                if let Some(entry) = guard.in_flight.take() {
                    guard.deferred.push(entry);
                }
            }
        }

        self.pop_stale_heap_top();
        evicted
    }

    fn pop_soonest_live_slot(&mut self) -> Option<usize> {
        while let Some(Reverse(candidate)) = self.expiry_queue.pop() {
            if is_live_slot_expiry(&self.slots, &candidate) {
                return Some(candidate.slot);
            }
        }
        None
    }

    fn insert_without_prune(
        &mut self,
        key: K,
        value: V,
        expires_at_unix: Option<u64>,
    ) -> Result<u64, CapacityExceeded> {
        let current_len = self.slots.len();
        let hash = hash_key(&self.hasher, &key);
        let existing = self
            .index
            .find(hash, |&idx| self.slots[idx].key == key)
            .copied();

        let (slot_idx, generation) = if let Some(idx) = existing {
            self.next_generation = self.next_generation.wrapping_add(1);
            let generation = self.next_generation;
            let rec = &mut self.slots[idx];
            rec.value = value;
            rec.expires_at_unix = expires_at_unix;
            rec.generation = generation;
            (idx, generation)
        } else if current_len < self.max_entries {
            self.next_generation = self.next_generation.wrapping_add(1);
            let generation = self.next_generation;
            let idx = self.slots.len();
            self.slots.push(StoredEntry {
                key,
                value,
                expires_at_unix,
                generation,
            });
            let slots = &self.slots;
            let hasher = &self.hasher;
            self.index
                .insert_unique(hash, idx, |&s| hash_key(hasher, &slots[s].key));
            (idx, generation)
        } else {
            match self.overflow_policy {
                OverflowPolicy::RejectOnFull => return Err(CapacityExceeded),
                OverflowPolicy::EvictSoonest => {
                    if self.max_entries == 0 {
                        return Err(CapacityExceeded);
                    }
                    let Some(idx) = self.pop_soonest_live_slot() else {
                        return Err(CapacityExceeded);
                    };
                    // Overwrite the evicted slot in place so no other slot index shifts and
                    // `expiry_queue` incurs zero extra pushes or reallocations.
                    self.remove_index_entry(idx);
                    self.next_generation = self.next_generation.wrapping_add(1);
                    let generation = self.next_generation;
                    self.slots[idx] = StoredEntry {
                        key,
                        value,
                        expires_at_unix,
                        generation,
                    };
                    let slots = &self.slots;
                    let hasher = &self.hasher;
                    self.index
                        .insert_unique(hash, idx, |&s| hash_key(hasher, &slots[s].key));
                    (idx, generation)
                }
            }
        };

        if let Some(exp) = expires_at_unix {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                slot: slot_idx,
            }));
            self.compact_expiry_queue_if_needed();
        }
        self.pop_stale_heap_top();
        Ok(generation)
    }

    fn pop_stale_heap_top(&mut self) {
        pop_stale_heap_top_in(&self.slots, &mut self.expiry_queue);
    }

    fn compact_expiry_queue_if_needed(&mut self) {
        compact_expiry_queue_in(&self.slots, &mut self.expiry_queue, self.max_entries);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prunes_expired_entries_and_respects_clock_rollback() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        store.insert("k1".to_string(), 10, 1_100, 1_000).unwrap();
        store.insert("k2".to_string(), 20, 1_200, 1_000).unwrap();

        // Clock rollback before expiry must not prune anything
        assert_eq!(store.prune_expired(900), 0);
        assert_eq!(store.len(), 2);
        assert_eq!(store.get_live("k1", 900), Some(&10));

        // At 1_100, k1 expires while k2 remains live
        assert_eq!(store.prune_expired(1_100), 1);
        assert_eq!(store.len(), 1);
        assert_eq!(store.get("k1"), None);
        assert_eq!(store.get_live("k2", 1_100), Some(&20));

        // Even if clock rolls back after pruning k1, k2 stays intact
        assert_eq!(store.prune_expired(1_050), 0);
        assert_eq!(store.get("k2"), Some(&20));
    }

    #[test]
    fn reject_on_full_enforces_capacity_until_expiry() {
        let mut store = BoundedTtlStore::new(2, OverflowPolicy::RejectOnFull);
        store.insert("a".to_string(), 1, 1_050, 1_000).unwrap();
        store.insert("b".to_string(), 2, 1_100, 1_000).unwrap();

        assert_eq!(
            store.insert("c".to_string(), 3, 1_200, 1_010),
            Err(CapacityExceeded)
        );
        assert_eq!(store.len(), 2);

        // Once "a" expires at 1_050, inserting "c" prunes "a" and succeeds
        store.insert("c".to_string(), 3, 1_200, 1_050).unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("a"), None);
        assert_eq!(store.get("b"), Some(&2));
        assert_eq!(store.get("c"), Some(&3));
    }

    #[test]
    fn evict_soonest_evicts_earliest_expiring_live_entry() {
        let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
        store.insert("later".to_string(), 1, 2_000, 1_000).unwrap();
        store.insert("sooner".to_string(), 2, 1_500, 1_000).unwrap();

        // Store is full with live entries; inserting a 3rd evicts "sooner" (expires at 1_500)
        store.insert("newest".to_string(), 3, 1_800, 1_010).unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("sooner"), None);
        assert_eq!(store.get("later"), Some(&1));
        assert_eq!(store.get("newest"), Some(&3));
    }

    #[test]
    fn compacts_stale_heap_entries_after_repeated_updates() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        for i in 0..100u64 {
            store
                .insert("hot-key".to_string(), i, 2_000 + i, 1_000)
                .unwrap();
        }
        // Threshold is max(4 * 2, 16) = 16; compaction keeps the heap bounded
        assert!(
            store.expiry_queue_len() <= 16,
            "expected compacted expiry queue <= 16, got {}",
            store.expiry_queue_len()
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.get("hot-key"), Some(&99));
    }

    #[test]
    fn permanent_entries_survive_pruning_and_earliest_live_expiry_ignores_them() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        store.insert_permanent("perm".to_string(), ()).unwrap();
        store.insert("temp".to_string(), (), 1_500, 1_000).unwrap();

        assert_eq!(store.earliest_live_expiry(), Some(1_500));
        assert_eq!(store.prune_expired(u64::MAX), 1);
        assert_eq!(store.get("temp"), None);
        assert_eq!(store.get_live("perm", u64::MAX), Some(&()));
        assert_eq!(store.earliest_live_expiry(), None);
    }

    #[test]
    fn zero_capacity_store_rejects_inserts() {
        let mut reject_store = BoundedTtlStore::<String, u32>::new(0, OverflowPolicy::RejectOnFull);
        assert_eq!(
            reject_store.insert("a".to_string(), 1, 100, 50),
            Err(CapacityExceeded)
        );

        let mut evict_store = BoundedTtlStore::<String, u32>::new(0, OverflowPolicy::EvictSoonest);
        assert_eq!(
            evict_store.insert("a".to_string(), 1, 100, 50),
            Err(CapacityExceeded)
        );
    }

    #[test]
    fn earliest_live_expiry_stays_live_in_o1_after_stale_top_mutations() {
        let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
        store.insert("k1".to_string(), 1, 1_100, 1_000).unwrap();
        store.insert("k2".to_string(), 2, 1_200, 1_000).unwrap();
        store.insert("k3".to_string(), 3, 1_300, 1_000).unwrap();
        store.insert_permanent("perm".to_string(), 99).unwrap();

        assert_eq!(store.earliest_live_expiry(), Some(1_100));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("k1"));

        // Removing the heap top eagerly pops stale top so k2 becomes the live top
        assert_eq!(store.remove("k1"), Some(1));
        assert_eq!(store.earliest_live_expiry(), Some(1_200));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("k2"));

        // Extending k2's expiry past k3 eagerly pops k2's stale top entry so k3 is now top
        store.update_expiry("k2", Some(1_500)).unwrap();
        assert_eq!(store.earliest_live_expiry(), Some(1_300));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("k3"));

        // Converting k3 to permanent eagerly pops k3's stale entry so k2 (1_500) is top
        store.update_expiry("k3", None).unwrap();
        assert_eq!(store.earliest_live_expiry(), Some(1_500));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("k2"));

        // Overwriting k2 via insert with a later expiry updates the live top cleanly
        store.insert("k2".to_string(), 20, 1_900, 1_000).unwrap();
        assert_eq!(store.earliest_live_expiry(), Some(1_900));

        // Overwriting k2 as permanent leaves only permanent entries -> None
        store.insert_permanent("k2".to_string(), 200).unwrap();
        assert_eq!(store.earliest_live_expiry(), None);
        assert_eq!(store.peek_expiry_key(), None);
    }

    #[test]
    fn evict_soonest_matching_skips_non_matching_and_permanent_entries() {
        let mut store = BoundedTtlStore::new(5, OverflowPolicy::RejectOnFull);
        store.insert_permanent("perm".to_string(), false).unwrap();
        store
            .insert("locked-soon".to_string(), true, 1_020, 1_000)
            .unwrap();
        store
            .insert("unlocked-mid".to_string(), false, 1_050, 1_000)
            .unwrap();
        store
            .insert("unlocked-late".to_string(), false, 1_090, 1_000)
            .unwrap();

        // Evict soonest unlocked (`!*locked`) entry: skips locked-soon (1_020) and evicts unlocked-mid (1_050)
        assert!(store.evict_soonest_matching(|locked| !*locked));
        assert_eq!(store.get("unlocked-mid"), None);
        assert_eq!(store.get("locked-soon"), Some(&true));
        assert_eq!(store.get("unlocked-late"), Some(&false));
        assert_eq!(store.get("perm"), Some(&false));
        assert_eq!(store.earliest_live_expiry(), Some(1_020));

        // Second matching eviction removes unlocked-late (1_090) and never touches permanent entry
        assert!(store.evict_soonest_matching(|locked| !*locked));
        assert_eq!(store.get("unlocked-late"), None);
        assert_eq!(store.get("perm"), Some(&false));
        assert_eq!(store.earliest_live_expiry(), Some(1_020));

        // No temporary unlocked entries left -> returns false without touching permanent entry
        assert!(!store.evict_soonest_matching(|locked| !*locked));
        assert_eq!(store.get("locked-soon"), Some(&true));
        assert_eq!(store.get("perm"), Some(&false));

        // Fallback evict_one_soonest evicts locked-soon and still preserves permanent entry
        assert!(store.evict_one_soonest());
        assert_eq!(store.get("locked-soon"), None);
        assert_eq!(store.get("perm"), Some(&false));
        assert_eq!(store.earliest_live_expiry(), None);
        assert!(!store.evict_one_soonest());
    }

    #[test]
    fn works_with_non_ord_keys_using_generation_tie_breaker() {
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        struct NonOrdDigest([u8; 32]);

        let k1 = NonOrdDigest([0x11; 32]);
        let k2 = NonOrdDigest([0x22; 32]);
        let k3 = NonOrdDigest([0x33; 32]);

        let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
        // Same expiry timestamp: generation breaks ties in FIFO order (k1 before k2).
        store.insert(k1.clone(), "first", 1_500, 1_000).unwrap();
        store.insert(k2.clone(), "second", 1_500, 1_000).unwrap();
        assert_eq!(store.earliest_live_expiry(), Some(1_500));
        assert_eq!(store.peek_expiry_key(), Some(&k1));

        // EvictSoonest evicts k1 (smaller generation) when k3 is inserted.
        store.insert(k3.clone(), "third", 1_600, 1_000).unwrap();
        assert_eq!(store.get(&k1), None);
        assert_eq!(store.get(&k2), Some(&"second"));
        assert_eq!(store.get(&k3), Some(&"third"));
        assert_eq!(store.earliest_live_expiry(), Some(1_500));
        assert_eq!(store.remove_live(&k2, 1_500), None);
        assert_eq!(store.remove_live(&k3, 1_500), Some("third"));
        assert!(store.is_empty());
    }

    #[test]
    fn retain_and_values_preserve_live_heap_top_invariant() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        store
            .insert("u1-a".to_string(), 1u64, 1_100, 1_000)
            .unwrap();
        store
            .insert("u2-a".to_string(), 2u64, 1_200, 1_000)
            .unwrap();
        store
            .insert("u1-b".to_string(), 1u64, 1_300, 1_000)
            .unwrap();

        assert_eq!(store.values().filter(|&&uid| uid == 1).count(), 2);
        assert_eq!(store.values_live(1_150).filter(|&&uid| uid == 1).count(), 1);
        assert_eq!(store.earliest_live_expiry(), Some(1_100));

        // Retaining only user 2 removes u1-a (heap top) and u1-b, updating earliest_live_expiry to 1_200.
        store.retain(|_, uid| *uid != 1);
        assert_eq!(store.len(), 1);
        assert_eq!(store.earliest_live_expiry(), Some(1_200));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("u2-a"));
        assert_eq!(store.values().copied().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn ttl_entry_and_entry_live_preserve_live_heap_top_and_generation_invariants() {
        let mut store = BoundedTtlStore::new(3, OverflowPolicy::RejectOnFull);

        // Insert via VacantTtlEntry::insert
        let gen1 = match store.entry("k1".to_string()) {
            TtlEntry::Vacant(vac) => {
                assert_eq!(vac.key(), "k1");
                vac.insert(10u32, 1_100).unwrap()
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        };
        let gen2 = match store.entry("k2".to_string()) {
            TtlEntry::Vacant(vac) => vac.insert(20u32, 1_150).unwrap(),
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        };
        assert!(gen2 > gen1);

        // Leave a stale heap entry for k2 at 1_150 by extending k2 to 1_300 via OccupiedTtlEntry.
        let gen2_updated = match store.entry("k2".to_string()) {
            TtlEntry::Occupied(mut occ) => {
                assert_eq!(occ.key(), "k2");
                assert_eq!(*occ.get(), 20);
                assert_eq!(occ.expires_at_unix(), Some(1_150));
                assert_eq!(occ.generation(), gen2);
                *occ.get_mut() = 25;
                occ.update_expiry(Some(1_300))
            }
            TtlEntry::Vacant(_) => panic!("expected occupied"),
        };
        assert!(gen2_updated > gen2);
        assert_eq!(store.earliest_live_expiry(), Some(1_100));

        // Now move k1 (heap top) past k2 (1_300); stale k2@1_150 underneath must be popped
        // so earliest_live_expiry becomes 1_300 (k2), NOT stale 1_150.
        match store.entry("k1".to_string()) {
            TtlEntry::Occupied(mut occ) => {
                occ.update_expiry(Some(1_500));
            }
            TtlEntry::Vacant(_) => panic!("expected occupied"),
        }
        assert_eq!(store.earliest_live_expiry(), Some(1_300));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("k2"));

        // entry_live at 1_300 prunes k2 and yields Vacant, allowing insert_permanent
        match store.entry_live("k2".to_string(), 1_300) {
            TtlEntry::Vacant(vac) => {
                vac.insert_permanent(99).unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expired k2 must be evicted by entry_live"),
        }
        assert_eq!(store.get("k2"), Some(&99));
        assert_eq!(store.earliest_live_expiry(), Some(1_500));

        // Removing k1 via OccupiedTtlEntry::remove updates earliest_live_expiry to None
        let removed = match store.entry("k1".to_string()) {
            TtlEntry::Occupied(occ) => occ.remove(),
            TtlEntry::Vacant(_) => panic!("expected occupied"),
        };
        assert_eq!(removed, 10);
        assert_eq!(store.earliest_live_expiry(), None);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn ttl_entry_evict_soonest_defers_eviction_until_insert() {
        let mut store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
        store.insert("a".to_string(), 1, 1_100, 1_000).unwrap();
        store.insert("b".to_string(), 2, 1_200, 1_000).unwrap();

        // Inspecting Vacant without calling insert must NOT evict anything.
        match store.entry("c".to_string()) {
            TtlEntry::Vacant(vac) => {
                assert_eq!(vac.key(), "c");
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("a"), Some(&1));

        // Calling insert on Vacant evicts soonest ("a") and inserts "c".
        match store.entry("c".to_string()) {
            TtlEntry::Vacant(vac) => {
                vac.insert(3, 1_300).unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("a"), None);
        assert_eq!(store.get("b"), Some(&2));
        assert_eq!(store.get("c"), Some(&3));
        assert_eq!(store.earliest_live_expiry(), Some(1_200));
    }

    #[test]
    fn expired_insert_does_not_evict_live_entries_or_consume_slots() {
        // 1) EvictSoonest: already-expired insert on a full store must not evict live records.
        let mut evict_store = BoundedTtlStore::new(2, OverflowPolicy::EvictSoonest);
        evict_store
            .insert("a".to_string(), 1, 1_100, 1_000)
            .unwrap();
        evict_store
            .insert("b".to_string(), 2, 1_200, 1_000)
            .unwrap();
        let queue_before = evict_store.expiry_queue_len();

        assert_eq!(
            evict_store.insert("expired".to_string(), 99, 1_000, 1_000),
            Ok(0)
        );
        assert_eq!(
            evict_store.insert("past".to_string(), 99, 900, 1_000),
            Ok(0)
        );
        assert_eq!(evict_store.len(), 2);
        assert_eq!(evict_store.expiry_queue_len(), queue_before);
        assert_eq!(evict_store.get("a"), Some(&1));
        assert_eq!(evict_store.get("b"), Some(&2));
        assert_eq!(evict_store.get("expired"), None);

        // Overwriting an existing live key with an already-expired insert removes the stale key.
        assert_eq!(evict_store.insert("a".to_string(), 10, 1_000, 1_000), Ok(0));
        assert_eq!(evict_store.len(), 1);
        assert_eq!(evict_store.get("a"), None);
        assert_eq!(evict_store.get("b"), Some(&2));
        assert_eq!(evict_store.earliest_live_expiry(), Some(1_200));

        // 2) RejectOnFull: already-expired insert does not consume slots or fail with CapacityExceeded.
        let mut reject_store = BoundedTtlStore::new(1, OverflowPolicy::RejectOnFull);
        reject_store
            .insert("live".to_string(), 1, 2_000, 1_000)
            .unwrap();
        assert_eq!(
            reject_store.insert("zero-ttl".to_string(), 2, 1_000, 1_000),
            Ok(0)
        );
        assert_eq!(reject_store.len(), 1);
        assert_eq!(reject_store.get("live"), Some(&1));
        assert_eq!(reject_store.get("zero-ttl"), None);
    }

    #[test]
    fn occupied_entry_probes_borrowed_key_without_cloning_and_preserves_invariants() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        let gen1 = store
            .insert("alpha".to_string(), 10u32, 1_100, 1_000)
            .unwrap();
        let gen2 = store
            .insert("beta".to_string(), 20u32, 1_200, 1_000)
            .unwrap();
        assert!(gen2 > gen1);

        // Absent borrowed key returns None
        assert!(store.occupied_entry("missing").is_none());

        // Inspect, mutate value, and update expiry via borrowed `&str`
        {
            let mut occ = store.occupied_entry("alpha").expect("alpha must exist");
            assert_eq!(occ.key(), "alpha");
            assert_eq!(*occ.get(), 10);
            assert_eq!(occ.generation(), gen1);
            assert_eq!(occ.expires_at_unix(), Some(1_100));
            *occ.get_mut() = 15;
            let new_gen = occ.update_expiry(Some(1_500));
            assert!(new_gen > gen2);
        }
        assert_eq!(store.get("alpha"), Some(&15));
        assert_eq!(store.earliest_live_expiry(), Some(1_200));

        // Remove heap top ("beta") via occupied_entry and verify live-heap-top invariant
        let removed = store
            .occupied_entry("beta")
            .expect("beta must exist")
            .remove();
        assert_eq!(removed, 20);
        assert_eq!(store.len(), 1);
        assert_eq!(store.get("beta"), None);
        assert_eq!(store.earliest_live_expiry(), Some(1_500));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("alpha"));
    }

    #[test]
    fn prune_expired_with_reports_each_removed_key_and_value() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        store.insert("k1".to_string(), 1u64, 1_100, 1_000).unwrap();
        store.insert("k2".to_string(), 2u64, 1_200, 1_000).unwrap();
        store.insert("k3".to_string(), 3u64, 1_500, 1_000).unwrap();

        let mut pruned = Vec::new();
        let count = store.prune_expired_with(1_200, |k, v| pruned.push((k.clone(), v)));
        assert_eq!(count, 2);
        assert_eq!(pruned, vec![("k1".to_string(), 1), ("k2".to_string(), 2)]);
        assert_eq!(store.len(), 1);
        assert_eq!(store.earliest_live_expiry(), Some(1_500));
    }

    #[test]
    fn supports_move_only_non_clone_keys_across_full_api() {
        #[derive(Debug, PartialEq, Eq, Hash)]
        struct MoveOnlyKey(u64);

        let mut store = BoundedTtlStore::new(4, OverflowPolicy::EvictSoonest);
        store.insert(MoveOnlyKey(1), 10u32, 1_100, 1_000).unwrap();
        store.insert(MoveOnlyKey(2), 20u32, 1_200, 1_000).unwrap();
        assert_eq!(store.get(&MoveOnlyKey(1)), Some(&10));
        assert_eq!(store.get(&MoveOnlyKey(2)), Some(&20));

        // entry() Vacant + Occupied
        match store.entry(MoveOnlyKey(3)) {
            TtlEntry::Vacant(vac) => {
                assert_eq!(vac.key(), &MoveOnlyKey(3));
                vac.insert(30, 1_300).unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expected vacant"),
        }
        match store.entry(MoveOnlyKey(3)) {
            TtlEntry::Occupied(mut occ) => {
                assert_eq!(occ.key(), &MoveOnlyKey(3));
                *occ.get_mut() = 35;
                occ.update_expiry(Some(1_350));
            }
            TtlEntry::Vacant(_) => panic!("expected occupied"),
        }
        assert_eq!(store.get(&MoveOnlyKey(3)), Some(&35));

        // entry_live() prunes expired key(1) at 1_100 and yields Vacant
        match store.entry_live(MoveOnlyKey(1), 1_100) {
            TtlEntry::Vacant(vac) => {
                vac.insert(15, 1_400).unwrap();
            }
            TtlEntry::Occupied(_) => panic!("expected vacant after expiry"),
        }
        assert_eq!(store.get(&MoveOnlyKey(1)), Some(&15));

        // occupied_entry() + update_expiry() + remove()
        {
            let mut occ = store
                .occupied_entry(&MoveOnlyKey(2))
                .expect("key 2 must exist");
            assert_eq!(occ.key(), &MoveOnlyKey(2));
            occ.update_expiry(Some(1_250));
        }
        assert!(store.update_expiry(&MoveOnlyKey(1), Some(1_450)).is_some());
        assert_eq!(store.remove(&MoveOnlyKey(3)), Some(35));
        assert_eq!(store.len(), 2);

        // Add two more to exercise retain() and evict_one_soonest()
        store.insert(MoveOnlyKey(4), 40, 1_500, 1_100).unwrap();
        store.insert(MoveOnlyKey(5), 50, 1_600, 1_100).unwrap();
        store.retain(|k, _| k.0 != 4);
        assert_eq!(store.get(&MoveOnlyKey(4)), None);
        assert_eq!(store.len(), 3);

        // Soonest remaining is key(2) @ 1_250
        assert!(store.evict_one_soonest());
        assert_eq!(store.get(&MoveOnlyKey(2)), None);
        assert_eq!(store.len(), 2);
        assert_eq!(store.earliest_live_expiry(), Some(1_450));

        // Remove via occupied_entry().remove()
        let removed = store
            .occupied_entry(&MoveOnlyKey(1))
            .expect("key 1 must exist")
            .remove();
        assert_eq!(removed, 15);
        assert_eq!(store.len(), 1);
        assert_eq!(store.earliest_live_expiry(), Some(1_600));
    }

    #[test]
    fn evict_soonest_matching_restores_deferred_and_in_flight_entries_on_predicate_panic() {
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

        // Predicate skips "earliest" (1_010, pushed to deferred) and panics on "second" (1_020, in-flight).
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.evict_soonest_matching(|&v| {
                if v == 1 {
                    false
                } else if v == 2 {
                    panic!("simulated predicate panic on second entry");
                } else {
                    true
                }
            });
        }));
        assert!(panic_res.is_err(), "expected predicate panic to unwind");

        // All live entries must remain intact and tracked by expiry_queue (zero zombie slots).
        assert_eq!(store.len(), 4);
        assert_eq!(store.get("perm"), Some(&0));
        assert_eq!(store.get("earliest"), Some(&1));
        assert_eq!(store.get("second"), Some(&2));
        assert_eq!(store.get("third"), Some(&3));
        assert_eq!(store.earliest_live_expiry(), Some(1_010));
        assert_eq!(
            store.peek_expiry_key().map(String::as_str),
            Some("earliest")
        );

        // Subsequent evict_soonest_matching sees the previously deferred entry ("earliest") first.
        let mut visited = Vec::new();
        assert!(store.evict_soonest_matching(|&v| {
            visited.push(v);
            v == 1
        }));
        assert_eq!(visited, vec![1]);
        assert_eq!(store.get("earliest"), None);
        assert_eq!(store.len(), 3);
        assert_eq!(store.earliest_live_expiry(), Some(1_020));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("second"));

        // evict_one_soonest evicts the previously in-flight entry ("second") next in exact order.
        assert!(store.evict_one_soonest());
        assert_eq!(store.get("second"), None);
        assert_eq!(store.len(), 2);
        assert_eq!(store.earliest_live_expiry(), Some(1_030));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("third"));

        // prune_expired removes the remaining timed entry ("third"), leaving only permanent "perm".
        assert_eq!(store.prune_expired(1_030), 1);
        assert_eq!(store.get("third"), None);
        assert_eq!(store.get("perm"), Some(&0));
        assert_eq!(store.len(), 1);
        assert_eq!(store.earliest_live_expiry(), None);
        assert!(!store.evict_one_soonest());
    }

    #[test]
    fn evict_soonest_matching_restores_first_entry_when_predicate_panics_immediately() {
        let mut store = BoundedTtlStore::new(4, OverflowPolicy::RejectOnFull);
        store
            .insert("first".to_string(), 10u32, 1_010, 1_000)
            .unwrap();
        store
            .insert("second".to_string(), 20u32, 1_020, 1_000)
            .unwrap();

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.evict_soonest_matching(|_| panic!("immediate panic on first entry"));
        }));
        assert!(panic_res.is_err());

        assert_eq!(store.len(), 2);
        assert_eq!(store.get("first"), Some(&10));
        assert_eq!(store.get("second"), Some(&20));
        assert_eq!(store.earliest_live_expiry(), Some(1_010));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("first"));

        // Both entries remain properly evictable by expiry_queue in exact expiry order.
        assert_eq!(store.prune_expired(1_010), 1);
        assert_eq!(store.get("first"), None);
        assert_eq!(store.earliest_live_expiry(), Some(1_020));
        assert!(store.evict_one_soonest());
        assert!(store.is_empty());
        assert_eq!(store.earliest_live_expiry(), None);
    }

    #[test]
    fn prune_expired_with_repairs_live_heap_top_on_callback_panic() {
        let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
        store.insert("k1".to_string(), 1u32, 1_010, 1_000).unwrap();
        store.insert("k2".to_string(), 2u32, 1_020, 1_000).unwrap();
        store.insert("k3".to_string(), 3u32, 1_050, 1_000).unwrap();
        // Make k2's earlier heap entry (1_020) stale by extending it to 1_090;
        // k1 (1_010) stays at the top, followed by stale k2 (1_020), then live k3 (1_050).
        store.update_expiry("k2", Some(1_090)).unwrap();
        assert_eq!(store.earliest_live_expiry(), Some(1_010));

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.prune_expired_with(1_030, |k, _| {
                if k == "k1" {
                    panic!("simulated callback panic during prune_expired_with");
                }
            });
        }));
        assert!(panic_res.is_err());

        // RepairExpiryGuard must have popped stale k2 (1_020) so the live heap top is k3 (1_050).
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("k1"), None);
        assert_eq!(store.get("k2"), Some(&2));
        assert_eq!(store.get("k3"), Some(&3));
        assert_eq!(store.earliest_live_expiry(), Some(1_050));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("k3"));
    }

    #[test]
    fn retain_repairs_live_heap_top_and_compacts_on_predicate_panic() {
        let mut store = BoundedTtlStore::new(6, OverflowPolicy::RejectOnFull);
        store
            .insert("soonest".to_string(), 1u32, 1_010, 1_000)
            .unwrap();
        store
            .insert("middle".to_string(), 2u32, 1_020, 1_000)
            .unwrap();
        store
            .insert("latest".to_string(), 3u32, 1_030, 1_000)
            .unwrap();

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.retain(|k, _| {
                if k == "soonest" {
                    false
                } else {
                    panic!("simulated predicate panic during retain");
                }
            });
        }));
        assert!(panic_res.is_err());

        // "soonest" was removed before unwind; RepairExpiryGuard must expose "middle" (1_020) as live top.
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("soonest"), None);
        assert_eq!(store.get("middle"), Some(&2));
        assert_eq!(store.get("latest"), Some(&3));
        assert_eq!(store.earliest_live_expiry(), Some(1_020));
        assert_eq!(store.peek_expiry_key().map(String::as_str), Some("middle"));
    }
}
