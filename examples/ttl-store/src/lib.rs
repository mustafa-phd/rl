#![forbid(unsafe_code)]

//! مخزن `TTL` محدود السعة مبني بالمكتبة القياسية فقط (`std`-only) مع إخلاء كسول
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
use std::collections::hash_map::{self, Entry};
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;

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

#[derive(Debug, Clone)]
enum Slot<K, V> {
    Occupied(StoredEntry<K, V>),
    Vacant { next_free: Option<usize> },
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
fn is_live_slot_expiry<K, V>(slots: &[Slot<K, V>], item: &ExpiryEntry) -> bool {
    matches!(
        slots.get(item.slot),
        Some(Slot::Occupied(rec))
            if rec.generation == item.generation
                && rec.expires_at_unix == Some(item.expires_at_unix)
    )
}

#[inline]
fn pop_stale_heap_top_in<K, V>(
    slots: &[Slot<K, V>],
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
    slots: &[Slot<K, V>],
    expiry_queue: &mut BinaryHeap<Reverse<ExpiryEntry>>,
    max_entries: usize,
) {
    let threshold = max_entries.saturating_mul(2).max(16);
    if expiry_queue.len() > threshold {
        expiry_queue.retain(|Reverse(item)| is_live_slot_expiry(slots, item));
    }
}

#[inline]
fn alloc_slot<K, V>(
    slots: &mut Vec<Slot<K, V>>,
    free_head: &mut Option<usize>,
    record: StoredEntry<K, V>,
) -> usize {
    if let Some(idx) = *free_head {
        let prev = std::mem::replace(&mut slots[idx], Slot::Occupied(record));
        *free_head = match prev {
            Slot::Vacant { next_free } => next_free,
            Slot::Occupied(_) => None,
        };
        idx
    } else {
        let idx = slots.len();
        slots.push(Slot::Occupied(record));
        idx
    }
}

#[inline]
fn free_slot<K, V>(
    slots: &mut [Slot<K, V>],
    free_head: &mut Option<usize>,
    idx: usize,
) -> Option<StoredEntry<K, V>> {
    let prev = std::mem::replace(
        &mut slots[idx],
        Slot::Vacant {
            next_free: *free_head,
        },
    );
    *free_head = Some(idx);
    match prev {
        Slot::Occupied(rec) => Some(rec),
        Slot::Vacant { .. } => None,
    }
}

/// مدخل أحادي الفحص في [`BoundedTtlStore`] (مشغول أو شاغر).
pub enum TtlEntry<'a, K, V> {
    /// المفتاح موجود مسبقًا في المخزن.
    Occupied(OccupiedTtlEntry<'a, K, V>),
    /// المفتاح غير موجود (أو أُزيل لانتهاء صلاحيته عند استخدام [`BoundedTtlStore::entry_live`]).
    Vacant(VacantTtlEntry<'a, K, V>),
}

enum OccupiedInner<'a, K> {
    MapEntry(hash_map::OccupiedEntry<'a, K, usize>),
    SlotIndex {
        entries: &'a mut HashMap<K, usize>,
        slot: usize,
    },
}

/// مقبض لسجل مشغول في [`BoundedTtlStore`] يتيح القراءة والتعديل وتحديث الانتهاء والحذف بفحص واحد.
pub struct OccupiedTtlEntry<'a, K, V> {
    inner: OccupiedInner<'a, K>,
    slots: &'a mut Vec<Slot<K, V>>,
    free_head: &'a mut Option<usize>,
    expiry_queue: &'a mut BinaryHeap<Reverse<ExpiryEntry>>,
    next_generation: &'a mut u64,
    max_entries: usize,
}

impl<K, V> OccupiedTtlEntry<'_, K, V> {
    #[inline]
    fn slot_index(&self) -> usize {
        match &self.inner {
            OccupiedInner::MapEntry(entry) => *entry.get(),
            OccupiedInner::SlotIndex { slot, .. } => *slot,
        }
    }

    #[inline]
    fn record(&self) -> &StoredEntry<K, V> {
        match &self.slots[self.slot_index()] {
            Slot::Occupied(rec) => rec,
            Slot::Vacant { .. } => {
                unreachable!("occupied HashMap entry must point to occupied slot")
            }
        }
    }

    #[inline]
    fn record_mut(&mut self) -> &mut StoredEntry<K, V> {
        let idx = self.slot_index();
        match &mut self.slots[idx] {
            Slot::Occupied(rec) => rec,
            Slot::Vacant { .. } => {
                unreachable!("occupied HashMap entry must point to occupied slot")
            }
        }
    }

    /// يعيد مرجعًا للمفتاح المخزّن.
    pub fn key(&self) -> &K {
        match &self.inner {
            OccupiedInner::MapEntry(entry) => entry.key(),
            OccupiedInner::SlotIndex { .. } => &self.record().key,
        }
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
        let rec = self.record_mut();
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
        let rec = match self.inner {
            OccupiedInner::MapEntry(entry) => {
                let idx = entry.remove();
                free_slot(self.slots, self.free_head, idx)
                    .expect("occupied HashMap entry must point to occupied slot")
            }
            OccupiedInner::SlotIndex { entries, slot } => {
                let rec = free_slot(self.slots, self.free_head, slot)
                    .expect("occupied slot index must point to occupied slot");
                entries.remove(&rec.key);
                rec
            }
        };
        pop_stale_heap_top_in(self.slots, self.expiry_queue);
        rec.value
    }
}

enum VacantInner<'a, K, V> {
    Direct {
        entry: hash_map::VacantEntry<'a, K, usize>,
        slots: &'a mut Vec<Slot<K, V>>,
        free_head: &'a mut Option<usize>,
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
    K: Clone + Eq + Hash,
{
    /// يعيد مرجعًا للمفتاح الشاغر.
    pub fn key(&self) -> &K {
        match &self.inner {
            VacantInner::Direct { entry, .. } => entry.key(),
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
                entry,
                slots,
                free_head,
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
                let key_clone = entry.key().clone();
                let idx = alloc_slot(
                    slots,
                    free_head,
                    StoredEntry {
                        key: key_clone,
                        value,
                        expires_at_unix,
                        generation,
                    },
                );
                entry.insert(idx);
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
/// - **تعقيد التقليم `O(k log n)`:** تُزال السجلات المنتهية فقط من قمة كومة الانتهاء الصغرى.
/// - **أمان ضد تراجع الساعة (Clock Rollback):** يتحقق التقليم من تطابق الجيل `generation`
///   وأن `expires_at_unix <= now_unix` في الخريطة قبل الحذف، كما يُعامل أي سجل تجاوز وقت انتهائه
///   كمنتهٍ حتى قبل التقليم.
/// - **ضغط دوري للكومة:** عند تجاوز طول الكومة `max(max_entries * 2, 16)` تُحذف المدخلات المتقادمة
///   التي لم تعد تطابق الجيل الحالي في الخريطة.
#[derive(Debug, Clone)]
pub struct BoundedTtlStore<K, V> {
    entries: HashMap<K, usize>,
    slots: Vec<Slot<K, V>>,
    free_head: Option<usize>,
    expiry_queue: BinaryHeap<Reverse<ExpiryEntry>>,
    next_generation: u64,
    max_entries: usize,
    overflow_policy: OverflowPolicy,
}

impl<K, V> BoundedTtlStore<K, V>
where
    K: Clone + Eq + Hash,
{
    /// ينشئ مخزن `TTL` محدود السعة بسقف `max_entries` وسياسة امتلاء صريحة.
    pub fn new(max_entries: usize, overflow_policy: OverflowPolicy) -> Self {
        Self {
            entries: HashMap::new(),
            slots: Vec::new(),
            free_head: None,
            expiry_queue: BinaryHeap::new(),
            next_generation: 0,
            max_entries,
            overflow_policy,
        }
    }

    #[inline]
    fn slot_record(&self, idx: usize) -> Option<&StoredEntry<K, V>> {
        match self.slots.get(idx) {
            Some(Slot::Occupied(rec)) => Some(rec),
            _ => None,
        }
    }

    #[inline]
    fn slot_record_mut(&mut self, idx: usize) -> Option<&mut StoredEntry<K, V>> {
        match self.slots.get_mut(idx) {
            Some(Slot::Occupied(rec)) => Some(rec),
            _ => None,
        }
    }

    /// يعيد عدد السجلات المخزّنة حاليًا في الخريطة.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كانت الخريطة فارغة.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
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
        self.entries.clear();
        self.slots.clear();
        self.free_head = None;
        self.expiry_queue.clear();
    }

    /// يعيد مدخلًا أحادي الفحص (`TtlEntry`) للمفتاح `key` دون تقليم السجلات المنتهية.
    pub fn entry(&mut self, key: K) -> TtlEntry<'_, K, V> {
        let current_len = self.entries.len();
        let max_entries = self.max_entries;
        if current_len >= max_entries
            && self.overflow_policy == OverflowPolicy::EvictSoonest
            && !self.entries.contains_key(&key)
        {
            return TtlEntry::Vacant(VacantTtlEntry {
                inner: VacantInner::FullEvictSoonest { store: self, key },
            });
        }
        match self.entries.entry(key) {
            Entry::Occupied(entry) => TtlEntry::Occupied(OccupiedTtlEntry {
                inner: OccupiedInner::MapEntry(entry),
                slots: &mut self.slots,
                free_head: &mut self.free_head,
                expiry_queue: &mut self.expiry_queue,
                next_generation: &mut self.next_generation,
                max_entries,
            }),
            Entry::Vacant(entry) => TtlEntry::Vacant(VacantTtlEntry {
                inner: VacantInner::Direct {
                    entry,
                    slots: &mut self.slots,
                    free_head: &mut self.free_head,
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
        let &slot = self.entries.get(key)?;
        Some(OccupiedTtlEntry {
            inner: OccupiedInner::SlotIndex {
                entries: &mut self.entries,
                slot,
            },
            slots: &mut self.slots,
            free_head: &mut self.free_head,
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
        if let Some(&idx) = self.entries.get(&key)
            && let Some(rec) = self.slot_record(idx)
            && rec.expires_at_unix.is_some_and(|exp| exp <= now_unix)
        {
            self.entries.remove(&key);
            let _ = free_slot(&mut self.slots, &mut self.free_head, idx);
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
        let &idx = self.entries.get(key)?;
        self.slot_record(idx).map(|entry| &entry.value)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live<Q>(&self, key: &Q, now_unix: u64) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let &idx = self.entries.get(key)?;
        self.slot_record(idx)
            .and_then(|entry| match entry.expires_at_unix {
                None => Some(&entry.value),
                Some(exp) if exp > now_unix => Some(&entry.value),
                Some(_) => None,
            })
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let &idx = self.entries.get(key)?;
        self.slot_record_mut(idx).map(|entry| &mut entry.value)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة فقط إذا كانت حية عند اللحظة `now_unix`
    /// (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live_mut<Q>(&mut self, key: &Q, now_unix: u64) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let &idx = self.entries.get(key)?;
        self.slot_record_mut(idx)
            .and_then(|entry| match entry.expires_at_unix {
                None => Some(&mut entry.value),
                Some(exp) if exp > now_unix => Some(&mut entry.value),
                Some(_) => None,
            })
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.slots.iter().filter_map(|slot| match slot {
            Slot::Occupied(entry) => Some(&entry.value),
            Slot::Vacant { .. } => None,
        })
    }

    /// يعيد مكرّرًا على جميع القيم الحية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn values_live(&self, now_unix: u64) -> impl Iterator<Item = &V> {
        self.slots.iter().filter_map(move |slot| match slot {
            Slot::Occupied(entry) => match entry.expires_at_unix {
                None => Some(&entry.value),
                Some(exp) if exp > now_unix => Some(&entry.value),
                Some(_) => None,
            },
            Slot::Vacant { .. } => None,
        })
    }

    /// يعيد القيمة مع وقت الانتهاء الاختياري والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry<Q>(&self, key: &Q) -> Option<(&V, Option<u64>, u64)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let &idx = self.entries.get(key)?;
        self.slot_record(idx)
            .map(|entry| (&entry.value, entry.expires_at_unix, entry.generation))
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة مع وقت الانتهاء والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry_mut<Q>(&mut self, key: &Q) -> Option<(&mut V, Option<u64>, u64)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let &idx = self.entries.get(key)?;
        self.slot_record_mut(idx)
            .map(|entry| (&mut entry.value, entry.expires_at_unix, entry.generation))
    }

    /// يعيد مرجعًا للمفتاح المخزّن وقيمته (مفيد للتحقق من مشاركة `Arc<str>` دون نسخ).
    pub fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (k, &idx) = self.entries.get_key_value(key)?;
        self.slot_record(idx).map(|entry| (k, &entry.value))
    }

    /// يعيد المفتاح الموجود في قمة كومة الانتهاء الصغرى (إن وجد).
    pub fn peek_expiry_key(&self) -> Option<&K> {
        self.expiry_queue
            .peek()
            .and_then(|Reverse(e)| self.slot_record(e.slot).map(|rec| &rec.key))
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
    pub fn prune_expired_with<F>(&mut self, now_unix: u64, mut on_remove: F) -> usize
    where
        F: FnMut(&K, V),
    {
        let mut removed = 0;
        while let Some(Reverse(earliest)) = self.expiry_queue.peek() {
            if earliest.expires_at_unix > now_unix {
                break;
            }
            let Some(Reverse(expired)) = self.expiry_queue.pop() else {
                break;
            };
            let should_remove = self.slot_record(expired.slot).is_some_and(|rec| {
                rec.generation == expired.generation
                    && rec.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            });
            if should_remove
                && let Some(rec) = free_slot(&mut self.slots, &mut self.free_head, expired.slot)
            {
                self.entries.remove(&rec.key);
                on_remove(&rec.key, rec.value);
                removed += 1;
            }
        }
        self.pop_stale_heap_top();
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
        let &idx = self.entries.get(key)?;
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        let rec = self.slot_record_mut(idx)?;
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
        let idx = self.entries.remove(key)?;
        let rec = free_slot(&mut self.slots, &mut self.free_head, idx)?;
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
        let idx = self.entries.remove(key)?;
        let rec = free_slot(&mut self.slots, &mut self.free_head, idx)?;
        self.pop_stale_heap_top();
        match rec.expires_at_unix {
            None => Some(rec.value),
            Some(exp) if exp > now_unix => Some(rec.value),
            Some(_) => None,
        }
    }

    /// يحتفظ فقط بالسجلات التي يحقق فيها المفتاح والقيمة الشرط `f(&K, &mut V) -> bool`،
    /// مع الحفاظ على ثابت بقاء قمة كومة الانتهاء حيّة وضغط الكومة عند الحاجة.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        let before = self.entries.len();
        let slots = &mut self.slots;
        let free_head = &mut self.free_head;
        self.entries.retain(|k, &mut idx| {
            let keep = match slots.get_mut(idx) {
                Some(Slot::Occupied(rec)) => f(k, &mut rec.value),
                _ => false,
            };
            if !keep {
                let _ = free_slot(slots, free_head, idx);
            }
            keep
        });
        if self.entries.len() != before {
            self.compact_expiry_queue_if_needed();
            self.pop_stale_heap_top();
        }
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    pub fn evict_one_soonest(&mut self) -> bool {
        while let Some(Reverse(candidate)) = self.expiry_queue.pop() {
            if is_live_slot_expiry(&self.slots, &candidate)
                && let Some(rec) = free_slot(&mut self.slots, &mut self.free_head, candidate.slot)
            {
                self.entries.remove(&rec.key);
                self.pop_stale_heap_top();
                return true;
            }
        }
        false
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً الذي يطابق `predicate` (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    pub fn evict_soonest_matching<F>(&mut self, mut predicate: F) -> bool
    where
        F: FnMut(&V) -> bool,
    {
        let mut skipped = Vec::new();
        let mut evicted = false;

        while let Some(Reverse(candidate)) = self.expiry_queue.pop() {
            let Some(rec) = self.slot_record(candidate.slot) else {
                continue;
            };
            if rec.generation != candidate.generation
                || rec.expires_at_unix != Some(candidate.expires_at_unix)
            {
                continue;
            }
            if predicate(&rec.value) {
                if let Some(removed) =
                    free_slot(&mut self.slots, &mut self.free_head, candidate.slot)
                {
                    self.entries.remove(&removed.key);
                }
                evicted = true;
                break;
            }
            skipped.push(Reverse(candidate));
        }

        self.expiry_queue.extend(skipped);
        self.pop_stale_heap_top();
        evicted
    }

    fn insert_without_prune(
        &mut self,
        key: K,
        value: V,
        expires_at_unix: Option<u64>,
    ) -> Result<u64, CapacityExceeded> {
        let current_len = self.entries.len();
        let (slot_idx, generation) = match self.entries.entry(key) {
            Entry::Occupied(occupied) => {
                let idx = *occupied.get();
                self.next_generation = self.next_generation.wrapping_add(1);
                let generation = self.next_generation;
                if let Some(Slot::Occupied(rec)) = self.slots.get_mut(idx) {
                    rec.value = value;
                    rec.expires_at_unix = expires_at_unix;
                    rec.generation = generation;
                }
                (idx, generation)
            }
            Entry::Vacant(vacant) => {
                if current_len < self.max_entries {
                    self.next_generation = self.next_generation.wrapping_add(1);
                    let generation = self.next_generation;
                    let key_clone = vacant.key().clone();
                    let idx = alloc_slot(
                        &mut self.slots,
                        &mut self.free_head,
                        StoredEntry {
                            key: key_clone,
                            value,
                            expires_at_unix,
                            generation,
                        },
                    );
                    vacant.insert(idx);
                    (idx, generation)
                } else {
                    match self.overflow_policy {
                        OverflowPolicy::RejectOnFull => return Err(CapacityExceeded),
                        OverflowPolicy::EvictSoonest => {
                            let key = vacant.into_key();
                            if self.max_entries == 0 || !self.evict_one_soonest() {
                                return Err(CapacityExceeded);
                            }
                            self.next_generation = self.next_generation.wrapping_add(1);
                            let generation = self.next_generation;
                            let idx = alloc_slot(
                                &mut self.slots,
                                &mut self.free_head,
                                StoredEntry {
                                    key: key.clone(),
                                    value,
                                    expires_at_unix,
                                    generation,
                                },
                            );
                            self.entries.insert(key, idx);
                            (idx, generation)
                        }
                    }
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
}
