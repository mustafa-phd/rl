use std::borrow::Borrow;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{Hash, RandomState};

use hashbrown::HashTable;
use hashbrown::hash_table::Entry as TableEntry;

use crate::entry::{OccupiedTtlEntry, TtlEntry, VacantInner, VacantTtlEntry};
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
            .find(hash, |&idx| self.slots[idx].key.borrow() == key)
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
}
