#![forbid(unsafe_code)]

//! مخزن `TTL` محدود السعة مبني بالمكتبة القياسية فقط (`std`-only) مع إخلاء كسول
//! بزمن `O(k log n)` عبر كومة انتهاء صغرى (`BinaryHeap<Reverse<_>>`)، وعدّادات جيل
//! (`generation`) للأمان ضد تراجع الساعة (`Clock Rollback`) وضغط دوري للكومة.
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
struct StoredEntry<V> {
    value: V,
    /// `None` تعني سجلًا دائمًا لا ينتهي بمرور الزمن.
    expires_at_unix: Option<u64>,
    generation: u64,
}

#[derive(Debug, Clone)]
struct ExpiryEntry<K> {
    expires_at_unix: u64,
    generation: u64,
    key: K,
}

impl<K> PartialEq for ExpiryEntry<K> {
    fn eq(&self, other: &Self) -> bool {
        self.expires_at_unix == other.expires_at_unix && self.generation == other.generation
    }
}

impl<K> Eq for ExpiryEntry<K> {}

impl<K> PartialOrd for ExpiryEntry<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<K> Ord for ExpiryEntry<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.expires_at_unix, self.generation).cmp(&(other.expires_at_unix, other.generation))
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
    entries: HashMap<K, StoredEntry<V>>,
    expiry_queue: BinaryHeap<Reverse<ExpiryEntry<K>>>,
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
            expiry_queue: BinaryHeap::new(),
            next_generation: 0,
            max_entries,
            overflow_policy,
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
        self.expiry_queue.clear();
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live<Q>(&self, key: &Q, now_unix: u64) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries
            .get(key)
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
        self.entries.get_mut(key).map(|entry| &mut entry.value)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة فقط إذا كانت حية عند اللحظة `now_unix`
    /// (دائمة أو `expires_at_unix > now_unix`).
    pub fn get_live_mut<Q>(&mut self, key: &Q, now_unix: u64) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries
            .get_mut(key)
            .and_then(|entry| match entry.expires_at_unix {
                None => Some(&mut entry.value),
                Some(exp) if exp > now_unix => Some(&mut entry.value),
                Some(_) => None,
            })
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values().map(|entry| &entry.value)
    }

    /// يعيد مكرّرًا على جميع القيم الحية عند اللحظة `now_unix` (دائمة أو `expires_at_unix > now_unix`).
    pub fn values_live(&self, now_unix: u64) -> impl Iterator<Item = &V> {
        self.entries
            .values()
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
        self.entries
            .get(key)
            .map(|entry| (&entry.value, entry.expires_at_unix, entry.generation))
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة مع وقت الانتهاء والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry_mut<Q>(&mut self, key: &Q) -> Option<(&mut V, Option<u64>, u64)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries
            .get_mut(key)
            .map(|entry| (&mut entry.value, entry.expires_at_unix, entry.generation))
    }

    /// يعيد مرجعًا للمفتاح المخزّن وقيمته (مفيد للتحقق من مشاركة `Arc<str>` دون نسخ).
    pub fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.get_key_value(key).map(|(k, e)| (k, &e.value))
    }

    /// يعيد المفتاح الموجود في قمة كومة الانتهاء الصغرى (إن وجد).
    pub fn peek_expiry_key(&self) -> Option<&K> {
        self.expiry_queue.peek().map(|Reverse(e)| &e.key)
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
        let mut removed = 0;
        while let Some(Reverse(earliest)) = self.expiry_queue.peek() {
            if earliest.expires_at_unix > now_unix {
                break;
            }
            let Some(Reverse(expired)) = self.expiry_queue.pop() else {
                break;
            };
            let should_remove = self.entries.get(&expired.key).is_some_and(|rec| {
                rec.generation == expired.generation
                    && rec.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            });
            if should_remove {
                self.entries.remove(&expired.key);
                removed += 1;
            }
        }
        self.pop_stale_heap_top();
        removed
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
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
        self.insert_without_prune(key, value, Some(expires_at_unix))
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن (`expires_at_unix = None`).
    ///
    /// لا يُضاف السجل الدائم إلى كومة الانتهاء ولا يُزال عبر [`Self::prune_expired`].
    pub fn insert_permanent(&mut self, key: K, value: V) -> Result<u64, CapacityExceeded> {
        self.insert_without_prune(key, value, None)
    }

    /// يحدّث وقت انتهاء سجل قائم في مكانه دون إعادة تخصيص المفتاح، ويُرجع رقم الجيل الجديد.
    pub fn update_expiry<Q>(&mut self, key: &Q, new_expires_at: Option<u64>) -> Option<u64>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (cloned_key, generation) = {
            let (stored_key, _) = self.entries.get_key_value(key)?;
            let cloned_key = stored_key.clone();
            self.next_generation = self.next_generation.wrapping_add(1);
            let generation = self.next_generation;
            let entry = self.entries.get_mut(key)?;
            entry.expires_at_unix = new_expires_at;
            entry.generation = generation;
            (cloned_key, generation)
        };
        if let Some(exp) = new_expires_at {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                key: cloned_key,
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
        let removed = self.entries.remove(key).map(|entry| entry.value);
        if removed.is_some() {
            self.pop_stale_heap_top();
        }
        removed
    }

    /// يزيل المفتاح من الخريطة فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`
    /// (دائمة أو `expires_at_unix > now_unix`) مع الحفاظ على ثابت بقاء قمة الكومة حيّة.
    pub fn remove_live<Q>(&mut self, key: &Q, now_unix: u64) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entry = self.entries.remove(key)?;
        self.pop_stale_heap_top();
        match entry.expires_at_unix {
            None => Some(entry.value),
            Some(exp) if exp > now_unix => Some(entry.value),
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
        self.entries.retain(|k, entry| f(k, &mut entry.value));
        if self.entries.len() != before {
            self.compact_expiry_queue_if_needed();
            self.pop_stale_heap_top();
        }
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    pub fn evict_one_soonest(&mut self) -> bool {
        while let Some(Reverse(candidate)) = self.expiry_queue.pop() {
            if self.is_live_expiry_entry(&candidate) {
                self.entries.remove(&candidate.key);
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
            let Some(rec) = self.entries.get(&candidate.key) else {
                continue;
            };
            if rec.generation != candidate.generation
                || rec.expires_at_unix != Some(candidate.expires_at_unix)
            {
                continue;
            }
            if predicate(&rec.value) {
                self.entries.remove(&candidate.key);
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
        let already_exists = self.entries.contains_key(&key);
        if !already_exists && self.entries.len() >= self.max_entries {
            match self.overflow_policy {
                OverflowPolicy::RejectOnFull => return Err(CapacityExceeded),
                OverflowPolicy::EvictSoonest => {
                    if self.max_entries == 0 || !self.evict_one_soonest() {
                        return Err(CapacityExceeded);
                    }
                }
            }
        }

        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;

        if let Some(exp) = expires_at_unix {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                key: key.clone(),
            }));
        }
        self.entries.insert(
            key,
            StoredEntry {
                value,
                expires_at_unix,
                generation,
            },
        );
        self.compact_expiry_queue_if_needed();
        self.pop_stale_heap_top();
        Ok(generation)
    }

    fn is_live_expiry_entry(&self, item: &ExpiryEntry<K>) -> bool {
        self.entries.get(&item.key).is_some_and(|rec| {
            rec.generation == item.generation && rec.expires_at_unix == Some(item.expires_at_unix)
        })
    }

    fn pop_stale_heap_top(&mut self) {
        while let Some(Reverse(top)) = self.expiry_queue.peek() {
            if self.is_live_expiry_entry(top) {
                break;
            }
            self.expiry_queue.pop();
        }
    }

    fn compact_expiry_queue_if_needed(&mut self) {
        let threshold = self.max_entries.saturating_mul(2).max(16);
        if self.expiry_queue.len() > threshold {
            let entries = &self.entries;
            self.expiry_queue.retain(|Reverse(item)| {
                entries.get(&item.key).is_some_and(|rec| {
                    rec.generation == item.generation
                        && rec.expires_at_unix == Some(item.expires_at_unix)
                })
            });
        }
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
}
