use std::fmt;

use crate::clock::ClockError;
use crate::entry::FutureDeadline;
use crate::keyed::blinder::{BlindedKey, KeyBlinder, KeyDomain, KeyInput};
use crate::keyed::store::MonotonicKeyedTtlStore;
use crate::{CapacityExceeded, OverflowPolicy};

/// حارس معاملة مرحلية فوق [`MonotonicKeyedTtlStore`] يحسب `effective_now` عند الإنشاء دون تعديل
/// العلامة المائية، ويوفر فحوص قراءة وسعة غير مُعدِّلة، ولا يقدّم العلامة المائية إلا داخل دوال
/// التثبيت المستهلِكة (`commit_*`). إسقاط الحارس عند أي خطأ مبكر يُبقي العلامة المائية والسجلات
/// الحية دون أي تغيير.
#[must_use = "drop without committing leaves the monotonic watermark unchanged"]
pub struct StagedTtlOp<'a, D: KeyDomain, V> {
    store: &'a mut MonotonicKeyedTtlStore<D, V>,
    effective_now: u64,
}

impl<D: KeyDomain, V> fmt::Debug for StagedTtlOp<'_, D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedTtlOp")
            .field("store", &self.store)
            .field("effective_now", &self.effective_now)
            .finish()
    }
}

impl<'a, D: KeyDomain, V> StagedTtlOp<'a, D, V> {
    #[inline]
    pub(crate) fn new(store: &'a mut MonotonicKeyedTtlStore<D, V>, raw_now_unix: u64) -> Self {
        let effective_now = store.effective_now(raw_now_unix);
        Self {
            store,
            effective_now,
        }
    }

    /// يعيد الطابع الزمني الفعّال المحسوب عند التجهيز دون تعديل العلامة المائية.
    #[inline]
    pub const fn effective_now(&self) -> u64 {
        self.effective_now
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة حاليًا.
    #[inline]
    pub fn watermark(&self) -> Option<u64> {
        self.store.watermark()
    }

    /// يعيد مرجعًا لمعمّي المفاتيح الداخلي [`KeyBlinder<D>`].
    #[inline]
    pub fn blinder(&self) -> &KeyBlinder<D> {
        self.store.blinder()
    }

    /// يعيد عدد السجلات المخزّنة حاليًا.
    #[inline]
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى للسجلات المسموح بتخزينها.
    #[inline]
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يحسب موعد انتهاء مستقبليًا مُتحقَّقًا منه انطلاقًا من `effective_now` دون تعديل العلامة المائية.
    #[inline]
    pub fn try_deadline(&self, ttl_secs: u64) -> Result<FutureDeadline, ClockError> {
        FutureDeadline::after(self.effective_now, ttl_secs).ok_or(ClockError::ClockOverflow)
    }

    /// يتحقق مما إذا كان المفتاح موجودًا في المخزن (بغض النظر عن الساعة).
    #[inline]
    pub fn contains_key(&self, key: impl KeyInput<D>) -> bool {
        self.store.store.contains_key(key)
    }

    /// يتحقق مما إذا كان المفتاح موجودًا وحيًا عند `effective_now` دون تعديل العلامة المائية.
    #[inline]
    pub fn contains_live(&self, key: impl KeyInput<D>) -> bool {
        self.store.store.contains_live(key, self.effective_now)
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    #[inline]
    pub fn get(&self, key: impl KeyInput<D>) -> Option<&V> {
        self.store.store.get(key)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند `effective_now` دون تعديل العلامة المائية.
    #[inline]
    pub fn get_live(&self, key: impl KeyInput<D>) -> Option<&V> {
        self.store.store.get_live(key, self.effective_now)
    }

    #[inline]
    fn has_capacity_for_blinded(&self, blinded: &BlindedKey<D>) -> bool {
        let max_entries = self.store.store.max_entries();
        if max_entries == 0 {
            return false;
        }
        if self.store.store.len() < max_entries || self.store.store.contains_key(blinded) {
            return true;
        }
        if self
            .store
            .store
            .earliest_live_expiry()
            .is_some_and(|exp| exp <= self.effective_now)
        {
            return true;
        }
        self.store.store.overflow_policy() == OverflowPolicy::EvictSoonest
            && self.store.store.earliest_live_expiry().is_some()
    }

    /// يتحقق دون تعديل العلامة المائية أو تقليم السجلات مما إذا كان إدراج `key` سيملك سعة متاحة عند التثبيت.
    #[inline]
    pub fn has_capacity_for_insert(&self, key: impl KeyInput<D>) -> bool {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        self.has_capacity_for_blinded(&blinded)
    }

    /// يثبّت العلامة المائية ويدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix`.
    /// عند امتلاء السعة يفشل بـ [`CapacityExceeded`] دون تعديل العلامة المائية أو تقليم أي سجل.
    pub fn commit_insert(
        self,
        key: impl KeyInput<D>,
        value: V,
        expires_at_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        if expires_at_unix > self.effective_now && !self.has_capacity_for_blinded(&blinded) {
            return Err(CapacityExceeded);
        }
        let watermark = self.store.watermark.observe(self.effective_now);
        self.store
            .store
            .insert(&blinded, value, expires_at_unix, watermark)
    }

    /// يثبّت العلامة المائية ويدرج سجلًا بموعد انتهاء مُتحقَّق منه ([`FutureDeadline`]).
    #[inline]
    pub fn commit_insert_deadline(
        self,
        key: impl KeyInput<D>,
        value: V,
        deadline: FutureDeadline,
    ) -> Result<u64, CapacityExceeded> {
        self.commit_insert(key, value, deadline.as_unix())
    }

    /// يثبّت العلامة المائية ويدرج أو يحدّث سجلًا دائمًا بعد تقليم المنتهي عند `effective_now`.
    /// عند امتلاء السعة يفشل بـ [`CapacityExceeded`] دون تعديل العلامة المائية أو تقليم أي سجل.
    pub fn commit_insert_permanent(
        self,
        key: impl KeyInput<D>,
        value: V,
    ) -> Result<u64, CapacityExceeded> {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        if !self.has_capacity_for_blinded(&blinded) {
            return Err(CapacityExceeded);
        }
        let watermark = self.store.watermark.observe(self.effective_now);
        let _ = self.store.store.prune_expired(watermark);
        self.store.store.insert_permanent(&blinded, value)
    }

    /// يثبّت العلامة المائية ويدرج سجلًا مؤقتًا (`Some(exp)`) أو دائمًا (`None`) مع حفظ السعة قبل التعديل.
    #[inline]
    pub fn commit_insert_optional_expiry(
        self,
        key: impl KeyInput<D>,
        value: V,
        expires_at_unix: Option<u64>,
    ) -> Result<u64, CapacityExceeded> {
        match expires_at_unix {
            Some(exp) => self.commit_insert(key, value, exp),
            None => self.commit_insert_permanent(key, value),
        }
    }

    /// يثبّت العلامة المائية ويقلّم المنتهي مع استدعاء `on_remove` ثم يدرج السجل المؤقت؛
    /// عند امتلاء السعة يفشل بـ [`CapacityExceeded`] دون تعديل العلامة المائية أو استدعاء `on_remove`.
    pub fn commit_insert_pruning_with<F>(
        self,
        key: impl KeyInput<D>,
        value: V,
        expires_at_unix: u64,
        on_remove: F,
    ) -> Result<u64, CapacityExceeded>
    where
        F: FnMut(&BlindedKey<D>, V),
    {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        if expires_at_unix > self.effective_now && !self.has_capacity_for_blinded(&blinded) {
            return Err(CapacityExceeded);
        }
        let watermark = self.store.watermark.observe(self.effective_now);
        let _ = self.store.store.prune_expired_with(watermark, on_remove);
        self.store
            .store
            .insert(&blinded, value, expires_at_unix, watermark)
    }

    /// يزيل المفتاح ويثبّت العلامة المائية **فقط** إذا كان المفتاح حيًا عند `effective_now`.
    /// إذا كان المفتاح مفقودًا أو منتهيًا يعيد `None` دون تعديل العلامة المائية.
    pub fn commit_remove(self, key: impl KeyInput<D>) -> Option<V> {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        self.store.store.get_live(&blinded, self.effective_now)?;
        let _ = self.store.watermark.observe(self.effective_now);
        self.store.store.remove(&blinded)
    }

    /// يحدّث قيمة سجل حيّ في مكانه ويثبّت العلامة المائية **فقط** إذا كان المفتاح حيًا عند `effective_now`.
    /// إذا كان المفتاح مفقودًا أو منتهيًا يعيد `None` دون تعديل العلامة المائية.
    pub fn commit_update<R, F>(self, key: impl KeyInput<D>, update: F) -> Option<R>
    where
        F: FnOnce(&mut V) -> R,
    {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        self.store.store.get_live(&blinded, self.effective_now)?;
        let _ = self.store.watermark.observe(self.effective_now);
        let value = self.store.store.get_mut(&blinded)?;
        Some(update(value))
    }

    /// يحدّث قيمة سجل حيّ ووقت انتهائه في مكانه ويثبّت العلامة المائية **فقط** إذا كان حيًا عند `effective_now`.
    pub fn commit_update_with_expiry<R, F>(
        self,
        key: impl KeyInput<D>,
        new_expires_at: Option<u64>,
        update: F,
    ) -> Option<R>
    where
        F: FnOnce(&mut V) -> R,
    {
        let blinded = key.into_blinded_key(self.store.store.blinder());
        self.store.store.get_live(&blinded, self.effective_now)?;
        let _ = self.store.watermark.observe(self.effective_now);
        let mut occ = self.store.store.occupied_entry(&blinded)?;
        let result = update(occ.get_mut());
        occ.update_expiry(new_expires_at);
        Some(result)
    }

    /// يثبّت العلامة المائية ويقلّم جميع السجلات المنتهية عند `effective_now`.
    pub fn commit_prune(self) -> usize {
        let watermark = self.store.watermark.observe(self.effective_now);
        self.store.store.prune_expired(watermark)
    }

    /// يثبّت العلامة المائية ويقلّم جميع السجلات المنتهية عند `effective_now` مع استدعاء `on_remove`.
    pub fn commit_prune_with<F>(self, on_remove: F) -> usize
    where
        F: FnMut(&BlindedKey<D>, V),
    {
        let watermark = self.store.watermark.observe(self.effective_now);
        self.store.store.prune_expired_with(watermark, on_remove)
    }

    /// يثبّت العلامة المائية الرتيبة عند `effective_now` فقط ويستهلك الحارس.
    #[inline]
    pub fn commit_watermark(self) -> u64 {
        self.store.watermark.observe(self.effective_now)
    }
}
