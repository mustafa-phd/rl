//! مخزن منع إعادة التشغيل الرتيب (`MonotonicReplayStore<K>`).
//!
//! يغلف هذا المخزن [`BoundedTtlStore<K, ()>`] تحت سياسة [`OverflowPolicy::RejectOnFull`] مع
//! [`MonotonicWatermark`] لضمان أن جميع عمليات الفحص والتسجيل والتقليم تستخدم علامة زمنية
//! رتيبة غير متناقصة، مما يمنع إعادة التشغيل بعد تراجع ساعة النظام (`NTP Clock Rollback`)
//! ويمنع إخلاء السجلات الحية تحت الضغط.

use std::borrow::Borrow;
use std::error::Error;
use std::fmt;
use std::hash::Hash;

use crate::clock::MonotonicWatermark;
use crate::entry::{TtlEntry, TtlEntryRef};
use crate::store::{BoundedTtlStore, OverflowPolicy};

/// أخطاء الفحص والتسجيل الذري في [`MonotonicReplayStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayError {
    /// المفتاح مُسجَّل بالفعل وحيّ ضمن نافذة منع إعادة التشغيل.
    Replayed,
    /// امتلأت سعة مخزن منع إعادة التشغيل تحت سياسة [`OverflowPolicy::RejectOnFull`].
    CapacityExceeded,
    /// انقضت صلاحية الموعد المحدد (`expires_at_unix <= watermark`) وفق العلامة الزمنية الرتيبة.
    ExpiredDeadline,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Replayed => f.write_str("replay key has already been recorded"),
            Self::CapacityExceeded => f.write_str("monotonic replay store capacity exceeded"),
            Self::ExpiredDeadline => {
                f.write_str("replay deadline is at or before the monotonic watermark")
            }
        }
    }
}

impl Error for ReplayError {}

/// مخزن محدود السعة لمنع إعادة التشغيل يربط [`BoundedTtlStore<K, ()>`] بـ [`MonotonicWatermark`]
/// كـثابت نوعي يمنع تمرير الطوابع الجدارية الخام مباشرةً إلى عمليات التقليم أو الإدراج.
#[derive(Debug, Clone)]
pub struct MonotonicReplayStore<K> {
    store: BoundedTtlStore<K, ()>,
    watermark: MonotonicWatermark,
}

impl<K> MonotonicReplayStore<K>
where
    K: Eq + Hash,
{
    /// ينشئ مخزن منع إعادة تشغيل رتيبًا بسقف `max_entries` وتحت سياسة [`OverflowPolicy::RejectOnFull`].
    pub fn new(max_entries: usize) -> Self {
        Self {
            store: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
            watermark: MonotonicWatermark::new(),
        }
    }

    /// ينشئ مخزن منع إعادة تشغيل رتيبًا بعلامة زمنية مبدئية `initial_unix`.
    pub fn with_initial_watermark(max_entries: usize, initial_unix: u64) -> Self {
        Self {
            store: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
            watermark: MonotonicWatermark::with_initial(initial_unix),
        }
    }

    /// يعيد عدد السجلات المخزَّنة حاليًا.
    #[inline]
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى لعدد السجلات المسموح بتخزينها.
    #[inline]
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub const fn watermark(&self) -> Option<u64> {
        self.watermark.current()
    }

    /// يعيد الطابع الزمني الفعّال غير المتناقص (`max(watermark, raw_now_unix)`) دون تعديل العلامة المائية.
    #[inline]
    pub fn effective_now(&self, raw_now_unix: u64) -> u64 {
        self.watermark
            .current()
            .map_or(raw_now_unix, |prev| prev.max(raw_now_unix))
    }

    /// يرصد `raw_now_unix` ويحدّث العلامة المائية الرتيبة ويعيد قيمتها غير المتناقصة.
    #[inline]
    pub fn observe_time(&mut self, raw_now_unix: u64) -> u64 {
        self.watermark.observe(raw_now_unix)
    }

    /// يفرغ جميع السجلات المخزَّنة (ويصفّر المفاتيح التي تطبّق `ZeroizeOnDrop` عند الإسقاط)
    /// مع **الحفاظ الصارم على العلامة المائية الرتيبة (`watermark`)** دون إرجاعها للخلف أبدًا.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` ويقلّم جميع السجلات المنتهية،
    /// ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, raw_now_unix: u64) -> usize {
        let watermark = self.watermark.observe(raw_now_unix);
        self.store.prune_expired(watermark)
    }

    /// يتحقق ذريًا من عدم إعادة تشغيل `key` ويسجّله لمدة `ttl_secs` ثانية انطلاقًا من العلامة
    /// الزمنية الرتيبة، بفحص جدول تجزئة واحد وبصفر تخصيص في مسارات الرفض.
    ///
    /// يعيد العلامة الزمنية الرتيبة المستخدَمة عند النجاح، أو [`ReplayError`] عند التكرار أو الامتلاء
    /// أو تشبّع الموعد عند `u64::MAX`.
    pub fn check_and_record_with_ttl<Q>(
        &mut self,
        key: &Q,
        raw_now_unix: u64,
        ttl_secs: u64,
    ) -> Result<u64, ReplayError>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let (watermark, deadline) = self
            .watermark
            .try_observe_with_ttl(raw_now_unix, ttl_secs)
            .map_err(|_| ReplayError::ExpiredDeadline)?;
        match self.store.entry_live_ref(key, watermark) {
            TtlEntryRef::Occupied(_) => Err(ReplayError::Replayed),
            TtlEntryRef::Vacant(vacant) => vacant
                .insert_deadline((), deadline)
                .map(|_| watermark)
                .map_err(|_| ReplayError::CapacityExceeded),
        }
    }

    /// يتحقق ذريًا من عدم إعادة تشغيل مفتاح مملوك `key` (بما في ذلك المفاتيح غير القابلة للاستنساخ
    /// مثل `CtDigest32`) ويسجّله لمدة `ttl_secs` ثانية انطلاقًا من العلامة الزمنية الرتيبة.
    pub fn check_and_record_owned_with_ttl(
        &mut self,
        key: K,
        raw_now_unix: u64,
        ttl_secs: u64,
    ) -> Result<u64, ReplayError> {
        let (watermark, deadline) = self
            .watermark
            .try_observe_with_ttl(raw_now_unix, ttl_secs)
            .map_err(|_| ReplayError::ExpiredDeadline)?;
        match self.store.entry_live(key, watermark) {
            TtlEntry::Occupied(_) => Err(ReplayError::Replayed),
            TtlEntry::Vacant(vacant) => vacant
                .insert_deadline((), deadline)
                .map(|_| watermark)
                .map_err(|_| ReplayError::CapacityExceeded),
        }
    }

    /// يتحقق ذريًا من عدم إعادة تشغيل `key` ويسجّله حتى الموعد الصريح `expires_at_unix`
    /// وفق العلامة الزمنية الرتيبة، بفحص جدول تجزئة واحد وبصفر تخصيص في مسارات الرفض.
    ///
    /// يرفض فورًا بـ [`ReplayError::ExpiredDeadline`] إذا كان `expires_at_unix <= watermark`.
    pub fn check_and_record_until<Q>(
        &mut self,
        key: &Q,
        raw_now_unix: u64,
        expires_at_unix: u64,
    ) -> Result<u64, ReplayError>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let candidate = self.watermark.effective_now(raw_now_unix);
        if expires_at_unix <= candidate {
            return Err(ReplayError::ExpiredDeadline);
        }
        let watermark = self.watermark.observe(candidate);
        match self.store.entry_live_ref(key, watermark) {
            TtlEntryRef::Occupied(_) => Err(ReplayError::Replayed),
            TtlEntryRef::Vacant(vacant) => vacant
                .insert((), expires_at_unix)
                .map(|_| watermark)
                .map_err(|_| ReplayError::CapacityExceeded),
        }
    }

    /// يقلّم السجلات المنتهية عند آخر علامة مائية مرصودة (إن وُجدت)، ثم يتحقق ذريًا من عدم وجود `key`
    /// ويسجّله كسجل دائم لا ينتهي بمرور الزمن.
    pub fn check_and_record_permanent<Q>(&mut self, key: &Q) -> Result<(), ReplayError>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let entry = match self.watermark.current() {
            Some(watermark) => self.store.entry_live_ref(key, watermark),
            None => self.store.entry_ref(key),
        };
        match entry {
            TtlEntryRef::Occupied(_) => Err(ReplayError::Replayed),
            TtlEntryRef::Vacant(vacant) => vacant
                .insert_permanent(())
                .map(|_| ())
                .map_err(|_| ReplayError::CapacityExceeded),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_and_expired_deadlines_do_not_poison_replay_watermark_or_live_entries() {
        let mut store: MonotonicReplayStore<String> = MonotonicReplayStore::new(4);
        assert_eq!(
            store.check_and_record_with_ttl("live", 1_000, 60),
            Ok(1_000)
        );
        assert_eq!(store.watermark(), Some(1_000));

        assert_eq!(
            store.check_and_record_with_ttl("overflow", u64::MAX, 60),
            Err(ReplayError::ExpiredDeadline)
        );
        assert_eq!(store.watermark(), Some(1_000));
        assert_eq!(store.len(), 1);

        assert_eq!(
            store.check_and_record_until("expired", u64::MAX, u64::MAX),
            Err(ReplayError::ExpiredDeadline)
        );
        assert_eq!(store.watermark(), Some(1_000));
        assert_eq!(store.len(), 1);

        // The live entry must still block replay at a valid timestamp.
        assert_eq!(
            store.check_and_record_with_ttl("live", 1_010, 60),
            Err(ReplayError::Replayed)
        );
    }
}
