use std::fmt;

use secret_primitives::SecretKeyBytes;
use zeroize::ZeroizeOnDrop;

use crate::clock::{AtomicMonotonicWatermark, ClockError};
use crate::entry::FutureDeadline;
use crate::keyed::blinder::{BlindedKey, KeyBlinder, KeyDomain, KeyInput};
use crate::keyed::staged::StagedTtlOp;
use crate::{BoundedTtlStore, CapacityExceeded, OccupiedTtlEntry, OverflowPolicy, TtlEntry};

/// مخزن `TTL` محدود السعة يحوّل المفاتيح الخام (`&str`، `&[u8]`، `&[&[u8]]`) أو المفاتيح
/// المُعمّاة مسبقًا (`&BlindedKey<D>`) مباشرةً إلى [`BlindedKey<D>`] على المكدس عبر [`KeyBlinder<D>`].
///
/// - لا يوفّر منشئًا قابلًا للانهيار (`new`)؛ استخدم [`Self::try_new`] أو [`Self::from_key`].
/// - يصفّر مفتاح `HMAC-SHA256` ويُفرّغ مخزن `BoundedTtlStore` عند الإسقاط فقط (مما يصفّر كل بصمة
///   `BlindedKey<D>` في نسختها الوحيدة داخل مخزن الخانات `slots`)، ويطبّق `ZeroizeOnDrop` فقط
///   عندما يطبّق `V: ZeroizeOnDrop`.
/// - لا يطبّق `Zeroize` علنًا عمدًا حتى لا يتمكّن المستدعي من تصفير مفتاح `HMAC-SHA256` العشوائي
///   إلى `[0u8; 32]` مع بقاء [`KeyedTtlStore`] حيًا.
///
/// # منع استدعاء `zeroize()` على `KeyedTtlStore` حيّ وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use secret_primitives::CtDigest32;
/// use ttl_store::OverflowPolicy;
/// use ttl_store::keyed::KeyedTtlStore;
/// use zeroize::Zeroize;
///
/// ttl_store::define_key_domains! {
///     TestDomain => b"test.store.no_zeroize",
/// }
///
/// let mut store =
///     KeyedTtlStore::<TestDomain, CtDigest32>::try_new(4, OverflowPolicy::RejectOnFull)
///         .unwrap();
/// // ❌ خطأ ترجمة E0599: KeyedTtlStore لا يطبّق Zeroize لمنع تصفير مفتاح HMAC-SHA256 وهو حي
/// store.zeroize();
/// ```
pub struct KeyedTtlStore<D: KeyDomain, V> {
    blinder: KeyBlinder<D>,
    store: BoundedTtlStore<BlindedKey<D>, V>,
}

impl<D: KeyDomain, V> Drop for KeyedTtlStore<D, V> {
    fn drop(&mut self) {
        self.blinder.zeroize_key();
        // `BoundedTtlStore::clear` drops every single-copy `BlindedKey<D>` key in-place inside
        // the dense slot buffer, triggering `CtDigest32`'s `ZeroizeOnDrop`.
        self.store.clear();
    }
}

impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for KeyedTtlStore<D, V> {}

impl<D: KeyDomain, V> fmt::Debug for KeyedTtlStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedTtlStore")
            .field("hmac_key", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .finish()
    }
}

impl<D: KeyDomain, V> KeyedTtlStore<D, V> {
    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام (`getrandom`) دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, getrandom::Error> {
        let blinder = KeyBlinder::try_new()?;
        Ok(Self {
            blinder,
            store: BoundedTtlStore::new(max_entries, overflow_policy),
        })
    }

    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` مُشتق أو محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Self {
        Self {
            blinder: KeyBlinder::from_key(hmac_key),
            store: BoundedTtlStore::new(max_entries, overflow_policy),
        }
    }

    /// يعيد مرجعًا لمعمّي المفاتيح الداخلي [`KeyBlinder<D>`] لاشتقاق [`BlindedKey<D>`] مرة واحدة.
    pub fn blinder(&self) -> &KeyBlinder<D> {
        &self.blinder
    }

    /// يعيد عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى للسجلات المسموح بتخزينها.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يعيد سياسة التعامل مع امتلاء المخزن.
    pub const fn overflow_policy(&self) -> OverflowPolicy {
        self.store.overflow_policy()
    }

    /// يفرغ جميع السجلات ويصفّر بصمات المفاتيح في موضعها.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد أقرب وقت انتهاء (`expires_at_unix`) لسجل مؤقت حيّ في المخزن بزمن `O(1)`.
    pub fn earliest_live_expiry(&self) -> Option<u64> {
        self.store.earliest_live_expiry()
    }

    /// يقلّم جميع السجلات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يقلّم جميع السجلات المنتهية صلاحيتها عند اللحظة `now_unix` مع إشعار `on_remove` بكل مفتاح وقيمة مُزالَين.
    pub fn prune_expired_with<F>(&mut self, now_unix: u64, on_remove: F) -> usize
    where
        F: FnMut(&BlindedKey<D>, V),
    {
        self.store.prune_expired_with(now_unix, on_remove)
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا).
    pub fn evict_one_soonest(&mut self) -> bool {
        self.store.evict_one_soonest()
    }

    /// يحتفظ فقط بالسجلات التي تحقق الشرط `f(&mut V) -> bool`.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&mut V) -> bool,
    {
        self.store.retain(|_, value| f(value));
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.store.values()
    }

    // ---- واجهة المفاتيح الموحّدة (`KeyInput<D>`) ----

    /// يعيد مدخلًا أحادي الفحص (`TtlEntry`) للمفتاح دون تقليم السجلات المنتهية.
    pub fn entry(&mut self, key: impl KeyInput<D>) -> TtlEntry<'_, BlindedKey<D>, V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.entry(blinded)
    }

    /// يعيد مقبض [`OccupiedTtlEntry`] للمفتاح إن وُجد بفحص تجزئة واحد `O(1)` دون تقليم السجلات المنتهية.
    pub fn occupied_entry(
        &mut self,
        key: impl KeyInput<D>,
    ) -> Option<OccupiedTtlEntry<'_, BlindedKey<D>, V>> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.occupied_entry(&blinded)
    }

    /// يقلّم المنتهي عند `now_unix` مرة واحدة ويعيد مدخلًا أحادي الفحص (`TtlEntry`).
    pub fn entry_live(
        &mut self,
        key: impl KeyInput<D>,
        now_unix: u64,
    ) -> TtlEntry<'_, BlindedKey<D>, V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.entry_live(blinded, now_unix)
    }

    /// يتحقق مما إذا كان المفتاح موجودًا (بغض النظر عن الساعة).
    pub fn contains_key(&self, key: impl KeyInput<D>) -> bool {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get(&blinded).is_some()
    }

    /// يتحقق مما إذا كان المفتاح موجودًا وحيًا عند اللحظة `now_unix`.
    pub fn contains_live(&self, key: impl KeyInput<D>, now_unix: u64) -> bool {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_live(&blinded, now_unix).is_some()
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get(&self, key: impl KeyInput<D>) -> Option<&V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get(&blinded)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live(&self, key: impl KeyInput<D>, now_unix: u64) -> Option<&V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_live(&blinded, now_unix)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get_mut(&mut self, key: impl KeyInput<D>) -> Option<&mut V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.get_mut(&blinded)
    }

    /// يحدّث وقت انتهاء سجل قائم في مكانه دون إعادة تخصيص، ويُرجع رقم الجيل الجديد.
    pub fn update_expiry(
        &mut self,
        key: impl KeyInput<D>,
        new_expires_at: Option<u64>,
    ) -> Option<u64> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.update_expiry(&blinded, new_expires_at)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
    ///
    /// يرث حارس [`BoundedTtlStore::insert`]: إذا كان `expires_at_unix <= now_unix` يُزال أي سجل قائم
    /// للمفتاح نفسه ويُعاد `Ok(0)` دون إخلاء سجلات حيّة أو استهلاك سعة.
    pub fn insert(
        &mut self,
        key: impl KeyInput<D>,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.insert(blinded, value, expires_at_unix, now_unix)
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن.
    pub fn insert_permanent(
        &mut self,
        key: impl KeyInput<D>,
        value: V,
    ) -> Result<u64, CapacityExceeded> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.insert_permanent(blinded, value)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته (إن وُجدت).
    pub fn remove(&mut self, key: impl KeyInput<D>) -> Option<V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.remove(&blinded)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn remove_live(&mut self, key: impl KeyInput<D>, now_unix: u64) -> Option<V> {
        let blinded = key.into_blinded_key(&self.blinder);
        self.store.remove_live(&blinded, now_unix)
    }
}

/// مخزن `TTL` محدود السعة ومفصول بالنطاق مع علامة مائية زمنية رتيبة ذرّية ([`AtomicMonotonicWatermark`]).
///
/// يغلف [`KeyedTtlStore<D, V>`] مع [`AtomicMonotonicWatermark`] لضمان أن جميع عمليات التقليم والفحص
/// (حتى عمليات القراءة عبر `&self` مثل [`Self::get_live`] و[`Self::contains_live`]) والإدراج الحيّ
/// تستخدم طابعًا زمنيًا غير متناقص (`max(watermark, raw_now_unix)`), مما يمنع إعادة التشغيل أو
/// إحياء السجلات المنتهية بعد تراجع ساعة النظام (`NTP Clock Rollback`).
///
/// يحافظ [`Self::clear`] على العلامة المائية الرتيبة دون إرجاعها للخلف، ويطبّق `ZeroizeOnDrop`
/// عندما يطبّق `V: ZeroizeOnDrop` مع حجب مفتاح `HMAC-SHA256` في مخرجات `Debug`.
pub struct MonotonicKeyedTtlStore<D: KeyDomain, V> {
    pub(crate) store: KeyedTtlStore<D, V>,
    pub(crate) watermark: AtomicMonotonicWatermark,
}

impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for MonotonicKeyedTtlStore<D, V> {}

impl<D: KeyDomain, V> fmt::Debug for MonotonicKeyedTtlStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonotonicKeyedTtlStore")
            .field("hmac_key", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .field("watermark", &self.watermark.current())
            .finish()
    }
}

impl<D: KeyDomain, V> MonotonicKeyedTtlStore<D, V> {
    /// ينشئ مخزنًا رتيبًا محدود السعة بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, getrandom::Error> {
        Ok(Self {
            store: KeyedTtlStore::try_new(max_entries, overflow_policy)?,
            watermark: AtomicMonotonicWatermark::new(),
        })
    }

    /// ينشئ مخزنًا رتيبًا محدود السعة بمفتاح `HMAC-SHA256` محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Self {
        Self {
            store: KeyedTtlStore::from_key(hmac_key, max_entries, overflow_policy),
            watermark: AtomicMonotonicWatermark::new(),
        }
    }

    /// يعيد مرجعًا لمعمّي المفاتيح الداخلي [`KeyBlinder<D>`].
    pub fn blinder(&self) -> &KeyBlinder<D> {
        self.store.blinder()
    }

    /// يعيد عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى للسجلات المسموح بتخزينها.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يعيد سياسة التعامل مع امتلاء المخزن.
    pub const fn overflow_policy(&self) -> OverflowPolicy {
        self.store.overflow_policy()
    }

    /// يجهّز عملية مرحلية على المخزن تحسب `effective_now` دون تعديل العلامة المائية حتى الاستهلاك الصريح عبر دوال `commit_*`.
    #[inline]
    pub fn stage(&mut self, raw_now_unix: u64) -> StagedTtlOp<'_, D, V> {
        StagedTtlOp::new(self, raw_now_unix)
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub fn watermark(&self) -> Option<u64> {
        self.watermark.current()
    }

    /// يعيد الطابع الزمني الفعّال غير المتناقص (`max(watermark, raw_now_unix)`) دون تعديل العلامة المائية.
    #[inline]
    pub fn effective_now(&self, raw_now_unix: u64) -> u64 {
        self.watermark.effective_now(raw_now_unix)
    }

    /// يرصد `raw_now_unix` ذرّيًا ويحدّث العلامة المائية الرتيبة ويعيد قيمتها غير المتناقصة.
    #[inline]
    pub fn observe_time(&self, raw_now_unix: u64) -> u64 {
        self.watermark.observe(raw_now_unix)
    }

    /// يحسب موعد انتهاء مستقبليًا مُتحقَّقًا منه ([`FutureDeadline`]) انطلاقًا من الطابع الفعّال
    /// (`max(watermark, raw_now_unix)`) دون تعديل العلامة المائية، ويفشل مغلقًا بـ [`ClockError::ClockOverflow`]
    /// إذا كانت `ttl_secs == 0` أو تجاوز المجموع `u64::MAX`.
    #[inline]
    pub fn try_deadline_for(
        &self,
        raw_now_unix: u64,
        ttl_secs: u64,
    ) -> Result<FutureDeadline, ClockError> {
        let effective = self.effective_now(raw_now_unix);
        FutureDeadline::after(effective, ttl_secs).ok_or(ClockError::ClockOverflow)
    }

    /// يرصد `raw_now_unix` ذرّيًا ويعيد الزوج `(watermark, FutureDeadline)` المشتق من العلامة الرتيبة
    /// ويفشل مغلقًا بـ [`ClockError::ClockOverflow`] عند تجاوز `u64::MAX`.
    #[inline]
    pub fn try_observe_with_ttl(
        &self,
        raw_now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(u64, FutureDeadline), ClockError> {
        self.watermark.try_observe_with_ttl(raw_now_unix, ttl_secs)
    }

    /// يفرغ جميع السجلات ويصفّر بصمات المفاتيح في موضعها مع **الحفاظ الصارم على العلامة المائية الرتيبة**.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد أقرب وقت انتهاء (`expires_at_unix`) لسجل مؤقت حيّ في المخزن بزمن `O(1)`.
    pub fn earliest_live_expiry(&self) -> Option<u64> {
        self.store.earliest_live_expiry()
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` فقط إذا أمكن تمثيل أفق `min_ttl_horizon.max(1)`
    /// دون فيضان، ثم يقلّم جميع السجلات المنتهية؛ ويعيد `0` دون تعديل العلامة المائية عند الفيضان.
    pub fn prune_expired_with_horizon(&mut self, raw_now_unix: u64, min_ttl_horizon: u64) -> usize {
        let Ok(watermark) = self
            .watermark
            .try_observe_with_horizon(raw_now_unix, min_ttl_horizon)
        else {
            return 0;
        };
        self.store.prune_expired(watermark)
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` فقط إذا أمكن تمثيل أفق `min_ttl_horizon.max(1)`
    /// دون فيضان، ثم يقلّم المنتهي مع استدعاء `on_remove`؛ ويعيد `0` دون تعديل العلامة المائية عند الفيضان.
    pub fn prune_expired_with_horizon_and_callback<F>(
        &mut self,
        raw_now_unix: u64,
        min_ttl_horizon: u64,
        on_remove: F,
    ) -> usize
    where
        F: FnMut(&BlindedKey<D>, V),
    {
        let Ok(watermark) = self
            .watermark
            .try_observe_with_horizon(raw_now_unix, min_ttl_horizon)
        else {
            return 0;
        };
        self.store.prune_expired_with(watermark, on_remove)
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` (مع حراسة أفق لا يقل عن ثانية واحدة)
    /// ويقلّم جميع السجلات المنتهية، ويعيد `0` دون تعديل العلامة المائية عند الفيضان.
    pub fn prune_expired(&mut self, raw_now_unix: u64) -> usize {
        self.prune_expired_with_horizon(raw_now_unix, 1)
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` (مع حراسة أفق لا يقل عن ثانية واحدة)
    /// ويقلّم المنتهي مع استدعاء `on_remove`، ويعيد `0` دون تعديل العلامة المائية عند الفيضان.
    pub fn prune_expired_with<F>(&mut self, raw_now_unix: u64, on_remove: F) -> usize
    where
        F: FnMut(&BlindedKey<D>, V),
    {
        self.prune_expired_with_horizon_and_callback(raw_now_unix, 1, on_remove)
    }

    /// يعيد مدخلًا أحادي الفحص (`TtlEntry`) للمفتاح دون تقليم السجلات المنتهية.
    pub fn entry(&mut self, key: impl KeyInput<D>) -> TtlEntry<'_, BlindedKey<D>, V> {
        self.store.entry(key)
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` ويقلّم المنتهي ثم يعيد مدخلًا أحادي الفحص.
    pub fn entry_live(
        &mut self,
        key: impl KeyInput<D>,
        raw_now_unix: u64,
    ) -> TtlEntry<'_, BlindedKey<D>, V> {
        let watermark = self.watermark.observe(raw_now_unix);
        self.store.entry_live(key, watermark)
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` ويقلّم المنتهي ثم يعيد مقبض
    /// [`OccupiedTtlEntry`] فقط إذا كان المفتاح موجودًا وحيًا عند الطابع الفعّال غير المتناقص.
    pub fn occupied_entry_live(
        &mut self,
        key: impl KeyInput<D>,
        raw_now_unix: u64,
    ) -> Option<OccupiedTtlEntry<'_, BlindedKey<D>, V>> {
        match self.entry_live(key, raw_now_unix) {
            TtlEntry::Occupied(occ) => Some(occ),
            TtlEntry::Vacant(_) => None,
        }
    }

    /// يتحقق مما إذا كان المفتاح موجودًا (بغض النظر عن الساعة).
    pub fn contains_key(&self, key: impl KeyInput<D>) -> bool {
        self.store.contains_key(key)
    }

    /// يتحقق مما إذا كان المفتاح موجودًا وحيًا عند الطابع الفعّال غير المتناقص دون تعديل العلامة الرتيبة.
    pub fn contains_live(&self, key: impl KeyInput<D>, raw_now_unix: u64) -> bool {
        let effective = self.effective_now(raw_now_unix);
        self.store.contains_live(key, effective)
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get(&self, key: impl KeyInput<D>) -> Option<&V> {
        self.store.get(key)
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند الطابع الفعّال غير المتناقص دون تعديل العلامة الرتيبة.
    pub fn get_live(&self, key: impl KeyInput<D>, raw_now_unix: u64) -> Option<&V> {
        let effective = self.effective_now(raw_now_unix);
        self.store.get_live(key, effective)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا بعد تحديث العلامة المائية الرتيبة عند `raw_now_unix`.
    pub fn insert(
        &mut self,
        key: impl KeyInput<D>,
        value: V,
        expires_at_unix: u64,
        raw_now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        let watermark = self.watermark.observe(raw_now_unix);
        self.store.insert(key, value, expires_at_unix, watermark)
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن.
    pub fn insert_permanent(
        &mut self,
        key: impl KeyInput<D>,
        value: V,
    ) -> Result<u64, CapacityExceeded> {
        self.store.insert_permanent(key, value)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته (إن وُجدت).
    pub fn remove(&mut self, key: impl KeyInput<D>) -> Option<V> {
        self.store.remove(key)
    }

    /// يحدّث العلامة المائية الرتيبة عند `raw_now_unix` ويزيل المفتاح فقط إذا كان حيًا.
    pub fn remove_live(&mut self, key: impl KeyInput<D>, raw_now_unix: u64) -> Option<V> {
        let watermark = self.watermark.observe(raw_now_unix);
        self.store.remove_live(key, watermark)
    }
}
