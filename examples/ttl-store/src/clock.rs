//! بدائية ساعة جدارية مشتركة بفشل مغلق (`Fail-Closed Wall Clock`) لعمليات المصادقة والجلسات.
//!
//! توحّد هذه الوحدة قراءة الطابع الزمني بتوقيت Unix بالثواني عبر مساحة العمل دون أي `panic!`
//! ودون السقوط الصامت إلى `0` عند تراجع ساعة النظام قبل حقبة Unix (`1970-01-01T00:00:00Z`)،
//! كما توفّر سمة [`Clock`] القابلة للاختبار مع تنفيذات حتمية ([`FixedClock`] و[`FailingClock`]).

use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::entry::FutureDeadline;

/// خطأ قراءة الساعة الجدارية بفشل مغلق (لا يسقط أبدًا إلى `0` ولا يسبب `panic!`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClockError {
    /// ساعة النظام الجدارية تسبق حقبة Unix (`1970-01-01T00:00:00Z`).
    BeforeUnixEpoch,
    /// تعذّر الحصول على وقت الساعة الجدارية من مصدر الوقت.
    Unavailable,
    /// تجاوز حساب موعد الانتهاء أو الطابع الزمني حدود `u64::MAX` (فيضان زمني).
    ClockOverflow,
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeUnixEpoch => f.write_str("system wall clock is before the Unix epoch"),
            Self::Unavailable => f.write_str("system wall clock is unavailable"),
            Self::ClockOverflow => f.write_str("clock timestamp or deadline overflowed u64::MAX"),
        }
    }
}

impl Error for ClockError {}

/// سمة مصدر وقت جداري آمن للتزامن (`Send + Sync`) وقابل للاختبار بفشل مغلق.
pub trait Clock: Send + Sync {
    /// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني أو [`ClockError`] عند تعذّر قراءة الساعة.
    fn now_unix_secs(&self) -> Result<u64, ClockError>;
}

impl<C: Clock + ?Sized> Clock for &C {
    #[inline]
    fn now_unix_secs(&self) -> Result<u64, ClockError> {
        (**self).now_unix_secs()
    }
}

/// سمة ساعة نبضات رتيبة غير قابلة للفشل (`Infallible Monotonic Tick Clock`) لمحاكاة الزمن الحتمية.
pub trait TickClock {
    /// يعيد رقم النبضة الحالي (`ticks`) دون إمكانية الفشل.
    fn now(&self) -> u64;
}

impl<C: TickClock + ?Sized> TickClock for &C {
    #[inline]
    fn now(&self) -> u64 {
        (**self).now()
    }
}

/// يحوّل طابع [`SystemTime`] إلى ثوانٍ منذ `UNIX_EPOCH` بفشل مغلق ([`ClockError::BeforeUnixEpoch`])
/// إذا كان الوقت يسبق عام 1970 دون `panic!` ودون السقوط إلى `0`.
#[inline]
pub fn system_time_to_unix_secs(now: SystemTime) -> Result<u64, ClockError> {
    now.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| ClockError::BeforeUnixEpoch)
}

/// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني اعتمادًا على ساعة النظام الحقيقية
/// ([`SystemTime::now()`]) ويفشل مغلقًا بإرجاع [`ClockError`] إذا سبقت الساعة حقبة Unix.
#[inline]
pub fn current_unix_secs() -> Result<u64, ClockError> {
    SystemClock.now_unix_secs()
}

/// ساعة النظام الجدارية الحقيقية المعتمدة على [`SystemTime::now()`] بفشل مغلق.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[inline]
    fn now_unix_secs(&self) -> Result<u64, ClockError> {
        system_time_to_unix_secs(SystemTime::now())
    }
}

/// ساعة حتمية قابلة للضبط والتقديم للاختبارات القابلة لإعادة الإنتاج دون الاعتماد على ساعة النظام.
#[derive(Debug)]
pub struct FixedClock {
    now_unix: AtomicU64,
}

impl FixedClock {
    /// ينشئ ساعة حتمية مضبوطة على الطابع الزمني `now_unix` بالثواني.
    #[inline]
    pub const fn new(now_unix: u64) -> Self {
        Self {
            now_unix: AtomicU64::new(now_unix),
        }
    }

    /// يعيد القيمة الحالية المضبوطة في الساعة بالثواني.
    #[inline]
    pub fn now(&self) -> u64 {
        self.now_unix.load(Ordering::Relaxed)
    }

    /// يضبط الساعة الحتمية على طابع زمني جديد `now_unix` بالثواني.
    #[inline]
    pub fn set(&self, now_unix: u64) {
        self.now_unix.store(now_unix, Ordering::Relaxed);
    }

    /// يقدّم الساعة الحتمية بمقدار `delta_secs` ثانية بحساب مُشبَع (`saturating_add`)
    /// ويعيد القيمة الجديدة.
    pub fn advance(&self, delta_secs: u64) -> u64 {
        let mut updated = 0;
        let _ = self
            .now_unix
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                updated = current.saturating_add(delta_secs);
                Some(updated)
            });
        updated
    }
}

impl Clock for FixedClock {
    #[inline]
    fn now_unix_secs(&self) -> Result<u64, ClockError> {
        Ok(self.now())
    }
}

/// ساعة اختبارية تفشل مغلقًا دائمًا بإرجاع [`ClockError`] محدَّد للتحقق من مسارات أخطاء الساعة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailingClock {
    error: ClockError,
}

impl FailingClock {
    /// ينشئ ساعة تفشل دائمًا بالخطأ `error`.
    #[inline]
    pub const fn new(error: ClockError) -> Self {
        Self { error }
    }

    /// ينشئ ساعة تفشل دائمًا بخطأ [`ClockError::BeforeUnixEpoch`].
    #[inline]
    pub const fn before_unix_epoch() -> Self {
        Self::new(ClockError::BeforeUnixEpoch)
    }

    /// ينشئ ساعة تفشل دائمًا بخطأ [`ClockError::Unavailable`].
    #[inline]
    pub const fn unavailable() -> Self {
        Self::new(ClockError::Unavailable)
    }
}

impl Clock for FailingClock {
    #[inline]
    fn now_unix_secs(&self) -> Result<u64, ClockError> {
        Err(self.error)
    }
}

/// علامة مائية زمنية رتيبة غير متناقصة (`Monotonic Watermark`) تحمي جداول `TTL` من تراجع ساعة النظام.
///
/// ترصد الطوابع الزمنية الخام بتوقيت Unix وتعيد دائمًا أعلى طابع مرصود حتى الآن، وتحسب مواعيد
/// الانتهاء المستقبلية بفشل مغلق عبر [`FutureDeadline`] ودالتي [`Self::try_expires_at_unix`]
/// و[`Self::try_observe_with_ttl`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MonotonicWatermark {
    last_seen: Option<u64>,
}

impl MonotonicWatermark {
    /// ينشئ علامة مائية رتيبة فارغة لم ترصد أي طابع زمني بعد.
    #[inline]
    pub const fn new() -> Self {
        Self { last_seen: None }
    }

    /// ينشئ علامة مائية رتيبة مبدئية مضبوطة على الطابع الزمني `initial_unix`.
    #[inline]
    pub const fn with_initial(initial_unix: u64) -> Self {
        Self {
            last_seen: Some(initial_unix),
        }
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub const fn current(&self) -> Option<u64> {
        self.last_seen
    }

    /// يعيد الطابع الزمني الفعّال غير المتناقص (`max(watermark, raw_now_unix)`) دون تعديل العلامة المائية.
    #[inline]
    pub const fn effective_now(&self, raw_now_unix: u64) -> u64 {
        match self.last_seen {
            Some(prev) if prev > raw_now_unix => prev,
            _ => raw_now_unix,
        }
    }

    /// يرصد الطابع الزمني الخام `raw_now_unix` ويحدّث العلامة الرتيبة ويعيد قيمتها غير المتناقصة.
    #[inline]
    pub fn observe(&mut self, raw_now_unix: u64) -> u64 {
        let watermark = self.effective_now(raw_now_unix);
        self.last_seen = Some(watermark);
        watermark
    }

    /// يحسب موعد انتهاء مستقبليًا مُتحقَّقًا منه ([`FutureDeadline`]) انطلاقًا من العلامة الرتيبة الحالية
    /// باستخدام `checked_add(ttl_secs.max(1))`، ويفشل مغلقًا بـ [`ClockError::ClockOverflow`] عند الفيضان.
    #[inline]
    pub fn try_expires_at_unix(&self, ttl_secs: u64) -> Result<FutureDeadline, ClockError> {
        FutureDeadline::after(self.last_seen.unwrap_or(0), ttl_secs.max(1))
            .ok_or(ClockError::ClockOverflow)
    }

    /// يرصد `raw_now_unix` ويعيد الزوج `(watermark, FutureDeadline)` المشتق من العلامة الرتيبة نفسها
    /// عبر جمع مُتحقَّق منه، ويفشل مغلقًا بـ [`ClockError::ClockOverflow`] عند تجاوز `u64::MAX`
    /// دون تعديل العلامة المائية عند الفشل.
    #[inline]
    pub fn try_observe_with_ttl(
        &mut self,
        raw_now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(u64, FutureDeadline), ClockError> {
        let candidate = self.effective_now(raw_now_unix);
        let deadline =
            FutureDeadline::after(candidate, ttl_secs.max(1)).ok_or(ClockError::ClockOverflow)?;
        self.last_seen = Some(candidate);
        Ok((candidate, deadline))
    }

    /// يرصد `raw_now_unix` ويحدّث العلامة الرتيبة فقط إذا أمكن تمثيل أفق زمني قدره
    /// `min_ttl_horizon.max(1)` دون فيضان `u64::MAX`، وإلا يفشل مغلقًا بـ [`ClockError::ClockOverflow`]
    /// دون تعديل العلامة المائية.
    #[inline]
    pub fn try_observe_with_horizon(
        &mut self,
        raw_now_unix: u64,
        min_ttl_horizon: u64,
    ) -> Result<u64, ClockError> {
        self.try_observe_with_ttl(raw_now_unix, min_ttl_horizon)
            .map(|(watermark, _)| watermark)
    }

    /// يجهّز حارس تثبيت مرحليًا يحسب الطابع الفعّال دون تعديل العلامة المائية حتى استدعاء [`PendingWatermarkGuard::commit`].
    #[inline]
    pub fn stage(&mut self, raw_now_unix: u64) -> PendingWatermarkGuard<'_> {
        let effective_now = self.effective_now(raw_now_unix);
        PendingWatermarkGuard {
            watermark: self,
            effective_now,
        }
    }
}

/// حارس تثبيت مرحلي لـ [`MonotonicWatermark`] يحسب `effective_now` عند الإنشاء ولا يقدّم العلامة المائية
/// إلا عند استدعاء [`Self::commit`]؛ إسقاط الحارس عند أي خطأ مبكر يُبقي العلامة المائية دون تغيير.
#[must_use = "drop without commit leaves the monotonic watermark unchanged"]
#[derive(Debug)]
pub struct PendingWatermarkGuard<'a> {
    watermark: &'a mut MonotonicWatermark,
    effective_now: u64,
}

impl PendingWatermarkGuard<'_> {
    /// يعيد الطابع الزمني الفعّال المحسوب عند التجهيز دون تعديل العلامة المائية.
    #[inline]
    pub const fn effective_now(&self) -> u64 {
        self.effective_now
    }

    /// يحسب موعد انتهاء مستقبليًا مُتحقَّقًا منه انطلاقًا من `effective_now` دون تعديل العلامة المائية.
    #[inline]
    pub fn try_deadline(&self, ttl_secs: u64) -> Result<FutureDeadline, ClockError> {
        FutureDeadline::after(self.effective_now, ttl_secs).ok_or(ClockError::ClockOverflow)
    }

    /// يثبّت الطابع الفعّال في العلامة المائية الرتيبة ويستهلك الحارس.
    #[inline]
    pub fn commit(self) -> u64 {
        self.watermark.observe(self.effective_now)
    }
}

/// علامة مائية زمنية رتيبة ذرّية (`AtomicMonotonicWatermark`) مبنية فوق [`AtomicU64`]
/// تتيح تقديم العلامة الرتيبة عبر مرجع مشترك (`&self`) باستخدام `fetch_max(..., Ordering::AcqRel)`
/// دون الحاجة إلى `&mut self` أو ترقية أقفال القراءة.
#[derive(Debug, Default)]
pub struct AtomicMonotonicWatermark {
    observed: AtomicBool,
    last_seen: AtomicU64,
}

impl AtomicMonotonicWatermark {
    /// ينشئ علامة مائية رتيبة ذرّية فارغة لم ترصد أي طابع زمني بعد.
    #[inline]
    pub const fn new() -> Self {
        Self {
            observed: AtomicBool::new(false),
            last_seen: AtomicU64::new(0),
        }
    }

    /// ينشئ علامة مائية رتيبة ذرّية مبدئية مضبوطة على الطابع الزمني `initial_unix`.
    #[inline]
    pub const fn with_initial(initial_unix: u64) -> Self {
        Self {
            observed: AtomicBool::new(true),
            last_seen: AtomicU64::new(initial_unix),
        }
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub fn current(&self) -> Option<u64> {
        if self.observed.load(Ordering::Acquire) {
            Some(self.last_seen.load(Ordering::Acquire))
        } else {
            None
        }
    }

    /// يعيد الطابع الزمني الفعّال غير المتناقص (`max(watermark, raw_now_unix)`) دون تعديل العلامة المائية.
    #[inline]
    pub fn effective_now(&self, raw_now_unix: u64) -> u64 {
        self.last_seen.load(Ordering::Acquire).max(raw_now_unix)
    }

    /// يرصد `raw_now_unix` ذرّيًا عبر `fetch_max(..., Ordering::AcqRel)` ويعيد العلامة غير المتناقصة.
    #[inline]
    pub fn observe(&self, raw_now_unix: u64) -> u64 {
        let prev = self.last_seen.fetch_max(raw_now_unix, Ordering::AcqRel);
        self.observed.store(true, Ordering::Release);
        prev.max(raw_now_unix)
    }

    /// يحسب موعد انتهاء مستقبليًا مُتحقَّقًا منه ([`FutureDeadline`]) انطلاقًا من العلامة الرتيبة الحالية
    /// ويفشل مغلقًا بـ [`ClockError::ClockOverflow`] عند تجاوز `u64::MAX`.
    #[inline]
    pub fn try_expires_at_unix(&self, ttl_secs: u64) -> Result<FutureDeadline, ClockError> {
        let now = self.last_seen.load(Ordering::Acquire);
        FutureDeadline::after(now, ttl_secs.max(1)).ok_or(ClockError::ClockOverflow)
    }

    /// يرصد `raw_now_unix` ذرّيًا ويعيد الزوج `(watermark, FutureDeadline)` المشتق من العلامة الرتيبة
    /// ويفشل مغلقًا بـ [`ClockError::ClockOverflow`] عند تجاوز `u64::MAX` دون تعديل العلامة المائية.
    #[inline]
    pub fn try_observe_with_ttl(
        &self,
        raw_now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(u64, FutureDeadline), ClockError> {
        let ttl = ttl_secs.max(1);
        let mut current = self.last_seen.load(Ordering::Acquire);
        loop {
            let candidate = current.max(raw_now_unix);
            let deadline =
                FutureDeadline::after(candidate, ttl).ok_or(ClockError::ClockOverflow)?;
            if candidate == current {
                self.observed.store(true, Ordering::Release);
                return Ok((candidate, deadline));
            }
            match self.last_seen.compare_exchange_weak(
                current,
                candidate,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.observed.store(true, Ordering::Release);
                    return Ok((candidate, deadline));
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// يرصد `raw_now_unix` ذرّيًا ويحدّث العلامة الرتيبة فقط إذا أمكن تمثيل أفق زمني قدره
    /// `min_ttl_horizon.max(1)` دون فيضان `u64::MAX`، وإلا يفشل مغلقًا بـ [`ClockError::ClockOverflow`]
    /// دون تعديل العلامة المائية.
    #[inline]
    pub fn try_observe_with_horizon(
        &self,
        raw_now_unix: u64,
        min_ttl_horizon: u64,
    ) -> Result<u64, ClockError> {
        self.try_observe_with_ttl(raw_now_unix, min_ttl_horizon)
            .map(|(watermark, _)| watermark)
    }

    /// يجهّز حارس تثبيت مرحليًا يحسب الطابع الفعّال دون تعديل العلامة المائية الذرّية حتى [`PendingAtomicWatermarkGuard::commit`].
    #[inline]
    pub fn stage(&self, raw_now_unix: u64) -> PendingAtomicWatermarkGuard<'_> {
        let effective_now = self.effective_now(raw_now_unix);
        PendingAtomicWatermarkGuard {
            watermark: self,
            effective_now,
        }
    }
}

/// حارس تثبيت مرحلي لـ [`AtomicMonotonicWatermark`] لا يقدّم العلامة المائية الذرّية إلا عند [`Self::commit`].
#[must_use = "drop without commit leaves the atomic monotonic watermark unchanged"]
#[derive(Debug)]
pub struct PendingAtomicWatermarkGuard<'a> {
    watermark: &'a AtomicMonotonicWatermark,
    effective_now: u64,
}

impl PendingAtomicWatermarkGuard<'_> {
    /// يعيد الطابع الزمني الفعّال المحسوب عند التجهيز دون تعديل العلامة المائية.
    #[inline]
    pub const fn effective_now(&self) -> u64 {
        self.effective_now
    }

    /// يحسب موعد انتهاء مستقبليًا مُتحقَّقًا منه انطلاقًا من `effective_now` دون تعديل العلامة المائية.
    #[inline]
    pub fn try_deadline(&self, ttl_secs: u64) -> Result<FutureDeadline, ClockError> {
        FutureDeadline::after(self.effective_now, ttl_secs).ok_or(ClockError::ClockOverflow)
    }

    /// يثبّت الطابع الفعّال ذرّيًا في العلامة المائية الرتيبة ويستهلك الحارس.
    #[inline]
    pub fn commit(self) -> u64 {
        self.watermark.observe(self.effective_now)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn system_time_to_unix_secs_handles_epoch_post_epoch_and_pre_epoch() {
        assert_eq!(system_time_to_unix_secs(UNIX_EPOCH), Ok(0));

        let post_epoch = UNIX_EPOCH + Duration::from_secs(1_700_000_123);
        assert_eq!(system_time_to_unix_secs(post_epoch), Ok(1_700_000_123));

        if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
            assert_eq!(
                system_time_to_unix_secs(pre_epoch),
                Err(ClockError::BeforeUnixEpoch)
            );
        }
    }

    #[test]
    fn current_unix_secs_and_system_clock_return_positive_timestamp() {
        let now = current_unix_secs().expect("system wall clock must be available");
        assert!(now > 0);
        let sys_now = SystemClock
            .now_unix_secs()
            .expect("SystemClock must return current timestamp");
        assert!(sys_now >= now);
    }

    #[test]
    fn fixed_clock_sets_advances_and_saturates_without_wrapping() {
        let clock = FixedClock::new(1_000);
        assert_eq!(clock.now_unix_secs(), Ok(1_000));

        clock.set(2_500);
        assert_eq!(clock.now_unix_secs(), Ok(2_500));

        assert_eq!(clock.advance(60), 2_560);
        assert_eq!(clock.now(), 2_560);

        clock.set(u64::MAX - 5);
        assert_eq!(clock.advance(10), u64::MAX);
        assert_eq!(clock.now_unix_secs(), Ok(u64::MAX));
    }

    #[test]
    fn failing_clock_returns_configured_error_and_displays_message() {
        let pre = FailingClock::before_unix_epoch();
        assert_eq!(pre.now_unix_secs(), Err(ClockError::BeforeUnixEpoch));
        assert!(
            ClockError::BeforeUnixEpoch
                .to_string()
                .contains("Unix epoch")
        );

        let unavailable = FailingClock::unavailable();
        assert_eq!(unavailable.now_unix_secs(), Err(ClockError::Unavailable));
        assert!(ClockError::Unavailable.to_string().contains("unavailable"));
    }

    #[test]
    fn tick_clock_supports_infallible_monotonic_reads_and_references() {
        struct SimpleTickClock(u64);

        impl TickClock for SimpleTickClock {
            fn now(&self) -> u64 {
                self.0
            }
        }

        fn read_ticks(clock: &impl TickClock) -> u64 {
            clock.now()
        }

        let clock = SimpleTickClock(42);
        assert_eq!(clock.now(), 42);
        assert_eq!(read_ticks(&clock), 42);
        let clock_ref = &clock;
        assert_eq!(read_ticks(&clock_ref), 42);
    }

    #[test]
    fn monotonic_watermark_try_observe_with_ttl_does_not_poison_on_overflow() {
        let mut fresh = MonotonicWatermark::new();
        assert_eq!(
            fresh.try_observe_with_ttl(u64::MAX, 10),
            Err(ClockError::ClockOverflow)
        );
        assert_eq!(fresh.current(), None);

        let mut wm = MonotonicWatermark::with_initial(1_000);
        assert_eq!(
            wm.try_observe_with_ttl(u64::MAX, 10),
            Err(ClockError::ClockOverflow)
        );
        assert_eq!(wm.current(), Some(1_000));
        assert_eq!(
            wm.try_observe_with_ttl(u64::MAX - 9, 10),
            Err(ClockError::ClockOverflow)
        );
        assert_eq!(wm.current(), Some(1_000));

        let (obs, deadline) = wm.try_observe_with_ttl(1_050, 10).unwrap();
        assert_eq!(obs, 1_050);
        assert_eq!(deadline.as_unix(), 1_060);
        assert_eq!(wm.current(), Some(1_050));
    }

    #[test]
    fn atomic_monotonic_watermark_try_observe_with_ttl_does_not_poison_on_overflow() {
        let fresh = AtomicMonotonicWatermark::new();
        assert_eq!(
            fresh.try_observe_with_ttl(u64::MAX, 10),
            Err(ClockError::ClockOverflow)
        );
        assert_eq!(fresh.current(), None);

        let wm = AtomicMonotonicWatermark::with_initial(2_000);
        assert_eq!(
            wm.try_observe_with_ttl(u64::MAX, 10),
            Err(ClockError::ClockOverflow)
        );
        assert_eq!(wm.current(), Some(2_000));
        assert_eq!(
            wm.try_observe_with_ttl(u64::MAX - 9, 10),
            Err(ClockError::ClockOverflow)
        );
        assert_eq!(wm.current(), Some(2_000));

        let (obs, deadline) = wm.try_observe_with_ttl(1_500, 10).unwrap();
        assert_eq!(obs, 2_000);
        assert_eq!(deadline.as_unix(), 2_010);
        assert_eq!(wm.current(), Some(2_000));
    }
}
