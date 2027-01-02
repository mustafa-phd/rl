//! إعدادات وأخطاء مخزن التكافؤ ([`IdempotencyConfig`] و[`IdempotencyError`]).

use std::error::Error;
use std::fmt;

use ttl_store::ClockError;

/// السقف الافتراضي لعدد الطلبات الجارية (`InFlight`) المتزامنة.
pub const DEFAULT_MAX_INFLIGHT_IDEMPOTENCY: usize = 1_024;

/// السقف الافتراضي لعدد الاستجابات المكتملة (`Completed`) المخزّنة للإعادة.
pub const DEFAULT_MAX_COMPLETED_IDEMPOTENCY: usize = 4_096;

/// المهلة الافتراضية بالثواني لبقاء مفتاح في حالة `InFlight` قبل تحريره تلقائيًا.
pub const DEFAULT_INFLIGHT_TTL_SECS: u64 = 60;

/// المهلة الافتراضية بالثواني للاحتفاظ باستجابة مكتملة في `Completed`.
pub const DEFAULT_COMPLETED_TTL_SECS: u64 = 600;

/// إعدادات السعة والمهل الزمنية لمخزن [`crate::IdempotencyStore`].
///
/// جميع الحقول خاصة لمنع البناء المباشر بقيم صفرية أو غير صالحة؛ استخدم [`Self::try_new`]
/// ومُعدِّلات `try_with_*` التي تفرض أن تكون السعات والمهل أكبر من صفر.
///
/// ```compile_fail,E0451
/// use idempotency_primitives::IdempotencyConfig;
///
/// let _forged = IdempotencyConfig {
///     max_inflight: 0,
///     max_completed: 0,
///     inflight_ttl_secs: 0,
///     completed_ttl_secs: 0,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotencyConfig {
    max_inflight: usize,
    max_completed: usize,
    inflight_ttl_secs: u64,
    completed_ttl_secs: u64,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            max_inflight: DEFAULT_MAX_INFLIGHT_IDEMPOTENCY,
            max_completed: DEFAULT_MAX_COMPLETED_IDEMPOTENCY,
            inflight_ttl_secs: DEFAULT_INFLIGHT_TTL_SECS,
            completed_ttl_secs: DEFAULT_COMPLETED_TTL_SECS,
        }
    }
}

impl IdempotencyConfig {
    /// ينشئ إعدادًا موحّد السعة والمهلة للجدولين (`inflight` و`completed`) بعد التحقق من أن القيم أكبر من صفر.
    pub const fn try_new(max_entries: usize, ttl_secs: u64) -> Result<Self, IdempotencyError> {
        if max_entries == 0 || ttl_secs == 0 {
            return Err(IdempotencyError::InvalidConfig);
        }
        Ok(Self {
            max_inflight: max_entries,
            max_completed: max_entries,
            inflight_ttl_secs: ttl_secs,
            completed_ttl_secs: ttl_secs,
        })
    }

    /// يضبط السقف الأقصى لجدول الطلبات الجارية (`inflight`) بشرط أن يكون أكبر من صفر.
    pub const fn try_with_max_inflight(
        mut self,
        max_inflight: usize,
    ) -> Result<Self, IdempotencyError> {
        if max_inflight == 0 {
            return Err(IdempotencyError::InvalidConfig);
        }
        self.max_inflight = max_inflight;
        Ok(self)
    }

    /// يضبط السقف الأقصى لجدول الاستجابات المكتملة (`completed`) بشرط أن يكون أكبر من صفر.
    pub const fn try_with_max_completed(
        mut self,
        max_completed: usize,
    ) -> Result<Self, IdempotencyError> {
        if max_completed == 0 {
            return Err(IdempotencyError::InvalidConfig);
        }
        self.max_completed = max_completed;
        Ok(self)
    }

    /// يضبط مهلة `TTL` بالثواني لحجوزات `inflight` بشرط أن تكون أكبر من صفر.
    pub const fn try_with_inflight_ttl_secs(
        mut self,
        inflight_ttl_secs: u64,
    ) -> Result<Self, IdempotencyError> {
        if inflight_ttl_secs == 0 {
            return Err(IdempotencyError::InvalidConfig);
        }
        self.inflight_ttl_secs = inflight_ttl_secs;
        Ok(self)
    }

    /// يضبط مهلة `TTL` بالثواني للاستجابات المخزّنة في `completed` بشرط أن تكون أكبر من صفر.
    pub const fn try_with_completed_ttl_secs(
        mut self,
        completed_ttl_secs: u64,
    ) -> Result<Self, IdempotencyError> {
        if completed_ttl_secs == 0 {
            return Err(IdempotencyError::InvalidConfig);
        }
        self.completed_ttl_secs = completed_ttl_secs;
        Ok(self)
    }

    /// يعيد السقف الأقصى لجدول الطلبات الجارية (`inflight`).
    pub const fn max_inflight(&self) -> usize {
        self.max_inflight
    }

    /// يعيد السقف الأقصى لجدول الاستجابات المكتملة (`completed`).
    pub const fn max_completed(&self) -> usize {
        self.max_completed
    }

    /// يعيد مهلة `TTL` بالثواني لحجوزات `inflight`.
    pub const fn inflight_ttl_secs(&self) -> u64 {
        self.inflight_ttl_secs
    }

    /// يعيد مهلة `TTL` بالثواني للاستجابات المخزّنة في `completed`.
    pub const fn completed_ttl_secs(&self) -> u64 {
        self.completed_ttl_secs
    }
}

/// أخطاء عمليات مخزن [`crate::IdempotencyStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdempotencyError {
    /// إعدادات السعة أو المهلة الزمنية غير صالحة (تساوي صفرًا).
    InvalidConfig,
    /// المفتاح محجوز حاليًا لطلب متزامن بنفس بصمة الحمولة (`409 Conflict`).
    InFlightConflict,
    /// أُعيد استخدام المفتاح ببصمة حمولة مختلفة (`409`/`422`).
    PayloadMismatch,
    /// امتلأ جدول `inflight` النشط ولا يمكن طرد الحجوزات الجارية (`503 Service Unavailable`).
    CapacityExceeded,
    /// انتهت صلاحية التذكرة أو استُبدل المفتاح بجيل أحدث أو أُكمل مسبقًا.
    StaleLease,
    /// فشلت الساعة الجدارية في توفير طابع زمني صالح (فشل مغلق).
    Clock(ClockError),
    /// تعذّر الحصول على عشوائية النظام لتهيئة معمّي المفاتيح.
    RandomnessUnavailable(getrandom::Error),
    /// تسمّم قفل مخزن التكافؤ بعد ذعر خيط آخر أثناء التعديل (فشل مغلق).
    StatePoisoned,
}

impl fmt::Display for IdempotencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => {
                f.write_str("idempotency config capacities and TTLs must be greater than zero")
            }
            Self::InFlightConflict => {
                f.write_str("idempotency key is currently locked by an in-flight request")
            }
            Self::PayloadMismatch => {
                f.write_str("idempotency key reused with a different request payload")
            }
            Self::CapacityExceeded => f.write_str(
                "idempotency inflight capacity exceeded; retry after active keys expire",
            ),
            Self::StaleLease => {
                f.write_str("idempotency lease is stale, expired, or no longer in-flight")
            }
            Self::Clock(err) => write!(f, "idempotency clock error: {err}"),
            Self::RandomnessUnavailable(err) => {
                write!(
                    f,
                    "OS CSPRNG unavailable for idempotency key blinder: {err}"
                )
            }
            Self::StatePoisoned => f.write_str("idempotency store lock poisoned"),
        }
    }
}

impl Error for IdempotencyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Clock(err) => Some(err),
            Self::RandomnessUnavailable(err) => Some(err),
            Self::InvalidConfig
            | Self::InFlightConflict
            | Self::PayloadMismatch
            | Self::CapacityExceeded
            | Self::StaleLease
            | Self::StatePoisoned => None,
        }
    }
}

impl From<ClockError> for IdempotencyError {
    fn from(err: ClockError) -> Self {
        Self::Clock(err)
    }
}

impl From<getrandom::Error> for IdempotencyError {
    fn from(err: getrandom::Error) -> Self {
        Self::RandomnessUnavailable(err)
    }
}
