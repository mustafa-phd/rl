//! # مشروع المرحلة للمستوى 2: خط أنابيب نشر وتدقيق محصَّن بـ `Typestate`
//!
//! يدمج هذا المشروع غير المحلول جميع محاور المستوى 2 بصفر تبعيات خارجية:
//! 1. **`ReleaseId` (`Newtype` + `#[repr(transparent)]` + `NonZeroU64`):** فجوة صفرية تجعل `Option<ReleaseId>` بـ 8 بايت فقط.
//! 2. **`DeployTicket<State>` (`Sealed Typestate` + `PhantomData<fn() -> State>` + `Debug` يدوي):**
//!    انتقال خطي أفيني `Draft -> Approved -> Deployed -> RolledBack` بلا تسرّب `!Send` أو قيد `State: Debug`.
//! 3. **`normalize_env_tag` (`Result<Cow<'a, str>, DeployError>`):** تطبيع وتحقق صارم لوسوم بيئات النشر (ASCII kebab-case) بصفر تخصيص للوسم الجاهز، ورفض المحارف غير الآمنة.
//! 4. **`AuditSink` (`dyn Trait` + `where Self: Sized`) و `MemoryAuditSink` (`RefCell`):**
//!    تسجيل تدقيق ديناميكي عبر `&dyn AuditSink` مع تعديل داخلي آمن في خيط واحد.
//! 5. **`ReleaseLedger` (`BTreeMap` + `HashMap` + `Iterator` كسول):**
//!    فهرسة مرتّبة بلا تكرار، عدّ لكل بيئة، واستعلام مجال وتلخيص كسول دون تخصيصات وسيطة.
//!
//! # إثبات `Typestate` لمسار النشر وقت الترجمة (`compile_fail` doctests)
//!
//! ## 1. استحالة النشر (`deploy`) من حالة `Draft` قبل الاعتماد (`approve`)
//! ```compile_fail,E0599
//! use ex_02_typestate::milestone::{DeployError, DeployTicket, MemoryAuditSink, ReleaseId};
//!
//! fn main() -> Result<(), DeployError> {
//!     let sink = MemoryAuditSink::new();
//!     let draft = DeployTicket::new(ReleaseId::new(1)?, "payments", "prod-eu", 10)?;
//!     // ❌ خطأ ترجمة E0599: `deploy` غير معرّفة على `DeployTicket<Draft>`
//!     let _ = draft.deploy(&sink);
//!     Ok(())
//! }
//! ```
//!
//! ## 2. استحالة التراجع (`rollback`) من حالة `Approved` قبل النشر الفعلي (`deploy`)
//! ```compile_fail,E0599
//! use ex_02_typestate::milestone::{DeployError, DeployTicket, MemoryAuditSink, ReleaseId};
//!
//! fn main() -> Result<(), DeployError> {
//!     let sink = MemoryAuditSink::new();
//!     let approved = DeployTicket::new(ReleaseId::new(2)?, "payments", "prod-eu", 10)?
//!         .approve("eng_sara", &sink)?;
//!     // ❌ خطأ ترجمة E0599: `rollback` غير معرّفة على `DeployTicket<Approved>`
//!     let _ = approved.rollback("premature", &sink);
//!     Ok(())
//! }
//! ```
//!
//! ## 3. استحالة تسجيل تذكرة غير منشورة (`Draft`) في `ReleaseLedger::record_deployed`
//! ```compile_fail,E0308
//! use ex_02_typestate::milestone::{DeployError, DeployTicket, ReleaseId, ReleaseLedger};
//!
//! fn main() -> Result<(), DeployError> {
//!     let mut ledger = ReleaseLedger::new();
//!     let draft = DeployTicket::new(ReleaseId::new(3)?, "auth-api", "prod-eu", 20)?;
//!     // ❌ خطأ ترجمة E0308: `record_deployed` تتطلب `&DeployTicket<Deployed>` لا `&DeployTicket<Draft>`
//!     let _ = ledger.record_deployed(&draft);
//!     Ok(())
//! }
//! ```
//!
//! ## 4. استحالة تزوير `DeployTicket<Deployed>` مباشرةً من خارج الحزمة
//! ```compile_fail,E0451
//! use std::marker::PhantomData;
//! use ex_02_typestate::milestone::{DeployError, DeployTicket, Deployed, ReleaseId};
//!
//! fn main() -> Result<(), DeployError> {
//!     // ❌ خطأ ترجمة E0451: حقول `DeployTicket` خاصة ولا يمكن بناؤها مباشرةً لتجاوز الاعتماد
//!     let _forged: DeployTicket<Deployed> = DeployTicket {
//!         id: ReleaseId::new(4)?,
//!         service: String::from("payments"),
//!         env: String::from("prod-eu"),
//!         weight: 10,
//!         approver: Some(String::from("eng_fake")),
//!         _state: PhantomData,
//!     };
//!     Ok(())
//! }
//! ```
//!
//! ## 5. استحالة اختراع حالة تذكرة خارجية لسمة `TicketState` المختومة
//! ```compile_fail,E0277
//! use ex_02_typestate::milestone::TicketState;
//!
//! struct ForgedTicketState;
//! // ❌ خطأ ترجمة E0277: `TicketState` مختومة عبر `mod sealed` الخاص
//! impl TicketState for ForgedTicketState {}
//!
//! fn main() {}
//! ```

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;

/// أخطاء خط أنابيب النشر والتدقيق.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployError {
    InvalidReleaseId,
    EmptyService,
    EmptyEnv,
    InvalidEnvTag,
    InvalidApprover,
    EmptyRollbackReason,
    DuplicateRelease(ReleaseId),
}

/// معرّف إصدار موجب مضغوط بفجوة `NonZeroU64` (`size_of::<Option<ReleaseId>>() == 8`).
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_02_typestate::milestone::ReleaseId;
/// use std::num::NonZeroU64;
///
/// fn forge() -> ReleaseId {
///     ReleaseId { 0: NonZeroU64::new(1).unwrap() }
/// }
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseId(NonZeroU64);

impl ReleaseId {
    /// أنشئ معرّف إصدار صالحًا (`raw > 0`)، أو أعد `Err(DeployError::InvalidReleaseId)` عند `0`.
    pub fn new(_raw: u64) -> Result<Self, DeployError> {
        todo!("أنشئ ReleaseId صالحًا وارفض القيمة الصفرية")
    }

    /// أعد القيمة الرقمية للمعرّف.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// طبّع وتحقق من وسم بيئة النشر إلى صيغة معيارية آمنة (`ASCII kebab-case`) بصفر تخصيص إذا كان جاهزًا أصلًا.
///
/// العقد:
/// 1. أزل المسافات الطرفية، ثم حوّل أي تسلسل داخلي من المسافات أو الشرطات السفلية (`_`) أو الشرطات (`-`)
///    إلى شرطة مفردة `'-'` مع إزالة أي شرطات في البداية أو النهاية.
/// 2. حوّل أحرف ASCII الكبيرة (`A..=Z`) إلى صغيرة (`a..=z`).
/// 3. يُسمح فقط بأحرف ASCII الصغيرة (`a..=z`) والأرقام (`0..=9`) والشرطة (`'-'`) كفاصل؛
///    ارفض أي محرف غير مسموح (مثل `'/'` أو `';'` أو محارف غير ASCII) بـ `Err(DeployError::InvalidEnvTag)`.
/// 4. إذا كان الناتج فارغًا بعد التنظيف (مثل `""` أو `"   "` أو `"---"` أو `" _ "` ) أعد `Err(DeployError::EmptyEnv)`.
/// 5. **مسار صفر تخصيص:** إذا كان `raw` مطابقًا بالفعل للصيغة المعيارية النهائية (غير فارغ، بلا مسافات أو شرطات
///    طرفية أو متتالية، وكل بايت فيه من `a..=z` أو `0..=9` أو `'-'`)، أعد `Ok(Cow::Borrowed(raw))`
///    دون أي تخصيص على الـ Heap؛ وإلا أعد النسخة المطبَّعة داخل `Ok(Cow::Owned(...))`.
pub fn normalize_env_tag<'a>(_raw: &'a str) -> Result<Cow<'a, str>, DeployError> {
    todo!("طبّع وتحقق من وسم بيئة النشر إلى ASCII kebab-case بصفر تخصيص عند الجاهزية")
}

/// سمة تدقيق متوافقة مع `dyn` لتسجيل أحداث النشر عبر مرجع مشترك.
pub trait AuditSink {
    fn record(&self, event: &str);

    /// دالة مساعدة متاحة للأنواع الملموسة فقط ومستبعدة من `vtable` عبر `where Self: Sized`.
    fn record_tagged<T: fmt::Display>(&self, tag: T, detail: &str)
    where
        Self: Sized,
    {
        self.record(&format!("{tag}:{detail}"));
    }
}

/// مخزن تدقيق في الذاكرة يستخدم التعديل الداخلي (`RefCell`) لتنفيذ `AuditSink`.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    events: RefCell<Vec<String>>,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.events.borrow().clone()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, _event: &str) {
        todo!("سجّل الحدث في المخزن الداخلي عبر RefCell")
    }
}

mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة تحصر حالات تذكرة النشر في الحالات الشرعية فقط.
pub trait TicketState: sealed::Sealed {}

pub struct Draft(());
pub struct Approved(());
pub struct Deployed(());
pub struct RolledBack(());

impl sealed::Sealed for Draft {}
impl sealed::Sealed for Approved {}
impl sealed::Sealed for Deployed {}
impl sealed::Sealed for RolledBack {}

impl TicketState for Draft {}
impl TicketState for Approved {}
impl TicketState for Deployed {}
impl TicketState for RolledBack {}

/// تذكرة نشر محروسة بـ `Typestate` مختوم وحقول خاصة و `PhantomData<fn() -> State>`.
pub struct DeployTicket<State: TicketState> {
    id: ReleaseId,
    service: String,
    env: String,
    weight: u32,
    approver: Option<String>,
    _state: PhantomData<fn() -> State>,
}

/// تطبيق يدوي لـ `Debug` لا يفرض قيد `State: Debug` ويُظهر `id` و `service` و `env` دون حقول داخلية زائدة.
impl<State: TicketState> fmt::Debug for DeployTicket<State> {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("نفّذ fmt::Debug يدويًا لـ DeployTicket دون اشتراط State: Debug")
    }
}

impl<State: TicketState> DeployTicket<State> {
    pub fn id(&self) -> ReleaseId {
        self.id
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn env(&self) -> &str {
        &self.env
    }

    pub fn weight(&self) -> u32 {
        self.weight
    }

    pub fn approver(&self) -> Option<&str> {
        self.approver.as_deref()
    }
}

impl DeployTicket<Draft> {
    /// أنشئ تذكرة نشر جديدة في حالة `Draft`.
    ///
    /// العقد:
    /// - أزل المسافات الطرفية من `service` وارفضه إن كان فارغًا بـ `DeployError::EmptyService`.
    /// - طبّع وتحقق من `env` عبر `normalize_env_tag` ومرّر أخطاءه (`EmptyEnv` / `InvalidEnvTag`).
    pub fn new(
        _id: ReleaseId,
        _service: &str,
        _env: &str,
        _weight: u32,
    ) -> Result<Self, DeployError> {
        todo!("تحقّق من الحقول وأنشئ DeployTicket<Draft>")
    }

    /// اعتمد التذكرة وانقلها أفينيًا إلى `DeployTicket<Approved>` مع تسجيل حدث في `sink`.
    ///
    /// العقد:
    /// - أزل المسافات الطرفية من `approver`؛ ارفضه إن كان فارغًا أو لم يبدأ بـ `"eng_"` بـ `DeployError::InvalidApprover`.
    /// - سجّل في `sink` النص: `"approved:{id}:{approver}"`.
    pub fn approve(
        self,
        _approver: &str,
        _sink: &dyn AuditSink,
    ) -> Result<DeployTicket<Approved>, DeployError> {
        todo!("تحقّق من approver وسجّل في sink ثم انتقل إلى Approved")
    }
}

impl DeployTicket<Approved> {
    /// نفّذ النشر وانقل التذكرة إلى `DeployTicket<Deployed>` مع تسجيل الحدث في `sink`.
    ///
    /// العقد:
    /// - سجّل في `sink` النص: `"deployed:{id}:{env}:{service}"`.
    pub fn deploy(self, _sink: &dyn AuditSink) -> DeployTicket<Deployed> {
        todo!("سجّل حدث النشر في sink ثم انتقل إلى Deployed")
    }
}

impl DeployTicket<Deployed> {
    /// تراجع عن النشر وانقل التذكرة إلى `DeployTicket<RolledBack>` مع تسجيل السبب في `sink`.
    ///
    /// العقد:
    /// - أزل المسافات الطرفية من `reason` وارفضها إن كانت فارغة بـ `DeployError::EmptyRollbackReason`.
    /// - سجّل في `sink` النص: `"rollback:{id}:{reason}"`.
    pub fn rollback(
        self,
        _reason: &str,
        _sink: &dyn AuditSink,
    ) -> Result<DeployTicket<RolledBack>, DeployError> {
        todo!("تحقّق من السبب وسجّل في sink ثم انتقل إلى RolledBack")
    }
}

/// سجلّ إصدار منشور محفوظ داخل الفهرس.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub id: ReleaseId,
    pub service: String,
    pub env: String,
    pub weight: u32,
}

/// فهرس إصدارات يجمع `BTreeMap` (للاستعلام المرتّب بالمجال) و `HashMap` (لعدّ الإصدارات لكل بيئة).
#[derive(Debug, Default)]
pub struct ReleaseLedger {
    records: BTreeMap<ReleaseId, ReleaseRecord>,
    counts_by_env: HashMap<String, usize>,
}

impl ReleaseLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// أدرج تذكرة في حالة `Deployed` فقط داخل السجلّ، وارفض المعرّف المكرر بـ `DeployError::DuplicateRelease`.
    pub fn record_deployed(&mut self, _ticket: &DeployTicket<Deployed>) -> Result<(), DeployError> {
        let _ = (&self.records, &self.counts_by_env);
        todo!("أدرج السجلّ عبر Entry API وحدّث عدّاد البيئة")
    }

    /// أعد عدد الإصدارات المسجّلة لبيئة معيّنة (`0` إن لم توجد).
    pub fn env_count(&self, _env: &str) -> usize {
        todo!("أعد عدد الإصدارات للبيئة المطلوبة")
    }

    /// لخّص الإصدارات ضمن المجال الشامل `start..=end` التي يطابق سجلّها الشرط `predicate`
    /// بخط مكررات كسول يعيد `(العدد، مجموع الأوزان)`.
    ///
    /// العقد: إذا كان `start > end` أعد `(0, 0)` دون `panic!`.
    pub fn summarize_range<F>(
        &self,
        _start: ReleaseId,
        _end: ReleaseId,
        _predicate: F,
    ) -> (usize, u64)
    where
        F: Fn(&ReleaseRecord) -> bool,
    {
        todo!("نفّذ التلخيص الكسول على BTreeMap::range مع predicate")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    #[test]
    fn milestone_newtype_and_typestate_zero_cost_invariants() {
        assert_eq!(ReleaseId::new(0), Err(DeployError::InvalidReleaseId));
        let id = ReleaseId::new(42).expect("معرّف صالح");
        assert_eq!(id.get(), 42);

        assert_eq!(
            std::mem::size_of::<Option<ReleaseId>>(),
            std::mem::size_of::<u64>()
        );
        assert_eq!(std::mem::size_of::<Draft>(), 0);
        assert_eq!(std::mem::size_of::<Approved>(), 0);
        assert_eq!(std::mem::size_of::<Deployed>(), 0);
        assert_eq!(std::mem::size_of::<RolledBack>(), 0);
        assert_eq!(
            std::mem::size_of::<DeployTicket<Draft>>(),
            std::mem::size_of::<DeployTicket<Deployed>>()
        );

        struct NonSendNonDebug(#[expect(dead_code, reason = "علامة اختبار")] Rc<()>);
        impl sealed::Sealed for NonSendNonDebug {}
        impl TicketState for NonSendNonDebug {}

        use rl_test_utils::assert_send;
        fn assert_debug<T: fmt::Debug>() {}
        assert_send::<DeployTicket<NonSendNonDebug>>();
        assert_debug::<DeployTicket<NonSendNonDebug>>();

        let ticket = DeployTicket::new(id, "payments", "prod", 10).expect("تذكرة صالحة");
        let dbg = format!("{ticket:?}");
        assert!(dbg.contains("payments"));
        assert!(dbg.contains("prod"));
    }

    #[test]
    fn milestone_cow_normalization_borrows_clean_and_allocates_dirty() {
        let runtime_clean = String::from("prod-eu-1");
        let clean = normalize_env_tag(&runtime_clean).expect("وسم معياري جاهز");
        assert!(matches!(clean, Cow::Borrowed("prod-eu-1")));
        assert!(std::ptr::eq(clean.as_ref(), runtime_clean.as_str()));

        let dirty_spaces_and_underscores =
            normalize_env_tag("  Staging__US  02  ").expect("تطبيع صالح");
        assert!(matches!(dirty_spaces_and_underscores, Cow::Owned(ref s) if s == "staging-us-02"));

        let dirty_hyphens = normalize_env_tag("--Prod---EU--").expect("تقليص الشرطات");
        assert!(matches!(dirty_hyphens, Cow::Owned(ref s) if s == "prod-eu"));

        assert_eq!(normalize_env_tag(""), Err(DeployError::EmptyEnv));
        assert_eq!(normalize_env_tag("   "), Err(DeployError::EmptyEnv));
        assert_eq!(normalize_env_tag("---___  -"), Err(DeployError::EmptyEnv));

        // رفض المحارف غير الآمنة أو غير ASCII لمنع حقن الأوامر/المسارات في خط النشر
        assert_eq!(
            normalize_env_tag("prod;rm"),
            Err(DeployError::InvalidEnvTag)
        );
        assert_eq!(
            normalize_env_tag("prod/eu"),
            Err(DeployError::InvalidEnvTag)
        );
        assert_eq!(normalize_env_tag("ǅ-prod"), Err(DeployError::InvalidEnvTag));
    }

    #[test]
    fn milestone_typestate_lifecycle_and_dyn_audit_sink() {
        let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        milestone_ast
            .assert_non_exhaustive("src/milestone.rs", &["DeployError"])
            .expect("حارس #[non_exhaustive] على DeployError");
        milestone_ast
            .assert_newtype_private("src/milestone.rs", "ReleaseId")
            .expect("حارس خصوصية الحقل الداخلي في ReleaseId");

        let id = ReleaseId::new(7).unwrap();
        assert_eq!(
            DeployTicket::new(id, "   ", "prod", 5).unwrap_err(),
            DeployError::EmptyService
        );
        assert_eq!(
            DeployTicket::new(id, "auth", "  ", 5).unwrap_err(),
            DeployError::EmptyEnv
        );
        assert_eq!(
            DeployTicket::new(id, "auth", "prod;drop", 5).unwrap_err(),
            DeployError::InvalidEnvTag
        );

        let sink = MemoryAuditSink::new();
        sink.record_tagged("boot", "ready");

        let draft = DeployTicket::new(id, " auth-api ", " Prod ", 15).unwrap();
        assert_eq!(draft.service(), "auth-api");
        assert_eq!(draft.env(), "prod");
        assert_eq!(draft.approver(), None);

        let bad_approver = DeployTicket::new(id, "auth-api", "prod", 15).unwrap();
        assert_eq!(
            bad_approver.approve("alice", &sink).unwrap_err(),
            DeployError::InvalidApprover
        );

        let approved = draft.approve("  eng_sara  ", &sink).unwrap();
        assert_eq!(approved.approver(), Some("eng_sara"));

        let deployed = approved.deploy(&sink);
        assert_eq!(deployed.weight(), 15);

        let bad_rb = DeployTicket::new(ReleaseId::new(8).unwrap(), "billing", "prod", 3)
            .unwrap()
            .approve("eng_omar", &sink)
            .unwrap()
            .deploy(&sink);
        assert_eq!(
            bad_rb.rollback("   ", &sink).unwrap_err(),
            DeployError::EmptyRollbackReason
        );

        let _rolled = deployed.rollback("latency spike", &sink).unwrap();
        assert_eq!(
            sink.snapshot(),
            vec![
                "boot:ready",
                "approved:7:eng_sara",
                "deployed:7:prod:auth-api",
                "approved:8:eng_omar",
                "deployed:8:prod:billing",
                "rollback:7:latency spike",
            ]
        );
    }

    #[test]
    fn milestone_ledger_lazy_pipeline_and_range_summary() {
        let sink = MemoryAuditSink::new();
        let mut ledger = ReleaseLedger::new();

        let t1 = DeployTicket::new(ReleaseId::new(10).unwrap(), "api", "prod", 20)
            .unwrap()
            .approve("eng_a", &sink)
            .unwrap()
            .deploy(&sink);
        let t2 = DeployTicket::new(ReleaseId::new(20).unwrap(), "worker", "staging", 35)
            .unwrap()
            .approve("eng_a", &sink)
            .unwrap()
            .deploy(&sink);
        let t3 = DeployTicket::new(ReleaseId::new(30).unwrap(), "gateway", "prod", 50)
            .unwrap()
            .approve("eng_b", &sink)
            .unwrap()
            .deploy(&sink);

        ledger.record_deployed(&t1).unwrap();
        ledger.record_deployed(&t2).unwrap();
        ledger.record_deployed(&t3).unwrap();
        assert_eq!(
            ledger.record_deployed(&t1).unwrap_err(),
            DeployError::DuplicateRelease(ReleaseId::new(10).unwrap())
        );

        assert_eq!(ledger.env_count("prod"), 2);
        assert_eq!(ledger.env_count("staging"), 1);
        assert_eq!(ledger.env_count("dev"), 0);

        let (count, weight) = ledger.summarize_range(
            ReleaseId::new(10).unwrap(),
            ReleaseId::new(30).unwrap(),
            |rec| rec.env == "prod",
        );
        assert_eq!((count, weight), (2, 70));

        assert_eq!(
            ledger.summarize_range(
                ReleaseId::new(30).unwrap(),
                ReleaseId::new(10).unwrap(),
                |_| true
            ),
            (0, 0)
        );
    }
}
