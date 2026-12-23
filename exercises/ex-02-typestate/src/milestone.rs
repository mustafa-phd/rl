//! # مشروع المرحلة للمستوى 2: خط أنابيب نشر وتدقيق محصَّن بـ `Typestate`
//!
//! يدمج هذا المشروع غير المحلول جميع محاور المستوى 2 بصفر تبعيات خارجية:
//! 1. **`ReleaseId` (`Newtype` + `#[repr(transparent)]` + `NonZeroU64`):** فجوة صفرية تجعل `Option<ReleaseId>` بـ 8 بايت فقط.
//! 2. **`DeployTicket<State>` (`Sealed Typestate` + `PhantomData<fn() -> State>` + `Debug` يدوي):**
//!    انتقال خطي أفيني `Draft -> Approved -> Deployed -> RolledBack` بلا تسرّب `!Send` أو قيد `State: Debug`.
//! 3. **`normalize_env_tag` (`Cow<'a, str>`):** صفر تخصيص للبيئات النظيفة، وتخصيص فقط عند الحاجة للتطبيع.
//! 4. **`AuditSink` (`dyn Trait` + `where Self: Sized`) و `MemoryAuditSink` (`RefCell`):**
//!    تسجيل تدقيق ديناميكي عبر `&dyn AuditSink` مع تعديل داخلي آمن في خيط واحد.
//! 5. **`ReleaseLedger` (`BTreeMap` + `HashMap` + `Iterator` كسول):**
//!    فهرسة مرتّبة بلا تكرار، عدّ لكل بيئة، واستعلام مجال وتلخيص كسول دون تخصيصات وسيطة.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;

/// أخطاء خط أنابيب النشر والتدقيق.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployError {
    InvalidReleaseId,
    EmptyService,
    EmptyEnv,
    InvalidApprover,
    EmptyRollbackReason,
    DuplicateRelease(ReleaseId),
}

/// معرّف إصدار موجب مضغوط بفجوة `NonZeroU64` (`size_of::<Option<ReleaseId>>() == 8`).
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

/// طبّع وسم البيئة (إزالة المسافات الطرفية وتحويل جميع الأحرف إلى صيغتها الصغيرة وفق Unicode).
///
/// العقد:
/// - إذا كان النص نظيفًا أصلًا — أي بلا مسافات طرفية ولا يحتوي على أي محرف يتغيّر عند
///   تحويله إلى أحرف صغيرة وفق Unicode (بما في ذلك أحرف Titlecase مثل `ǅ` (`U+01C5`)
///   التي تعيد `is_uppercase()` لها `false` رغم تغيّرها عند التصغير) — أعد `Cow::Borrowed(raw)`.
/// - وإلا أعد النسخة المطبَّعة (مشذّبة ومصغّرة وفق Unicode) داخل `Cow::Owned`.
pub fn normalize_env_tag<'a>(_raw: &'a str) -> Cow<'a, str> {
    todo!("طبّع وسم البيئة بصفر تخصيص عند النظافة وبالتخصيص فقط عند التغيير")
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
    /// - طبّع `env` عبر `normalize_env_tag` وارفضه إن كان فارغًا بـ `DeployError::EmptyEnv`.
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

        fn assert_send<T: Send>() {}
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
        let clean = normalize_env_tag("prod-eu");
        assert!(matches!(clean, Cow::Borrowed("prod-eu")));

        let dirty = normalize_env_tag("  Staging-US  ");
        assert!(matches!(dirty, Cow::Owned(ref s) if s == "staging-us"));

        let empty = normalize_env_tag("   ");
        assert_eq!(empty.as_ref(), "");

        // الحرف `ǅ` (U+01C5) هو حرف Titlecase في Unicode: الدالة `is_uppercase()` تعيد `false` له،
        // لكن التحويل إلى أحرف صغيرة ينتج `ǆ` (U+01C6)، لذا يجب التخصيص لا الاستعارة.
        let title_single = normalize_env_tag("ǅ");
        assert!(matches!(title_single, Cow::Owned(ref s) if s == "ǆ"));

        let title_tagged = normalize_env_tag("ǅ-prod");
        assert!(matches!(title_tagged, Cow::Owned(ref s) if s == "ǆ-prod"));

        let already_lower = normalize_env_tag("ǆ-prod");
        assert!(matches!(already_lower, Cow::Borrowed("ǆ-prod")));
    }

    #[test]
    fn milestone_typestate_lifecycle_and_dyn_audit_sink() {
        let id = ReleaseId::new(7).unwrap();
        assert_eq!(
            DeployTicket::new(id, "   ", "prod", 5).unwrap_err(),
            DeployError::EmptyService
        );
        assert_eq!(
            DeployTicket::new(id, "auth", "  ", 5).unwrap_err(),
            DeployError::EmptyEnv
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
