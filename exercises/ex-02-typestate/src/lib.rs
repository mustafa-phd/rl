//! # مختبر المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة (الدروس 2.1–2.7)
//!
//! الهدف: إتقان جميع محاور المستوى الثاني بصفر تبعيات خارجية تحت `#![forbid(unsafe_code)]`:
//! 1. **درس 2.1 (ADTs و Pattern Matching):** نمذجة `AccessEvent`، مطابقة شاملة (`match` + guard)، `if let` (`extract_admin_id`)، و `let...else` (`parse_endpoint`).
//! 2. **درسا 2.2 و 2.3 (Generics والأنواع المرتبطة و `dyn Trait`):** قيود السمات `where` (`Metric` / `max_metric_value`)، الأنواع المرتبطة (`Decoder::Output` / `run_decoder`)، التوزيع الديناميكي (`sum_dynamic_metrics`)، واستثناء الدوال العامة من `vtable` عبر `where Self: Sized`.
//! 3. **درس 2.4 (المؤشرات الذكية والتعديل الداخلي):** صفر نسخ عند عدم التعديل (`normalize_slashes` بـ `Cow<'a, str>`)، التعديل الداخلي (`AuditBuffer` بـ `RefCell`)، وكسر الحلقات المرجعية (`TreeNode` بـ `Rc`/`Weak`).
//! 4. **درس 2.5 (المكررات والدوال المغلقة و HRTBs):** سلاسل `Iterator` الكسولة (`sum_err_payload_lens`)، التجميع بقصر الدائرة (`parse_all_ports`)، سمات `Fn`/`FnMut`/`FnOnce`، والقيود عالية الرتبة `for<'a>` (`apply_trimmed_local`).
//! 5. **درسا 2.6 و 2.6ب (`Typestate` و `Newtype` والتحصين):** منع منفذ صفري (`Port::new`)، تطبيق `fmt::Debug` يدويًا دون `State: Debug`، ونقل جلسة `Connection<State>` عبر `Disconnected -> Connected -> Authenticated -> Disconnected`.
//! 6. **درس 2.7 (هياكل البيانات والتعقيد):** عدّ التكرارات بـ `HashMap` + `Entry API` (`count_frequencies`)، استعلامات المجال المرتّبة بـ `BTreeMap` (`ports_in_range`)، واختيار أعلى الأولويات بـ `BinaryHeap` (`top_k_priorities`).
//! 7. **تدريبات تشخيص المترجم (`drills/`):** 5 ملفات مستقلة تفشل عمدًا على أخطاء نظام الأنواع والسمات والإغلاقات، يُتحقّق منها عبر `drills_compile_and_pass`.
//! 8. **مشروع المرحلة (`milestone`):** خط أنابيب نشر وتدقيق محصَّن بـ `Typestate` في `src/milestone.rs`.
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-02-typestate
//! ```
//!
//! # إثبات `Typestate` وقت الترجمة (`compile_fail` doctests)
//!
//! ## 1. استحالة إرسال أمر على اتصال غير متصل (`Disconnected`)
//! ```compile_fail,E0599
//! use ex_02_typestate::{ConnError, Connection, Port};
//!
//! fn main() -> Result<(), ConnError> {
//!     let conn = Connection::new("api.internal", Port::new(443)?);
//!     // ❌ خطأ ترجمة E0599: `send_command` غير معرّفة على `Connection<Disconnected>`
//!     let _ = conn.send_command("PING");
//!     Ok(())
//! }
//! ```
//!
//! ## 2. استحالة إرسال أمر قبل المصادقة (`Connected`)
//! ```compile_fail,E0599
//! use ex_02_typestate::{ConnError, Connection, Port};
//!
//! fn main() -> Result<(), ConnError> {
//!     let conn = Connection::new("api.internal", Port::new(443)?).connect()?;
//!     // ❌ خطأ ترجمة E0599: `send_command` غير معرّفة على `Connection<Connected>`
//!     let _ = conn.send_command("PING");
//!     Ok(())
//! }
//! ```
//!
//! ## 3. استحالة المصادقة قبل الاتصال (`Disconnected`)
//! ```compile_fail,E0599
//! use ex_02_typestate::{ConnError, Connection, Port};
//!
//! fn main() -> Result<(), ConnError> {
//!     let conn = Connection::new("api.internal", Port::new(443)?);
//!     // ❌ خطأ ترجمة E0599: `authenticate` غير معرّفة على `Connection<Disconnected>`
//!     let _ = conn.authenticate("tok_secret");
//!     Ok(())
//! }
//! ```
//!
//! ## 4. استحالة تزوير `Connection<Authenticated>` بحقول خاصة من خارج الحزمة
//! ```compile_fail,E0451
//! use std::marker::PhantomData;
//! use ex_02_typestate::{Authenticated, ConnError, Connection, Port};
//!
//! fn main() -> Result<(), ConnError> {
//!     // ❌ خطأ ترجمة E0451: حقول `Connection` خاصة ولا يمكن بناؤها مباشرةً لتجاوز المصادقة
//!     let _forged: Connection<Authenticated> = Connection {
//!         host: String::from("api.internal"),
//!         port: Port::new(443)?,
//!         _state: PhantomData,
//!     };
//!     Ok(())
//! }
//! ```
//!
//! ## 5. استحالة اختراع حالة اتصال خارجية لسمة `ConnectionState` المختومة
//! ```compile_fail,E0277
//! use ex_02_typestate::ConnectionState;
//!
//! struct ForgedConnState;
//! // ❌ خطأ ترجمة E0277: `ConnectionState` مختومة عبر `mod sealed` الخاص
//! impl ConnectionState for ForgedConnState {}
//!
//! fn main() {}
//! ```

#![forbid(unsafe_code)]

pub mod milestone;
pub mod redaction;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::marker::PhantomData;
use std::num::ParseIntError;
use std::rc::{Rc, Weak};

// ============================================================================
// التمرين 1 (درس 2.1): الهياكل، التعدادات (ADTs)، match الشامل، if let، و let...else
// ============================================================================

/// حدث وصول ممثَّل كنوع مجموعي (`Sum Type`) يفرض حالة واحدة صالحة فقط في كل لحظة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessEvent {
    /// طلب مجهول بلا هوية.
    Anonymous,
    /// جلسة مصادَق عليها برمز يحمل معرّف المستخدم ودوره.
    Token { user_id: u64, role: String },
    /// جلسة مُلغاة بسبب أمني صريح.
    Revoked { user_id: u64, reason: String },
}

/// نسّق حدث الوصول بمطابقة شاملة (دون ذراع `_` افتراضي).
///
/// العقد:
/// - `Anonymous` -> `"anon"`
/// - `Token { user_id, role }` عندما `role == "admin"` -> `"admin#{user_id}"`
/// - `Token { user_id, role }` لأي دور آخر -> `"user#{user_id}:{role}"`
/// - `Revoked { user_id, reason }` -> `"revoked#{user_id}:{reason}"`
pub fn format_access_event(_event: &AccessEvent) -> String {
    todo!("نفّذ تنسيق جميع حالات AccessEvent وفق العقد المحدّد")
}

/// استخرج معرّف المشرف (`Some(user_id)`) إذا كان الحدث `Token` بدور `"admin"` فقط، وإلا `None`.
pub fn extract_admin_id(_event: &AccessEvent) -> Option<u64> {
    todo!("استخرج user_id لحالة مشرف admin فقط")
}

/// حلّل نص نقطة نهاية بالصيغة `"host:port"` مع خروج مبكر مسطّح.
///
/// العقد:
/// 1. أزل المسافات الطرفية من `raw` ثم اقسمه عند أول `':'`؛ إن غاب الفاصل أعد `None`.
/// 2. أزل المسافات حول المضيف والمنفذ؛ ارفض المضيف الفارغ بـ `None`.
/// 3. حلّل المنفذ كـ `u16` وارفض القيمة `0` أو أي نص إضافي بـ `None`.
pub fn parse_endpoint(_raw: &str) -> Option<(&str, u16)> {
    todo!("حلّل نقطة النهاية host:port وارفض المضيف الفارغ والمنفذ غير الصالح")
}

// ============================================================================
// التمرين 2 (درسا 2.2 و 2.3): التعميم، قيود السمات، الأنواع المرتبطة، و dyn Trait
// ============================================================================

/// سمة متوافقة مع `dyn` لقياس مؤشرات النظام مع دالة افتراضية وأخرى مستبعدة من `vtable`.
pub trait Metric {
    fn name(&self) -> &str;
    fn value(&self) -> u64;

    /// دالة افتراضية تورّثها كل الأنواع تلقائيًا بالصيغة `"name=value"`.
    fn label(&self) -> String {
        format!("{}={}", self.name(), self.value())
    }

    /// دالة عامة مستبعدة من `vtable` عبر `where Self: Sized` لتبقى السمة متوافقة مع `dyn Metric`.
    ///
    /// العقد: أعد التنسيق `"{name}={value}{unit}"`.
    fn tagged_label<U: fmt::Display>(&self, _unit: U) -> String
    where
        Self: Sized,
    {
        todo!("أعد نص المؤشر متبوعًا بوحدة القياس unit")
    }
}

/// عدّاد تراكمي يطبّق `Metric`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    pub name: &'static str,
    pub count: u64,
}

impl Metric for Counter {
    fn name(&self) -> &str {
        self.name
    }

    fn value(&self) -> u64 {
        self.count
    }
}

/// مقياس لحظي يطبّق `Metric`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gauge {
    pub name: &'static str,
    pub level: u64,
}

impl Metric for Gauge {
    fn name(&self) -> &str {
        self.name
    }

    fn value(&self) -> u64 {
        self.level
    }
}

/// أعد أعلى قيمة `value()` في شريحة متجانسة بتوزيع ساكن (`Static Dispatch`)، أو `None` إذا كانت فارغة.
pub fn max_metric_value<T>(_items: &[T]) -> Option<u64>
where
    T: Metric,
{
    todo!("احسب أعلى قيمة مؤشر في الشريحة المتجانسة")
}

/// سمة فك ترميز بنوع مرتبط (`Associated Type`) لأن لكل محلّل نوع ناتج واحد منطقيًا.
pub trait Decoder {
    type Output;
    fn decode(&self, input: &[u8]) -> Self::Output;
}

/// محلّل بسيط يعيد طول الشريحة بالبايت (`type Output = usize`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ByteLenDecoder;

impl Decoder for ByteLenDecoder {
    type Output = usize;

    fn decode(&self, _input: &[u8]) -> Self::Output {
        todo!("أعد عدد البايتات في الشريحة المدخلة")
    }
}

/// شغّل أي محلّل `D: Decoder` وأعد ناتجه عبر إسقاط النوع المرتبط `D::Output`.
pub fn run_decoder<D>(_decoder: &D, _input: &[u8]) -> D::Output
where
    D: Decoder,
{
    todo!("نفّذ فك الترميز عبر المحلّل الممرّر")
}

/// اجمع قيم شريحة غير متجانسة من كائنات السمات (`&[&dyn Metric]`) بتوزيع ديناميكي عبر `vtable`.
pub fn sum_dynamic_metrics(_items: &[&dyn Metric]) -> u64 {
    todo!("اجمع قيم المؤشرات عبر التوزيع الديناميكي")
}

// ============================================================================
// التمرين 3 (درس 2.4): المؤشرات الذكية والتعديل الداخلي (`Cow`, `RefCell`, `Rc`/`Weak`)
// ============================================================================

/// طبّع المسار بتقليص كل الشرطات المائلة المتتالية (`"//"` -> `"/"`) بصفر تخصيص إن كان نظيفًا أصلًا.
///
/// العقد:
/// - إذا لم يحتوِ `path` على `"//"`، أعد `Cow::Borrowed(path)`.
/// - وإلا قلّص كل تكرار متتالٍ للشرطات حتى لا يبقى أي `"//"` وأعد النتيجة داخل `Cow::Owned`.
pub fn normalize_slashes<'a>(_path: &'a str) -> Cow<'a, str> {
    todo!("أعد Cow::Borrowed للمسار النظيف و Cow::Owned بعد تقليص الشرطات المتتالية")
}

/// السقف الافتراضي لعدد السجلات في [`AuditBuffer`].
pub const DEFAULT_MAX_AUDIT_ENTRIES: usize = 1_024;

/// مخزن تدقيق محدود السعة يستخدم التعديل الداخلي (`RefCell`) للتسجيل عبر مرجع مشترك `&self` داخل خيط واحد.
#[derive(Debug)]
pub struct AuditBuffer {
    entries: RefCell<Vec<String>>,
    max_entries: usize,
}

impl Default for AuditBuffer {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_AUDIT_ENTRIES)
    }
}

impl AuditBuffer {
    /// أنشئ مخزن تدقيق فارغًا بالسقف الافتراضي ([`DEFAULT_MAX_AUDIT_ENTRIES`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// أنشئ مخزن تدقيق فارغًا بسقف سعة صريح (`max_entries`).
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: RefCell::new(Vec::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// أعد السقف الأقصى لعدد السجلات المسموح بحفظها.
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// أعد عدد السجلات الحالية دون تعديل.
    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    /// تحقّق إن كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.entries.borrow().is_empty()
    }

    /// سجّل رسالة جديدة عبر `&self` بنطاق استعارة قصير.
    pub fn record(&self, _msg: &str) {
        todo!("سجّل الرسالة داخل المخزن عبر التعديل الداخلي")
    }

    /// أعد لقطة مستقلة (`Vec<String>`) لجميع السجلات المسجَّلة بالترتيب.
    pub fn snapshot(&self) -> Vec<String> {
        todo!("أعد نسخة مستقلة من السجلات المحفوظة")
    }
}

/// عقدة شجرة آمنة ضد الحلقات المرجعية: الأب يملك الأبناء بـ `Rc` والابن يشير للأب بـ `Weak`.
#[derive(Debug)]
pub struct TreeNode {
    pub name: &'static str,
    #[expect(dead_code, reason = "يُستخدم بعد حل add_child و parent_name")]
    parent: RefCell<Weak<TreeNode>>,
    children: RefCell<Vec<Rc<TreeNode>>>,
}

impl TreeNode {
    /// أنشئ عقدة شجرة جديدة داخل `Rc`.
    pub fn new(name: &'static str) -> Rc<Self> {
        Rc::new(Self {
            name,
            parent: RefCell::new(Weak::new()),
            children: RefCell::new(Vec::new()),
        })
    }

    /// أعد عدد الأبناء المباشرين لهذه العقدة.
    pub fn child_count(&self) -> usize {
        self.children.borrow().len()
    }

    /// اربط `child` كابن لـ `parent` بملكية قوية من الأب للابن ومرجع ضعيف من الابن للأب.
    pub fn add_child(_parent: &Rc<Self>, _child: &Rc<Self>) {
        todo!("اربط الابن بالأب دون خلق حلقة مرجعية")
    }

    /// أعد اسم الأب إن كان ما يزال حيًا (`Some(name)`)، أو `None` إذا أُسقط الأب.
    pub fn parent_name(&self) -> Option<&'static str> {
        todo!("استرجع اسم الأب عبر ترقية المرجع الضعيف")
    }
}

// ============================================================================
// التمرين 4 (درس 2.5): المكررات الكسولة (`Iterator`) وسمات الدوال المغلقة (`Fn`/`FnMut`/`FnOnce`) و HRTBs
// ============================================================================

/// بسلسلة مكررات كسولة دون تخصيص وسيط، احسب `(العدد، مجموع أطوال الرسائل بالبايت)`
/// للسطور التي تبدأ حرفيًا بالبادئة `"ERR "`.
pub fn sum_err_payload_lens(_logs: &[&str]) -> (usize, usize) {
    todo!("احسب عدد سطور الأخطاء ومجموع أطوال رسائلها بعد البادئة ERR ")
}

/// حلّل عناصر مكرّر نصوص إلى `Vec<u16>` بقصر الدائرة عند أول خطأ تحليل.
///
/// العقد:
/// - أزل المسافات الطرفية من كل عنصر قبل التحليل إلى `u16`.
/// - توقّف فور أول `Err` دون سحب أي عناصر لاحقة من المكرّر.
pub fn parse_all_ports<'a, I>(_raw: I) -> Result<Vec<u16>, ParseIntError>
where
    I: IntoIterator<Item = &'a str>,
{
    todo!("حلّل جميع المنافذ بقصر الدائرة دون استهلاك العناصر بعد أول خطأ")
}

/// استدعِ الدالة المغلقة `Fn` على `first` ثم على `second` وأعد الزوج المرتّب لنتيجتيهما.
pub fn call_twice_fn<F>(_first: &str, _second: &str, _f: F) -> (String, String)
where
    F: Fn(&str) -> String,
{
    todo!("استدعِ الدالة المغلقة على النصين وأعد النتيجتين")
}

/// استدعِ دالة مغلقة `FnMut` لكل قيمة أكبر قطعيًا من `threshold` وأعد عدد القيم المطابقة.
pub fn apply_threshold_counter<F>(_values: &[u32], _threshold: u32, _on_match: F) -> usize
where
    F: FnMut(u32),
{
    todo!("مرّر كل قيمة تفوق العتبة إلى الدالة المغلقة وأعد عدد المطابقات")
}

/// مرّر ملكية نسخة مملوكة من `prefix` إلى دالة مغلقة `FnOnce` تُستدعى مرة واحدة فقط.
pub fn run_once_with_prefix<F>(_prefix: &str, _f: F) -> String
where
    F: FnOnce(String) -> String,
{
    todo!("حوّل prefix إلى String مملوك ومرّره إلى الدالة المغلقة")
}

/// طبّق دالة مغلقة مقيدة بعمر عالي الرتبة (`for<'a>` HRTB) على نسخة محلية مشذّبة من `raw`
/// وأعد النتيجة كـ `String` مملوك.
pub fn apply_trimmed_local<F>(_raw: &str, _f: F) -> String
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    todo!("أنشئ نسخة محلية مشذّبة من raw وطبّق الإغلاق عليها")
}

// ============================================================================
// التمرين 5 (درسا 2.6 و 2.6ب): نمط Typestate و Newtype والتحصين وفرض الثوابت وقت الترجمة والتشغيل
// ============================================================================

/// أخطاء التحقق في آلة حالة الاتصال.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
    InvalidPort,
    EmptyHost,
    InvalidToken,
    EmptyCommand,
}

/// نوع مغلّف (`Newtype`) بتمثيل شفاف يضمن أن رقم المنفذ غير صفري (`1..=65535`).
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_02_typestate::Port;
///
/// fn forge() -> Port {
///     Port { 0: 0 }
/// }
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port(u16);

impl Port {
    /// أنشئ منفذًا صالحًا، وارفض القيمة `0` بإرجاع `Err(ConnError::InvalidPort)`.
    pub fn new(value: u16) -> Result<Self, ConnError> {
        // ثابت مكسور عمدًا: يقبل القيمة 0 دون تحقق. أصلحه!
        Ok(Self(value))
    }

    /// أعد رقم المنفذ الداخلي.
    pub fn get(self) -> u16 {
        self.0
    }
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ `ConnectionState` لحالة مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `Connection<State>` في الحالات الشرعية فقط.
pub trait ConnectionState: sealed::Sealed {}

/// علامات الحالات صفرية الحجم (`Zero-Sized Types`) غير قابلة للإنشاء خارج الحزمة.
#[derive(Debug)]
pub struct Disconnected(());
#[derive(Debug)]
pub struct Connected(());
#[derive(Debug)]
pub struct Authenticated(());

impl sealed::Sealed for Disconnected {}
impl sealed::Sealed for Connected {}
impl sealed::Sealed for Authenticated {}

impl ConnectionState for Disconnected {}
impl ConnectionState for Connected {}
impl ConnectionState for Authenticated {}

/// آلة حالة اتصال محروسة بالأنواع (`Typestate FSM`) وسمة مختومة (`ConnectionState`) وحقول خاصة.
pub struct Connection<State: ConnectionState> {
    host: String,
    port: Port,
    _state: PhantomData<fn() -> State>,
}

/// تطبيق يدوي لـ `fmt::Debug` لا يفرض قيد `State: Debug` ويطبع اسم الهيكل وحقلي `host` و `port`.
impl<State: ConnectionState> fmt::Debug for Connection<State> {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("نفّذ fmt::Debug يدويًا لـ Connection دون اشتراط State: Debug")
    }
}

impl<State: ConnectionState> Connection<State> {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Port {
        self.port
    }
}

impl Connection<Disconnected> {
    /// أنشئ اتصالًا جديدًا في حالة `Disconnected`.
    pub fn new(host: impl Into<String>, port: Port) -> Self {
        Self {
            host: host.into(),
            port,
            _state: PhantomData,
        }
    }

    /// انتقل أفينيًا من `Disconnected` إلى `Connected`.
    ///
    /// العقد:
    /// - ارفض المضيف الفارغ (أو المكوّن من مسافات فقط) بـ `Err(ConnError::EmptyHost)`.
    /// - استهلك `self` وأعد `Ok(Connection<Connected>)` محتفظًا بـ `host` و `port`.
    pub fn connect(self) -> Result<Connection<Connected>, ConnError> {
        todo!("تحقّق من صلاحية المضيف وانتقل إلى Connected")
    }
}

impl Connection<Connected> {
    /// انتقل أفينيًا من `Connected` إلى `Authenticated`.
    ///
    /// العقد:
    /// - يجب أن يبدأ `token` بالبادئة `"tok_"` متبوعة بلاحقة غير فارغة.
    /// - وإلا أعد `Err(ConnError::InvalidToken)`.
    #[expect(unused_variables, reason = "هيكل تمرين قبل حل المتعلم")]
    pub fn authenticate(self, token: &str) -> Result<Connection<Authenticated>, ConnError> {
        todo!("تحقّق من صلاحية الرمز وانتقل إلى Authenticated")
    }
}

impl Connection<Authenticated> {
    /// أرسل أمرًا على اتصال مصادَق عليه فقط.
    ///
    /// العقد:
    /// - ارفض الأمر الفارغ (بعد إزالة المسافات الطرفية) بـ `Err(ConnError::EmptyCommand)`.
    /// - أعد `Ok` يحمل النص المنسَّق بالصيغة `"{host}:{port}> {trimmed_cmd}"` بعد إزالة المسافات الطرفية من الأمر.
    #[expect(unused_variables, reason = "هيكل تمرين قبل حل المتعلم")]
    pub fn send_command(&self, cmd: &str) -> Result<String, ConnError> {
        todo!("تحقّق من الأمر وأعد نص الإرسال المنسَّق")
    }

    /// أعد الاتصال أفينيًا إلى حالة `Disconnected` محتفظًا بـ `host` و `port`.
    pub fn disconnect(self) -> Connection<Disconnected> {
        todo!("أعد الاتصال إلى حالة Disconnected")
    }
}

// ============================================================================
// التمرين 6 (درس 2.7): هياكل البيانات، التعقيد الخوارزمي، و Entry API / BTreeMap / BinaryHeap
// ============================================================================

/// احسب تكرار كل عنصر في `items` ببحث واحد لكل إدخال باستخدام `HashMap`.
pub fn count_frequencies<'a>(_items: &[&'a str]) -> HashMap<&'a str, usize> {
    todo!("احسب تكرار كل عنصر داخل HashMap")
}

/// استخرج أزواج `(المنفذ، اسم الخدمة)` المرتّبة تصاعديًا ضمن المجال الشامل `start..=end` في `BTreeMap`.
///
/// العقد: إذا كان `start > end` أعد `Vec::new()` بأمان دون `panic!`.
pub fn ports_in_range<'a>(
    _services: &'a BTreeMap<u16, &'a str>,
    _start: u16,
    _end: u16,
) -> Vec<(u16, &'a str)> {
    todo!("أعد أزواج المجال المرتّبة مع حماية حالة start > end")
}

/// اختر أعلى `k` مهام أولوية بترتيب تنازلي باستخدام كومة أولوية (`BinaryHeap`).
///
/// العقد:
/// - إذا كان `k == 0` أو `tasks` فارغة أعد `Vec::new()`.
/// - إذا كان `k > tasks.len()` أعد جميع المهام مرتّبة تنازليًا حسب `(priority, name)`.
pub fn top_k_priorities(_tasks: &[(u8, &'static str)], _k: usize) -> Vec<(u8, &'static str)> {
    todo!("اختر أعلى k مهام أولوية بترتيب تنازلي")
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
