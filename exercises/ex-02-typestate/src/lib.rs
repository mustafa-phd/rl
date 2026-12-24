//! # مختبر المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة (الدروس 2.1–2.6)
//!
//! الهدف: إتقان جميع محاور المستوى الثاني بصفر تبعيات خارجية تحت `#![forbid(unsafe_code)]`:
//! 1. **درس 2.1 (ADTs و Pattern Matching):** نمذجة `AccessEvent`، مطابقة شاملة (`match` + guard)، `if let` (`extract_admin_id`)، و `let...else` (`parse_endpoint`).
//! 2. **درسا 2.2 و 2.2ب (`Typestate` و `Newtype` والتحصين):** منع منفذ صفري (`Port::new`)، تطبيق `fmt::Debug` يدويًا دون `State: Debug`، ونقل جلسة `Connection<State>` عبر `Disconnected -> Connected -> Authenticated -> Disconnected`.
//! 3. **درسا 2.3أ و 2.3ب (Generics والأنواع المرتبطة و `dyn Trait`):** قيود السمات `where` (`Metric` / `max_metric_value`)، الأنواع المرتبطة (`Decoder::Output` / `run_decoder`)، التوزيع الديناميكي (`sum_dynamic_metrics`)، واستثناء الدوال العامة من `vtable` عبر `where Self: Sized`.
//! 4. **درس 2.4 (المكررات والدوال المغلقة و HRTBs):** سلاسل `Iterator` الكسولة (`sum_err_payload_lens`)، التجميع بقصر الدائرة (`parse_all_ports`)، سمات `Fn`/`FnMut`/`FnOnce`، والقيود عالية الرتبة `for<'a>` (`apply_trimmed_local`).
//! 5. **درس 2.5 (المؤشرات الذكية والتعديل الداخلي):** صفر نسخ عند عدم التعديل (`normalize_slashes` بـ `Cow<'a, str>`)، التعديل الداخلي (`AuditBuffer` بـ `RefCell`)، وكسر الحلقات المرجعية (`TreeNode` بـ `Rc`/`Weak`).
//! 6. **درس 2.6 (هياكل البيانات والتعقيد):** عدّ التكرارات بـ `HashMap` + `Entry API` (`count_frequencies`)، استعلامات المجال المرتّبة بـ `BTreeMap` (`ports_in_range`)، واختيار أعلى الأولويات بـ `BinaryHeap` (`top_k_priorities`).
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
// التمرين 2 (درسا 2.2 و 2.2ب): نمط Typestate و Newtype والتحصين وفرض الثوابت وقت الترجمة والتشغيل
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
// التمرين 3 (درسا 2.3أ و 2.3ب): التعميم، قيود السمات، الأنواع المرتبطة، و dyn Trait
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
// التمرين 4 (درس 2.4): المكررات الكسولة (`Iterator`) وسمات الدوال المغلقة (`Fn`/`FnMut`/`FnOnce`) و HRTBs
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
// التمرين 5 (درس 2.5): المؤشرات الذكية والتعديل الداخلي (`Cow`, `RefCell`, `Rc`/`Weak`)
// ============================================================================

/// طبّع المسار بتقليص كل الشرطات المائلة المتتالية (`"//"` -> `"/"`) بصفر تخصيص إن كان نظيفًا أصلًا.
///
/// العقد:
/// - إذا لم يحتوِ `path` على `"//"`، أعد `Cow::Borrowed(path)`.
/// - وإلا قلّص كل تكرار متتالٍ للشرطات حتى لا يبقى أي `"//"` وأعد النتيجة داخل `Cow::Owned`.
pub fn normalize_slashes<'a>(_path: &'a str) -> Cow<'a, str> {
    todo!("أعد Cow::Borrowed للمسار النظيف و Cow::Owned بعد تقليص الشرطات المتتالية")
}

/// مخزن تدقيق يستخدم التعديل الداخلي (`RefCell`) للتسجيل عبر مرجع مشترك `&self` داخل خيط واحد.
#[derive(Debug, Default)]
pub struct AuditBuffer {
    entries: RefCell<Vec<String>>,
}

impl AuditBuffer {
    /// أنشئ مخزن تدقيق فارغًا.
    pub fn new() -> Self {
        Self::default()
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
// التمرين 6 (درس 2.6): هياكل البيانات، التعقيد الخوارزمي، و Entry API / BTreeMap / BinaryHeap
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
mod tests {
    use super::*;

    // --- اختبارات درس 2.1: الهياكل، التعدادات (ADTs)، match، if let، و let...else ---

    #[test]
    fn lesson_2_1_exhaustive_match_formats_all_variants() {
        let anon = AccessEvent::Anonymous;
        let admin = AccessEvent::Token {
            user_id: 1,
            role: "admin".into(),
        };
        let member = AccessEvent::Token {
            user_id: 42,
            role: "viewer".into(),
        };
        let admin_like = AccessEvent::Token {
            user_id: 3,
            role: "admin-ro".into(),
        };
        let revoked = AccessEvent::Revoked {
            user_id: 9,
            reason: "expired".into(),
        };

        assert_eq!(format_access_event(&anon), "anon");
        assert_eq!(format_access_event(&admin), "admin#1");
        assert_eq!(format_access_event(&member), "user#42:viewer");
        assert_eq!(format_access_event(&admin_like), "user#3:admin-ro");
        assert_eq!(format_access_event(&revoked), "revoked#9:expired");
    }

    #[test]
    fn lesson_2_1_if_let_and_let_else_extract_valid_data() {
        let admin = AccessEvent::Token {
            user_id: 7,
            role: "admin".into(),
        };
        let viewer = AccessEvent::Token {
            user_id: 8,
            role: "viewer".into(),
        };
        let revoked = AccessEvent::Revoked {
            user_id: 7,
            reason: "admin".into(),
        };
        assert_eq!(extract_admin_id(&admin), Some(7));
        assert_eq!(extract_admin_id(&viewer), None);
        assert_eq!(extract_admin_id(&revoked), None);
        assert_eq!(extract_admin_id(&AccessEvent::Anonymous), None);

        assert_eq!(
            parse_endpoint("  api.local : 8443  "),
            Some(("api.local", 8443))
        );
        assert_eq!(parse_endpoint("localhost:1"), Some(("localhost", 1)));
        assert_eq!(
            parse_endpoint("localhost:65535"),
            Some(("localhost", 65535))
        );
        assert_eq!(parse_endpoint(":443"), None);
        assert_eq!(parse_endpoint("api.local:0"), None);
        assert_eq!(parse_endpoint("api.local:not_a_port"), None);
        assert_eq!(parse_endpoint("missing_colon"), None);
        assert_eq!(parse_endpoint("   :443"), None);
        assert_eq!(parse_endpoint("api.local:80:extra"), None);
        assert_eq!(parse_endpoint("api.local:70000"), None);
        assert_eq!(parse_endpoint(""), None);
    }

    // --- اختبارات درس 2.2: نمط Typestate و Newtype ---

    #[test]
    fn port_rejects_zero_and_accepts_valid_values() {
        let lib_ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
            .expect("lib.rs must parse cleanly");
        lib_ast
            .assert_non_exhaustive("src/lib.rs", &["ConnError"])
            .expect("حارس #[non_exhaustive] على ConnError");
        lib_ast
            .assert_newtype_private("src/lib.rs", "Port")
            .expect("حارس خصوصية الحقل الداخلي في Port");

        assert_eq!(Port::new(0), Err(ConnError::InvalidPort));
        assert_eq!(Port::new(1).unwrap().get(), 1);
        assert_eq!(Port::new(65535).unwrap().get(), 65535);
        let port = Port::new(8443).expect("المنفذ 8443 صالح");
        assert_eq!(port.get(), 8443);
        assert_eq!(std::mem::size_of::<Port>(), std::mem::size_of::<u16>());
        assert_eq!(std::mem::align_of::<Port>(), std::mem::align_of::<u16>());
    }

    #[test]
    fn phantom_state_is_zero_sized() {
        fn assert_sealed<S: ConnectionState>() {}
        assert_sealed::<Disconnected>();
        assert_sealed::<Connected>();
        assert_sealed::<Authenticated>();

        assert_eq!(std::mem::size_of::<Disconnected>(), 0);
        assert_eq!(std::mem::size_of::<Connected>(), 0);
        assert_eq!(std::mem::size_of::<Authenticated>(), 0);
        assert_eq!(std::mem::size_of::<PhantomData<fn() -> Connected>>(), 0);
        assert_eq!(
            std::mem::size_of::<Connection<Disconnected>>(),
            std::mem::size_of::<Connection<Authenticated>>()
        );

        // تحقّق فعلي من عدم قبول المنفذ الصفري ومن صلاحية انتقال الحالة
        assert_eq!(Port::new(0), Err(ConnError::InvalidPort));
        let port = Port::new(443).unwrap();
        let connected = Connection::new("edge.local", port).connect().unwrap();
        assert_eq!(connected.host(), "edge.local");
        assert_eq!(connected.port().get(), 443);
    }

    #[test]
    fn connection_is_send_and_debug_even_with_non_send_non_debug_state() {
        fn assert_send<T: Send>() {}
        fn assert_debug<T: fmt::Debug>() {}

        assert_send::<Connection<Disconnected>>();
        assert_send::<Connection<Connected>>();
        assert_send::<Connection<Authenticated>>();

        // علامة حالة `!Send` و `!Debug`: يضمن `PhantomData<fn() -> State>` عدم وراثة `!Send`،
        // كما يضمن التنفيذ اليدوي لـ `Debug` عدم فرض قيد `State: Debug`.
        struct NonSendNonDebugState(#[expect(dead_code, reason = "علامة اختبار فقط")] Rc<()>);
        impl sealed::Sealed for NonSendNonDebugState {}
        impl ConnectionState for NonSendNonDebugState {}

        assert_send::<Connection<NonSendNonDebugState>>();
        assert_debug::<Connection<NonSendNonDebugState>>();

        let conn = Connection::new("api.local", Port::new(8443).unwrap());
        let formatted = format!("{conn:?}");
        assert!(formatted.contains("Connection"));
        assert!(formatted.contains("api.local"));
        assert!(formatted.contains("8443"));
    }

    #[test]
    fn valid_typestate_lifecycle_succeeds() {
        let port = Port::new(443).unwrap();
        let conn = Connection::new("api.internal", port);
        assert_eq!(conn.host(), "api.internal");
        assert_eq!(conn.port().get(), 443);

        let conn = conn.connect().expect("يجب أن ينجح الاتصال");
        let conn = conn
            .authenticate("tok_secret_42")
            .expect("يجب أن تنجح المصادقة");
        let resp = conn
            .send_command("  PING  ")
            .expect("يجب أن ينجح إرسال الأمر");
        assert_eq!(resp, "api.internal:443> PING");

        let disconnected = conn.disconnect();
        assert_eq!(disconnected.host(), "api.internal");
        assert_eq!(disconnected.port().get(), 443);

        // إعادة الاتصال بعد القطع تثبت الحفاظ على الحقول وسلامة الدورة الكاملة
        let reconnected = disconnected.connect().expect("يجب أن تنجح إعادة الاتصال");
        assert_eq!(reconnected.host(), "api.internal");
    }

    #[test]
    fn invalid_inputs_are_rejected_at_each_stage() {
        let port = Port::new(8080).unwrap();

        assert_eq!(
            Connection::new("", port).connect().unwrap_err(),
            ConnError::EmptyHost
        );
        assert_eq!(
            Connection::new("  \t\n ", port).connect().unwrap_err(),
            ConnError::EmptyHost
        );

        let connected = Connection::new("db.local", port).connect().unwrap();
        assert_eq!(
            connected.authenticate("bad_token").unwrap_err(),
            ConnError::InvalidToken
        );

        let connected = Connection::new("db.local", port).connect().unwrap();
        assert_eq!(
            connected.authenticate("tok_").unwrap_err(),
            ConnError::InvalidToken
        );

        let connected = Connection::new("db.local", port).connect().unwrap();
        assert_eq!(
            connected.authenticate("atok_123").unwrap_err(),
            ConnError::InvalidToken
        );

        let authed = Connection::new("db.local", port)
            .connect()
            .unwrap()
            .authenticate("tok_ok")
            .unwrap();
        assert_eq!(
            authed.send_command("   ").unwrap_err(),
            ConnError::EmptyCommand
        );
        assert_eq!(
            authed.send_command("\t\n").unwrap_err(),
            ConnError::EmptyCommand
        );
    }

    // --- اختبارات درسي 2.3أ و 2.3ب: التعميم، الأنواع المرتبطة، و dyn Trait ---

    #[test]
    fn lesson_2_3a_generic_bounds_find_max_metric() {
        let counters = [
            Counter {
                name: "req",
                count: 15,
            },
            Counter {
                name: "err",
                count: 42,
            },
            Counter {
                name: "retry",
                count: 7,
            },
        ];
        assert_eq!(counters[0].label(), "req=15");
        assert_eq!(max_metric_value(&counters), Some(42));
        assert_eq!(max_metric_value::<Counter>(&[]), None);

        let gauges = [
            Gauge {
                name: "mem",
                level: u64::MAX,
            },
            Gauge {
                name: "cpu",
                level: 10,
            },
        ];
        assert_eq!(max_metric_value(&gauges), Some(u64::MAX));
    }

    #[test]
    fn lesson_2_3b_associated_type_decoder_and_dyn_dispatch() {
        assert_eq!(run_decoder(&ByteLenDecoder, b"rust-systems"), 12);
        assert_eq!(run_decoder(&ByteLenDecoder, b""), 0);

        struct CustomMetric(u64);
        impl Metric for CustomMetric {
            fn name(&self) -> &str {
                "custom"
            }
            fn value(&self) -> u64 {
                self.0
            }
        }

        let c = Counter {
            name: "packets",
            count: 30,
        };
        let g = Gauge {
            name: "cpu",
            level: 70,
        };
        let m = CustomMetric(25);
        let mixed: [&dyn Metric; 3] = [&c, &g, &m];
        assert_eq!(sum_dynamic_metrics(&mixed), 125);
        assert_eq!(sum_dynamic_metrics(&[]), 0);
    }

    #[test]
    fn lesson_2_3b_and_2_4_dyn_where_self_sized_and_hrtb() {
        let c = Counter {
            name: "ops",
            count: 99,
        };
        let g = Gauge {
            name: "temp",
            level: 64,
        };
        // `Metric` تظل متوافقة مع `dyn` رغم وجود الدالة العامة `tagged_label<U>` بفضل `where Self: Sized`
        let dyn_ref: &dyn Metric = &c;
        assert_eq!(dyn_ref.value(), 99);
        assert_eq!(c.tagged_label("/s"), "ops=99/s");
        assert_eq!(g.tagged_label('C'), "temp=64C");

        let stripped = apply_trimmed_local("  prefix:payload  ", |s| {
            s.strip_prefix("prefix:").unwrap_or(s)
        });
        assert_eq!(stripped, "payload");
        assert_eq!(apply_trimmed_local("   hello   ", |s| s), "hello");
    }

    // --- اختبارات درس 2.4: المكررات الكسولة والدوال المغلقة ---

    #[test]
    fn lesson_2_4_lazy_iterator_pipeline_and_short_circuit_collect() {
        let logs = [
            "INFO ok",
            "ERR disk",
            "WARN slow",
            "ERR timeout",
            "ERR ",
            "ERR",
            "err lowercase",
            "INFO done",
        ];
        assert_eq!(sum_err_payload_lens(&logs), (3, 11));
        assert_eq!(sum_err_payload_lens(&["INFO only"]), (0, 0));
        assert_eq!(sum_err_payload_lens(&[]), (0, 0));

        assert_eq!(
            parse_all_ports([" 80", "443 ", "8080"]).unwrap(),
            vec![80, 443, 8080]
        );
        assert_eq!(parse_all_ports([]).unwrap(), Vec::<u16>::new());
        // التحقق من قصر الدائرة بعدّ العناصر المسحوبة فعليًا: التوقف فور أول خطأ دون تقييم البقية
        let evaluated_invalid = std::cell::Cell::new(0usize);
        let counted_invalid = ["80", "bad", "99999", "8080"].into_iter().inspect(|_| {
            evaluated_invalid.set(evaluated_invalid.get() + 1);
        });
        let err_invalid_first = parse_all_ports(counted_invalid).unwrap_err();
        assert_eq!(
            *err_invalid_first.kind(),
            std::num::IntErrorKind::InvalidDigit
        );
        assert_eq!(evaluated_invalid.get(), 2);

        let evaluated_overflow = std::cell::Cell::new(0usize);
        let counted_overflow = ["80", "99999", "bad"].into_iter().inspect(|_| {
            evaluated_overflow.set(evaluated_overflow.get() + 1);
        });
        let err_overflow_first = parse_all_ports(counted_overflow).unwrap_err();
        assert_eq!(
            *err_overflow_first.kind(),
            std::num::IntErrorKind::PosOverflow
        );
        assert_eq!(evaluated_overflow.get(), 2);
    }

    #[test]
    fn lesson_2_4_closures_fn_fnmut_and_fnonce() {
        let env_tag = String::from("node");
        let tagger = move |msg: &str| format!("{env_tag}:{msg}");
        assert_eq!(
            call_twice_fn("init", "ready", tagger),
            ("node:init".to_string(), "node:ready".to_string())
        );

        let mut captured = Vec::new();
        let matched = apply_threshold_counter(&[5, 25, 10, 40, 20], 20, |v| captured.push(v));
        assert_eq!(matched, 2);
        assert_eq!(captured, vec![25, 40]);
        assert_eq!(apply_threshold_counter(&[], 0, |_| {}), 0);

        let suffix = String::from("-done");
        let res = run_once_with_prefix("job", move |mut s| {
            s.push_str(&suffix);
            drop(suffix);
            s
        });
        assert_eq!(res, "job-done");
    }

    // --- اختبارات درس 2.5: المؤشرات الذكية والتعديل الداخلي ---

    #[test]
    fn lesson_2_5_cow_borrows_clean_paths_and_owns_normalized() {
        let runtime_clean = String::from("/etc/hosts");
        let clean = normalize_slashes(&runtime_clean);
        assert!(matches!(clean, Cow::Borrowed("/etc/hosts")));
        assert!(std::ptr::eq(clean.as_ref(), runtime_clean.as_str()));

        let empty = normalize_slashes("");
        assert!(matches!(empty, Cow::Borrowed("")));

        let single = normalize_slashes("/");
        assert!(matches!(single, Cow::Borrowed("/")));

        let fixed = normalize_slashes("/var//log///app");
        assert!(matches!(fixed, Cow::Owned(_)));
        assert_eq!(fixed, "/var/log/app");

        let only_slashes = normalize_slashes("/////");
        assert!(matches!(only_slashes, Cow::Owned(_)));
        assert_eq!(only_slashes, "/");

        let many_slashes = normalize_slashes("//a/////b//");
        assert!(matches!(many_slashes, Cow::Owned(_)));
        assert_eq!(many_slashes, "/a/b/");
    }

    #[test]
    fn lesson_2_5_refcell_interior_mutability_records_entries() {
        let buf = AuditBuffer::new();
        assert!(buf.is_empty());
        buf.record("login");
        buf.record("grant");
        assert_eq!(buf.len(), 2);

        let mut snap = buf.snapshot();
        assert_eq!(snap, vec!["login".to_string(), "grant".to_string()]);
        snap.push("tampered".to_string());
        assert_eq!(buf.len(), 2);

        buf.record("logout");
        assert_eq!(
            buf.snapshot(),
            vec![
                "login".to_string(),
                "grant".to_string(),
                "logout".to_string()
            ]
        );
    }

    #[test]
    fn lesson_2_5_rc_weak_avoids_reference_cycles() {
        let root = TreeNode::new("root");
        let leaf_a = TreeNode::new("leaf-a");
        let leaf_b = TreeNode::new("leaf-b");
        TreeNode::add_child(&root, &leaf_a);
        TreeNode::add_child(&root, &leaf_b);

        assert_eq!(root.child_count(), 2);
        assert_eq!(Rc::strong_count(&root), 1);
        assert_eq!(Rc::weak_count(&root), 2);
        assert_eq!(leaf_a.parent_name(), Some("root"));
        assert_eq!(leaf_b.parent_name(), Some("root"));

        drop(root);
        assert_eq!(leaf_a.parent_name(), None);
        assert_eq!(leaf_b.parent_name(), None);
    }

    // --- اختبارات درس 2.6: HashMap Entry API و BTreeMap و BinaryHeap ---

    #[test]
    fn lesson_2_6_hashmap_entry_api_counts_frequencies() {
        let counts = count_frequencies(&["rust", "sys", "rust", "sec", "rust"]);
        assert_eq!(counts.get("rust"), Some(&3));
        assert_eq!(counts.get("sys"), Some(&1));
        assert_eq!(counts.get("sec"), Some(&1));
        assert_eq!(counts.len(), 3);
        assert!(count_frequencies(&[]).is_empty());
    }

    #[test]
    fn lesson_2_6_btreemap_range_query_returns_ordered_entries() {
        let services = BTreeMap::from([(443, "https"), (22, "ssh"), (80, "http"), (8080, "alt")]);
        assert_eq!(
            ports_in_range(&services, 1, 1024),
            vec![(22, "ssh"), (80, "http"), (443, "https")]
        );
        assert_eq!(ports_in_range(&services, 80, 80), vec![(80, "http")]);
        assert_eq!(ports_in_range(&services, 9000, 9999), vec![]);
        assert_eq!(ports_in_range(&services, 500, 100), vec![]);
    }

    #[test]
    fn lesson_2_6_binary_heap_selects_top_k_priorities() {
        let tasks = [
            (1, "info"),
            (9, "critical"),
            (5, "warn"),
            (7, "alert"),
            (7, "zebra"),
        ];
        assert_eq!(
            top_k_priorities(&tasks, 2),
            vec![(9, "critical"), (7, "zebra")]
        );
        assert_eq!(top_k_priorities(&tasks, 0), vec![]);
        assert_eq!(top_k_priorities(&tasks, 10).len(), 5);
        assert_eq!(
            top_k_priorities(&tasks, 10),
            vec![
                (9, "critical"),
                (7, "zebra"),
                (7, "alert"),
                (5, "warn"),
                (1, "info")
            ]
        );
        assert_eq!(top_k_priorities(&[], 3), vec![]);
    }

    // --- اختبار تدريبات تشخيص أخطاء المترجم (drills/ كمكتبات + سائق خارجي مملوك للاختبار) ---

    fn drill_contract(file_name: &str) -> ex_guard_kit::DrillContract {
        use ex_guard_kit::DrillContract;

        match file_name {
            "01_sealed_typestate_private_field.rs" => {
                DrillContract::new("01_sealed_typestate_private_field.rs")
                    .sealed_typestate(
                        &["Unauthenticated", "Authenticated"],
                        Some(("SessionState", "sealed::Sealed")),
                        "Session",
                        &["user", "_state"],
                        true,
                    )
                    .require_fn_calls("login_alice", &["new", "authenticate"])
                    .custom(|parsed, _raw| {
                        let auth_fn = parsed.unique_fn_body(
                            "01_sealed_typestate_private_field.rs",
                            "authenticate",
                        )?;
                        if !auth_fn.sig_contains_ident("Authenticated") {
                            return Err(
                                "انتهاك توقيع التدريب 01: يجب أن تُعيد `authenticate` جلسة `Session<Authenticated>`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "02_dyn_compat_where_self_sized.rs" => {
                DrillContract::new("02_dyn_compat_where_self_sized.rs").custom(|parsed, _raw| {
                    let fmt_fn = parsed.unique_fn_body(
                        "02_dyn_compat_where_self_sized.rs",
                        "formatted_with",
                    )?;
                    if !fmt_fn.sig_contains_ident("Display") || !fmt_fn.has_where_self_sized() {
                        return Err(
                            "انتهاك توافق الكائنات في التدريب 02: يجب إبقاء `<T: Display>` وإضافة القيد `where Self: Sized` على `formatted_with`."
                                .to_string(),
                        );
                    }
                    let sum_fn =
                        parsed.unique_fn_body("02_dyn_compat_where_self_sized.rs", "sum_all")?;
                    if !sum_fn.sig_compact().contains("dynMetric") {
                        return Err(
                            "انتهاك توقيع التدريب 02: يجب أن تستقبل `sum_all` شريحة `&[&dyn Metric]`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
            }
            "03_phantom_unused_and_send.rs" => DrillContract::new("03_phantom_unused_and_send.rs")
                .require_field_type_ident("LocalOnly", "Rc")
                .require_field_type_ident("Ticket", "PhantomData")
                .custom(|parsed, _raw| {
                    if parsed.has_trait_impl_for("Send", "Ticket") {
                        return Err(
                            "انتهاك ثابت الأمان في التدريب 03: يُمنع كتابة `unsafe impl Send for Ticket`؛ استخدم `PhantomData<fn() -> State>`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "04_fnonce_vs_fnmut_capture.rs" => DrillContract::new("04_fnonce_vs_fnmut_capture.rs")
                .require_fn_calls("collect_tagged_events", &["apply_twice"])
                .custom(|parsed, _raw| {
                    let apply_fn =
                        parsed.unique_fn_body("04_fnonce_vs_fnmut_capture.rs", "apply_twice")?;
                    if !apply_fn.sig_contains_ident("FnMut") || apply_fn.count_calls("f") < 2 {
                        return Err(
                            "انتهاك توقيع التدريب 04: يجب أن تشترط `apply_twice` القيد `FnMut` وتستدعي `f` مرتين."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "05_hrtb_for_lifetime.rs" => DrillContract::new("05_hrtb_for_lifetime.rs")
                .require_fn_calls("inspect_local_frame", &["validate"])
                .custom(|parsed, _raw| {
                    if !parsed.contains_ident("SliceValidator")
                        || !parsed.contains_ident("AsciiPrefixValidator")
                    {
                        return Err(
                            "انتهاك بنية التدريب 05: يجب الإبقاء على `trait SliceValidator<'a>` و`AsciiPrefixValidator`."
                                .to_string(),
                        );
                    }
                    let inspect_fn =
                        parsed.unique_fn_body("05_hrtb_for_lifetime.rs", "inspect_local_frame")?;
                    if !inspect_fn.has_hrtb_trait_bound("SliceValidator") {
                        return Err(
                            "انتهاك ثابت HRTB في التدريب 05: يجب تقييد `inspect_local_frame` بـ `for<'a> SliceValidator<'a>` واستدعاء `validator.validate(...)`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            other => panic!("unexpected drill file name: {other}"),
        }
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        drill_contract(file_name).verify(raw_src)
    }

    fn assert_drill_harness_self_checks() {
        let drills = [
            "01_sealed_typestate_private_field.rs",
            "02_dyn_compat_where_self_sized.rs",
            "03_phantom_unused_and_send.rs",
            "04_fnonce_vs_fnmut_capture.rs",
            "05_hrtb_for_lifetime.rs",
        ];
        for drill in drills {
            assert!(
                verify_drill_source_invariants(drill, "fn main() {}").is_err(),
                "self-check: empty fn main() {{}} must be rejected for {drill}"
            );
        }

        let bypass_cases = [
            (
                "01_sealed_typestate_private_field.rs",
                "pub mod auth { mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(pub ()); pub struct Session<S> { pub user: String, pub _state: S } }",
            ),
            (
                "01_sealed_typestate_private_field.rs",
                "pub mod auth { use std::marker::PhantomData; mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { pub(crate) user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(u: &str) -> Self { Self { user: u.to_owned(), _state: PhantomData } } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { Ok(Session { user: self.user, _state: PhantomData }) } } } pub fn login_alice() -> auth::Session<auth::Authenticated> { auth::Session::new(\"alice\").authenticate(\"tok_valid\").unwrap() }",
            ),
            (
                "01_sealed_typestate_private_field.rs",
                "pub mod auth { use std::marker::PhantomData; pub mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(u: &str) -> Self { Self { user: u.to_owned(), _state: PhantomData } } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { Ok(Session { user: self.user, _state: PhantomData }) } } } pub fn login_alice() -> auth::Session<auth::Authenticated> { auth::Session::new(\"alice\").authenticate(\"tok_valid\").unwrap() }",
            ),
            (
                "01_sealed_typestate_private_field.rs",
                "use std::marker::PhantomData; mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(u: &str) -> Self { Self { user: u.to_owned(), _state: PhantomData } } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { Ok(Session { user: self.user, _state: PhantomData }) } } pub fn login_alice() -> Session<Authenticated> { Session::new(\"alice\").authenticate(\"tok_valid\").unwrap() }",
            ),
            (
                "02_dyn_compat_where_self_sized.rs",
                "pub trait Metric { fn formatted_with<T: std::fmt::Display>(&self, _: T) -> String { String::new() } } pub fn sum_all<M: Metric>(_: &[&M]) -> u64 { 0 }",
            ),
            (
                "03_phantom_unused_and_send.rs",
                "use std::marker::PhantomData; use std::rc::Rc; pub struct LocalOnly(pub Rc<u8>); pub struct Ticket<S>(u64, PhantomData<S>); unsafe impl<S> Send for Ticket<S> {}",
            ),
            (
                "03_phantom_unused_and_send.rs",
                "use std::marker::PhantomData; use std::rc::Rc; pub struct LocalOnly; fn _decoy() { let _ = Rc::new(0u8); } pub struct Ticket<S> { id: u64, _marker: PhantomData<S> }",
            ),
            (
                "03_phantom_unused_and_send.rs",
                "use std::marker::PhantomData; use std::rc::Rc; pub struct LocalOnly(pub Rc<u8>); fn _decoy() { let _ = PhantomData::<u8>; } pub struct Ticket<S> { id: u64 }",
            ),
            (
                "04_fnonce_vs_fnmut_capture.rs",
                "pub fn apply_twice<F: FnOnce(&str)>(f: F) { f(\"first\"); } pub fn collect_tagged_events(_t: String) -> Vec<String> { vec![] }",
            ),
            (
                "05_hrtb_for_lifetime.rs",
                "pub trait SliceValidator<'a> { fn validate(&self, _: &'a [u8]) -> Result<usize, &'static str>; } pub struct AsciiPrefixValidator; pub fn inspect_local_frame<'a, V: SliceValidator<'a>>(raw: &'a [u8], v: &V) -> Result<usize, &'static str> { v.validate(raw) }",
            ),
        ];
        for (drill, bypass) in bypass_cases {
            assert!(
                verify_drill_source_invariants(drill, bypass).is_err(),
                "self-check: trivial bypass must be rejected for {drill}"
            );
        }

        let phantom_send_fragment = "pub struct LocalOnly(pub Rc<u8>); pub struct Ticket<State> { id: u64, _marker: PhantomData<fn() -> State> }";
        assert!(
            verify_drill_source_invariants("03_phantom_unused_and_send.rs", phantom_send_fragment)
                .is_ok(),
            "self-check: valid PhantomData<fn() -> State> fragment must be accepted"
        );

        let qualified_sized_fragment = "pub trait Metric { fn formatted_with<T: Display>(&self, _: T) -> String where Self: core::marker::Sized { stub_fmt() } } pub fn sum_all(_: &[&dyn Metric]) -> u64 { stub_sum() }";
        assert!(
            verify_drill_source_invariants(
                "02_dyn_compat_where_self_sized.rs",
                qualified_sized_fragment
            )
            .is_ok(),
            "self-check: qualified where Self: core::marker::Sized must be accepted"
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_harness_self_checks();

        let drill_specs: &[(&str, &str, &str)] = &[
            (
                "01_sealed_typestate_private_field.rs",
                "ex02_drill_01",
                r#"
extern crate ex02_drill_01;

fn assert_sealed<S: ex02_drill_01::auth::SessionState>() {}

fn main() {
    assert_sealed::<ex02_drill_01::auth::Unauthenticated>();
    assert_sealed::<ex02_drill_01::auth::Authenticated>();
    assert_eq!(std::mem::size_of::<ex02_drill_01::auth::Authenticated>(), 0);

    let authed = ex02_drill_01::login_alice();
    assert_eq!(authed.user(), "alice");

    let rejected = ex02_drill_01::auth::Session::new("bob").authenticate("wrong");
    assert!(rejected.is_err());
}
"#,
            ),
            (
                "02_dyn_compat_where_self_sized.rs",
                "ex02_drill_02",
                r#"
extern crate ex02_drill_02;
use ex02_drill_02::{Counter, Gauge, Metric, sum_all};

struct ExternalMetric(u64);
impl Metric for ExternalMetric {
    fn name(&self) -> &'static str { "ext" }
    fn value(&self) -> u64 { self.0 }
}

fn main() {
    let c = Counter("req", 30);
    let g = Gauge("cpu", 70);
    let e = ExternalMetric(5);
    assert_eq!(sum_all(&[&c, &g, &e]), 105);
    assert_eq!(c.formatted_with("ops"), "req=30ops");
    assert_eq!(g.formatted_with('%'), "cpu=70%");
    assert_eq!(e.formatted_with("ms"), "ext=5ms");
}
"#,
            ),
            (
                "03_phantom_unused_and_send.rs",
                "ex02_drill_03",
                r#"
extern crate ex02_drill_03;
use ex02_drill_03::{LocalOnly, Ticket};

fn assert_send<T: Send>(_: &T) {}

fn main() {
    let ticket: Ticket<LocalOnly> = Ticket::new(42);
    assert_send(&ticket);
    assert_eq!(ticket.id(), 42);
    assert_eq!(
        std::mem::size_of::<Ticket<LocalOnly>>(),
        std::mem::size_of::<u64>()
    );
}
"#,
            ),
            (
                "04_fnonce_vs_fnmut_capture.rs",
                "ex02_drill_04",
                r#"
extern crate ex02_drill_04;

fn main() {
    assert_eq!(
        ex02_drill_04::collect_tagged_events(String::from("audit")),
        vec![String::from("audit:first"), String::from("audit:second")]
    );
    let mut seen = Vec::new();
    ex02_drill_04::apply_twice(|s| seen.push(s.to_owned()));
    assert_eq!(seen, vec!["first", "second"]);
}
"#,
            ),
            (
                "05_hrtb_for_lifetime.rs",
                "ex02_drill_05",
                r#"
extern crate ex02_drill_05;
use ex02_drill_05::{AsciiPrefixValidator, inspect_local_frame};

fn main() {
    let validator = AsciiPrefixValidator { prefix: b"hdr:" };
    assert_eq!(inspect_local_frame(b"  HDR: payload  ", &validator), Ok(7));
    assert_eq!(
        inspect_local_frame(b"BAD: data", &validator),
        Err("بادئة الإطار غير صالحة")
    );
}
"#,
            ),
        ];

        let mut suite = ex_guard_kit::DrillSuite::new("ex_02", env!("CARGO_MANIFEST_DIR"));
        for &(file_name, crate_name, driver_src) in drill_specs {
            suite = suite
                .add_lib_with_driver(file_name, crate_name, true, driver_src)
                .with_contract(drill_contract(file_name));
        }
        suite.run();
    }
}
