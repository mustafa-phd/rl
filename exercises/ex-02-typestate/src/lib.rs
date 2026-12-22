//! # مختبر المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة (الدروس 2.1–2.6)
//!
//! الهدف: إتقان جميع محاور المستوى الثاني بصفر تبعيات خارجية تحت `#![forbid(unsafe_code)]`:
//! 1. **درس 2.1 (ADTs و Pattern Matching):** نمذجة `AccessEvent`، مطابقة شاملة (`match` + guard)، `if let` (`extract_admin_id`)، و `let...else` (`parse_endpoint`).
//! 2. **درسا 2.2 و 2.2ب (`Typestate` و `Newtype` والتحصين):** منع منفذ صفري (`Port::new`) ونقل جلسة `Connection<State>` عبر `Disconnected -> Connected -> Authenticated -> Disconnected`.
//! 3. **درسا 2.3أ و 2.3ب (Generics والأنواع المرتبطة و `dyn Trait`):** قيود السمات `where` (`Metric` / `max_metric_value`)، الأنواع المرتبطة (`Decoder::Output` / `run_decoder`)، والتوزيع الديناميكي (`sum_dynamic_metrics`).
//! 4. **درس 2.4 (المكررات والدوال المغلقة):** سلاسل `Iterator` الكسولة (`sum_err_payload_lens`)، التجميع بقصر الدائرة (`parse_all_ports`)، وسمات `Fn`/`FnMut`/`FnOnce` (`call_twice_fn` / `apply_threshold_counter` / `run_once_with_prefix`).
//! 5. **درس 2.5 (المؤشرات الذكية والتعديل الداخلي):** صفر نسخ عند عدم التعديل (`normalize_slashes` بـ `Cow<'a, str>`)، التعديل الداخلي (`AuditBuffer` بـ `RefCell`)، وكسر الحلقات المرجعية (`TreeNode` بـ `Rc`/`Weak`).
//! 6. **درس 2.6 (هياكل البيانات والتعقيد):** عدّ التكرارات بـ `HashMap` + `Entry API` (`count_frequencies`)، استعلامات المجال المرتّبة بـ `BTreeMap` (`ports_in_range`)، واختيار أعلى الأولويات بـ `BinaryHeap` (`top_k_priorities`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-02-typestate
//! ```

#![forbid(unsafe_code)]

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

/// نسّق حدث الوصول باستخدام `match` شامل (دون `_`) مع حارس مطابقة (`match guard`).
///
/// المتطلبات:
/// - `Anonymous` -> `"anon"`
/// - `Token { user_id, role }` عندما `role == "admin"` -> `"admin#{user_id}"`
/// - `Token { user_id, role }` لأي دور آخر -> `"user#{user_id}:{role}"`
/// - `Revoked { user_id, reason }` -> `"revoked#{user_id}:{reason}"`
///
/// تلميح: ضع ذراع الحارس (`if role == "admin"`) قبل ذراع `Token` العام لأن `match` يختبر الأذرع من الأعلى للأسفل.
pub fn format_access_event(_event: &AccessEvent) -> String {
    todo!("استخدم match شامل مع match guard لتمييز دور admin عن بقية الأدوار")
}

/// استخرج معرّف المشرف (`Some(user_id)`) إذا كان الحدث `Token` بدور `"admin"` فقط، وإلا `None`.
///
/// تلميح: استخدم `if let AccessEvent::Token { user_id, role } = event` لأنك تهتم بنمط واحد فقط.
pub fn extract_admin_id(_event: &AccessEvent) -> Option<u64> {
    todo!("استخدم if let لاستخراج user_id فقط عند role == \"admin\"")
}

/// حلّل نص نقطة نهاية بالصيغة `"host:port"` باستخدام `let ... else` للخروج المبكر المسطّح.
///
/// القواعد:
/// 1. أزل المسافات الطرفية من `raw` ثم اقسمه عند أول `':'` عبر `split_once(':')`؛ إن فشل أعد `None`.
/// 2. أزل المسافات حول `host` و `port_str`؛ ارفض `host` الفارغ بـ `None`.
/// 3. حلّل `port_str` إلى `u16` عبر `parse::<u16>()` وارفض القيمة `0` بـ `None`.
///
/// تلميح: استخدم `split_once(':')?` ثم `let Ok(port) = port_str.trim().parse::<u16>() else { return None; };`.
pub fn parse_endpoint(_raw: &str) -> Option<(&str, u16)> {
    todo!("استخدم let...else لفك split_once و parse::<u16>() ورفض المضيف الفارغ أو المنفذ 0")
}

// ============================================================================
// التمرين 2 (درسا 2.2 و 2.2ب): نمط Typestate و Newtype والتحصين وفرض الثوابت وقت الترجمة والتشغيل
// ============================================================================

/// أخطاء التحقق في آلة حالة الاتصال.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
    InvalidPort,
    EmptyHost,
    InvalidToken,
    EmptyCommand,
}

/// نوع مغلّف (`Newtype`) يضمن أن رقم المنفذ غير صفري (`1..=65535`).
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

impl<State: ConnectionState> fmt::Debug for Connection<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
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

    /// انتقل من `Disconnected` إلى `Connected`.
    ///
    /// - ارفض المضيف الفارغ (أو المسافات فقط) بـ `Err(ConnError::EmptyHost)`.
    /// - استهلك `self` وأعد `Ok(Connection<Connected>)`.
    pub fn connect(self) -> Result<Connection<Connected>, ConnError> {
        todo!("تحقق من أن host غير فارغ ثم أعد Connection<Connected>")
    }
}

impl Connection<Connected> {
    /// انتقل من `Connected` إلى `Authenticated`.
    ///
    /// - يجب أن يبدأ `token` بالبادئة `"tok_"` وألا يكون فارغًا بعدها (`token.len() > 4`).
    /// - وإلا أعد `Err(ConnError::InvalidToken)`.
    #[expect(unused_variables, reason = "هيكل تمرين قبل حل المتعلم")]
    pub fn authenticate(self, token: &str) -> Result<Connection<Authenticated>, ConnError> {
        todo!("تحقق من صلاحية token ثم أعد Connection<Authenticated>")
    }
}

impl Connection<Authenticated> {
    /// أرسل أمرًا على اتصال مصادَق عليه فقط.
    ///
    /// - ارفض الأمر الفارغ (بعد `trim()`) بـ `Err(ConnError::EmptyCommand)`.
    /// - أعد `Ok(format!("{}:{}> {}", self.host, self.port.get(), cmd.trim()))`.
    #[expect(unused_variables, reason = "هيكل تمرين قبل حل المتعلم")]
    pub fn send_command(&self, cmd: &str) -> Result<String, ConnError> {
        todo!("تحقق من الأمر وأعد الصيغة المطلوبة")
    }

    /// أعد الاتصال إلى حالة `Disconnected`.
    pub fn disconnect(self) -> Connection<Disconnected> {
        todo!("أعد Connection<Disconnected> بنفس host و port")
    }
}

// ============================================================================
// التمرين 3 (درسا 2.3أ و 2.3ب): التعميم، قيود السمات، الأنواع المرتبطة، و dyn Trait
// ============================================================================

/// سمة متوافقة مع `dyn` لقياس مؤشرات النظام (تملك دالة افتراضية `label`).
pub trait Metric {
    fn name(&self) -> &str;
    fn value(&self) -> u64;

    /// دالة افتراضية تورّثها كل الأنواع تلقائيًا بالصيغة `"name=value"`.
    fn label(&self) -> String {
        format!("{}={}", self.name(), self.value())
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

/// أعد أعلى قيمة `value()` في شريحة متجانسة بتوزيع ساكن (`Static Dispatch`) عبر جملة `where`.
///
/// - إذا كانت `items` فارغة أعد `None`.
/// - تلميح: `items.iter().map(Metric::value).max()`.
pub fn max_metric_value<T>(_items: &[T]) -> Option<u64>
where
    T: Metric,
{
    todo!("أعد أعلى value() بين عناصر items أو None إذا كانت فارغة")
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
        todo!("أعد طول الشريحة input.len()")
    }
}

/// شغّل أي محلّل `D: Decoder` وأعد ناتجه عبر إسقاط النوع المرتبط `D::Output`.
pub fn run_decoder<D>(_decoder: &D, _input: &[u8]) -> D::Output
where
    D: Decoder,
{
    todo!("استدعِ decoder.decode(input)")
}

/// اجمع قيم شريحة غير متجانسة من كائنات السمات (`&[&dyn Metric]`) بتوزيع ديناميكي عبر `vtable`.
///
/// تلميح: استخدم `items.iter().map(|m| m.value()).sum()`.
pub fn sum_dynamic_metrics(_items: &[&dyn Metric]) -> u64 {
    todo!("اجمع قيم جميع المؤشرات عبر التوزيع الديناميكي &dyn Metric")
}

// ============================================================================
// التمرين 4 (درس 2.4): المكررات الكسولة (`Iterator`) وسمات الدوال المغلقة (`Fn`/`FnMut`/`FnOnce`)
// ============================================================================

/// بسلسلة مكررات كسولة (دون تخصيص `Vec` وسيط)، احسب `(العدد، مجموع أطوال الرسائل)` للسطور التي تبدأ بـ `"ERR "`.
///
/// القاعدة: أزل البادئة `"ERR "` بـ `strip_prefix("ERR ")` ثم اجمع عدد المطابقات ومجموع `msg.len()`.
/// تلميح: `logs.iter().filter_map(|s| s.strip_prefix("ERR ")).fold((0, 0), ...)`.
pub fn sum_err_payload_lens(_logs: &[&str]) -> (usize, usize) {
    todo!("استخدم filter_map مع strip_prefix(\"ERR \") ثم fold لحساب (count, total_len)")
}

/// حلّل شريحة نصوص إلى `Vec<u16>` باستخدام `.collect::<Result<Vec<u16>, _>>()` بقصر الدائرة.
///
/// القاعدة: طبّق `trim()` على كل نص قبل `parse::<u16>()`؛ يتوقف `collect` فور أول `Err`.
pub fn parse_all_ports(_raw: &[&str]) -> Result<Vec<u16>, ParseIntError> {
    todo!("استخدم raw.iter().map(|s| s.trim().parse::<u16>()).collect()")
}

/// استدعِ دالة مغلقة من نوع `Fn` (قراءة فقط — قابلة للاستدعاء المتكرر حتى مع `move`) مرتين.
///
/// المطلوب: أعد `(f(first), f(second))`.
pub fn call_twice_fn<F>(_first: &str, _second: &str, _f: F) -> (String, String)
where
    F: Fn(&str) -> String,
{
    todo!("استدعِ f(first) و f(second) وأعدهما كزوج")
}

/// استدعِ دالة مغلقة `FnMut` لكل قيمة أكبر قطعيًا من `threshold` وأعد عدد القيم المطابقة.
///
/// تلميح: `FnMut` تسمح للدالة المغلقة بتعديل متغير ملتقط من بيئتها عند كل مطابقة.
pub fn apply_threshold_counter<F>(_values: &[u32], _threshold: u32, _on_match: F) -> usize
where
    F: FnMut(u32),
{
    todo!("مرّ على values واستدعِ on_match(v) عندما v > threshold وأعد عدد المطابقات")
}

/// مرّر ملكية `String` إلى دالة مغلقة `FnOnce` تُستدعى مرة واحدة فقط.
///
/// المطلوب: استدعِ `f(prefix.to_owned())`.
pub fn run_once_with_prefix<F>(_prefix: &str, _f: F) -> String
where
    F: FnOnce(String) -> String,
{
    todo!("استدعِ f(prefix.to_owned()) مرة واحدة")
}

// ============================================================================
// التمرين 5 (درس 2.5): المؤشرات الذكية والتعديل الداخلي (`Cow`, `RefCell`, `Rc`/`Weak`)
// ============================================================================

/// طبّع المسار بإزالة الشرطات المائلة المكررة (`"//"` -> `"/"`) دون تخصيص ذاكرة إن كان نظيفًا أصلًا.
///
/// القواعد:
/// - إذا لم يحتوِ `path` على `"//"`، أعد `Cow::Borrowed(path)` (صفر تخصيص على الـ Heap!).
/// - وإلا قلّص كل تكرار لـ `"//"` حتى لا يبقى أي `"//"` وأعد النتيجة داخل `Cow::Owned`.
pub fn normalize_slashes<'a>(_path: &'a str) -> Cow<'a, str> {
    todo!("أعد Cow::Borrowed(path) إذا لم يوجد \"//\"، وإلا نظّف التكرار وأعد Cow::Owned")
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

    /// سجّل رسالة جديدة عبر `&self` باستخدام `borrow_mut()` بنطاق قصير.
    pub fn record(&self, _msg: &str) {
        todo!("أضف msg.to_owned() إلى self.entries.borrow_mut()")
    }

    /// أعد نسخة من جميع السجلات المسجَّلة عبر `borrow().clone()`.
    pub fn snapshot(&self) -> Vec<String> {
        todo!("أعد self.entries.borrow().clone()")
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

    /// اربط `child` كابن لـ `parent` دون خلق حلقة مرجعية (`Memory Leak`).
    ///
    /// الخطوات:
    /// 1. خزّن `Rc::downgrade(parent)` داخل `child.parent.borrow_mut()`.
    /// 2. أضف `Rc::clone(child)` إلى `parent.children.borrow_mut()`.
    pub fn add_child(_parent: &Rc<Self>, _child: &Rc<Self>) {
        todo!(
            "حدّث child.parent بـ Weak عبر Rc::downgrade وأضف Rc::clone(child) إلى parent.children"
        )
    }

    /// أعد اسم الأب إن كان ما يزال حيًا (`Some(name)`)، أو `None` إذا أُسقط الأب.
    ///
    /// تلميح: استخدم `self.parent.borrow().upgrade().map(|p| p.name)`.
    pub fn parent_name(&self) -> Option<&'static str> {
        todo!("رقِّ المرجع الضعيف بـ upgrade() وأعد اسم الأب")
    }
}

// ============================================================================
// التمرين 6 (درس 2.6): هياكل البيانات، التعقيد الخوارزمي، و Entry API / BTreeMap / BinaryHeap
// ============================================================================

/// احسب تكرار كل عنصر في `items` ببحث واحد لكل إدخال باستخدام `HashMap` و `Entry API`.
///
/// تلميح: `*counts.entry(item).or_insert(0) += 1;` يحسب التجزئة مرة واحدة بدل `contains_key` + `insert`.
pub fn count_frequencies<'a>(_items: &[&'a str]) -> HashMap<&'a str, usize> {
    todo!("استخدم HashMap و Entry API لعدّ تكرارات items")
}

/// استخرج أزواج `(المنفذ، اسم الخدمة)` المرتّبة تصاعديًا ضمن المجال الشامل `start..=end` في `BTreeMap`.
///
/// - إذا كان `start > end` أعد `Vec::new()` بأمان دون `panic!`.
/// - تلميح: `services.range(start..=end).map(|(&p, &name)| (p, name)).collect()`.
pub fn ports_in_range<'a>(
    _services: &'a BTreeMap<u16, &'a str>,
    _start: u16,
    _end: u16,
) -> Vec<(u16, &'a str)> {
    todo!("تحقّق من start <= end ثم استخدم services.range(start..=end)")
}

/// اختر أعلى `k` مهام أولوية بترتيب تنازلي باستخدام `BinaryHeap` (Max-Heap).
///
/// - إذا كان `k == 0` أو `tasks` فارغة أعد `Vec::new()`.
/// - إذا كان `k > tasks.len()` أعد جميع المهام مرتّبة تنازليًا.
/// - تلميح: ابنِ `std::collections::BinaryHeap::from(tasks.to_vec())` ثم اسحب حتى `k` عناصر عبر `heap.pop()`.
pub fn top_k_priorities(_tasks: &[(u8, &'static str)], _k: usize) -> Vec<(u8, &'static str)> {
    todo!("استخدم BinaryHeap لسحب أعلى k مهام عبر pop()")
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
        let revoked = AccessEvent::Revoked {
            user_id: 9,
            reason: "expired".into(),
        };

        assert_eq!(format_access_event(&anon), "anon");
        assert_eq!(format_access_event(&admin), "admin#1");
        assert_eq!(format_access_event(&member), "user#42:viewer");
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
        assert_eq!(extract_admin_id(&admin), Some(7));
        assert_eq!(extract_admin_id(&viewer), None);
        assert_eq!(extract_admin_id(&AccessEvent::Anonymous), None);

        assert_eq!(
            parse_endpoint("  api.local : 8443  "),
            Some(("api.local", 8443))
        );
        assert_eq!(parse_endpoint(":443"), None);
        assert_eq!(parse_endpoint("api.local:0"), None);
        assert_eq!(parse_endpoint("api.local:not_a_port"), None);
        assert_eq!(parse_endpoint("missing_colon"), None);
        assert_eq!(parse_endpoint("   :443"), None);
        assert_eq!(parse_endpoint("api.local:80:extra"), None);
        assert_eq!(parse_endpoint("api.local:70000"), None);
    }

    // --- اختبارات درس 2.2: نمط Typestate و Newtype ---

    #[test]
    fn port_rejects_zero_and_accepts_valid_values() {
        assert_eq!(Port::new(0), Err(ConnError::InvalidPort));
        let port = Port::new(8443).expect("المنفذ 8443 صالح");
        assert_eq!(port.get(), 8443);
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
    }

    #[test]
    fn invalid_inputs_are_rejected_at_each_stage() {
        let port = Port::new(8080).unwrap();

        let empty_host = Connection::new("   ", port);
        assert_eq!(empty_host.connect().unwrap_err(), ConnError::EmptyHost);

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

        let authed = Connection::new("db.local", port)
            .connect()
            .unwrap()
            .authenticate("tok_ok")
            .unwrap();
        assert_eq!(
            authed.send_command("   ").unwrap_err(),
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
    }

    #[test]
    fn lesson_2_3b_associated_type_decoder_and_dyn_dispatch() {
        assert_eq!(run_decoder(&ByteLenDecoder, b"rust-systems"), 12);
        assert_eq!(run_decoder(&ByteLenDecoder, b""), 0);

        let c = Counter {
            name: "packets",
            count: 30,
        };
        let g = Gauge {
            name: "cpu",
            level: 70,
        };
        let mixed: [&dyn Metric; 2] = [&c, &g];
        assert_eq!(sum_dynamic_metrics(&mixed), 100);
        assert_eq!(sum_dynamic_metrics(&[]), 0);
    }

    // --- اختبارات درس 2.4: المكررات الكسولة والدوال المغلقة ---

    #[test]
    fn lesson_2_4_lazy_iterator_pipeline_and_short_circuit_collect() {
        let logs = [
            "INFO ok",
            "ERR disk",
            "WARN slow",
            "ERR timeout",
            "INFO done",
        ];
        assert_eq!(sum_err_payload_lens(&logs), (2, 11));
        assert_eq!(sum_err_payload_lens(&["INFO only"]), (0, 0));

        assert_eq!(
            parse_all_ports(&[" 80", "443 ", "8080"]).unwrap(),
            vec![80, 443, 8080]
        );
        // التحقق من قصر الدائرة: التوقف عند أول خطأ وإرجاع نوعه بدقة لا الخطأ اللاحق
        let err_invalid_first = parse_all_ports(&["80", "bad", "99999"]).unwrap_err();
        assert_eq!(
            *err_invalid_first.kind(),
            std::num::IntErrorKind::InvalidDigit
        );
        let err_overflow_first = parse_all_ports(&["80", "99999", "bad"]).unwrap_err();
        assert_eq!(
            *err_overflow_first.kind(),
            std::num::IntErrorKind::PosOverflow
        );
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
        let clean = normalize_slashes("/etc/hosts");
        assert!(matches!(clean, Cow::Borrowed(_)));
        assert_eq!(clean, "/etc/hosts");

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
        assert_eq!(
            buf.snapshot(),
            vec!["login".to_string(), "grant".to_string()]
        );
    }

    #[test]
    fn lesson_2_5_rc_weak_avoids_reference_cycles() {
        let root = TreeNode::new("root");
        let leaf = TreeNode::new("leaf");
        TreeNode::add_child(&root, &leaf);

        assert_eq!(root.child_count(), 1);
        assert_eq!(Rc::strong_count(&root), 1);
        assert_eq!(Rc::weak_count(&root), 1);
        assert_eq!(leaf.parent_name(), Some("root"));

        drop(root);
        assert_eq!(leaf.parent_name(), None);
    }

    // --- اختبارات درس 2.6: HashMap Entry API و BTreeMap و BinaryHeap ---

    #[test]
    fn lesson_2_6_hashmap_entry_api_counts_frequencies() {
        let counts = count_frequencies(&["rust", "sys", "rust", "sec", "rust"]);
        assert_eq!(counts.get("rust"), Some(&3));
        assert_eq!(counts.get("sys"), Some(&1));
        assert_eq!(counts.get("sec"), Some(&1));
        assert_eq!(counts.len(), 3);
    }

    #[test]
    fn lesson_2_6_btreemap_range_query_returns_ordered_entries() {
        let services = BTreeMap::from([(443, "https"), (22, "ssh"), (80, "http"), (8080, "alt")]);
        assert_eq!(
            ports_in_range(&services, 1, 1024),
            vec![(22, "ssh"), (80, "http"), (443, "https")]
        );
        assert_eq!(ports_in_range(&services, 500, 100), vec![]);
    }

    #[test]
    fn lesson_2_6_binary_heap_selects_top_k_priorities() {
        let tasks = [(1, "info"), (9, "critical"), (5, "warn"), (7, "alert")];
        assert_eq!(
            top_k_priorities(&tasks, 2),
            vec![(9, "critical"), (7, "alert")]
        );
        assert_eq!(top_k_priorities(&tasks, 0), vec![]);
        assert_eq!(top_k_priorities(&tasks, 10).len(), 4);
        assert_eq!(
            top_k_priorities(&tasks, 10),
            vec![(9, "critical"), (7, "alert"), (5, "warn"), (1, "info")]
        );
        assert_eq!(top_k_priorities(&[], 3), vec![]);
    }
}
