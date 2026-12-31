//! التمرين 9 (درس 5.1ج): تحصين `GraphQL` ومحمّل الدفعات `DataLoader` بصفر تبعيات خارجية:
//! - حارس شجرة الاختيار: العمق، عدد الأسماء المستعارة (`Aliases`)، التعقيد الموزون مع مضاعف القوائم
//!   (بما في ذلك القوائم السلمية)، وحجب الاستكشاف `Introspection` مع استثناء `__typename` (GraphQL Spec §4.1).
//! - كشف المقاطع الدائرية (`Cyclic Fragments`) وحارس تضخّم المقاطع الماسية اللا دائرية (`validate_fragment_graph`)
//!   بزمن خطي `O(V + E)` على مكدس عمل صريح في الكومة (`Vec`) آمن ضد تجاوز المكدس.
//! - تفويض على مستوى الحقل (`require_field_scope`) ومحمّل `DataLoader` على نطاق الطلب (`RequestBatchLoader`).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;

/// أخطاء التحقق الأمني من استعلام `GraphQL` قبل التنفيذ.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphqlGuardError {
    /// محاولة استخدام حقول استكشاف المخطط (`__schema` / `__type`) عندما تكون معطّلة.
    IntrospectionDisabled,
    /// تجاوز عمق التداخل السقف المسموح.
    DepthExceeded { depth: usize, max: usize },
    /// تجاوز عدد الأسماء المستعارة (`Aliases`) السقف المسموح.
    AliasLimitExceeded { aliases: usize, max: usize },
    /// تجاوزت التكلفة الموزونة الميزانية القصوى للاستعلام.
    ComplexityExceeded { cost: usize, max: usize },
    /// اكتشاف دورة في انتشار المقاطع (`Fragment Spreads`).
    CyclicFragment(String),
    /// تجاوز عدد العقد المتوسّعة من انتشار المقاطع الماسية السقف الأقصى (`max_expanded_nodes`).
    FragmentExpansionExceeded { expanded: usize, max: usize },
    /// الحقل يتطلب نطاق صلاحية غير متوفر لدى المستدعي.
    FieldUnauthorized {
        field: String,
        required_scope: String,
    },
    /// المصادقة مطلوبة أو بيانات الجلسة/النطاق غير صالحة (فشل مغلق).
    Unauthenticated,
    /// أحد حدود إعدادات الحارس (`max_depth`/`max_aliases`/`max_complexity`) يساوي صفرًا.
    ZeroGuardLimit(&'static str),
    /// أحد حدود إعدادات الحارس يتجاوز السقف الأمني الأعلى المسموح.
    GuardLimitTooLarge {
        field: &'static str,
        value: usize,
        max: usize,
    },
}

mod sealed {
    /// سمة داخلية خاصة تمنع الحزم الخارجية من تنفيذ [`super::SessionVerifier`] لتزوير فاعلين.
    pub trait Sealed {}
}

/// دور الفاعل المُصادَق عليه داخل سياق تفويض حقول `GraphQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRole {
    /// زائر غير مصادَق عليه.
    Anonymous,
    /// مستخدم مصادَق عليه بلا امتيازات إدارية.
    Member,
    /// مدير نظام.
    Admin,
}

/// سمة مختومة (`Sealed Trait`) للتحقق من جلسة `GraphQL` وإصدار [`ActorContext<'a>`] موثَّق.
///
/// ```compile_fail,E0277
/// use ex_05_web_db::graphql_guard::{ActorContext, GraphqlGuardError, SessionVerifier};
///
/// struct FakeVerifier;
///
/// // ❌ خطأ ترجمة E0277: SessionVerifier سمة مختومة عبر mod sealed الخاص
/// impl SessionVerifier for FakeVerifier {
///     fn verify_actor<'a>(
///         &'a self,
///         _session_token: &str,
///     ) -> Result<ActorContext<'a>, GraphqlGuardError> {
///         Err(GraphqlGuardError::Unauthenticated)
///     }
/// }
/// ```
pub trait SessionVerifier: sealed::Sealed {
    /// يتحقق من رمز الجلسة ويعيد [`ActorContext<'a>`] مستعارًا من سلطة المصادقة.
    fn verify_actor<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<ActorContext<'a>, GraphqlGuardError>;
}

struct StoredGraphQlSession {
    actor_id: String,
    role: ActorRole,
    scopes: Vec<String>,
}

/// مُصدِر جلسات موثوق (`std` فقط) لسكّ [`ActorContext<'a>`] مع نطاقات صلاحية صادرة عن الخادم.
#[derive(Default)]
pub struct AuthIssuer {
    sessions: HashMap<String, StoredGraphQlSession>,
}

impl fmt::Debug for AuthIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthIssuer")
            .field("active_sessions", &self.sessions.len())
            .field("sessions", &"[REDACTED]")
            .finish()
    }
}

impl AuthIssuer {
    /// ينشئ مُصدِر جلسات فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل جلسة موثوقة دون نطاقات صلاحية ويرفض الرموز/المعرّفات الفارغة أو دور `Anonymous`.
    pub fn register_session(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
    ) -> Result<(), GraphqlGuardError> {
        self.register_session_with_scopes(session_token, actor_id, role, std::iter::empty::<&str>())
    }

    /// يسجّل جلسة موثوقة مع نطاقات صلاحية صادرة عن الخادم ويرفض النطاقات الفارغة بفشل مغلق.
    pub fn register_session_with_scopes<I, S>(
        &mut self,
        session_token: impl AsRef<str>,
        actor_id: impl Into<String>,
        role: ActorRole,
        scopes: I,
    ) -> Result<(), GraphqlGuardError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let token = session_token.as_ref();
        let actor_id = actor_id.into();
        if token.trim().is_empty()
            || actor_id.trim().is_empty()
            || matches!(role, ActorRole::Anonymous)
        {
            return Err(GraphqlGuardError::Unauthenticated);
        }
        let mut validated_scopes = Vec::new();
        for scope in scopes {
            let scope_str = scope.as_ref();
            if scope_str.trim().is_empty() {
                return Err(GraphqlGuardError::Unauthenticated);
            }
            validated_scopes.push(scope_str.to_string());
        }
        match self.sessions.entry(token.to_string()) {
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err(GraphqlGuardError::Unauthenticated);
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(StoredGraphQlSession {
                    actor_id,
                    role,
                    scopes: validated_scopes,
                });
            }
        }
        Ok(())
    }
}

impl sealed::Sealed for AuthIssuer {}

impl SessionVerifier for AuthIssuer {
    fn verify_actor<'a>(
        &'a self,
        session_token: &str,
    ) -> Result<ActorContext<'a>, GraphqlGuardError> {
        if session_token.trim().is_empty() {
            return Err(GraphqlGuardError::Unauthenticated);
        }
        let Some(entry) = self.sessions.get(session_token) else {
            return Err(GraphqlGuardError::Unauthenticated);
        };
        Ok(ActorContext {
            actor_id: Some(entry.actor_id.as_str()),
            role: entry.role,
            scopes: entry.scopes.as_slice(),
        })
    }
}

/// سياق فاعل مغلَّف وقت الترجمة لتفويض حقول `GraphQL` يحمل النطاقات الصادرة عن الخادم.
///
/// ```compile_fail,E0451
/// use ex_05_web_db::graphql_guard::{ActorContext, ActorRole};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع تزوير امتيازات المدير أو النطاقات
/// let _forged = ActorContext {
///     actor_id: Some("attacker"),
///     role: ActorRole::Admin,
///     scopes: &[],
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
    scopes: &'a [String],
}

impl<'a> ActorContext<'a> {
    /// يبني سياق زائر غير مصادَق عليه بلا معرّف مالك وبلا نطاقات صلاحية.
    #[inline]
    pub const fn anonymous() -> Self {
        Self {
            actor_id: None,
            role: ActorRole::Anonymous,
            scopes: &[],
        }
    }

    /// يُصدِر سياق فاعل مصادَق عليه عبر مدقّق جلسة مختوم ([`SessionVerifier`]).
    #[inline]
    pub fn authenticate(
        session_token: &str,
        verifier: &'a impl SessionVerifier,
    ) -> Result<Self, GraphqlGuardError> {
        verifier.verify_actor(session_token)
    }

    /// يعيد معرّف الفاعل للقراءة فقط (`None` للزائر غير المصادَق عليه).
    #[inline]
    pub const fn actor_id(&self) -> Option<&'a str> {
        self.actor_id
    }

    /// يعيد دور الفاعل للقراءة فقط.
    #[inline]
    pub const fn role(&self) -> ActorRole {
        self.role
    }

    /// يعيد `true` فقط إذا كان دور الفاعل [`ActorRole::Admin`].
    #[inline]
    pub const fn is_admin(&self) -> bool {
        matches!(self.role, ActorRole::Admin)
    }

    /// يعيد نطاقات الصلاحية الصادرة عن الخادم والمربوطة بهذا الفاعل للقراءة فقط.
    #[inline]
    pub const fn scopes(&self) -> &'a [String] {
        self.scopes
    }

    /// يتحقق مما إذا كان الفاعل المصادَق عليه يحمل النطاق المطلوب (فشل مغلق للزائر أو النطاق الفارغ).
    #[inline]
    pub fn has_scope(&self, required_scope: &str) -> bool {
        if matches!(self.role, ActorRole::Anonymous) || required_scope.trim().is_empty() {
            return false;
        }
        self.scopes.iter().any(|scope| scope == required_scope)
    }
}

/// السقف الأعلى المسموح به لعمق شجرة الاختيار في [`QueryGuardConfig`].
pub const MAX_ALLOWED_DEPTH: usize = 65_536;

/// السقف الأعلى المسموح به لعدد الأسماء المستعارة (`Aliases`) في [`QueryGuardConfig`].
pub const MAX_ALLOWED_ALIASES: usize = 10_000;

/// السقف الأعلى المسموح به لميزانية التعقيد الموزون في [`QueryGuardConfig`].
pub const MAX_ALLOWED_COMPLEXITY: usize = 1_000_000;

/// إعدادات حارس `GraphQL` الإنتاجية.
///
/// الحقول خاصة ومحقَّقة عند البناء عبر [`QueryGuardConfig::try_new`] لمنع تمرير حدود صفرية
/// أو غير محدودة عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use ex_05_web_db::graphql_guard::QueryGuardConfig;
///
/// // ❌ خطأ ترجمة E0451: حقول QueryGuardConfig خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = QueryGuardConfig {
///     max_depth: 0,
///     max_aliases: usize::MAX,
///     max_complexity: usize::MAX,
///     allow_introspection: true,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryGuardConfig {
    max_depth: usize,
    max_aliases: usize,
    max_complexity: usize,
    allow_introspection: bool,
}

impl QueryGuardConfig {
    /// ينشئ إعدادات حارس `GraphQL` محقَّقة مع رفض القيم الصفرية أو التي تتجاوز السقوف العليا
    /// ([`MAX_ALLOWED_DEPTH`]، [`MAX_ALLOWED_ALIASES`]، [`MAX_ALLOWED_COMPLEXITY`]).
    pub const fn try_new(
        max_depth: usize,
        max_aliases: usize,
        max_complexity: usize,
        allow_introspection: bool,
    ) -> Result<Self, GraphqlGuardError> {
        if max_depth == 0 {
            return Err(GraphqlGuardError::ZeroGuardLimit("max_depth"));
        }
        if max_depth > MAX_ALLOWED_DEPTH {
            return Err(GraphqlGuardError::GuardLimitTooLarge {
                field: "max_depth",
                value: max_depth,
                max: MAX_ALLOWED_DEPTH,
            });
        }
        if max_aliases == 0 {
            return Err(GraphqlGuardError::ZeroGuardLimit("max_aliases"));
        }
        if max_aliases > MAX_ALLOWED_ALIASES {
            return Err(GraphqlGuardError::GuardLimitTooLarge {
                field: "max_aliases",
                value: max_aliases,
                max: MAX_ALLOWED_ALIASES,
            });
        }
        if max_complexity == 0 {
            return Err(GraphqlGuardError::ZeroGuardLimit("max_complexity"));
        }
        if max_complexity > MAX_ALLOWED_COMPLEXITY {
            return Err(GraphqlGuardError::GuardLimitTooLarge {
                field: "max_complexity",
                value: max_complexity,
                max: MAX_ALLOWED_COMPLEXITY,
            });
        }
        Ok(Self {
            max_depth,
            max_aliases,
            max_complexity,
            allow_introspection,
        })
    }

    /// يعيد السقف الأقصى لعمق التداخل.
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// يعيد السقف الأقصى لعدد الأسماء المستعارة (`Aliases`).
    pub const fn max_aliases(&self) -> usize {
        self.max_aliases
    }

    /// يعيد الميزانية القصوى للتعقيد الموزون.
    pub const fn max_complexity(&self) -> usize {
        self.max_complexity
    }

    /// يعيد ما إذا كان استكشاف المخطط (`Introspection`) مسموحًا به.
    pub const fn allow_introspection(&self) -> bool {
        self.allow_introspection
    }
}

impl Default for QueryGuardConfig {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_aliases: 10,
            max_complexity: 250,
            allow_introspection: false,
        }
    }
}

/// عقدة حقل في شجرة اختيار `GraphQL` للتحليل الساكن قبل التنفيذ.
///
/// تعتمد `Cow<'a, str>` لحقلَي `field` و`alias` حتى تتيح بناء العقد من الشرائح النصية
/// المستعارة بصفر تخصيصات كومة مع دعم الملكية (`String`) عند الحاجة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionNode<'a> {
    pub field: Cow<'a, str>,
    pub alias: Option<Cow<'a, str>>,
    pub cost: usize,
    pub list_multiplier: usize,
    pub children: Vec<SelectionNode<'a>>,
}

impl<'a> SelectionNode<'a> {
    /// ينشئ عقدة حقل بتكلفة أساسية ومضاعف قائمة افتراضي `1`.
    pub fn field(name: impl Into<Cow<'a, str>>, cost: usize) -> Self {
        Self {
            field: name.into(),
            alias: None,
            cost,
            list_multiplier: 1,
            children: Vec::new(),
        }
    }

    /// يضيف اسمًا مستعارًا (`alias: field`) للعقدة.
    pub fn with_alias(mut self, alias: impl Into<Cow<'a, str>>) -> Self {
        self.alias = Some(alias.into());
        self
    }

    /// يضبط مضاعف القائمة (مثل `first: 20`) مع حد أدنى `1`.
    pub fn with_list_multiplier(mut self, mult: usize) -> Self {
        self.list_multiplier = mult.max(1);
        self
    }

    /// يضيف حقولًا فرعية متداخلة.
    pub fn with_children(mut self, children: Vec<SelectionNode<'a>>) -> Self {
        self.children = children;
        self
    }
}

impl Drop for SelectionNode<'_> {
    fn drop(&mut self) {
        if !self.children.is_empty() {
            let mut stack = std::mem::take(&mut self.children);
            while let Some(mut node) = stack.pop() {
                if !node.children.is_empty() {
                    stack.append(&mut node.children);
                }
            }
        }
    }
}

/// يفحص شجرة اختيار `GraphQL` ويعيد التكلفة الكلية عند النجاح بعمق مكدس خيط ثابت `O(1)` (دون استدعاء عودي).
///
/// **الثوابت الأمنية والعقد:**
/// - **حجب الاستكشاف (GraphQL Spec §4.1):** عند تعطيل `allow_introspection` يُرفَض أي حقل يبدأ بـ `"__"`
///   باستثناء `"__typename"` (`IntrospectionDisabled`).
/// - **العمق والأسماء المستعارة:** يبدأ الجذر بعمق `1`؛ تجاوز `max_depth` يُعيد `DepthExceeded`
///   وتجاوز عدد العقد ذات `alias` لسقف `max_aliases` يُعيد `AliasLimitExceeded`.
/// - **التعقيد الموزون (بحساب مشبَع):** بعامل مضاعف لا يقل عن `1`، تكلفة الورقة `cost * mult`
///   وتكلفة غير الورقة `cost + children_cost * mult`؛ تجاوز `max_complexity` يُعيد `ComplexityExceeded`.
pub fn validate_selection_tree(
    _roots: &[SelectionNode<'_>],
    _cfg: &QueryGuardConfig,
) -> Result<usize, GraphqlGuardError> {
    todo!(
        "افحص شجرة الاختيار في `validate_selection_tree` تكراريًا لفرض حجب الاستكشاف والعمق والأسماء المستعارة والتعقيد"
    )
}

/// يفحص مخطط انتشار المقاطع (`Fragment Spreads`) ضد الدورات (`CyclicFragment`)
/// وضد قنابل المقاطع الماسية اللا دائرية (`FragmentExpansionExceeded`) بزمن خطي `O(V + E)`
/// وبعمق مكدس خيط ثابت `O(1)` (دون استدعاء عودي يهدّد بـ Stack Overflow على السلاسل الطويلة):
///
/// يمثّل `graph` خريطة التجاور لتعريفات المقاطع في `GraphQL` (كما في درس 5.1ج):
/// ```text
/// fragment A on User { ...B }
/// fragment B on User { ...A }
/// // => {"A": ["B"], "B": ["A"]}
/// ```
///
/// - أي دورة (`fragment A on User { ...B }` مع `fragment B on User { ...A }`، أو دورة ذاتية
///   `fragment A on User { ...A }`) تُرفض بـ `Err(GraphqlGuardError::CyclicFragment(name))`.
/// - عدد العقد المتوسّعة لكل مقطع هو `1` مضافًا إليه مجموع العقد المتوسّعة لأبنائه بحساب مشبَع؛
///   عند تجاوز `max_expanded_nodes` في أي خطوة أعد `Err(GraphqlGuardError::FragmentExpansionExceeded { expanded, max: max_expanded_nodes })`.
/// - أعد `Ok(max_seen)` وهو أكبر عدد عقد متوسّعة عبر جميع جذور `graph` (أو `0` للمخطط الفارغ).
pub fn validate_fragment_graph(
    _graph: &HashMap<String, Vec<String>>,
    _max_expanded_nodes: usize,
) -> Result<usize, GraphqlGuardError> {
    todo!(
        "افحص مخطط المقاطع في `validate_fragment_graph` تكراريًا لكشف الدورات وتضخّم المقاطع الماسية"
    )
}

/// يكشف الدورات في مخطط انتشار المقاطع (`Fragment Spreads`) بعمق مكدس خيط ثابت `O(1)`
/// لمنع تجاوز المكدس (`Stack Overflow`) على السلاسل الخطية العميقة:
///
/// يمثّل كل مدخل `(name, spreads)` تعريف مقطع في `GraphQL` من الشكل:
/// `fragment A on User { ...B }` -> `"A" => vec!["B"]`.
///
/// - **الدورة (`Cycle`)** مثل `fragment A on User { ...B }` مع `fragment B on User { ...A }`
///   أو الدورة الذاتية `fragment A on User { ...A }` أو دورة ثلاثية `A -> B -> C -> A`
///   تُرفض بـ `Err(GraphqlGuardError::CyclicFragment(name))`.
/// - **المخطط الماسي (`Diamond DAG`)** مثل `fragment Root on Query { ...Left ...Right }`
///   حيث ينشر كل من `Left` و `Right` المقطع `...Shared` صالح ويجب أن يعيد `Ok(())`.
pub fn detect_cyclic_fragments(
    _graph: &HashMap<String, Vec<String>>,
) -> Result<(), GraphqlGuardError> {
    todo!("اكشف الدورات في مخطط المقاطع عبر `detect_cyclic_fragments` دون استدعاء عودي")
}

/// حارس تفويض على مستوى الحقل داخل الـ Resolver يقرأ النطاقات المختومة من [`ActorContext`].
///
/// - إذا كان دور الفاعل [`ActorRole::Anonymous`] أعد `Err(GraphqlGuardError::Unauthenticated)`.
/// - إذا تحقق `actor.has_scope(required_scope)` أعد `Ok(())`.
/// - وإلا أعد `Err(GraphqlGuardError::FieldUnauthorized { field, required_scope })`.
pub fn require_field_scope(
    _field: &str,
    _required_scope: &str,
    _actor: &ActorContext<'_>,
) -> Result<(), GraphqlGuardError> {
    todo!("افرض تفويض النطاق على مستوى الحقل في `require_field_scope` عبر `ActorContext`")
}

/// محمّل مجمَّع على نطاق الطلب الواحد بنمط `DataLoader` (تجميع الدفعات + ذاكرة تخزين مؤقت إيجابي وسلبي لمنع `N+1`).
pub struct RequestBatchLoader<K, V, F> {
    cache: HashMap<K, Option<V>>,
    batch_fn: F,
    batch_calls: usize,
}

impl<K, V, F> RequestBatchLoader<K, V, F>
where
    K: Eq + Hash + Clone,
    V: Clone,
    F: FnMut(&[K]) -> HashMap<K, V>,
{
    /// ينشئ `DataLoader` معزولًا لطلب واحد فقط (لا يُشارَك بين المستخدمين).
    pub fn new(batch_fn: F) -> Self {
        Self {
            cache: HashMap::new(),
            batch_fn,
            batch_calls: 0,
        }
    }

    /// يجلب دفعة مفاتيح بترتيب `keys` وطولها مع إزالة التكرار والتخزين المؤقت الداخلي الإيجابي والسلبي.
    ///
    /// **العقد:** تُستدعى `batch_fn` مرة واحدة على الأكثر لكل نداء `load_many` بالمفاتيح الغائبة عن ذاكرة التخزين المؤقت فقط
    /// (بترتيب أول ظهور ودون تكرار)، ويُخزَّن الغياب (`None`) في ذاكرة التخزين المؤقت لمنع إعادة الاستعلام عنه.
    pub fn load_many(&mut self, _keys: &[K]) -> Vec<Option<V>> {
        let _ = (&self.cache, &self.batch_fn, self.batch_calls);
        todo!(
            "نفّذ `RequestBatchLoader::load_many` بتجميع المفاتيح الغائبة دون تكرار والتخزين المؤقت الإيجابي والسلبي"
        )
    }

    /// عدد الاستدعاءات الفعلية لـ `batch_fn` (يثبت القضاء على `N+1`).
    pub fn batch_calls(&self) -> usize {
        self.batch_calls
    }
}

#[cfg(test)]
#[path = "graphql_guard_tests.rs"]
mod tests;
