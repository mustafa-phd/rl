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
            || self.sessions.contains_key(token)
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
        self.sessions.insert(
            token.to_string(),
            StoredGraphQlSession {
                actor_id,
                role,
                scopes: validated_scopes,
            },
        );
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

/// إعدادات حارس `GraphQL` الإنتاجية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryGuardConfig {
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_complexity: usize,
    pub allow_introspection: bool,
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

/// يفحص شجرة اختيار `GraphQL` ويعيد التكلفة الكلية عند النجاح بعمق مكدس خيط ثابت `O(1)`
/// (عبر مكدس عمل صريح `Vec` لتجميع التكلفة بترتيب لاحق دون استدعاء عودي):
///
/// 1. **حجب الاستكشاف (GraphQL Spec §4.1):** عندما يكون الاستكشاف معطّلًا، ارفض أي حقل يبدأ بـ `"__"`
///    باستثناء `"__typename"` بخطأ `IntrospectionDisabled`.
///    (يُسمح بـ `"__typename"` لأنه ضروري لتمييز الاتحادات والواجهات في العميل دون كشف المخطط).
/// 2. **العمق:** يبدأ الجذر بعمق `1`؛ عند تجاوز `max_depth` أعد `DepthExceeded`.
/// 3. **الأسماء المستعارة:** احسب كل عقدة تحمل اسمًا مستعارًا؛ عند تجاوز `max_aliases` أعد `AliasLimitExceeded`.
/// 4. **التعقيد الموزون (بما فيه القوائم السلمية):** عامل المضاعف لا يقل عن `1`:
///    - للعقدة الورقية (بلا أبناء): التكلفة هي `cost * multiplier` بحساب مشبَع.
///    - للعقدة غير الورقية: التكلفة هي `cost + children_cost * multiplier` بحساب مشبَع.
///    - عند تجاوز تكلفة أي عقدة فرعية أو التكلفة الكلية لسقف `max_complexity` أعد `ComplexityExceeded`.
pub fn validate_selection_tree(
    _roots: &[SelectionNode<'_>],
    _cfg: &QueryGuardConfig,
) -> Result<usize, GraphqlGuardError> {
    todo!("implement validate_selection_tree")
}

/// يفحص مخطط انتشار المقاطع (`Fragment Spreads`) ضد الدورات (`CyclicFragment`)
/// وضد قنابل المقاطع الماسية اللا دائرية (`FragmentExpansionExceeded`) بزمن خطي `O(V + E)`
/// وبعمق مكدس خيط ثابت `O(1)` (دون استدعاء عودي يهدّد بـ Stack Overflow على السلاسل الطويلة):
///
/// - أي دورة (`A -> B -> A` أو `A -> A`) تُرفض بـ `Err(GraphqlGuardError::CyclicFragment(name))`.
/// - عدد العقد المتوسّعة لكل مقطع هو `1` مضافًا إليه مجموع العقد المتوسّعة لأبنائه بحساب مشبَع؛
///   عند تجاوز `max_expanded_nodes` في أي خطوة أعد `Err(GraphqlGuardError::FragmentExpansionExceeded { expanded, max: max_expanded_nodes })`.
/// - أعد `Ok(max_seen)` وهو أكبر عدد عقد متوسّعة عبر جميع جذور `graph` (أو `0` للمخطط الفارغ).
pub fn validate_fragment_graph(
    _graph: &HashMap<String, Vec<String>>,
    _max_expanded_nodes: usize,
) -> Result<usize, GraphqlGuardError> {
    todo!("implement validate_fragment_graph")
}

/// يكشف الدورات في مخطط انتشار المقاطع (`Fragment Spreads`) بعمق مكدس خيط ثابت `O(1)`
/// لمنع تجاوز المكدس (`Stack Overflow`) على السلاسل الخطية العميقة:
///
/// - **الدورة (`Cycle`)** مثل `A -> B -> A` أو `A -> A` تُرفض بـ `Err(GraphqlGuardError::CyclicFragment(name))`.
/// - **المخطط الماسي (`Diamond DAG`)** مثل `A -> [B, C]` و `B -> [D]` و `C -> [D]` صالح ويجب أن يعيد `Ok(())`.
pub fn detect_cyclic_fragments(
    _graph: &HashMap<String, Vec<String>>,
) -> Result<(), GraphqlGuardError> {
    todo!("implement detect_cyclic_fragments")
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
    todo!("implement require_field_scope")
}

/// محمّل مجمَّع على نطاق الطلب الواحد بنمط `DataLoader` (تجميع الدفعات + كاش إيجابي وسلبي لمنع `N+1`).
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

    /// يجلب دفعة مفاتيح مع إزالة التكرار والكاش الداخلي:
    ///
    /// 1. اجمع المفاتيح الغائبة عن الكاش الداخلي دون تكرار وبترتيب أول ظهور.
    /// 2. إذا وُجدت مفاتيح غائبة: زد عدّاد `batch_calls` بمقدار `1`، واستدعِ دالة الدفعة مرة واحدة فقط،
    ///    وخزّن في الكاش كل نتيجة موجبة (`Some`) وسالبة (`None`) لمنع إعادة الاستعلام عن مفاتيح غير موجودة.
    /// 3. أعد قائمة `Vec<Option<V>>` مطابقة لترتيب `keys` وطولها.
    pub fn load_many(&mut self, _keys: &[K]) -> Vec<Option<V>> {
        let _ = (&self.cache, &self.batch_fn, self.batch_calls);
        todo!("implement RequestBatchLoader::load_many")
    }

    /// عدد الاستدعاءات الفعلية لـ `batch_fn` (يثبت القضاء على `N+1`).
    pub fn batch_calls(&self) -> usize {
        self.batch_calls
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_enforces_introspection_typename_depth_aliases_and_scalar_list_complexity() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("graphql_guard.rs"))
            .expect("graphql_guard.rs must parse cleanly");
        ast.assert_non_exhaustive("src/graphql_guard.rs", &["GraphqlGuardError"])
            .expect("حارس #[non_exhaustive] على GraphqlGuardError");

        let cfg = QueryGuardConfig {
            max_depth: 3,
            max_aliases: 2,
            max_complexity: 50,
            allow_introspection: false,
        };

        // 1) حجب __schema و __type بينما يُسمح بـ __typename (GraphQL Spec §4.1)
        assert_eq!(
            validate_selection_tree(&[SelectionNode::field("__schema", 1)], &cfg),
            Err(GraphqlGuardError::IntrospectionDisabled)
        );
        let with_typename = vec![
            SelectionNode::field("node", 1)
                .with_children(vec![SelectionNode::field("__typename", 1)]),
        ];
        assert_eq!(validate_selection_tree(&with_typename, &cfg), Ok(2));

        // 2) رفض تجاوز العمق (عمق 4 > 3)
        let deep = vec![SelectionNode::field("org", 1).with_children(vec![
            SelectionNode::field("team", 1).with_children(vec![
                    SelectionNode::field("member", 1)
                        .with_children(vec![SelectionNode::field("email", 1)]),
                ]),
        ])];
        assert_eq!(
            validate_selection_tree(&deep, &cfg),
            Err(GraphqlGuardError::DepthExceeded { depth: 4, max: 3 })
        );

        // 3) رفض هجوم الأسماء المستعارة (Alias Batching DoS)
        let aliased = vec![
            SelectionNode::field("login", 5).with_alias("a1"),
            SelectionNode::field("login", 5).with_alias("a2"),
            SelectionNode::field("login", 5).with_alias("a3"),
        ];
        assert_eq!(
            validate_selection_tree(&aliased, &cfg),
            Err(GraphqlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
        );

        // 4) مضاعف القائمة السلمية الورقية: 2 * 30 = 60 > 50
        let scalar_list = vec![SelectionNode::field("tags", 2).with_list_multiplier(30)];
        assert_eq!(
            validate_selection_tree(&scalar_list, &cfg),
            Err(GraphqlGuardError::ComplexityExceeded { cost: 60, max: 50 })
        );

        // 5) استعلام سليم مع مضاعف قائمة وأبناء: 1 + 2 * 5 = 11 <= 50
        let ok_query = vec![
            SelectionNode::field("orders", 1)
                .with_list_multiplier(5)
                .with_children(vec![SelectionNode::field("total", 2)]),
        ];
        assert_eq!(validate_selection_tree(&ok_query, &cfg), Ok(11));

        // 6) قائمة كائنات متداخلة تحتوي قائمة قيم بدائية: 1 + 5 * (1 * 4) = 21 <= 50
        let nested_with_scalar_list = vec![
            SelectionNode::field("posts", 1)
                .with_list_multiplier(5)
                .with_children(vec![
                    SelectionNode::field("tags", 1).with_list_multiplier(4),
                ]),
        ];
        assert_eq!(
            validate_selection_tree(&nested_with_scalar_list, &cfg),
            Ok(21)
        );
    }

    #[test]
    fn fragment_cycle_detector_rejects_cycles_and_allows_diamonds() {
        // دورة صريحة A -> B -> A
        let cyclic = HashMap::from([
            ("FragA".to_string(), vec!["FragB".to_string()]),
            ("FragB".to_string(), vec!["FragA".to_string()]),
        ]);
        assert!(matches!(
            detect_cyclic_fragments(&cyclic),
            Err(GraphqlGuardError::CyclicFragment(_))
        ));

        // مخطط ماسي صالح: Root -> [Left, Right], Left -> [Shared], Right -> [Shared]
        let diamond = HashMap::from([
            (
                "Root".to_string(),
                vec!["Left".to_string(), "Right".to_string()],
            ),
            ("Left".to_string(), vec!["Shared".to_string()]),
            ("Right".to_string(), vec!["Shared".to_string()]),
            ("Shared".to_string(), vec![]),
        ]);
        assert_eq!(detect_cyclic_fragments(&diamond), Ok(()));

        // تفويض الحقول عبر ActorContext المختوم ونطاقات صادرة عن الخادم
        let mut issuer = AuthIssuer::new();
        issuer
            .register_session_with_scopes(
                "tok-profile",
                "user-alice",
                ActorRole::Member,
                ["profile:read"],
            )
            .unwrap();
        issuer
            .register_session_with_scopes(
                "tok-pii",
                "user-bob",
                ActorRole::Member,
                ["profile:read", "pii:read"],
            )
            .unwrap();
        assert_eq!(
            issuer.register_session_with_scopes("tok-bad", "user-x", ActorRole::Member, ["  "]),
            Err(GraphqlGuardError::Unauthenticated)
        );
        assert!(!format!("{issuer:?}").contains("tok-pii"));

        let anon = ActorContext::anonymous();
        let alice = ActorContext::authenticate("tok-profile", &issuer).unwrap();
        let bob = ActorContext::authenticate("tok-pii", &issuer).unwrap();

        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &alice),
            Err(GraphqlGuardError::FieldUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(require_field_scope("User.ssn", "pii:read", &bob), Ok(()));
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &anon),
            Err(GraphqlGuardError::Unauthenticated)
        );
        assert_eq!(
            require_field_scope("User.ssn", "   ", &bob),
            Err(GraphqlGuardError::FieldUnauthorized {
                field: "User.ssn".into(),
                required_scope: "   ".into(),
            })
        );
    }

    #[test]
    fn acyclic_diamond_fragment_bomb_is_rejected_in_linear_time() {
        // قنبلة مقاطع ماسية من 20 مستوى (F1 -> [F2, F2] ... F20 -> [F21, F21]):
        // لا توجد أي دورة، لكن التوسع يبلغ 2^21 - 1 = 2,097,151 عقدة!
        let mut diamond_20 = HashMap::new();
        for level in 1..=20 {
            let next = format!("F{}", level + 1);
            diamond_20.insert(format!("F{level}"), vec![next.clone(), next]);
        }
        diamond_20.insert("F21".into(), vec![]);

        let err = validate_fragment_graph(&diamond_20, 1_000).unwrap_err();
        assert!(
            matches!(
                err,
                GraphqlGuardError::FragmentExpansionExceeded {
                    expanded,
                    max: 1_000
                } if expanded > 1_000
            ),
            "expected FragmentExpansionExceeded, got {err:?}"
        );

        // قنبلة ماسية من 64 مستوى لا تسبّب تجاوز عدد صحيح ولا وقتًا أسيًا بفضل memoization + saturating_add
        let mut diamond_64 = HashMap::new();
        for level in 1..=64 {
            let next = format!("D{}", level + 1);
            diamond_64.insert(format!("D{level}"), vec![next.clone(), next]);
        }
        diamond_64.insert("D65".into(), vec![]);
        assert!(matches!(
            validate_fragment_graph(&diamond_64, 10_000),
            Err(GraphqlGuardError::FragmentExpansionExceeded { max: 10_000, .. })
        ));

        // استمرار كشف الدورات بخطأ مستقل CyclicFragment
        let cyclic = HashMap::from([
            ("A".to_string(), vec!["B".to_string()]),
            ("B".to_string(), vec!["A".to_string()]),
        ]);
        assert!(matches!(
            validate_fragment_graph(&cyclic, 1_000),
            Err(GraphqlGuardError::CyclicFragment(_))
        ));

        // مخطط لا دائري صغير ضمن الميزانية (1 + 2 * 1 = 3 عقد)
        let small_dag = HashMap::from([
            (
                "Root".to_string(),
                vec!["Leaf".to_string(), "Leaf".to_string()],
            ),
            ("Leaf".to_string(), vec![]),
        ]);
        assert_eq!(validate_fragment_graph(&small_dag, 10), Ok(3));
    }

    #[test]
    fn deep_linear_fragment_chain_is_stack_safe_on_small_thread_stack() {
        // تشغيل الاختبار داخل خيط بمكدس مضغوط (512 KiB) لإثبات انعدام الاستدعاء العودي
        // مع سلسلة خطية من 20,000 مقطع (تُسبّب Stack Overflow فوريًا في DFS العودي).
        let handle = std::thread::Builder::new()
            .name("graphql-deep-chain-stack-test".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                const CHAIN_LEN: usize = 20_000;
                let mut chain = HashMap::with_capacity(CHAIN_LEN);
                for i in 0..CHAIN_LEN {
                    let next = if i + 1 < CHAIN_LEN {
                        vec![format!("F{}", i + 1)]
                    } else {
                        vec![]
                    };
                    chain.insert(format!("F{i}"), next);
                }

                // 1) detect_cyclic_fragments يمر بلا تجاوز مكدس على سلسلة 20,000 مقطع
                assert_eq!(detect_cyclic_fragments(&chain), Ok(()));

                // 2) validate_fragment_graph مع ميزانية محدودة يرفض السلسلة بخطأ منظم
                assert_eq!(
                    validate_fragment_graph(&chain, 1_000),
                    Err(GraphqlGuardError::FragmentExpansionExceeded {
                        expanded: 1_001,
                        max: 1_000,
                    })
                );

                // 3) إغلاق السلسلة بدورة في نهايتها يُكتَشف بـ CyclicFragment بلا تجاوز مكدس
                chain.insert(format!("F{}", CHAIN_LEN - 1), vec!["F0".to_string()]);
                assert!(matches!(
                    detect_cyclic_fragments(&chain),
                    Err(GraphqlGuardError::CyclicFragment(_))
                ));

                // 4) شجرة اختيار عميقة (20,000 مستوى) تُرفض بـ DepthExceeded بلا تجاوز مكدس
                let mut node = SelectionNode::field("leaf", 1);
                for _ in 1..CHAIN_LEN {
                    node = SelectionNode::field("nested", 1).with_children(vec![node]);
                }
                let reject_cfg = QueryGuardConfig {
                    max_depth: CHAIN_LEN - 1,
                    max_aliases: 10,
                    max_complexity: 100_000,
                    allow_introspection: false,
                };
                assert_eq!(
                    validate_selection_tree(std::slice::from_ref(&node), &reject_cfg),
                    Err(GraphqlGuardError::DepthExceeded {
                        depth: CHAIN_LEN,
                        max: CHAIN_LEN - 1,
                    })
                );

                // عقد مستعارة من شرائح محلية (Cow::Borrowed) تعمل بلا تخصيصات نصية
                let local_field = String::from("viewer");
                let local_alias = String::from("v1");
                let borrowed_roots =
                    [SelectionNode::field(local_field.as_str(), 2)
                        .with_alias(local_alias.as_str())];
                assert!(matches!(borrowed_roots[0].field, Cow::Borrowed("viewer")));
                assert_eq!(validate_selection_tree(&borrowed_roots, &reject_cfg), Ok(2));
            })
            .expect("failed to spawn constrained-stack test thread");

        handle
            .join()
            .expect("deep linear fragment chain or selection tree overflowed on 512 KiB stack");
    }

    #[test]
    fn request_batch_loader_batches_deduplicates_and_caches_per_request() {
        let db: HashMap<u64, String> = HashMap::from([
            (1, "Alice".to_string()),
            (2, "Bob".to_string()),
            (3, "Carol".to_string()),
        ]);

        let mut loader = RequestBatchLoader::new(|ids: &[u64]| {
            ids.iter()
                .filter_map(|id| db.get(id).map(|name| (*id, name.clone())))
                .collect()
        });

        // 6 طلبات تتضمن مكررات ومفتاحًا غائبًا (99) -> استدعاء دفعي واحد فقط
        let authors = loader.load_many(&[1, 2, 1, 99, 3, 2]);
        assert_eq!(
            authors,
            vec![
                Some("Alice".into()),
                Some("Bob".into()),
                Some("Alice".into()),
                None,
                Some("Carol".into()),
                Some("Bob".into()),
            ]
        );
        assert_eq!(loader.batch_calls(), 1);

        // استدعاء لاحق للمفاتيح نفسها (بما فيها المفتاح الغائب 99) -> 0 استدعاءات إضافية
        let cached = loader.load_many(&[1, 99, 3]);
        assert_eq!(
            cached,
            vec![Some("Alice".into()), None, Some("Carol".into())]
        );
        assert_eq!(loader.batch_calls(), 1);
    }
}
