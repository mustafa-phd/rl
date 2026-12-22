//! التمرين 9 (درس 5.1ج): تحصين `GraphQL` ومحمّل الدفعات `DataLoader` بصفر تبعيات خارجية:
//! - حارس شجرة الاختيار: العمق، عدد الأسماء المستعارة (`Aliases`)، التعقيد الموزون مع مضاعف القوائم
//!   (بما في ذلك القوائم السلمية)، وحجب الاستكشاف `Introspection` مع استثناء `__typename` (GraphQL Spec §4.1).
//! - كشف المقاطع الدائرية (`Cyclic Fragments`) مقابل المخططات الماسية الصالحة (`Diamond DAG`).
//! - تفويض على مستوى الحقل (`require_field_scope`) ومحمّل `DataLoader` على نطاق الطلب (`RequestBatchLoader`).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::hash::Hash;

/// أخطاء التحقق الأمني من استعلام `GraphQL` قبل التنفيذ.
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
    /// الحقل يتطلب نطاق صلاحية غير متوفر لدى المستدعي.
    FieldUnauthorized {
        field: String,
        required_scope: String,
    },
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionNode {
    pub field: String,
    pub alias: Option<String>,
    pub cost: usize,
    pub list_multiplier: usize,
    pub children: Vec<SelectionNode>,
}

impl SelectionNode {
    /// ينشئ عقدة حقل بتكلفة أساسية ومضاعف قائمة افتراضي `1`.
    pub fn field(name: impl Into<String>, cost: usize) -> Self {
        Self {
            field: name.into(),
            alias: None,
            cost,
            list_multiplier: 1,
            children: Vec::new(),
        }
    }

    /// يضيف اسمًا مستعارًا (`alias: field`) للعقدة.
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.alias = Some(alias.into());
        self
    }

    /// يضبط مضاعف القائمة (مثل `first: 20`) مع حد أدنى `1`.
    pub fn with_list_multiplier(mut self, mult: usize) -> Self {
        self.list_multiplier = mult.max(1);
        self
    }

    /// يضيف حقولًا فرعية متداخلة.
    pub fn with_children(mut self, children: Vec<SelectionNode>) -> Self {
        self.children = children;
        self
    }
}

/// يفحص شجرة اختيار `GraphQL` ويعيد التكلفة الكلية عند النجاح:
///
/// 1. **حجب الاستكشاف (GraphQL Spec §4.1):** إذا كان `!cfg.allow_introspection` وبدأ `node.field` بـ `"__"`
///    وكان `node.field != "__typename"` -> أعد `Err(GraphqlGuardError::IntrospectionDisabled)`.
///    (يُسمح بـ `"__typename"` لأنه ضروري لتمييز الاتحادات والواجهات في العميل دون كشف المخطط).
/// 2. **العمق:** يبدأ الجذر بعمق `1`؛ إذا كان `depth > cfg.max_depth` -> `DepthExceeded { depth, max }`.
/// 3. **الأسماء المستعارة:** لكل عقدة تحمل `alias.is_some()` زد العدّاد؛ وإذا تجاوز `cfg.max_aliases` -> `AliasLimitExceeded`.
/// 4. **التعقيد الموزون (بما فيه القوائم السلمية):** اجعل `multiplier = node.list_multiplier.max(1)`:
///    - للعقدة الورقية (`node.children.is_empty()`): `subtree_cost = node.cost.saturating_mul(multiplier)`.
///    - للعقدة غير الورقية (`!node.children.is_empty()`): احسب `children_cost` كمجموع تكاليف الأبناء (بجمع مشبع)،
///      ثم `subtree_cost = node.cost.saturating_add(children_cost.saturating_mul(multiplier))`.
///    - إذا تجاوز `subtree_cost` أو `total_cost` السقف `cfg.max_complexity` -> `ComplexityExceeded`.
pub fn validate_selection_tree(
    _roots: &[SelectionNode],
    _cfg: &QueryGuardConfig,
) -> Result<usize, GraphqlGuardError> {
    todo!(
        "افحص الاستكشاف (مع السماح بـ __typename) والعمق والأسماء المستعارة والتعقيد (ورقة: cost * mult؛ غير ورقة: cost + children_cost * mult)"
    )
}

/// يكشف الدورات في مخطط انتشار المقاطع (`Fragment Spreads`) باستخدام DFS تكراري بثلاث حالات
/// على مكدس عمل صريح في الكومة (`Vec`) لمنع تجاوز مكدس الخيط (`Stack Overflow`) على السلاسل الخطية العميقة:
///
/// - **الدورة (`Cycle`)** مثل `A -> B -> A` أو `A -> A` تُرفض بـ `Err(GraphqlGuardError::CyclicFragment(name))`.
/// - **المخطط الماسي (`Diamond DAG`)** مثل `A -> [B, C]` و `B -> [D]` و `C -> [D]` صالح ويجب أن يعيد `Ok(())`.
///
/// تلميح: استخدم مكدس عمل صريحًا `Vec` بإطارات دخول وخروج (`Enter`/`Exit`) بدل الاستدعاء العودي،
/// وميّز بين مجموعتين: `visiting` (المسار النشط حاليًا) و `visited` (العقد المكتمل فحصها).
pub fn detect_cyclic_fragments(
    _graph: &HashMap<String, Vec<String>>,
) -> Result<(), GraphqlGuardError> {
    todo!(
        "نفّذ DFS تكراريًا على مكدس عمل صريح (Vec بإطارات Enter/Exit) مع visiting و visited لرفض الدورات وقبول المخططات الماسية دون استدعاء عودي"
    )
}

/// حارس تفويض على مستوى الحقل داخل الـ Resolver.
///
/// - إذا احتوت `caller_scopes` على `required_scope` أعد `Ok(())`.
/// - وإلا أعد `Err(GraphqlGuardError::FieldUnauthorized { field, required_scope })`.
pub fn require_field_scope(
    _field: &str,
    _required_scope: &str,
    _caller_scopes: &[&str],
) -> Result<(), GraphqlGuardError> {
    todo!("تحقق من وجود required_scope داخل caller_scopes وإلا أعد FieldUnauthorized")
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
    /// 1. اجمع المفاتيح غير الموجودة في `self.cache` دون تكرار وبترتيب أول ظهور.
    /// 2. إذا كانت قائمة المفقودات غير فارغة: زد `self.batch_calls` بمقدار `1`،
    ///    استدعِ `(self.batch_fn)(&missing)`، وخزّن لكل مفتاح مفقود `loaded.get(&k).cloned()`
    ///    (تخزين `None` يمنع إعادة الاستعلام عن مفاتيح غير موجودة!).
    /// 3. أعد `Vec<Option<V>>` مطابقًا لترتيب `keys` وطولها.
    pub fn load_many(&mut self, _keys: &[K]) -> Vec<Option<V>> {
        let _ = (&self.cache, &self.batch_fn, self.batch_calls);
        todo!(
            "اجمع المفاتيح المفقودة بلا تكرار، استدعِ batch_fn مرة واحدة وخزّن النتائج (بما فيها None) ثم أعدها بترتيب keys"
        )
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

        // تفويض الحقول
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read"]),
            Err(GraphqlGuardError::FieldUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read", "pii:read"]),
            Ok(())
        );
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
