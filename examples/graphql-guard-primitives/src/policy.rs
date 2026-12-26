//! السياسة الأمنية الموحّدة (`GraphQlGuardPolicy`) ونوع الخطأ الموحّد (`GraphQlGuardError`)
//! الصفرِيّ التخصيص (`Copy`) لجميع حراس `GraphQL` عبر شجرة الاختيار (`tree`) والوثائق النصية
//! (`document`) ومخططات المقاطع (`fragment_graph`) وتفويض الحقول (`authz`).

pub use stack_buf_primitives::InlineLabel;
use thiserror::Error;

/// النطاق الوظيفي لخطأ حارس `GraphQL` لتصنيف الرفض بسرعة وبصفر تخصيصات (مقاييس/تسجيل/سياسة استجابة).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GraphQlErrorDomain {
    /// قيود ميزانية الاستعلام (العمق، الأسماء المستعارة، التعقيد، الدُفعات، الاستكشاف، البنية).
    QueryBudget,
    /// أخطاء مخطط المقاطع (الدورات الدائرية، تضخم توسعة المقاطع الماسية).
    FragmentGraph,
    /// تفويض الحقول ونطاقات الصلاحية لكل محلّل (`Per-Resolver Authz`).
    FieldAuthz,
    /// سجل الجلسات والتوليد العشوائي في [`crate::AuthIssuer`].
    SessionRegistry,
}

/// الخطأ المعياري الموحّد والصفرِيّ التخصيص (`Copy`) لجميع حراس وسياسات وتفويض `GraphQL`.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum GraphQlGuardError {
    #[error("GraphQL query size {bytes} bytes exceeds maximum allowed {max}")]
    QueryTooLarge { bytes: usize, max: usize },
    #[error("GraphQL token count {tokens} exceeds maximum allowed {max}")]
    TokenLimitExceeded { tokens: usize, max: usize },
    #[error("GraphQL parenthesis nesting depth {depth} exceeds maximum allowed {max}")]
    ParenDepthExceeded { depth: usize, max: usize },
    #[error("GraphQL operation count {operations} exceeds maximum allowed {max}")]
    OperationLimitExceeded { operations: usize, max: usize },
    #[error("GraphQL fragment count {fragments} exceeds maximum allowed {max}")]
    FragmentLimitExceeded { fragments: usize, max: usize },
    #[error("GraphQL introspection queries (__schema/__type) are disabled in production")]
    IntrospectionDisabled,
    #[error("GraphQL query depth {depth} exceeds maximum allowed {max}")]
    DepthExceeded { depth: usize, max: usize },
    #[error("GraphQL query alias count {aliases} exceeds maximum allowed {max}")]
    AliasLimitExceeded { aliases: usize, max: usize },
    #[error("GraphQL query cost {cost} exceeds maximum allowed {max}")]
    CostExceeded { cost: usize, max: usize },
    #[error("GraphQL batch size {batch_size} exceeds maximum allowed {max}")]
    BatchLimitExceeded { batch_size: usize, max: usize },
    #[error("GraphQL cyclic fragment spread detected involving '{0}'")]
    CyclicFragment(InlineLabel),
    #[error("GraphQL fragment expansion count {expanded} exceeds maximum allowed {max}")]
    FragmentExpansionExceeded { expanded: usize, max: usize },
    #[error("GraphQL resolver field authorization denied")]
    FieldUnauthorized,
    #[error("GraphQL field '{field}' requires scope '{required_scope}'")]
    FieldScopeUnauthorized {
        field: InlineLabel,
        required_scope: InlineLabel,
    },
    #[error("GraphQL query is malformed")]
    Malformed,
    #[error("GraphQL auth session registry capacity exceeded")]
    SessionCapacityExceeded,
    #[error("GraphQL auth session TTL must be greater than zero")]
    InvalidSessionTtl,
    #[error("OS CSPRNG unavailable while initializing GraphQL auth issuer")]
    RngUnavailable,
}

impl GraphQlGuardError {
    /// يصنّف الخطأ إلى نطاقه الوظيفي (`QueryBudget` / `FragmentGraph` / `FieldAuthz` / `SessionRegistry`).
    #[inline]
    pub const fn domain(&self) -> GraphQlErrorDomain {
        match self {
            Self::QueryTooLarge { .. }
            | Self::TokenLimitExceeded { .. }
            | Self::ParenDepthExceeded { .. }
            | Self::OperationLimitExceeded { .. }
            | Self::FragmentLimitExceeded { .. }
            | Self::IntrospectionDisabled
            | Self::DepthExceeded { .. }
            | Self::AliasLimitExceeded { .. }
            | Self::CostExceeded { .. }
            | Self::BatchLimitExceeded { .. }
            | Self::Malformed => GraphQlErrorDomain::QueryBudget,
            Self::CyclicFragment(_) | Self::FragmentExpansionExceeded { .. } => {
                GraphQlErrorDomain::FragmentGraph
            }
            Self::FieldUnauthorized | Self::FieldScopeUnauthorized { .. } => {
                GraphQlErrorDomain::FieldAuthz
            }
            Self::SessionCapacityExceeded | Self::InvalidSessionTtl | Self::RngUnavailable => {
                GraphQlErrorDomain::SessionRegistry
            }
        }
    }

    /// يعيد `true` إذا كان الخطأ يمثّل رفضًا وقائيًا ضد هجوم استنزاف موارد (`DoS`).
    #[inline]
    pub const fn is_dos_rejection(&self) -> bool {
        matches!(
            self,
            Self::QueryTooLarge { .. }
                | Self::TokenLimitExceeded { .. }
                | Self::ParenDepthExceeded { .. }
                | Self::OperationLimitExceeded { .. }
                | Self::FragmentLimitExceeded { .. }
                | Self::DepthExceeded { .. }
                | Self::AliasLimitExceeded { .. }
                | Self::CostExceeded { .. }
                | Self::BatchLimitExceeded { .. }
                | Self::CyclicFragment(_)
                | Self::FragmentExpansionExceeded { .. }
                | Self::SessionCapacityExceeded
        )
    }
}

impl From<ttl_store::keyed::SessionRegistryError> for GraphQlGuardError {
    #[inline]
    fn from(err: ttl_store::keyed::SessionRegistryError) -> Self {
        match err {
            ttl_store::keyed::SessionRegistryError::InvalidTtl => Self::InvalidSessionTtl,
            ttl_store::keyed::SessionRegistryError::CapacityExceeded => {
                Self::SessionCapacityExceeded
            }
            ttl_store::keyed::SessionRegistryError::RngUnavailable => Self::RngUnavailable,
            ttl_store::keyed::SessionRegistryError::EmptyToken
            | ttl_store::keyed::SessionRegistryError::DuplicateToken
            | ttl_store::keyed::SessionRegistryError::ClockUnavailable => Self::FieldUnauthorized,
        }
    }
}

/// سياسة السماح باستعلامات استكشاف المخطط (`__schema` / `__type`) في `GraphQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntrospectionPolicy {
    /// تعطيل استعلامات الاستكشاف في الإنتاج (مع إبقاء `__typename` مسموحًا وفق المواصفة).
    Disabled,
    /// السماح باستعلامات الاستكشاف (لبيئات التطوير أو المطورين المصرّح لهم فقط).
    Enabled,
}

/// سياسة تلميحات أسماء الحقول (`Did you mean ...`) في رسائل خطأ `GraphQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldSuggestionPolicy {
    /// حجب تلميحات أسماء الحقول لمنع تعداد المخطط حتى بعد تعطيل الاستكشاف.
    Redact,
    /// الإبقاء على تلميحات أسماء الحقول كما هي (لبيئات التطوير فقط).
    Allow,
}

/// أخطاء بناء سياسة حارس `GraphQL` عند تجاوز الحدود الآمنة المسموح بها.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum GraphQlPolicyError {
    #[error("GraphQL policy limit '{field}' value {value} is outside safe range {min}..={max}")]
    LimitOutOfBounds {
        field: &'static str,
        value: usize,
        min: usize,
        max: usize,
    },
}

/// السياسة الأمنية الموحّدة لاستعلامات ووثائق وأشجار `GraphQL` في الإنتاج
/// (بحقول خاصة لمنع تمرير `usize::MAX` أو فتح الاستكشاف عن غير قصد).
///
/// محاولة بناء حقول `GraphQlGuardPolicy` مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use graphql_guard_primitives::{FieldSuggestionPolicy, GraphQlGuardPolicy, IntrospectionPolicy};
///
/// let _forged = GraphQlGuardPolicy {
///     max_query_bytes: usize::MAX,
///     max_tokens: usize::MAX,
///     max_paren_depth: usize::MAX,
///     max_operations: usize::MAX,
///     max_fragments: usize::MAX,
///     max_depth: usize::MAX,
///     max_aliases: usize::MAX,
///     max_cost: usize::MAX,
///     max_batch_size: usize::MAX,
///     max_fragment_expansions: usize::MAX,
///     introspection: IntrospectionPolicy::Enabled,
///     field_suggestions: FieldSuggestionPolicy::Allow,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlGuardPolicy {
    max_query_bytes: usize,
    max_tokens: usize,
    max_paren_depth: usize,
    max_operations: usize,
    max_fragments: usize,
    max_depth: usize,
    max_aliases: usize,
    max_cost: usize,
    max_batch_size: usize,
    max_fragment_expansions: usize,
    introspection: IntrospectionPolicy,
    field_suggestions: FieldSuggestionPolicy,
}

impl GraphQlGuardPolicy {
    /// السقف الأعلى الآمن لحجم وثيقة الاستعلام بالبايتات (256 KiB).
    pub const MAX_ALLOWED_QUERY_BYTES: usize = 256 * 1024;
    /// السقف الأعلى الآمن لعدد الرموز المعجمية في الوثيقة.
    pub const MAX_ALLOWED_TOKENS: usize = 32_768;
    /// السقف الأعلى الآمن لعمق الأقواس المتداخلة.
    pub const MAX_ALLOWED_PAREN_DEPTH: usize = 64;
    /// السقف الأعلى الآمن لعدد العمليات في الوثيقة الواحدة.
    pub const MAX_ALLOWED_OPERATIONS: usize = 64;
    /// السقف الأعلى الآمن لعدد تعريفات المقاطع في الوثيقة.
    pub const MAX_ALLOWED_FRAGMENTS: usize = 512;
    /// السقف الأعلى الآمن لعمق شجرة الاختيار.
    pub const MAX_ALLOWED_DEPTH: usize = 32;
    /// السقف الأعلى الآمن لعدد الأسماء المستعارة (`aliases`).
    pub const MAX_ALLOWED_ALIASES: usize = 128;
    /// السقف الأعلى الآمن للتكلفة التقديرية للاستعلام.
    pub const MAX_ALLOWED_COST: usize = 100_000;
    /// السقف الأعلى الآمن لحجم دفعة الاستعلامات.
    pub const MAX_ALLOWED_BATCH_SIZE: usize = 100;
    /// السقف الأعلى الآمن لتوسعة المقاطع.
    pub const MAX_ALLOWED_FRAGMENT_EXPANSIONS: usize = 32_768;

    /// ينشئ السياسة الإنتاجية الافتراضية بفشل مغلق (الاستكشاف معطّل والتلميحات محجوبة).
    pub const fn production() -> Self {
        Self {
            max_query_bytes: 32 * 1024,
            max_tokens: 4_096,
            max_paren_depth: 16,
            max_operations: 8,
            max_fragments: 128,
            max_depth: 6,
            max_aliases: 10,
            max_cost: 250,
            max_batch_size: 10,
            max_fragment_expansions: 4_096,
            introspection: IntrospectionPolicy::Disabled,
            field_suggestions: FieldSuggestionPolicy::Redact,
        }
    }

    const fn check_limit(
        field: &'static str,
        value: usize,
        max: usize,
    ) -> Result<usize, GraphQlPolicyError> {
        if value == 0 || value > max {
            return Err(GraphQlPolicyError::LimitOutOfBounds {
                field,
                value,
                min: 1,
                max,
            });
        }
        Ok(value)
    }

    /// يضبط سقف حجم الاستعلام بالبايتات ضمن `1..=MAX_ALLOWED_QUERY_BYTES`.
    pub const fn try_with_max_query_bytes(
        mut self,
        value: usize,
    ) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_query_bytes", value, Self::MAX_ALLOWED_QUERY_BYTES) {
            Ok(v) => {
                self.max_query_bytes = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف عدد الرموز المعجمية ضمن `1..=MAX_ALLOWED_TOKENS`.
    pub const fn try_with_max_tokens(mut self, value: usize) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_tokens", value, Self::MAX_ALLOWED_TOKENS) {
            Ok(v) => {
                self.max_tokens = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف عمق الأقواس المتداخلة ضمن `1..=MAX_ALLOWED_PAREN_DEPTH`.
    pub const fn try_with_max_paren_depth(
        mut self,
        value: usize,
    ) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_paren_depth", value, Self::MAX_ALLOWED_PAREN_DEPTH) {
            Ok(v) => {
                self.max_paren_depth = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف عدد العمليات ضمن `1..=MAX_ALLOWED_OPERATIONS`.
    pub const fn try_with_max_operations(
        mut self,
        value: usize,
    ) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_operations", value, Self::MAX_ALLOWED_OPERATIONS) {
            Ok(v) => {
                self.max_operations = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف عدد تعريفات المقاطع ضمن `1..=MAX_ALLOWED_FRAGMENTS`.
    pub const fn try_with_max_fragments(
        mut self,
        value: usize,
    ) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_fragments", value, Self::MAX_ALLOWED_FRAGMENTS) {
            Ok(v) => {
                self.max_fragments = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف عمق الاستعلام ضمن `1..=MAX_ALLOWED_DEPTH`.
    pub const fn try_with_max_depth(mut self, value: usize) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_depth", value, Self::MAX_ALLOWED_DEPTH) {
            Ok(v) => {
                self.max_depth = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف الأسماء المستعارة ضمن `1..=MAX_ALLOWED_ALIASES`.
    pub const fn try_with_max_aliases(mut self, value: usize) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_aliases", value, Self::MAX_ALLOWED_ALIASES) {
            Ok(v) => {
                self.max_aliases = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف التكلفة التقديرية ضمن `1..=MAX_ALLOWED_COST`.
    pub const fn try_with_max_cost(mut self, value: usize) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_cost", value, Self::MAX_ALLOWED_COST) {
            Ok(v) => {
                self.max_cost = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف حجم الدفعة ضمن `1..=MAX_ALLOWED_BATCH_SIZE`.
    pub const fn try_with_max_batch_size(
        mut self,
        value: usize,
    ) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit("max_batch_size", value, Self::MAX_ALLOWED_BATCH_SIZE) {
            Ok(v) => {
                self.max_batch_size = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سقف توسعة المقاطع ضمن `1..=MAX_ALLOWED_FRAGMENT_EXPANSIONS`.
    pub const fn try_with_max_fragment_expansions(
        mut self,
        value: usize,
    ) -> Result<Self, GraphQlPolicyError> {
        match Self::check_limit(
            "max_fragment_expansions",
            value,
            Self::MAX_ALLOWED_FRAGMENT_EXPANSIONS,
        ) {
            Ok(v) => {
                self.max_fragment_expansions = v;
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// يضبط سياسة الاستكشاف صراحةً (لبيئات التطوير المصرّح بها فقط).
    pub const fn with_dev_introspection(mut self, introspection: IntrospectionPolicy) -> Self {
        self.introspection = introspection;
        self
    }

    /// يضبط سياسة تلميحات الحقول صراحةً (لبيئات التطوير المصرّح بها فقط).
    pub const fn with_dev_field_suggestions(
        mut self,
        field_suggestions: FieldSuggestionPolicy,
    ) -> Self {
        self.field_suggestions = field_suggestions;
        self
    }

    /// يعيد سقف حجم الاستعلام بالبايتات للقراءة فقط.
    #[inline]
    pub const fn max_query_bytes(&self) -> usize {
        self.max_query_bytes
    }

    /// يعيد سقف عدد الرموز المعجمية للقراءة فقط.
    #[inline]
    pub const fn max_tokens(&self) -> usize {
        self.max_tokens
    }

    /// يعيد سقف عمق الأقواس المتداخلة للقراءة فقط.
    #[inline]
    pub const fn max_paren_depth(&self) -> usize {
        self.max_paren_depth
    }

    /// يعيد سقف عدد العمليات للقراءة فقط.
    #[inline]
    pub const fn max_operations(&self) -> usize {
        self.max_operations
    }

    /// يعيد سقف عدد تعريفات المقاطع للقراءة فقط.
    #[inline]
    pub const fn max_fragments(&self) -> usize {
        self.max_fragments
    }

    /// يعيد سقف عمق الاستعلام للقراءة فقط.
    #[inline]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// يعيد سقف الأسماء المستعارة للقراءة فقط.
    #[inline]
    pub const fn max_aliases(&self) -> usize {
        self.max_aliases
    }

    /// يعيد سقف التكلفة التقديرية للقراءة فقط.
    #[inline]
    pub const fn max_cost(&self) -> usize {
        self.max_cost
    }

    /// يعيد سقف حجم الدفعة للقراءة فقط.
    #[inline]
    pub const fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// يعيد سقف توسعة المقاطع للقراءة فقط.
    #[inline]
    pub const fn max_fragment_expansions(&self) -> usize {
        self.max_fragment_expansions
    }

    /// يعيد سياسة الاستكشاف للقراءة فقط.
    #[inline]
    pub const fn introspection(&self) -> IntrospectionPolicy {
        self.introspection
    }

    /// يعيد سياسة تلميحات الحقول للقراءة فقط.
    #[inline]
    pub const fn field_suggestions(&self) -> FieldSuggestionPolicy {
        self.field_suggestions
    }

    /// مُنشئ داخلي لاختبارات إجهاد المكدس العميق (`20,000` مستوى) داخل الحزمة فقط.
    #[cfg(test)]
    pub(crate) const fn for_deep_stack_stress_test(
        max_query_bytes: usize,
        max_tokens: usize,
        max_depth: usize,
        max_cost: usize,
    ) -> Self {
        let mut p = Self::production();
        p.max_query_bytes = max_query_bytes;
        p.max_tokens = max_tokens;
        p.max_depth = max_depth;
        p.max_cost = max_cost;
        p
    }
}

impl Default for GraphQlGuardPolicy {
    fn default() -> Self {
        Self::production()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stack_buf_primitives::INLINE_LABEL_CAP;

    #[test]
    fn inline_label_handles_exact_qualified_and_utf8_truncation_without_heap() {
        let exact = InlineLabel::from("FragA");
        assert_eq!(exact.as_str(), "FragA");
        assert!(!exact.is_truncated());
        assert_eq!(exact, "FragA");
        assert_eq!(exact.to_string(), "FragA");

        let qualified = InlineLabel::from_qualified("User", '.', "ssn");
        assert_eq!(qualified, InlineLabel::from("User.ssn"));
        assert!(!qualified.is_truncated());
        assert_eq!(qualified.to_string(), "User.ssn");

        // Multi-byte UTF-8 boundary safety beyond 64 bytes
        let long_utf8 = "مقطع_".repeat(20);
        let trunc = InlineLabel::from_str_trunc(&long_utf8);
        assert!(trunc.is_truncated());
        assert!(trunc.as_str().len() <= INLINE_LABEL_CAP);
        assert!(trunc.to_string().ends_with("..."));

        let long_qualified = InlineLabel::from_qualified(&"A".repeat(36), '.', &"B".repeat(20));
        assert!(long_qualified.is_truncated());
        assert_eq!(long_qualified.as_str().len(), INLINE_LABEL_CAP);
        assert!(long_qualified.as_str().starts_with(&"A".repeat(36)));
        assert!(long_qualified.as_str().contains('.'));
    }

    #[test]
    fn graphql_guard_error_is_copy_and_classifies_domains() {
        use rl_test_utils::assert_copy;
        assert_copy::<GraphQlGuardError>();
        assert_copy::<InlineLabel>();

        let cyc = GraphQlGuardError::CyclicFragment("FragCycle".into());
        assert_eq!(cyc.domain(), GraphQlErrorDomain::FragmentGraph);
        assert!(cyc.is_dos_rejection());
        assert_eq!(
            cyc.to_string(),
            "GraphQL cyclic fragment spread detected involving 'FragCycle'"
        );

        let scope_err = GraphQlGuardError::FieldScopeUnauthorized {
            field: InlineLabel::from_qualified("User", '.', "ssn"),
            required_scope: "pii:read".into(),
        };
        assert_eq!(scope_err.domain(), GraphQlErrorDomain::FieldAuthz);
        assert!(!scope_err.is_dos_rejection());
        assert_eq!(
            scope_err.to_string(),
            "GraphQL field 'User.ssn' requires scope 'pii:read'"
        );

        assert_eq!(
            GraphQlGuardError::DepthExceeded { depth: 7, max: 6 }.domain(),
            GraphQlErrorDomain::QueryBudget
        );
        assert!(GraphQlGuardError::DepthExceeded { depth: 7, max: 6 }.is_dos_rejection());
        assert_eq!(
            GraphQlGuardError::SessionCapacityExceeded.domain(),
            GraphQlErrorDomain::SessionRegistry
        );
        assert!(GraphQlGuardError::SessionCapacityExceeded.is_dos_rejection());

        for pre_budget_err in [
            GraphQlGuardError::QueryTooLarge {
                bytes: 40_000,
                max: 32_768,
            },
            GraphQlGuardError::TokenLimitExceeded {
                tokens: 5_000,
                max: 4_096,
            },
            GraphQlGuardError::ParenDepthExceeded { depth: 17, max: 16 },
            GraphQlGuardError::OperationLimitExceeded {
                operations: 9,
                max: 8,
            },
            GraphQlGuardError::FragmentLimitExceeded {
                fragments: 129,
                max: 128,
            },
        ] {
            assert_eq!(pre_budget_err.domain(), GraphQlErrorDomain::QueryBudget);
            assert!(pre_budget_err.is_dos_rejection());
        }
    }

    #[test]
    fn graphql_guard_policy_builders_enforce_safe_bounds_and_defaults() {
        let prod = GraphQlGuardPolicy::production();
        assert_eq!(prod, GraphQlGuardPolicy::default());
        assert_eq!(prod.introspection(), IntrospectionPolicy::Disabled);
        assert_eq!(prod.field_suggestions(), FieldSuggestionPolicy::Redact);

        // Zero and above-ceiling values (including usize::MAX) are rejected.
        assert!(prod.try_with_max_query_bytes(0).is_err());
        assert!(
            prod.try_with_max_query_bytes(GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES + 1)
                .is_err()
        );
        assert!(prod.try_with_max_query_bytes(usize::MAX).is_err());
        assert!(prod.try_with_max_tokens(0).is_err());
        assert!(
            prod.try_with_max_tokens(GraphQlGuardPolicy::MAX_ALLOWED_TOKENS + 1)
                .is_err()
        );
        assert!(prod.try_with_max_paren_depth(0).is_err());
        assert!(
            prod.try_with_max_paren_depth(GraphQlGuardPolicy::MAX_ALLOWED_PAREN_DEPTH + 1)
                .is_err()
        );
        assert!(prod.try_with_max_operations(0).is_err());
        assert!(
            prod.try_with_max_operations(GraphQlGuardPolicy::MAX_ALLOWED_OPERATIONS + 1)
                .is_err()
        );
        assert!(prod.try_with_max_fragments(0).is_err());
        assert!(
            prod.try_with_max_fragments(GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENTS + 1)
                .is_err()
        );
        assert!(prod.try_with_max_depth(0).is_err());
        assert!(
            prod.try_with_max_depth(GraphQlGuardPolicy::MAX_ALLOWED_DEPTH + 1)
                .is_err()
        );
        assert!(prod.try_with_max_aliases(0).is_err());
        assert!(
            prod.try_with_max_aliases(GraphQlGuardPolicy::MAX_ALLOWED_ALIASES + 1)
                .is_err()
        );
        assert!(prod.try_with_max_cost(0).is_err());
        assert!(
            prod.try_with_max_cost(GraphQlGuardPolicy::MAX_ALLOWED_COST + 1)
                .is_err()
        );
        assert!(prod.try_with_max_batch_size(0).is_err());
        assert!(
            prod.try_with_max_batch_size(GraphQlGuardPolicy::MAX_ALLOWED_BATCH_SIZE + 1)
                .is_err()
        );
        assert!(prod.try_with_max_fragment_expansions(0).is_err());
        assert!(
            prod.try_with_max_fragment_expansions(
                GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENT_EXPANSIONS + 1
            )
            .is_err()
        );

        // Exact lower and upper boundaries succeed.
        let max_policy = prod
            .try_with_max_query_bytes(GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES)
            .unwrap()
            .try_with_max_tokens(GraphQlGuardPolicy::MAX_ALLOWED_TOKENS)
            .unwrap()
            .try_with_max_paren_depth(GraphQlGuardPolicy::MAX_ALLOWED_PAREN_DEPTH)
            .unwrap()
            .try_with_max_operations(GraphQlGuardPolicy::MAX_ALLOWED_OPERATIONS)
            .unwrap()
            .try_with_max_fragments(GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENTS)
            .unwrap()
            .try_with_max_depth(GraphQlGuardPolicy::MAX_ALLOWED_DEPTH)
            .unwrap()
            .try_with_max_aliases(GraphQlGuardPolicy::MAX_ALLOWED_ALIASES)
            .unwrap()
            .try_with_max_cost(GraphQlGuardPolicy::MAX_ALLOWED_COST)
            .unwrap()
            .try_with_max_batch_size(GraphQlGuardPolicy::MAX_ALLOWED_BATCH_SIZE)
            .unwrap()
            .try_with_max_fragment_expansions(GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENT_EXPANSIONS)
            .unwrap()
            .with_dev_introspection(IntrospectionPolicy::Enabled)
            .with_dev_field_suggestions(FieldSuggestionPolicy::Allow);

        assert_eq!(
            max_policy.max_query_bytes(),
            GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES
        );
        assert_eq!(
            max_policy.max_depth(),
            GraphQlGuardPolicy::MAX_ALLOWED_DEPTH
        );
        assert_eq!(max_policy.introspection(), IntrospectionPolicy::Enabled);
        assert_eq!(max_policy.field_suggestions(), FieldSuggestionPolicy::Allow);
    }
}
