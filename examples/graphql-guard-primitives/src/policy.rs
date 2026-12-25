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

/// السياسة الأمنية الموحّدة لاستعلامات ووثائق وأشجار `GraphQL` في الإنتاج.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlGuardPolicy {
    pub max_query_bytes: usize,
    pub max_tokens: usize,
    pub max_paren_depth: usize,
    pub max_operations: usize,
    pub max_fragments: usize,
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_cost: usize,
    pub max_batch_size: usize,
    pub max_fragment_expansions: usize,
    pub introspection: IntrospectionPolicy,
    pub field_suggestions: FieldSuggestionPolicy,
}

impl Default for GraphQlGuardPolicy {
    fn default() -> Self {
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
        fn assert_copy<T: Copy>() {}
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
}
