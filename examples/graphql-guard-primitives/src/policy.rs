//! السياسة الأمنية الموحّدة (`GraphQlGuardPolicy`) ونوع الخطأ الموحّد (`GraphQlGuardError`)
//! لجميع حراس `GraphQL` عبر شجرة الاختيار (`tree`) والوثائق النصية (`document`) ومخططات المقاطع
//! (`fragment_graph`) وتفويض الحقول (`authz`).

use thiserror::Error;

/// الخطأ المعياري الموحّد لجميع حراس وسياسات وتفويض `GraphQL`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GraphQlGuardError {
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
    CyclicFragment(String),
    #[error("GraphQL fragment expansion count {expanded} exceeds maximum allowed {max}")]
    FragmentExpansionExceeded { expanded: usize, max: usize },
    #[error("GraphQL resolver field authorization denied")]
    FieldUnauthorized,
    #[error("GraphQL field '{field}' requires scope '{required_scope}'")]
    FieldScopeUnauthorized {
        field: String,
        required_scope: String,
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
