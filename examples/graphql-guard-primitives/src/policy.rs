//! السياسة الأمنية الموحّدة (`GraphQlGuardPolicy`) ونوع الخطأ الموحّد (`GraphQlGuardError`)
//! الصفرِيّ التخصيص (`Copy`) لجميع حراس `GraphQL` عبر شجرة الاختيار (`tree`) والوثائق النصية
//! (`document`) ومخططات المقاطع (`fragment_graph`) وتفويض الحقول (`authz`).

use std::fmt;

use thiserror::Error;

/// السعة المضمَّنة بالبايت لملصق تشخيصي مضغوط على المكدس داخل [`GraphQlGuardError`].
const INLINE_LABEL_CAP: usize = 48;

/// ملصق نصي `UTF-8` مضغوط وثابت السعة على المكدس (`Copy`) لتضمين أسماء المقاطع أو الحقول
/// أو النطاقات داخل [`GraphQlGuardError`] بصفر تخصيصات كومة (مقاوم لهجمات استنزاف الكومة عبر الأخطاء).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InlineLabel {
    buf: [u8; INLINE_LABEL_CAP],
    len: u8,
    truncated: bool,
}

impl InlineLabel {
    /// ينشئ ملصقًا فارغًا بصفر تخصيصات.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; INLINE_LABEL_CAP],
            len: 0,
            truncated: false,
        }
    }

    /// ينسخ شريحة `UTF-8` إلى المخزن المضمَّن على المكدس مع قصّ آمن على حدود المحارف
    /// (`floor_char_boundary`) إذا تجاوز الطول 48 بايت دون أي تخصيص كومة.
    #[inline]
    pub fn from_str_trunc(s: &str) -> Self {
        let mut buf = [0u8; INLINE_LABEL_CAP];
        let (copy_len, truncated) = if s.len() <= INLINE_LABEL_CAP {
            (s.len(), false)
        } else {
            (s.floor_char_boundary(INLINE_LABEL_CAP), true)
        };
        buf[..copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
        Self {
            buf,
            len: copy_len as u8,
            truncated,
        }
    }

    /// يبني ملصقًا مؤهَّلًا بصيغة `"{prefix}{sep}{suffix}"` على المكدس بصفر تخصيصات كومة
    /// (بديل مباشر لـ `format!("{type_name}.{field_name}")` في مسار رفض تفويض الحقول).
    #[inline]
    pub fn from_qualified(prefix: &str, sep: char, suffix: &str) -> Self {
        let mut buf = [0u8; INLINE_LABEL_CAP];
        let mut pos = 0usize;
        let mut truncated = false;

        let prefix_fit = if prefix.len() <= INLINE_LABEL_CAP {
            prefix.len()
        } else {
            truncated = true;
            prefix.floor_char_boundary(INLINE_LABEL_CAP)
        };
        buf[..prefix_fit].copy_from_slice(&prefix.as_bytes()[..prefix_fit]);
        pos += prefix_fit;

        if !truncated {
            let mut sep_bytes = [0u8; 4];
            let sep_str = sep.encode_utf8(&mut sep_bytes);
            if pos + sep_str.len() <= INLINE_LABEL_CAP {
                buf[pos..pos + sep_str.len()].copy_from_slice(sep_str.as_bytes());
                pos += sep_str.len();

                let rem = INLINE_LABEL_CAP - pos;
                let suffix_fit = if suffix.len() <= rem {
                    suffix.len()
                } else {
                    truncated = true;
                    suffix.floor_char_boundary(rem)
                };
                buf[pos..pos + suffix_fit].copy_from_slice(&suffix.as_bytes()[..suffix_fit]);
                pos += suffix_fit;
            } else {
                truncated = true;
            }
        }

        Self {
            buf,
            len: pos as u8,
            truncated,
        }
    }

    /// يعيد الشريحة النصية المخزَّنة داخل المخزن المضمَّن.
    #[inline]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }

    /// يعيد `true` إذا تم قصّ النص الأصلي ليتناسب مع السعة المضمَّنة (48 بايت).
    #[inline]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl Default for InlineLabel {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl From<&str> for InlineLabel {
    #[inline]
    fn from(value: &str) -> Self {
        Self::from_str_trunc(value)
    }
}

impl AsRef<str> for InlineLabel {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for InlineLabel {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        !self.truncated && self.as_str() == *other
    }
}

impl PartialEq<str> for InlineLabel {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        !self.truncated && self.as_str() == other
    }
}

impl fmt::Display for InlineLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())?;
        if self.truncated {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl fmt::Debug for InlineLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.truncated {
            write!(f, "\"{}...\"", self.as_str())
        } else {
            fmt::Debug::fmt(self.as_str(), f)
        }
    }
}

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
