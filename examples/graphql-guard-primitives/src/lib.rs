#![forbid(unsafe_code)]

//! بدائيات تحصين `GraphQL` الموحّدة والآمنة ضد تجاوز المكدس والصفرية النسخ عبر المستويين 5 و6:
//!
//! - [`policy`]: السياسة الأمنية الموحّدة ([`GraphQlGuardPolicy`]) ونوع الخطأ المعياري
//!   الموحّد ([`GraphQlGuardError`]).
//! - [`authz`]: تفويض الحقول لكل محلّل ([`FieldAuthzPolicy`]، [`FieldAuthzRule`]،
//!   [`ActorContext`]، [`ActorRole`]، و[`require_field_scope`]).
//! - [`fragment_graph`]: محرّك فحص مخطط انتشار المقاطع الصفرِيّ النسخ والتكراري على `HybridStack`
//!   ([`validate_fragment_graph`] و[`detect_cyclic_fragments`]).
//! - [`tree`]: حارس شجرة الاختيار (`SelectionNode<'a>` بـ `Cow<'a, str>` واجتياز
//!   [`validate_selection_tree`] التكراري على `HybridStack`).
//! - [`document`]: حارس ميزانية وثيقة `GraphQL` النصية ([`check_graphql_budget`])، ومحلّل
//!   الوثيقة والمقاطع والمتغيرات التكراري أحادي التمريرة ([`validate_graphql_document`]
//!   و[`validate_graphql_document_with_variables`])، وفحص دفعات الاستعلام
//!   ([`validate_graphql_batch`])، وتنقيح رسائل الخطأ بصفر تخصيصات كومة
//!   ([`sanitize_graphql_error`]).

pub mod authz;
pub mod document;
pub mod fragment_graph;
pub mod policy;
mod stack;
pub mod tree;

pub use authz::{
    ActorContext, ActorRole, AuthIssuer, DEFAULT_MAX_AUTHZ_RULES, FieldAuthzPolicy, FieldAuthzRule,
    SessionVerifier, require_field_scope,
};
pub use document::{
    GraphQlDocReport, GraphQlStats, check_graphql_budget, sanitize_graphql_error,
    validate_graphql_batch, validate_graphql_document, validate_graphql_document_with_variables,
};
pub use fragment_graph::{detect_cyclic_fragments, validate_fragment_graph};
pub use policy::{
    FieldSuggestionPolicy, GraphQlErrorDomain, GraphQlGuardError, GraphQlGuardPolicy,
    GraphQlPolicyError, InlineLabel, IntrospectionPolicy,
};
pub use tree::{SelectionNode, validate_selection_tree};

/// يعيد `true` إذا كان اسم الحقل يبدأ ببادئة الاستكشاف المحجوزة `"__"` باستثناء `"__typename"`
/// وفق معيار `GraphQL Spec §3.3 / §4.1`.
#[inline]
pub fn is_blocked_introspection_field(field: &str) -> bool {
    field.starts_with("__") && field != "__typename"
}
