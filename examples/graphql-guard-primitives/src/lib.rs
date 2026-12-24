#![forbid(unsafe_code)]

//! بدائيات تحصين `GraphQL` المشتركة والآمنة ضد تجاوز المكدس والصفرية النسخ عبر المستويين 5 و6:
//!
//! - [`tree`]: حارس شجرة الاختيار (`SelectionNode<'a>` بـ `Cow<'a, str>` و`Cow<'a, [SelectionNode<'a>]>`
//!   مع اجتياز تكراري `validate_selection_tree` على مكدس صريح يمنع `Stack Overflow`)،
//!   ومدقّق مخطط المقاطع (`validate_fragment_graph` / `detect_cyclic_fragments`)،
//!   وحارس تفويض نطاقات الحقول (`require_field_scope`).
//! - [`document`]: حارس ميزانية وثيقة `GraphQL` النصية (`check_graphql_budget`)، ومحلّل
//!   الوثيقة والمقاطع والمتغيرات (`validate_graphql_document` / `validate_graphql_document_with_variables`)،
//!   وفحص دفعات الاستعلام (`validate_graphql_batch`)، وتنقيح رسائل الخطأ بصفر تخصيصات كومة
//!   (`sanitize_graphql_error`)، وسياسة تفويض الحقول لكل محلّل (`FieldAuthzPolicy`).

pub mod document;
pub mod tree;

pub use document::{
    ActorContext, ActorRole, FieldAuthzPolicy, FieldAuthzRule, GraphQlDocReport, GraphQlError,
    GraphQlLimits, GraphQlPolicy, GraphQlStats, check_graphql_budget, sanitize_graphql_error,
    validate_graphql_batch, validate_graphql_document, validate_graphql_document_with_variables,
};
pub use tree::{
    GraphqlGuardError, QueryGuardConfig, SelectionNode, detect_cyclic_fragments,
    require_field_scope, validate_fragment_graph, validate_selection_tree,
};

/// يعيد `true` إذا كان اسم الحقل يبدأ ببادئة الاستكشاف المحجوزة `"__"` باستثناء `"__typename"`
/// وفق معيار `GraphQL Spec §3.3 / §4.1`.
#[inline]
pub fn is_blocked_introspection_field(field: &str) -> bool {
    field.starts_with("__") && field != "__typename"
}
