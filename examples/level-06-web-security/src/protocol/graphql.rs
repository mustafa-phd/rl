//! محلّل وميزانية وسياسة أمان `GraphQL` وتفويض الحقول لكل محلّل
//! (مُفوَّض إلى حزمة مساحة العمل المشتركة [`graphql_guard_primitives`]).

pub use graphql_guard_primitives::{
    ActorContext, ActorRole, FieldAuthzPolicy, FieldAuthzRule, GraphQlDocReport, GraphQlError,
    GraphQlLimits, GraphQlPolicy, GraphQlStats, check_graphql_budget,
    is_blocked_introspection_field, sanitize_graphql_error, validate_graphql_batch,
    validate_graphql_document, validate_graphql_document_with_variables,
};
