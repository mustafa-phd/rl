//! محلّل وميزانية وسياسة أمان `GraphQL` وتفويض الحقول لكل محلّل
//! (مُفوَّض إلى حزمة مساحة العمل المشتركة [`graphql_guard_primitives`]).

pub use graphql_guard_primitives::{
    ActorContext, ActorRole, FieldAuthzPolicy, FieldAuthzRule, GraphQlDocReport, GraphQlGuardError,
    GraphQlGuardPolicy, GraphQlStats, SelectionNode, check_graphql_budget, detect_cyclic_fragments,
    is_blocked_introspection_field, require_field_scope, sanitize_graphql_error,
    validate_fragment_graph, validate_graphql_batch, validate_graphql_document,
    validate_graphql_document_with_variables, validate_selection_tree,
};
