//! محلّل وميزانية وسياسة أمان وثيقة `GraphQL` النصية بتمريرة معجمية موحّدة مع سقوف ما قبل
//! التحليل (`max_query_bytes`، `max_tokens`، `max_paren_depth`، `max_operations`، `max_fragments`)،
//! وساحات مسطّحة على المكدس (`DocumentArena`)، وتقييم طوبولوجيا مقاطع خطي `O(V + E)` أحادي التمريرة
//! دون أي استدعاء عودي أو إعادة تصفير per-operation أو تخصيصات كومة على المسار الساخن.

mod arena;
mod eval;
mod lexer;
mod parser;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};

use crate::policy::{FieldSuggestionPolicy, GraphQlGuardError, GraphQlGuardPolicy};

const MAX_FRAGMENT_CHAIN_DEPTH: usize = 64;
const INLINE_TOKEN_CAP: usize = 128;
const INLINE_FRAG_LOOKUP_THRESHOLD: usize = 32;

/// ملخص قياسات استعلام GraphQL بعد الفحص المعجمي السريع.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlStats {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
}

/// تقرير التحقق الشامل من وثيقة `GraphQL` بعد توسعة المقاطع (`Fragments`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlDocReport {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
    pub estimated_cost: usize,
}

/// يفحص حجم مصفوفة التجميع (`GraphQL Batching`) لمنع تضخيم الطلبات في طلب HTTP واحد.
pub fn validate_graphql_batch(
    batch_len: usize,
    policy: &GraphQlGuardPolicy,
) -> Result<(), GraphQlGuardError> {
    if batch_len == 0 || batch_len > policy.max_batch_size {
        return Err(GraphQlGuardError::BatchLimitExceeded {
            batch_size: batch_len,
            max: policy.max_batch_size,
        });
    }
    Ok(())
}

/// يحذف تلميحات أسماء الحقول (`Did you mean ...`) من رسائل خطأ GraphQL في الإنتاج
/// لمنع تعداد المخطط (Schema Enumeration) حتى بعد تعطيل Introspection.
///
/// تعيد شريحة مستعارة `&'a str` بصفر تخصيصات كومة عبر جميع المسارات الثلاثة.
pub fn sanitize_graphql_error(message: &str, field_suggestions: FieldSuggestionPolicy) -> &str {
    if field_suggestions == FieldSuggestionPolicy::Allow {
        return message;
    }
    if let Some(idx) = message.find("Did you mean") {
        message[..idx].trim_end()
    } else {
        message
    }
}

/// يفحص استعلام GraphQL للتحقق من سقوف ما قبل التحليل (`max_query_bytes`/`max_tokens`/
/// `max_paren_depth`) ومن عدم تجاوز عمق التداخل أو عدد الأسماء المستعارة (`alias: field`)
/// وحجب `Introspection` بصفر تخصيصات كومة.
pub fn check_graphql_budget(
    query: &str,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlStats, GraphQlGuardError> {
    lexer::scan_and_tokenize(query, policy, false).map(|(stats, _)| stats)
}

/// يفحص وثيقة `GraphQL` كاملة وفق سياسة الإنتاج (تحليل ثابت بلا متغيرات وقت تشغيل):
/// - يفرض سقوف الحجم والرموز والأقواس والعمق والأسماء المستعارة وحجب `Introspection` في تمريرة واحدة.
/// - يفرض سقوف عدد العمليات والمقاطع والتكلفة الجارية أثناء التحليل التكراري على ساحات مسطّحة.
/// - يكتشف **المقاطع الدائرية (`Cyclic Fragments`)** وقنابل المقاطع الماسية بزمن خطي `O(V + E)`
///   مرّة واحدة للوثيقة كاملة بصفر تخصيصات كومة للمسار الساخن ومسارات الرفض.
/// - يفشل بشكل مغلق على كل متغير ترقيم (`first` / `last` / `limit: $var`).
pub fn validate_graphql_document(
    query: &str,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError> {
    validate_graphql_document_inner::<&str, RandomState>(query, None, policy)
}

/// يفحص وثيقة `GraphQL` كاملة مع خريطة متغيرات وقت التشغيل (`variables`) وفق سياسة الإنتاج،
/// ويقبل مفاتيح مستعارة (`&HashMap<&str, usize>`) أو مملوكة (`&HashMap<String, usize>`) مع أي `BuildHasher`.
pub fn validate_graphql_document_with_variables<K, S>(
    query: &str,
    variables: &HashMap<K, usize, S>,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    S: BuildHasher,
{
    validate_graphql_document_inner(query, Some(variables), policy)
}

fn validate_graphql_document_inner<K, S>(
    query: &str,
    runtime_vars: Option<&HashMap<K, usize, S>>,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    S: BuildHasher,
{
    let (base_stats, tokens) = lexer::scan_and_tokenize(query, policy, true)?;
    let parsed = parser::parse_document(&tokens, policy)?;
    eval::evaluate_document(&parsed, base_stats, runtime_vars, policy)
}

#[cfg(test)]
mod tests {
    use std::hash::{BuildHasherDefault, DefaultHasher};

    use super::*;
    use crate::policy::IntrospectionPolicy;

    #[test]
    fn document_introspection_blocking_matches_tree_policy() {
        let policy = GraphQlGuardPolicy {
            max_depth: 4,
            max_aliases: 4,
            max_cost: 20,
            max_batch_size: 5,
            introspection: IntrospectionPolicy::Disabled,
            field_suggestions: FieldSuggestionPolicy::Redact,
            ..GraphQlGuardPolicy::default()
        };

        let ok = "query { viewer { __typename id } }";
        let report = validate_graphql_document(ok, &policy).unwrap();
        assert_eq!(report.max_depth_seen, 2);
        assert_eq!(report.estimated_cost, 3);

        for blocked_query in [
            "query { __schema { types { name } } }",
            "query { __type(name: \"User\") { name } }",
            "query { viewer { __reservedMeta } }",
        ] {
            assert_eq!(
                validate_graphql_document(blocked_query, &policy),
                Err(GraphQlGuardError::IntrospectionDisabled),
                "expected introspection guard to reject {blocked_query}"
            );
            assert_eq!(
                check_graphql_budget(blocked_query, &policy),
                Err(GraphQlGuardError::IntrospectionDisabled),
                "expected check_graphql_budget to reject {blocked_query}"
            );
        }

        let budget_ok = check_graphql_budget(ok, &policy).unwrap();
        assert_eq!(budget_ok.max_depth_seen, 2);
        let allow_policy = GraphQlGuardPolicy {
            introspection: IntrospectionPolicy::Enabled,
            ..policy
        };
        assert!(
            check_graphql_budget("query { __schema { types { name } } }", &allow_policy).is_ok()
        );
    }

    #[test]
    fn sanitize_graphql_error_returns_borrowed_subslices() {
        let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
        assert_eq!(
            sanitize_graphql_error(leaked, FieldSuggestionPolicy::Allow),
            leaked
        );
        assert_eq!(
            sanitize_graphql_error(leaked, FieldSuggestionPolicy::Redact),
            r#"Cannot query field "salry" on type "User"."#
        );

        let clean = r#"Variable "$id" of required type "ID!" was not provided."#;
        assert_eq!(
            sanitize_graphql_error(clean, FieldSuggestionPolicy::Redact),
            clean
        );
    }

    #[test]
    fn pre_budget_caps_reject_oversized_bytes_tokens_parens_operations_and_fragments() {
        // 1) max_query_bytes
        let byte_policy = GraphQlGuardPolicy {
            max_query_bytes: 24,
            ..GraphQlGuardPolicy::default()
        };
        let oversized_bytes = "query { viewer { id name email } }";
        assert_eq!(
            validate_graphql_document(oversized_bytes, &byte_policy),
            Err(GraphQlGuardError::QueryTooLarge {
                bytes: oversized_bytes.len(),
                max: 24,
            })
        );
        assert_eq!(
            check_graphql_budget(oversized_bytes, &byte_policy),
            Err(GraphQlGuardError::QueryTooLarge {
                bytes: oversized_bytes.len(),
                max: 24,
            })
        );

        // 2) max_tokens
        let token_policy = GraphQlGuardPolicy {
            max_tokens: 6,
            ..GraphQlGuardPolicy::default()
        };
        let flat_many_fields = "query { a b c d e f }";
        assert_eq!(
            validate_graphql_document(flat_many_fields, &token_policy),
            Err(GraphQlGuardError::TokenLimitExceeded { tokens: 7, max: 6 })
        );
        assert_eq!(
            check_graphql_budget(flat_many_fields, &token_policy),
            Err(GraphQlGuardError::TokenLimitExceeded { tokens: 7, max: 6 })
        );

        // 3) max_paren_depth
        let paren_policy = GraphQlGuardPolicy {
            max_paren_depth: 3,
            ..GraphQlGuardPolicy::default()
        };
        let deep_parens = "query { a((((1)))) }";
        assert_eq!(
            validate_graphql_document(deep_parens, &paren_policy),
            Err(GraphQlGuardError::ParenDepthExceeded { depth: 4, max: 3 })
        );
        assert_eq!(
            check_graphql_budget(deep_parens, &paren_policy),
            Err(GraphQlGuardError::ParenDepthExceeded { depth: 4, max: 3 })
        );

        // 4) max_operations
        let op_policy = GraphQlGuardPolicy {
            max_operations: 2,
            ..GraphQlGuardPolicy::default()
        };
        let too_many_ops = "query A { id } query B { id } query C { id }";
        assert_eq!(
            validate_graphql_document(too_many_ops, &op_policy),
            Err(GraphQlGuardError::OperationLimitExceeded {
                operations: 3,
                max: 2,
            })
        );

        // 5) max_fragments
        let frag_policy = GraphQlGuardPolicy {
            max_fragments: 2,
            ..GraphQlGuardPolicy::default()
        };
        let too_many_frags = "\
            query { ...F1 } \
            fragment F1 on Query { id } \
            fragment F2 on Query { id } \
            fragment F3 on Query { id }";
        assert_eq!(
            validate_graphql_document(too_many_frags, &frag_policy),
            Err(GraphQlGuardError::FragmentLimitExceeded {
                fragments: 3,
                max: 2,
            })
        );

        // 6) Early running max_cost abort during parsing on flat query
        let cost_policy = GraphQlGuardPolicy {
            max_cost: 5,
            ..GraphQlGuardPolicy::default()
        };
        let flat_costly = "query { f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 }";
        assert_eq!(
            validate_graphql_document(flat_costly, &cost_policy),
            Err(GraphQlGuardError::CostExceeded { cost: 6, max: 5 })
        );
    }

    #[test]
    fn borrowed_str_variable_maps_and_custom_hasher_work_without_owned_strings() {
        let policy = GraphQlGuardPolicy {
            max_depth: 6,
            max_cost: 200,
            ..GraphQlGuardPolicy::default()
        };
        let query = "\
            query List($u: Int = 3, $p: Int = 2) { \
                users(first: $u) { posts(limit: $p) { id title } } \
            }";

        // Borrowed &str keys with default RandomState
        let borrowed_vars: HashMap<&str, usize> = HashMap::from([("u", 4), ("p", 3)]);
        let rep = validate_graphql_document_with_variables(query, &borrowed_vars, &policy).unwrap();
        // users(1) + 4 * (posts(1) + 3 * (id(1) + title(1))) = 1 + 4 * 7 = 29
        assert_eq!(rep.estimated_cost, 29);

        // Borrowed &str keys with a custom BuildHasher
        let mut custom_vars: HashMap<&str, usize, BuildHasherDefault<DefaultHasher>> =
            HashMap::with_hasher(BuildHasherDefault::<DefaultHasher>::default());
        custom_vars.insert("u", 2);
        custom_vars.insert("p", 5);
        let custom_rep =
            validate_graphql_document_with_variables(query, &custom_vars, &policy).unwrap();
        // users(1) + 2 * (posts(1) + 5 * 2) = 1 + 2 * 11 = 23
        assert_eq!(custom_rep.estimated_cost, 23);
    }

    #[test]
    fn multi_operation_stress_test_evaluates_shared_fragment_topology_linearly() {
        // 32 operations each with distinct variable defaults referencing a shared chain of 40
        // static fragments plus 1 variable-dependent fragment. Static topology is memoized once.
        let mut doc = String::new();
        for op_idx in 0..32usize {
            let default_n = (op_idx % 3) + 1;
            doc.push_str(&format!(
                "query Op{op_idx}($n: Int = {default_n}) {{ ...Static0 ...VarLeaf }} "
            ));
        }
        for i in 0..39usize {
            doc.push_str(&format!(
                "fragment Static{i} on Query {{ f{i} ...Static{} }} ",
                i + 1
            ));
        }
        doc.push_str("fragment Static39 on Query { leaf } ");
        doc.push_str("fragment VarLeaf on Query { items(first: $n) { id } }");

        let policy = GraphQlGuardPolicy {
            max_query_bytes: 64 * 1024,
            max_tokens: 8_192,
            max_operations: 64,
            max_fragments: 128,
            max_depth: 10,
            max_cost: 10_000,
            max_fragment_expansions: 10_000,
            ..GraphQlGuardPolicy::default()
        };
        let empty_vars: HashMap<&str, usize> = HashMap::new();
        let report = validate_graphql_document_with_variables(&doc, &empty_vars, &policy).unwrap();

        // Each op: Static0..Static39 = 40 fields; VarLeaf = 1 + default_n * 1
        let expected_cost: usize = (0..32usize).map(|op_idx| 40 + 1 + ((op_idx % 3) + 1)).sum();
        assert_eq!(report.estimated_cost, expected_cost);
    }

    #[test]
    fn deep_nested_document_20000_levels_returns_depth_exceeded_without_stack_overflow() {
        let handle = std::thread::Builder::new()
            .name("graphql-deep-document-stack-test".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                const DEPTH: usize = 20_000;
                let mut query = String::with_capacity(DEPTH * 6 + 16);
                query.push_str("query ");
                for _ in 0..DEPTH {
                    query.push_str("{ a ");
                }
                query.push_str("leaf");
                for _ in 0..DEPTH {
                    query.push_str(" }");
                }

                // 1) سقف إنتاجي ضيّق للعمق يرفض فورًا بـ DepthExceeded
                let strict_policy = GraphQlGuardPolicy {
                    max_query_bytes: usize::MAX,
                    max_tokens: usize::MAX,
                    max_depth: 6,
                    ..GraphQlGuardPolicy::default()
                };
                assert_eq!(
                    validate_graphql_document(&query, &strict_policy),
                    Err(GraphQlGuardError::DepthExceeded { depth: 7, max: 6 })
                );

                // 2) سقف 19,999 يجبر المحلّل على عبور 19,999 مستوى ثم الرفض بـ DepthExceeded
                let reject_deep_policy = GraphQlGuardPolicy {
                    max_query_bytes: usize::MAX,
                    max_tokens: usize::MAX,
                    max_depth: DEPTH - 1,
                    max_cost: 100_000,
                    ..GraphQlGuardPolicy::default()
                };
                assert_eq!(
                    validate_graphql_document(&query, &reject_deep_policy),
                    Err(GraphQlGuardError::DepthExceeded {
                        depth: DEPTH,
                        max: DEPTH - 1,
                    })
                );

                // 3) سقف مساوٍ للعمق (20,000) يثبت أن parse_selection_set التكراري على HybridStack
                //    يجتاز 20,000 مستوى كاملًا على مكدس 512 KiB بلا Stack Overflow
                let accept_deep_policy = GraphQlGuardPolicy {
                    max_query_bytes: usize::MAX,
                    max_tokens: usize::MAX,
                    max_depth: DEPTH,
                    max_cost: 100_000,
                    ..GraphQlGuardPolicy::default()
                };
                let report = validate_graphql_document(&query, &accept_deep_policy).unwrap();
                assert_eq!(report.max_depth_seen, DEPTH);
                assert_eq!(report.estimated_cost, DEPTH + 1);
            })
            .expect("failed to spawn constrained-stack document test thread");

        handle
            .join()
            .expect("20,000-level nested document overflowed or panicked on 512 KiB stack");
    }

    #[test]
    fn unreferenced_cyclic_fragment_is_still_rejected() {
        let policy = GraphQlGuardPolicy::default();
        let doc = "query { viewer { id } } fragment A on User { ...B } fragment B on User { ...A }";
        assert!(matches!(
            validate_graphql_document(doc, &policy),
            Err(GraphQlGuardError::CyclicFragment(_))
        ));
    }

    #[test]
    fn nested_variable_multipliers_and_multi_operation_defaults_evaluate_accurately() {
        let policy = GraphQlGuardPolicy {
            max_depth: 8,
            max_aliases: 16,
            max_cost: 500,
            ..GraphQlGuardPolicy::default()
        };

        let nested = "\
            query Nested($a: Int = 2, $b: Int = 3, $c: Int = 4) { \
                orgs(first: $a) { \
                    teams(first: $b, limit: 2) { \
                        members(last: $c) { id name } \
                    } \
                } \
            }";

        assert!(matches!(
            validate_graphql_document(nested, &policy),
            Err(GraphQlGuardError::CostExceeded { .. })
        ));

        let empty_vars: HashMap<&str, usize> = HashMap::new();
        let report =
            validate_graphql_document_with_variables(nested, &empty_vars, &policy).unwrap();
        assert_eq!(report.estimated_cost, 57);
        assert_eq!(report.max_depth_seen, 4);

        let multi_op = "\
            query Small($n: Int = 2) { ...Shared } \
            query Larger($n: Int = 5) { ...Shared } \
            fragment Shared on Query { items(first: $n) { id } }";
        let multi_report =
            validate_graphql_document_with_variables(multi_op, &empty_vars, &policy).unwrap();
        assert_eq!(multi_report.estimated_cost, 9);
    }
}
