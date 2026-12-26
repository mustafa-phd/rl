//! محلّل وميزانية وسياسة أمان وثيقة `GraphQL` النصية بتمريرة معجمية موحّدة مع سقوف ما قبل
//! التحليل (`max_query_bytes`، `max_tokens`، `max_paren_depth`، `max_operations`، `max_fragments`)،
//! وساحات مسطّحة على المكدس (`DocumentArena`)، وتقييم طوبولوجيا مقاطع خطي `O(V + E)` أحادي التمريرة
//! دون أي استدعاء عودي أو إعادة تصفير per-operation أو تخصيصات كومة على المسار الساخن.

mod arena;
mod eval;
mod lexer;
mod parser;
mod parser_args;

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
    if batch_len == 0 || batch_len > policy.max_batch_size() {
        return Err(GraphQlGuardError::BatchLimitExceeded {
            batch_size: batch_len,
            max: policy.max_batch_size(),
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
mod tests;
