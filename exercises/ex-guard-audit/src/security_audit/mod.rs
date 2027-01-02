//! مدقّق ثوابت الأمان البنيوية عبر `syn` 2 AST:
//! - حواجز بنية JWT `Claims` (رصد `aud: String` المؤهَّل/المستعار و`&str` والطوابع `usize`).
//! - دوال الزمن الثابت (`ct_eq*`, `constant_time_eq`, `ct_select*`, `ct_swap*`, `ct_lookup*`).
//! - تغليف مستخرجات المصادقة (`FromRequestParts`) وبنى الأمان العامة (`Authenticated*`, `Verified*`, ...).
//! - حواجز انحراف مصادقة الجلسة (`Session`, `Actor`, `ActorContext`, `authorize_*`).
//! - منع البنى القابلة لإلغاء التسلسل ذات حقل `trusted_builder` (التصديق الذاتي).
//! - منع `impl FromRequestParts` من الوثوق بترويسات الهوية الخام دون تحقق `Actor::authenticate`/`AuthIssuer`.

pub(crate) mod helpers;
use helpers::*;

use std::collections::{HashMap, HashSet};

use syn::{
    Fields, FnArg, GenericArgument, ImplItem, Item, ItemFn, ItemImpl, ItemStruct, Pat,
    PathArguments, Type, Visibility,
};

mod anti_golfing;
mod api_guard_calls;
mod async_blocking;
mod auth_boundary;
mod canonical_ed25519;
mod clock_guards;
mod counter_guards;
mod csp_policy;
mod ct_and_headers;
mod ebpf_and_ffi_guards;
mod extra_guards;
mod fn_length_budget;
mod guard_hygiene_expr;
mod guard_hygiene_extra;
mod hygiene_and_primitives;
mod level11_guards;
mod level_hygiene;
mod level_hygiene_helpers;
mod map_entry_lookup;
mod monotonic_body;
mod monotonic_l5;
mod monotonic_replay;
mod non_clone_secret;
mod panic_lint_suppression;
mod parity_and_bounds;
mod parity_l09;
mod past_and_hygiene;
mod plaintext_and_ssrf;
mod plaintext_expr;
mod poisoned_lock_guard;
mod preauth_and_ssrf;
mod primitive_facade;
mod provenance_hygiene;
mod safe_raw_ptr_write;
mod secret_guards;
mod security_drift;
mod security_drift_global;
mod session_and_provenance;
mod unbounded_capacity;

pub use anti_golfing::{AntiGolfingRule, audit_anti_golfing};
pub use api_guard_calls::{API_GUARD_CALLS_RULE, audit_api_guard_calls};
pub use async_blocking::{
    BLOCKING_IN_ASYNC_RULE, TypestateBuilderOptionRule, audit_blocking_in_async,
    audit_typestate_builder_option,
};
pub use auth_boundary::{AuthBoundaryRule, audit_auth_boundary};
pub use canonical_ed25519::{CANONICAL_ED25519_KEY_RULE, audit_canonical_ed25519_key};
pub use clock_guards::{FailClosedClockRule, audit_fail_closed_clock};
pub use counter_guards::{MonotonicCounterRule, audit_monotonic_counter_arithmetic};
pub use csp_policy::{CspPolicyRule, audit_csp_policy};
pub use ct_and_headers::{
    CONSTANT_TIME_HELPERS_RULE, FROM_REQUEST_PARTS_RAW_HEADERS_RULE, MAC_VERIFIER_CT_RULE,
    audit_constant_time_helpers, audit_from_request_parts_raw_headers, audit_mac_verifier_ct,
    is_ct_equality_helper_name, is_ct_select_swap_helper_name,
};
pub use ebpf_and_ffi_guards::{
    EbpfUncheckedDataAddRule, ExternCCatchUnwindRule, audit_ebpf_unchecked_data_add,
    audit_extern_c_requires_catch_unwind,
};
use ex_ast_core::ast::{ParsedSource, collect_alias_candidates};
use ex_ast_core::shared::{ident_to_owned_stripped, last_type_ident, with_stripped_ident};
pub use extra_guards::{
    APP_STATE_AND_ORDER_BY_RULE, CTOR_SAFETY_RULE, DISCARDED_AUDIT_LOG_RULE, PROD_PANICS_RULE,
    PrimitivePolicyEnumsRule, STACK_BUF_ZEROIZE_RULE, TTL_STORE_HYGIENE_RULE,
    audit_app_state_and_order_by, audit_ctor_safety, audit_discarded_audit_log,
    audit_primitive_policy_enums, audit_prod_panics, audit_stack_buf_zeroize,
    audit_ttl_store_hygiene,
};
pub use fn_length_budget::{FnLengthBudgetRule, audit_fn_length_budget};
pub use guard_hygiene_extra::{GuardHygieneExtraRule, audit_guard_hygiene_extra};
pub use hygiene_and_primitives::{
    GENERIC_ZEROIZE_ON_DROP_RULE, PRIMITIVES_BOILERPLATE_RULE, audit_generic_zeroize_on_drop,
    audit_primitives_boilerplate,
};
pub use level_hygiene::{LevelHygieneRule, audit_level_hygiene};
pub use level11_guards::{
    LEVEL11_EMPTY_SIGNER_RULE, LEVEL11_SLSA_GATE_RULE, LEVEL11_TRACEPARENT_RULE,
    LEVEL11_VAULT_XOR_RULE, audit_level11_empty_signer, audit_level11_slsa_gate,
    audit_level11_traceparent, audit_level11_vault_xor,
};
pub use map_entry_lookup::{CONTAINS_KEY_BEFORE_INSERT_RULE, audit_contains_key_before_insert};
pub use monotonic_replay::{MonotonicReplayRule, audit_monotonic_replay};
pub use non_clone_secret::{NonCloneSecretRule, audit_non_clone_secret};
pub use panic_lint_suppression::{PanicLintSuppressionRule, audit_panic_lint_suppression};
pub use parity_and_bounds::{ParityAndBoundsRule, audit_parity_and_bounds};
pub use past_and_hygiene::{
    HardcodedPastAndRouterRule, TtlAndCookieExtraRule, audit_hardcoded_past_and_router,
    audit_ttl_and_cookie_extra,
};
pub use plaintext_and_ssrf::{PlaintextAndSsrfRule, audit_plaintext_and_ssrf};
pub use poisoned_lock_guard::{PoisonedLockGuardRule, audit_poisoned_lock_guard};
pub use primitive_facade::{PrimitiveFacadeRule, audit_primitive_facade};
pub use provenance_hygiene::audit_provenance_hygiene;
pub use safe_raw_ptr_write::{SAFE_RAW_PTR_WRITE_RULE, audit_safe_raw_ptr_write};
pub(crate) use secret_guards::contains_ascii_case_insensitive;
pub use secret_guards::{
    CrateStringAliasContext, INVARIANT_ZEROIZE_GUARD_RULE, TOKEN_ISSUER_SECRET_RULE,
    audit_invariant_zeroize_guard, audit_token_issuer_secret,
};
pub use security_drift::{SecurityDriftRule, audit_security_drift};
use session_and_provenance::{
    ACTOR_PRIVILEGED_CTORS, CALLER_EXPECTED_SECRET_SUFFIXES, VERIFIER_PARAM_TYPES,
};
pub use session_and_provenance::{
    NEWTYPE_PRIVACY_RULE, audit_newtype_privacy, audit_session_auth_drift,
};

/// يدقّق بنى إثبات المصدر ضد التصديق الذاتي واشتقاقات الأسرار المسربة ومفاتيح `HMAC` المسمّاة خطأً `VerifyingKey`.
#[must_use]
pub fn audit_provenance_structs(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = session_and_provenance::audit_provenance_structs(ctx);
    findings.extend(provenance_hygiene::audit_provenance_hygiene(ctx));
    findings
}
pub use unbounded_capacity::audit_unbounded_capacity;

/// نتيجة تدقيق أمني واحدة على مستوى شجرة الـ AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityAuditFinding {
    pub audit: &'static str,
    pub kind: &'static str,
    pub line: usize,
    pub item_name: String,
    pub detail: String,
}

/// وعاء موحّد لإصدار نتائج التدقيق الأمني مرتبط باسم التدقيق (`audit`) وقائمة النتائج.
pub struct FindingSink<'a> {
    audit: &'static str,
    out: &'a mut Vec<SecurityAuditFinding>,
}

impl<'a> FindingSink<'a> {
    /// ينشئ وعاءً جديدًا مرتبطًا باسم التدقيق `audit` ومخزن النتائج `out`.
    #[must_use]
    pub fn new(audit: &'static str, out: &'a mut Vec<SecurityAuditFinding>) -> Self {
        Self { audit, out }
    }

    /// يسجّل نتيجة تدقيق جديدة بضبط السطر الأدنى على 1 تلقائيًا.
    pub fn push(
        &mut self,
        kind: &'static str,
        line: usize,
        item_name: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.out.push(SecurityAuditFinding {
            audit: self.audit,
            kind,
            line: line.max(1),
            item_name: item_name.into(),
            detail: detail.into(),
        });
    }

    /// يعيد اسم التدقيق المرتبط بهذا الوعاء.
    #[must_use]
    pub const fn audit(&self) -> &'static str {
        self.audit
    }

    /// يعيد عدد النتائج المسجّلة حاليًا في المخزن.
    #[must_use]
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// يعيد `true` إذا لم تُسجّل أي نتائج بعد في المخزن.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }
}

/// يفحص سمة واحدة بحثًا عن مسار معرّف فعّال (مع تطبيع `r#` وفكّ `#[cfg_attr(...)]` وفق القطبية).
#[must_use]
pub(super) fn attr_has_effective_ident(
    attr: &syn::Attribute,
    ident: &str,
    polarity: ex_ast_core::ast::cfg::CfgPolarity,
) -> bool {
    ex_ast_core::ast::cfg::any_effective_meta_with_polarity(&attr.meta, polarity, &mut |meta| {
        ex_ast_core::shared::path_is_ident_raw(meta.path(), ident)
    })
}

/// يفحص قائمة سمات بحثًا عن أي سمة فعّالة تطابق المعرّف `ident` (مع تطبيع `r#` وفكّ `#[cfg_attr(...)]`).
#[must_use]
pub(super) fn attrs_have_effective_ident(
    attrs: &[syn::Attribute],
    ident: &str,
    polarity: ex_ast_core::ast::cfg::CfgPolarity,
) -> bool {
    attrs
        .iter()
        .any(|attr| attr_has_effective_ident(attr, ident, polarity))
}

/// يفحص سمة واحدة بحثًا عن `Meta::NameValue` فعّال يطابق المعرّف `ident` ويحقق المحمول `predicate`.
pub(super) fn any_effective_ident_name_value(
    attr: &syn::Attribute,
    ident: &str,
    polarity: ex_ast_core::ast::cfg::CfgPolarity,
    predicate: &mut impl FnMut(&syn::MetaNameValue) -> bool,
) -> bool {
    ex_ast_core::ast::cfg::any_effective_meta_with_polarity(&attr.meta, polarity, &mut |meta| {
        matches!(
            meta,
            syn::Meta::NameValue(nv)
                if ex_ast_core::shared::path_is_ident_raw(&nv.path, ident) && predicate(nv)
        )
    })
}

pub(super) fn collect_concat_literals_cursor(
    mut cursor: syn::buffer::Cursor<'_>,
    out: &mut String,
) {
    while !cursor.eof() {
        if let Some((lit, next)) = cursor.literal() {
            if let Ok(ls) = syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
            {
                out.push_str(&ls.value());
            }
            cursor = next;
        } else if let Some((id, next)) = cursor.ident() {
            if id == "concat"
                && let Some((p, after_bang)) = next.punct()
                && p.as_char() == '!'
                && let Some((inner, _, _, after_group)) = after_bang.any_group()
            {
                collect_concat_literals_cursor(inner, out);
                cursor = after_group;
                continue;
            }
            cursor = next;
        } else if let Some((inner, _, _, next)) = cursor.any_group() {
            collect_concat_literals_cursor(inner, out);
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
}

/// Wraps `crate::safety::audit_safe_unsafe_fn_trampolines_for_parsed` as a `SecurityAuditFinding` audit.
#[must_use]
pub fn audit_safe_unsafe_fn_trampoline(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::safety::audit_safe_unsafe_fn_trampolines_for_parsed(ctx.parsed, ctx.cfg_policy)
        .into_iter()
        .map(|f| SecurityAuditFinding {
            audit: "safe_unsafe_fn_trampoline",
            kind: "safe_unsafe_fn_trampoline",
            line: f.line.max(1),
            item_name: String::new(),
            detail: f.detail,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. JWT `Claims` guardrails
// ---------------------------------------------------------------------------

const JWT_CLAIM_FIELDS: &[&str] = &["sub", "iss", "aud", "exp", "iat", "nbf"];
const JWT_TIMESTAMP_FIELDS: &[&str] = &["exp", "iat", "nbf"];

/// يدقّق بنى JWT `Claims` بحثًا عن `aud: String`/`std::string::String`/`&str` والطوابع `usize`.
#[must_use]
pub fn audit_jwt_claims(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    visit_structs(parsed, skip_cfg_test, &mut |st, ctx| {
        let aliases = ctx.aliases;
        if !with_stripped_ident(&st.ident, |name| name.contains("Claims")) {
            return;
        }
        let Fields::Named(named) = &st.fields else {
            return;
        };
        let mut claim_field_names: HashSet<&'static str> = HashSet::new();
        let mut aud_is_string = false;
        let mut aud_line = st.ident.span().start().line;
        let mut usize_ts: Vec<String> = Vec::new();
        let mut ts_line = st.ident.span().start().line;

        for field in &named.named {
            let Some(ident) = &field.ident else {
                continue;
            };
            with_stripped_ident(ident, |fname| {
                if let Some(&claim_field) = JWT_CLAIM_FIELDS.iter().find(|&&f| f == fname) {
                    claim_field_names.insert(claim_field);
                }
                if fname == "aud" && type_is_string_or_str_ref(&field.ty, aliases) {
                    aud_is_string = true;
                    aud_line = ident.span().start().line;
                }
                if JWT_TIMESTAMP_FIELDS.contains(&fname)
                    && type_is_ident_resolved(&field.ty, "usize", aliases)
                {
                    usize_ts.push(fname.to_owned());
                    ts_line = ident.span().start().line;
                }
            });
        }
        if claim_field_names.len() < 2 {
            return;
        }
        if aud_is_string {
            let item_name = if usize_ts.is_empty() {
                ident_to_owned_stripped(&st.ident)
            } else {
                ex_ast_core::shared::ident_to_owned(&st.ident)
            };
            findings.push(SecurityAuditFinding {
                audit: "jwt",
                kind: "jwt_aud_string",
                line: aud_line,
                item_name,
                detail: "security-drift lint: JWT `Claims` struct must model `aud` as an RFC 7519 `Audience` enum (`Single`/`Multiple` or `One`/`Many`), not `aud: String`, `aud: &'a str`, or `aud: &str`".to_owned(),
            });
            if usize_ts.is_empty() {
                return;
            }
            usize_ts.sort();
            usize_ts.dedup();
            let fields_str = usize_ts
                .iter()
                .map(|f| format!("`{f}: usize`"))
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(SecurityAuditFinding {
                audit: "jwt",
                kind: "jwt_timestamp_usize",
                line: ts_line,
                item_name: ex_ast_core::shared::ident_to_owned(&st.ident),
                detail: format!(
                    "security-drift lint: JWT `Claims` struct must use `u64` for Unix timestamps instead of {fields_str}"
                ),
            });
            return;
        }
        if !usize_ts.is_empty() {
            usize_ts.sort();
            usize_ts.dedup();
            let fields_str = usize_ts
                .iter()
                .map(|f| format!("`{f}: usize`"))
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(SecurityAuditFinding {
                audit: "jwt",
                kind: "jwt_timestamp_usize",
                line: ts_line,
                item_name: ident_to_owned_stripped(&st.ident),
                detail: format!(
                    "security-drift lint: JWT `Claims` struct must use `u64` for Unix timestamps instead of {fields_str}"
                ),
            });
        }
    });
    findings
}

// ---------------------------------------------------------------------------
// 3. Auth extractor & security struct encapsulation
// ---------------------------------------------------------------------------

const SECURITY_STRUCT_PREFIXES: &[&str] = &[
    "Authenticated",
    "Verified",
    "Validated",
    "Authorized",
    "Elevated",
];

const SECURITY_STRUCT_NAMES: &[&str] = &[
    "ActionTicket",
    "Actor",
    "ActorContext",
    "AdmittedRequest",
    "AuthIssuer",
    "AuthSession",
    "BoundedFrame",
    "CanonicalEmail",
    "CsrfTokenManager",
    "DispatchReceipt",
    "HardenedRelease",
    "LaunchGate",
    "MfaSession",
    "NonRootContainer",
    "OAuthMixUpGuard",
    "PaidOrder",
    "PendingOrder",
    "PinnedWebhookTarget",
    "RememberMeStore",
    "ScopedToken",
    "SessionIssuer",
    "ShippedOrder",
    "SplitJwtParts",
    "StaticIssuer",
    "StoredPasskey",
    "TenantScoped",
    "TotpReplayGuard",
    "WebhookVerifier",
];

fn block_checks_self_field_1_gt_0(block: &syn::Block) -> bool {
    use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
    use syn::{BinOp, Expr, ExprLit, Lit, Member};

    let mut found = false;
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        if let AstEvent::Expr(Expr::Binary(bin)) = ev
            && matches!(bin.op, BinOp::Gt(_))
            && let Expr::Field(ef) = bin.left.as_ref()
            && matches!(ef.base.as_ref(), Expr::Path(ep) if ep.path.is_ident("self"))
            && matches!(&ef.member, Member::Unnamed(idx) if idx.index == 1)
            && matches!(
                bin.right.as_ref(),
                Expr::Lit(ExprLit { lit: Lit::Int(li), .. }) if li.base10_digits() == "0"
            )
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
}

fn is_unvalidated_pending_order_flow(file: &syn::File) -> bool {
    file.items.iter().any(|item| {
        let Item::Mod(m) = item else {
            return false;
        };
        if !matches!(m.vis, Visibility::Public(_))
            || !ex_ast_core::shared::ident_eq_raw(&m.ident, "order_flow")
        {
            return false;
        }
        let Some((_, items)) = &m.content else {
            return false;
        };
        let mut has_pending = false;
        let mut has_paid = false;
        let mut has_shipped = false;
        let mut has_fn_new = false;
        let mut has_valid_pay = false;
        for inner in items {
            match inner {
                Item::Struct(st)
                    if matches!(st.vis, Visibility::Public(_))
                        && matches!(st.fields, Fields::Unnamed(_)) =>
                {
                    with_stripped_ident(&st.ident, |name| match name {
                        "PendingOrder" => has_pending = true,
                        "PaidOrder" => has_paid = true,
                        "ShippedOrder" => has_shipped = true,
                        _ => {}
                    });
                }
                Item::Fn(f) if ex_ast_core::shared::ident_eq_raw(&f.sig.ident, "new") => {
                    has_fn_new = true;
                }
                Item::Impl(imp) => {
                    let is_pending_impl = imp.trait_.is_none()
                        && last_type_ident(&imp.self_ty)
                            .is_some_and(|id| ex_ast_core::shared::ident_eq_raw(id, "PendingOrder"));
                    for member in &imp.items {
                        if let ImplItem::Fn(mf) = member {
                            if ex_ast_core::shared::ident_eq_raw(&mf.sig.ident, "new") {
                                has_fn_new = true;
                            }
                            if is_pending_impl
                                && matches!(mf.vis, Visibility::Public(_))
                                && ex_ast_core::shared::ident_eq_raw(&mf.sig.ident, "pay")
                                && matches!(mf.sig.inputs.first(), Some(FnArg::Receiver(r)) if r.reference.is_none())
                                && matches!(
                                    &mf.sig.output,
                                    syn::ReturnType::Type(_, ret_ty)
                                        if ex_ast_core::shared::type_mentions_ident(ret_ty, "Option")
                                            && ex_ast_core::shared::type_mentions_ident(ret_ty, "PaidOrder")
                                )
                                && block_checks_self_field_1_gt_0(&mf.block)
                            {
                                has_valid_pay = true;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        has_pending && has_paid && has_shipped && !has_fn_new && has_valid_pay
    })
}

/// يرفض الحقول العامة على مستخرجات `FromRequestParts` والبنى الأمنية الحرجة.
#[must_use]
pub fn audit_auth_extractor_encapsulation(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let allow_pending_order = is_unvalidated_pending_order_flow(parsed.file());
    let mut extractors: HashSet<String> = HashSet::new();
    visit_impls(parsed, skip_cfg_test, &mut |imp, ctx| {
        if impl_is_from_request_parts(imp, ctx.aliases)
            && let Some(ident) = last_type_ident(&imp.self_ty)
        {
            let name = ident_to_owned_stripped(ident);
            for cand in collect_alias_candidates(&name, ctx.aliases) {
                extractors.insert(cand.to_owned());
            }
            extractors.insert(name);
        }
    });

    let mut findings = Vec::new();
    visit_structs(parsed, skip_cfg_test, &mut |st, _ctx| {
        let (is_extractor, is_sec_struct, is_exempt_pending) =
            with_stripped_ident(&st.ident, |name| {
                (
                    extractors.contains(name),
                    SECURITY_STRUCT_PREFIXES.iter().any(|p| name.starts_with(p))
                        || SECURITY_STRUCT_NAMES.contains(&name),
                    allow_pending_order && name == "PendingOrder",
                )
            });
        if (!is_extractor && !is_sec_struct) || is_exempt_pending {
            return;
        }
        let has_pub_field = match &st.fields {
            Fields::Named(n) => n
                .named
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited)),
            Fields::Unnamed(u) => u
                .unnamed
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited)),
            Fields::Unit => false,
        };
        if has_pub_field {
            let name = ident_to_owned_stripped(&st.ident);
            let line = st.ident.span().start().line;
            if is_extractor {
                let detail = format!(
                    "security-drift lint: `FromRequestParts` extractor struct `{name}` must not expose `pub` fields; keep inner fields private and expose read-only/consuming accessors instead"
                );
                findings.push(SecurityAuditFinding {
                    audit: "auth_extractor",
                    kind: "auth_extractor_pub_field",
                    line,
                    item_name: name,
                    detail,
                });
            } else {
                let detail = format!(
                    "security-drift lint: public security struct `{name}` must not expose `pub` fields; keep inner fields private to prevent external forgery"
                );
                findings.push(SecurityAuditFinding {
                    audit: "auth_extractor",
                    kind: "security_struct_pub_field",
                    line,
                    item_name: name,
                    detail,
                });
            }
        }
    });
    findings
}
