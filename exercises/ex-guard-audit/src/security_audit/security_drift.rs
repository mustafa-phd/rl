//! AST rules for JWT `Validation::new` scope guardrails, `header.typ` case-sensitivity,
//! GraphQL recursive `dfs`, `checked_*` Option ordering, `pasetors::ImplicitAssertion`,
//! `RevocationStore::retention_leeway_secs`, and `WebhookGuard`/`verify_webhook` nonce binding.

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::ast::{ItemWalkContext, attrs_is_test_only};
use ex_ast_core::shared::{ident_eq_raw, ident_in_raw, line_of, with_stripped_ident};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, Fields, FnArg, ImplItem, Item, Lit, Member, Pat, TraitItem};

use super::security_drift_global::{GlobalDriftSummary, is_hashset_string};
use crate::audit_context::{AstPassKind, AstPassRule, AstPassSession, AuditContext};
use crate::security_audit::SecurityAuditFinding;

const MAX_JWT_LEEWAY_SECS: u64 = 30;

fn is_field_named(expr: &Expr, name: &str) -> bool {
    matches!(
        expr,
        Expr::Field(ef) if matches!(&ef.member, Member::Named(id) if ident_eq_raw(id, name))
    )
}

fn is_bool_lit(expr: &Expr, expected: bool) -> bool {
    matches!(expr, Expr::Lit(el) if matches!(&el.lit, Lit::Bool(b) if b.value == expected))
}

fn int_lit_u64(expr: &Expr) -> Option<u64> {
    if let Expr::Lit(el) = expr
        && let Lit::Int(li) = &el.lit
    {
        return li.base10_parse::<u64>().ok();
    }
    None
}

fn expr_ends_with_field(expr: &Expr, field: &str) -> bool {
    match expr {
        Expr::Field(ef) => matches!(&ef.member, Member::Named(id) if ident_eq_raw(id, field)),
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|s| ident_eq_raw(&s.ident, field)),
        Expr::Paren(p) => expr_ends_with_field(&p.expr, field),
        Expr::Group(g) => expr_ends_with_field(&g.expr, field),
        _ => false,
    }
}

#[derive(Default)]
struct JwtScopeScan {
    has_validation_new: bool,
    validation_line: usize,
    leeways: Vec<u64>,
    has_validate_nbf_true: bool,
    has_validate_exp_false: bool,
    has_validate_nbf_false: bool,
    has_now_unix: bool,
    has_dot_exp: bool,
    has_dot_nbf: bool,
    has_nbf_exp_guard: bool,
    has_lifetime_bound: bool,
}

fn scan_jwt_scope(block: &syn::Block) -> JwtScopeScan {
    let mut scan = JwtScopeScan::default();
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        match ev {
            AstEvent::ItemFn(_) => return WalkAction::SkipChildren,
            AstEvent::Expr(Expr::Call(node)) => {
                if let Expr::Path(ep) = node.func.as_ref() {
                    let mut rev = ep.path.segments.iter().rev();
                    if let Some(last) = rev.next() {
                        if ident_eq_raw(&last.ident, "new")
                            && rev
                                .next()
                                .is_some_and(|prev| ident_eq_raw(&prev.ident, "Validation"))
                        {
                            if !scan.has_validation_new {
                                scan.validation_line = node.span().start().line.max(1);
                            }
                            scan.has_validation_new = true;
                        }
                        if ident_eq_raw(&last.ident, "validate_jwt_temporal_claims") {
                            scan.has_nbf_exp_guard = true;
                            scan.has_lifetime_bound = true;
                        }
                    }
                }
            }
            AstEvent::Expr(Expr::Assign(node)) => {
                if is_field_named(&node.left, "leeway")
                    && let Some(val) = int_lit_u64(&node.right)
                {
                    scan.leeways.push(val);
                }
                if is_field_named(&node.left, "validate_nbf") {
                    if is_bool_lit(&node.right, true) {
                        scan.has_validate_nbf_true = true;
                    } else if is_bool_lit(&node.right, false) {
                        scan.has_validate_nbf_false = true;
                    }
                }
                if is_field_named(&node.left, "validate_exp") && is_bool_lit(&node.right, false) {
                    scan.has_validate_exp_false = true;
                }
            }
            AstEvent::Expr(Expr::Field(node)) => {
                if let Member::Named(id) = &node.member {
                    if ident_eq_raw(id, "exp") {
                        scan.has_dot_exp = true;
                    } else if ident_eq_raw(id, "nbf") {
                        scan.has_dot_nbf = true;
                    }
                }
            }
            AstEvent::Path(path) => {
                if path
                    .segments
                    .iter()
                    .any(|s| ident_eq_raw(&s.ident, "now_unix"))
                {
                    scan.has_now_unix = true;
                }
                if path
                    .segments
                    .iter()
                    .any(|s| ident_eq_raw(&s.ident, "validate_jwt_temporal_claims"))
                {
                    scan.has_nbf_exp_guard = true;
                    scan.has_lifetime_bound = true;
                }
            }
            AstEvent::Expr(Expr::Binary(node)) => {
                match node.op {
                    BinOp::Ge(_)
                        if expr_ends_with_field(&node.left, "nbf")
                            && expr_ends_with_field(&node.right, "exp") =>
                    {
                        scan.has_nbf_exp_guard = true;
                    }
                    BinOp::Le(_)
                        if expr_ends_with_field(&node.left, "exp")
                            && expr_ends_with_field(&node.right, "nbf") =>
                    {
                        scan.has_nbf_exp_guard = true;
                    }
                    _ => {}
                }
                if matches!(
                    node.op,
                    BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Lt(_) | BinOp::Le(_)
                ) && is_exp_sub_expr(&node.left)
                {
                    scan.has_lifetime_bound = true;
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    scan
}

fn is_exp_sub_expr(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(mc) => {
            expr_ends_with_field(&mc.receiver, "exp")
                && (ident_eq_raw(&mc.method, "saturating_sub")
                    || ident_eq_raw(&mc.method, "checked_sub"))
        }
        Expr::Binary(b) if matches!(b.op, BinOp::Sub(_)) => {
            expr_ends_with_field(&b.left, "exp")
                && (expr_ends_with_field(&b.right, "iat")
                    || expr_ends_with_field(&b.right, "now")
                    || expr_ends_with_field(&b.right, "now_unix"))
        }
        Expr::Paren(p) => is_exp_sub_expr(&p.expr),
        _ => false,
    }
}

fn emit_jwt_scope_findings(
    scan: &JwtScopeScan,
    fn_name: Option<&str>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !scan.has_validation_new {
        return;
    }
    let scope_suffix = match fn_name {
        Some(n) => format!(" (in `fn {n}`)"),
        None => String::new(),
    };
    let line = scan.validation_line.max(1);
    let item_name = fn_name.unwrap_or("");
    if scan.leeways.is_empty() {
        findings.push(SecurityAuditFinding {
            audit: "security_drift",
            kind: "jwt_missing_leeway",
            line,
            item_name: item_name.to_owned(),
            detail: format!(
                "security-drift lint{scope_suffix}: Validation::new(...) must explicitly set `.leeway = <secs>` capped at <= {MAX_JWT_LEEWAY_SECS}s (jsonwebtoken defaults to 60s)"
            ),
        });
    } else {
        for &val in &scan.leeways {
            if val > MAX_JWT_LEEWAY_SECS {
                findings.push(SecurityAuditFinding {
                    audit: "security_drift",
                    kind: "jwt_excessive_leeway",
                    line,
                    item_name: item_name.to_owned(),
                    detail: format!(
                        "security-drift lint{scope_suffix}: Validation::new(...) sets `.leeway = {val}` which exceeds the {MAX_JWT_LEEWAY_SECS}s cap"
                    ),
                });
            }
        }
    }
    let has_det_clock = scan.has_validate_exp_false
        && scan.has_validate_nbf_false
        && scan.has_now_unix
        && scan.has_dot_exp
        && scan.has_dot_nbf;
    if !scan.has_validate_nbf_true && !has_det_clock {
        findings.push(SecurityAuditFinding {
            audit: "security_drift",
            kind: "jwt_missing_validate_nbf",
            line,
            item_name: item_name.to_owned(),
            detail: format!(
                "security-drift lint{scope_suffix}: Validation::new(...) must enable `.validate_nbf = true`"
            ),
        });
    }
    if !scan.has_nbf_exp_guard {
        findings.push(SecurityAuditFinding {
            audit: "security_drift",
            kind: "jwt_missing_nbf_exp_guard",
            line,
            item_name: item_name.to_owned(),
            detail: format!(
                "security-drift lint{scope_suffix}: Validation::new(...) must reject inverted or empty `nbf >= exp` windows (e.g., `if data.claims.nbf >= data.claims.exp`, `exp <= nbf`, or `validate_jwt_temporal_claims`)"
            ),
        });
    }
    if !scan.has_lifetime_bound {
        findings.push(SecurityAuditFinding {
            audit: "security_drift",
            kind: "jwt_missing_lifetime_bound",
            line,
            item_name: item_name.to_owned(),
            detail: format!(
                "security-drift lint{scope_suffix}: Validation::new(...) must enforce a bounded token lifetime check (e.g., `exp.saturating_sub(iat) > ...`, `exp.saturating_sub(now) > ...`, `exp - iat > ...`, or `validate_jwt_temporal_claims`)"
            ),
        });
    }
}

pub(super) fn expr_is_at_jwt_lit(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(el) => {
            matches!(&el.lit, Lit::Str(ls) if ls.value().eq_ignore_ascii_case("at+jwt"))
        }
        Expr::Call(ec) => {
            matches!(ec.func.as_ref(), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| ident_eq_raw(&s.ident, "Some")))
                && ec.args.len() == 1
                && ec.args.first().is_some_and(expr_is_at_jwt_lit)
        }
        Expr::MethodCall(mc) => expr_is_at_jwt_lit(&mc.receiver),
        Expr::Reference(r) => expr_is_at_jwt_lit(&r.expr),
        _ => false,
    }
}

pub(super) fn expr_is_header_typ(expr: &Expr) -> bool {
    match expr {
        Expr::Field(ef) => {
            matches!(&ef.member, Member::Named(id) if ident_eq_raw(id, "typ"))
                && expr_ends_with_field(&ef.base, "header")
        }
        Expr::MethodCall(mc) => expr_is_header_typ(&mc.receiver),
        Expr::Reference(r) => expr_is_header_typ(&r.expr),
        _ => false,
    }
}

pub(super) fn is_checked_arith_expr(expr: &Expr) -> bool {
    const CHECKED_ARITH: &[&str] = &["checked_mul", "checked_add", "checked_sub"];
    match expr {
        Expr::MethodCall(mc) => ident_in_raw(&mc.method, CHECKED_ARITH),
        Expr::Call(ec) => matches!(
            ec.func.as_ref(),
            Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| ident_in_raw(&s.ident, CHECKED_ARITH))
        ),
        Expr::Paren(p) => is_checked_arith_expr(&p.expr),
        _ => false,
    }
}

pub(super) fn is_some_call(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Call(ec) if matches!(
            ec.func.as_ref(),
            Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| ident_eq_raw(&s.ident, "Some"))
        )
    )
}

fn is_webhook_mac_fn_name(name: &str) -> bool {
    if name.ends_with("mac_for_webhook") || name.ends_with("tag_for_webhook") {
        return true;
    }
    if let Some(idx) = name.find("webhook") {
        let rest = &name[idx + 7..];
        return rest.ends_with("tag") || rest.ends_with("mac") || rest.ends_with("hmac");
    }
    false
}

fn expr_mentions_nonce(expr: &Expr) -> bool {
    let mut found = false;
    let _ = ex_ast_core::ast::walker::walk_expr_prunable(expr, false, |ev, _| {
        match ev {
            AstEvent::Path(path)
                if path
                    .segments
                    .iter()
                    .any(|s| ident_eq_raw(&s.ident, "nonce")) =>
            {
                found = true;
                return WalkAction::Break;
            }
            AstEvent::Expr(Expr::Field(ef)) if matches!(&ef.member, syn::Member::Named(id) if ident_eq_raw(id, "nonce")) =>
            {
                found = true;
                return WalkAction::Break;
            }
            AstEvent::Expr(Expr::MethodCall(mc)) if ident_eq_raw(&mc.method, "nonce") => {
                found = true;
                return WalkAction::Break;
            }
            _ => {}
        }
        WalkAction::Continue
    });
    found
}

fn check_verify_webhook_fn(
    sig: &syn::Signature,
    block: &syn::Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !ident_eq_raw(&sig.ident, "verify_webhook") {
        return;
    }
    let has_nonce_param = sig.inputs.iter().any(|arg| {
        if let FnArg::Typed(pt) = arg
            && let Pat::Ident(pi) = pt.pat.as_ref()
        {
            return ident_eq_raw(&pi.ident, "nonce");
        }
        false
    });
    if !has_nonce_param {
        return;
    }
    let mut mac_calls: Vec<(String, bool, usize)> = Vec::new();
    let mut update_calls: Vec<(bool, usize)> = Vec::new();
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::Call(node)) => {
                if let Expr::Path(ep) = node.func.as_ref()
                    && let Some(last) = ep.path.segments.last()
                {
                    with_stripped_ident(&last.ident, |name| {
                        if is_webhook_mac_fn_name(name) {
                            let has_nonce = node.args.iter().any(expr_mentions_nonce);
                            mac_calls.push((
                                name.to_owned(),
                                has_nonce,
                                node.span().start().line.max(1),
                            ));
                        }
                    });
                }
            }
            AstEvent::Expr(Expr::MethodCall(node)) if ident_eq_raw(&node.method, "update") => {
                let has_nonce = node.args.iter().any(expr_mentions_nonce);
                update_calls.push((has_nonce, node.span().start().line.max(1)));
            }
            _ => {}
        }
        WalkAction::Continue
    });
    if !mac_calls.is_empty() {
        for (name, has_nonce, line) in mac_calls {
            if !has_nonce {
                let detail = format!(
                    "security-drift lint: `verify_webhook` accepts `nonce` but MAC call `{name}(...)` omits `nonce`; bind length-prefixed `nonce` into the authenticated MAC input"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security_drift",
                    kind: "webhook_mac_omits_nonce",
                    line,
                    item_name: name,
                    detail,
                });
                break;
            }
        }
    } else if let Some(&(_, first_line)) = update_calls.first()
        && !update_calls.iter().any(|(h, _)| *h)
    {
        findings.push(SecurityAuditFinding {
            audit: "security_drift",
            kind: "webhook_update_omits_nonce",
            line: first_line,
            item_name: "verify_webhook".to_owned(),
            detail: "security-drift lint: `verify_webhook` accepts `nonce` but its MAC `.update(...)` calls omit `nonce`; bind length-prefixed `nonce` into the authenticated MAC input".to_owned(),
        });
    }
}

#[derive(Default)]
struct SecurityDriftSession {
    global: GlobalDriftSummary,
}

impl<'ast> AstPassSession<'ast> for SecurityDriftSession {
    fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        _ctx: &AuditContext<'ast>,
        _findings: &mut Vec<SecurityAuditFinding>,
    ) {
        self.global.on_event(ev);
    }

    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ItemWalkContext<'_>,
        ctx: &AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        let skip_cfg_test = ctx.skip_cfg_test();
        match item {
            Item::Fn(func) => {
                if skip_cfg_test && attrs_is_test_only(&func.attrs) {
                    return;
                }
                let scope = scan_jwt_scope(&func.block);
                if scope.has_validation_new {
                    with_stripped_ident(&func.sig.ident, |fname| {
                        let display_name = (fname != "__ex_guard_audit_snippet").then_some(fname);
                        emit_jwt_scope_findings(&scope, display_name, findings);
                    });
                }
                check_verify_webhook_fn(&func.sig, &func.block, findings);
            }
            Item::Impl(imp) => {
                if skip_cfg_test && attrs_is_test_only(&imp.attrs) {
                    return;
                }
                for member in &imp.items {
                    if let ImplItem::Fn(m) = member
                        && !(skip_cfg_test && attrs_is_test_only(&m.attrs))
                    {
                        let scope = scan_jwt_scope(&m.block);
                        if scope.has_validation_new {
                            with_stripped_ident(&m.sig.ident, |mname| {
                                emit_jwt_scope_findings(&scope, Some(mname), findings);
                            });
                        }
                        check_verify_webhook_fn(&m.sig, &m.block, findings);
                    }
                }
            }
            Item::Struct(st) => {
                if skip_cfg_test && attrs_is_test_only(&st.attrs) {
                    return;
                }
                if ident_eq_raw(&st.ident, "WebhookGuard")
                    && let Fields::Named(nf) = &st.fields
                {
                    for f in &nf.named {
                        if let Some(fi) = &f.ident
                            && ident_eq_raw(fi, "seen_nonces")
                            && is_hashset_string(&f.ty)
                        {
                            findings.push(SecurityAuditFinding {
                                audit: "security_drift",
                                kind: "webhook_guard_unbounded_nonces",
                                line: line_of(fi.span()),
                                item_name: "WebhookGuard".to_owned(),
                                detail: "security-drift lint: `struct WebhookGuard` stores `seen_nonces` in an unbounded `HashSet<String>`; use a bounded capacity / TTL replay cache (e.g., `HashMap<String, i64>` with `max_nonces` and expiry eviction or `BoundedTtlStore`)".to_owned(),
                            });
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                if skip_cfg_test && attrs_is_test_only(&tr.attrs) {
                    return;
                }
                if ident_eq_raw(&tr.ident, "RevocationStore") {
                    let has_leeway_fn = tr.items.iter().any(|ti| {
                        matches!(ti, TraitItem::Fn(f) if ident_eq_raw(&f.sig.ident, "retention_leeway_secs"))
                    });
                    if !has_leeway_fn {
                        findings.push(SecurityAuditFinding {
                            audit: "security_drift",
                            kind: "revocation_store_missing_leeway",
                            line: line_of(tr.ident.span()),
                            item_name: "RevocationStore".to_owned(),
                            detail: "security-drift lint: `trait RevocationStore` must declare `fn retention_leeway_secs(&self) -> u64` to enforce fail-closed leeway checks".to_owned(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    fn on_finish(&mut self, _ctx: &AuditContext<'ast>, findings: &mut Vec<SecurityAuditFinding>) {
        if let Some(line) = self.global.case_sensitive_typ_line {
            findings.push(SecurityAuditFinding {
                audit: "security_drift",
                kind: "jwt_case_sensitive_typ",
                line,
                item_name: "header.typ".to_owned(),
                detail: "security-drift lint: header.typ must not be compared case-sensitively against \"at+jwt\"; normalize optional \"application/\" prefix and compare with `eq_ignore_ascii_case`".to_owned(),
            });
        }
        if self.global.has_validate_fragment_graph
            && let Some(line) = self.global.recursive_dfs_line
        {
            findings.push(SecurityAuditFinding {
                audit: "security_drift",
                kind: "graphql_recursive_dfs",
                line,
                item_name: "dfs".to_owned(),
                detail: "security-drift lint: `validate_fragment_graph` must not define recursive `fn dfs(...)`; use an explicit heap `Vec` stack with Enter/Exit frames".to_owned(),
            });
        }
        if let Some(line) = self.global.checked_arith_ord_line {
            findings.push(SecurityAuditFinding {
                audit: "security_drift",
                kind: "checked_arith_option_ord",
                line,
                item_name: "checked_arith".to_owned(),
                detail: "security-drift lint: checked arithmetic (`checked_mul`/`checked_add`/`checked_sub`) must not be compared with `<` or `<=` against `Some(...)` (`None < Some(_)` passes on overflow); use `.is_some_and(|v| v <= ...)` instead".to_owned(),
            });
        }
        if let Some(line) = self.global.pasetors_implicit_line {
            findings.push(SecurityAuditFinding {
                audit: "security_drift",
                kind: "pasetors_implicit_assertion",
                line,
                item_name: "ImplicitAssertion".to_owned(),
                detail: "security-drift lint: `pasetors::ImplicitAssertion` does not exist in `pasetors` 0.7; pass `Option<&[u8]>` (e.g., `Some(tenant_id.as_bytes())`) directly".to_owned(),
            });
        }
    }
}

/// قاعدة [`AstPassRule`] لانحرافات الأمان (JWT وGraphQL و`checked_*` و`pasetors` و`WebhookGuard`).
pub struct SecurityDriftRule;

impl AstPassRule for SecurityDriftRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::FileEventsAndExpandedItems
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(SecurityDriftSession::default())
    }
}

/// Audits JWT `Validation::new` scope rules, `header.typ`, GraphQL recursive `dfs`,
/// `checked_*` Option ordering, `pasetors::ImplicitAssertion`, `RevocationStore`,
/// and `WebhookGuard`/`verify_webhook` nonce binding via `syn` 2 AST.
#[must_use]
pub fn audit_security_drift(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&SecurityDriftRule])
}
