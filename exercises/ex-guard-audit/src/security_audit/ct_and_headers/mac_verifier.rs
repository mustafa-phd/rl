//! مدقّق الزمن الثابت لدوّال التحقق من MAC/HMAC/التوقيع (`mac_verifier_ct`).

use ex_ast_core::ast::symbol_resolver::parsed_shadows_value_or_type;
use ex_ast_core::ast::{
    ItemWalkOptions, LexicalScopeStack, ParsedSource, collect_pat_idents,
    has_reachable_short_circuit_on_tainted_bindings_with_source, walk_expanded_items,
    with_owner_scope,
};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, attrs_is_skipped_in_prod, ident_in_raw, ident_to_owned_stripped,
    item_attrs, unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Block, Expr, FnArg, ImplItem, Item, Signature, Stmt, TraitItem};

use super::scan_helpers::{block_has_early_exit, block_is_pure_stub, expr_has_early_exit};
use crate::security_audit::SecurityAuditFinding;

const MAC_VERIFIER_PREFIXES: &[&str] = &[
    "verify_hmac",
    "verify_signature",
    "verify_mac",
    "verify_tag",
];

const SAFE_CT_CALLS: &[&str] = &[
    "ct_eq",
    "constant_time_eq",
    "constant_time_eq_choice",
    "verify_slice",
    "verify_mac",
    "verify_bytes",
    "verify_tag",
];

const BENIGN_CT_ADAPTERS: &[&str] = &[
    "into",
    "unwrap_u8",
    "is_ok",
    "is_err",
    "ok",
    "err",
    "map_err",
    "as_ref",
    "as_deref",
];

const LAZY_COMBINATORS: &[&str] = &[
    "and_then",
    "or_else",
    "map",
    "map_or",
    "map_or_else",
    "unwrap_or_else",
    "ok_or_else",
    "filter",
    "then",
];

fn block_tail(block: &Block) -> Option<&Expr> {
    match block.stmts.last()? {
        Stmt::Expr(e, None) => Some(e),
        _ => None,
    }
}

fn skip_fn_attrs(attrs: &[Attribute]) -> bool {
    attrs_is_skipped_in_prod(attrs) || attrs_have_test_fn_attr(attrs)
}

fn expr_is_ct_cmp_result(e: &Expr, ct: &[&str], locals: &LexicalScopeStack<bool>) -> bool {
    match unwrap_expr_parens_groups(e) {
        Expr::Unary(syn::ExprUnary { expr: x, .. })
        | Expr::Reference(syn::ExprReference { expr: x, .. })
        | Expr::Cast(syn::ExprCast { expr: x, .. })
        | Expr::Try(syn::ExprTry { expr: x, .. }) => expr_is_ct_cmp_result(x, ct, locals),
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| locals.lookup(id) == Some(true)),
        Expr::Call(ec) => {
            matches!(
                unwrap_expr_parens_groups(&ec.func),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| ident_in_raw(&s.ident, ct))
            ) || ec.args.iter().any(|a| expr_is_ct_cmp_result(a, ct, locals))
        }
        Expr::MethodCall(mc) => {
            ident_in_raw(&mc.method, ct)
                || ((ident_in_raw(&mc.method, BENIGN_CT_ADAPTERS)
                    || ident_in_raw(&mc.method, LAZY_COMBINATORS))
                    && expr_is_ct_cmp_result(&mc.receiver, ct, locals))
        }
        Expr::Binary(eb)
            if matches!(
                eb.op,
                BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::And(_)
                    | BinOp::Or(_)
                    | BinOp::Eq(_)
                    | BinOp::Ne(_)
            ) =>
        {
            expr_is_ct_cmp_result(&eb.left, ct, locals)
                || expr_is_ct_cmp_result(&eb.right, ct, locals)
        }
        Expr::Block(eb) => {
            block_tail(&eb.block).is_some_and(|x| expr_is_ct_cmp_result(x, ct, locals))
        }
        Expr::Match(em) => {
            expr_is_ct_cmp_result(&em.expr, ct, locals)
                || em
                    .arms
                    .iter()
                    .any(|a| expr_is_ct_cmp_result(&a.body, ct, locals))
        }
        Expr::If(ei) => {
            expr_is_ct_cmp_result(&ei.cond, ct, locals)
                || block_tail(&ei.then_branch).is_some_and(|x| expr_is_ct_cmp_result(x, ct, locals))
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, x)| expr_is_ct_cmp_result(x, ct, locals))
        }
        _ => false,
    }
}

struct CtCallFinder<'a> {
    ct_calls: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for CtCallFinder<'_> {
    fn visit_item(&mut self, _i: &'ast Item) {}

    fn visit_expr_call(&mut self, ec: &'ast syn::ExprCall) {
        if self.found {
            return;
        }
        if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
            && ep
                .path
                .segments
                .last()
                .is_some_and(|s| ident_in_raw(&s.ident, self.ct_calls))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_call(self, ec);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
        if self.found {
            return;
        }
        if ident_in_raw(&mc.method, self.ct_calls) {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, mc);
    }
}

fn find_ct_call(ct_calls: &[&str], visit_fn: impl FnOnce(&mut CtCallFinder<'_>)) -> bool {
    let mut f = CtCallFinder {
        ct_calls,
        found: false,
    };
    visit_fn(&mut f);
    f.found
}

fn expr_contains_ct_call(expr: &Expr, ct_calls: &[&str]) -> bool {
    find_ct_call(ct_calls, |f| f.visit_expr(expr))
}

fn block_contains_ct_call(block: &Block, ct_calls: &[&str]) -> bool {
    find_ct_call(ct_calls, |f| f.visit_block(block))
}

fn stmt_contains_ct_call(stmt: &Stmt, ct_calls: &[&str]) -> bool {
    find_ct_call(ct_calls, |f| f.visit_stmt(stmt))
}

fn expr_is_ct_early_exit(e: &Expr, ct: &[&str], locals: &LexicalScopeStack<bool>) -> bool {
    match unwrap_expr_parens_groups(e) {
        Expr::If(ei) => {
            let else_e = ei.else_branch.as_ref().map(|(_, e)| e.as_ref());
            (expr_is_ct_cmp_result(&ei.cond, ct, locals)
                && (block_has_early_exit(&ei.then_branch, false)
                    || else_e.is_some_and(|e| expr_has_early_exit(e, false))))
                || block_is_ct_early_exit(&ei.then_branch, ct, locals)
                || else_e.is_some_and(|e| expr_is_ct_early_exit(e, ct, locals))
        }
        Expr::Match(em) => {
            (expr_is_ct_cmp_result(&em.expr, ct, locals)
                && em.arms.iter().any(|a| expr_has_early_exit(&a.body, false)))
                || em
                    .arms
                    .iter()
                    .any(|a| expr_is_ct_early_exit(&a.body, ct, locals))
        }
        Expr::Try(et) => {
            expr_is_ct_cmp_result(&et.expr, ct, locals)
                || expr_is_ct_early_exit(&et.expr, ct, locals)
        }
        Expr::Call(ec) => ec.args.iter().any(|a| expr_is_ct_early_exit(a, ct, locals)),
        Expr::MethodCall(mc) => {
            expr_is_ct_early_exit(&mc.receiver, ct, locals)
                || mc.args.iter().any(|a| expr_is_ct_early_exit(a, ct, locals))
        }
        Expr::Assign(syn::ExprAssign { right: x, .. })
        | Expr::Unary(syn::ExprUnary { expr: x, .. })
        | Expr::Reference(syn::ExprReference { expr: x, .. })
        | Expr::Cast(syn::ExprCast { expr: x, .. }) => expr_is_ct_early_exit(x, ct, locals),
        Expr::Block(syn::ExprBlock { block, .. }) | Expr::Unsafe(syn::ExprUnsafe { block, .. }) => {
            block_is_ct_early_exit(block, ct, locals)
        }
        _ => false,
    }
}

fn block_is_ct_early_exit(b: &Block, ct: &[&str], locals: &LexicalScopeStack<bool>) -> bool {
    b.stmts.iter().any(|s| stmt_is_ct_early_exit(s, ct, locals))
}

fn stmt_is_ct_early_exit(stmt: &Stmt, ct: &[&str], locals: &LexicalScopeStack<bool>) -> bool {
    match stmt {
        Stmt::Expr(expr, _) => expr_is_ct_early_exit(expr, ct, locals),
        Stmt::Local(loc) => loc.init.as_ref().is_some_and(|init| {
            expr_is_ct_early_exit(&init.expr, ct, locals)
                || init.diverge.as_ref().is_some_and(|(_, div)| {
                    (expr_is_ct_cmp_result(&init.expr, ct, locals)
                        && expr_has_early_exit(div, false))
                        || expr_is_ct_early_exit(div, ct, locals)
                })
        }),
        _ => false,
    }
}

struct CtShortCircuitVisitor<'a> {
    ct_calls: &'a [&'a str],
    ct_locals: LexicalScopeStack<bool>,
    found: bool,
}

impl<'ast> Visit<'ast> for CtShortCircuitVisitor<'_> {
    fn visit_item(&mut self, i: &'ast Item) {
        if self.found
            || attrs_is_skipped_in_prod(item_attrs(i))
            || matches!(i, Item::Fn(f) if attrs_have_test_fn_attr(&f.attrs))
        {
            return;
        }
        let mut nested = CtShortCircuitVisitor {
            ct_calls: self.ct_calls,
            ct_locals: LexicalScopeStack::new(),
            found: false,
        };
        visit::visit_item(&mut nested, i);
        self.found |= nested.found;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !self.found && !skip_fn_attrs(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if !self.found && !skip_fn_attrs(&node.attrs) {
            visit::visit_trait_item_fn(self, node);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.found {
            return;
        }
        if let Ok(expr) = mac.parse_body::<Expr>() {
            self.visit_expr(&expr);
        } else if let Ok(exprs) = mac
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        {
            for expr in &exprs {
                if self.found {
                    break;
                }
                self.visit_expr(expr);
            }
        } else if let Ok(stmts) = mac.parse_body_with(Block::parse_within) {
            self.visit_block(&Block {
                brace_token: syn::token::Brace::default(),
                stmts,
            });
        }
    }

    fn visit_block(&mut self, block: &'ast Block) {
        if self.found {
            return;
        }
        with_owner_scope(
            self,
            |s| &mut s.ct_locals,
            |this| {
                for (idx, stmt) in block.stmts.iter().enumerate() {
                    if this.found {
                        break;
                    }
                    if stmt_is_ct_early_exit(stmt, this.ct_calls, &this.ct_locals)
                        && block.stmts[idx + 1..]
                            .iter()
                            .any(|s| stmt_contains_ct_call(s, this.ct_calls))
                    {
                        this.found = true;
                        break;
                    }
                    match stmt {
                        Stmt::Local(loc) => {
                            if let Some(init) = &loc.init {
                                this.visit_expr(&init.expr);
                                if let Some((_, div)) = &init.diverge {
                                    this.visit_expr(div);
                                }
                                if this.found {
                                    break;
                                }
                                let is_ct = expr_is_ct_cmp_result(
                                    &init.expr,
                                    this.ct_calls,
                                    &this.ct_locals,
                                );
                                this.ct_locals.bind_pat(&loc.pat, is_ct);
                            }
                        }
                        Stmt::Expr(expr, _) => this.visit_expr(expr),
                        Stmt::Item(item) => this.visit_item(item),
                        Stmt::Macro(sm) => this.visit_macro(&sm.mac),
                    }
                }
            },
        );
    }

    fn visit_expr_binary(&mut self, eb: &'ast syn::ExprBinary) {
        if self.found {
            return;
        }
        if matches!(eb.op, BinOp::And(_) | BinOp::Or(_))
            && expr_is_ct_cmp_result(&eb.left, self.ct_calls, &self.ct_locals)
            && expr_is_ct_cmp_result(&eb.right, self.ct_calls, &self.ct_locals)
        {
            self.found = true;
            return;
        }
        visit::visit_expr_binary(self, eb);
    }

    fn visit_expr_assign(&mut self, ea: &'ast syn::ExprAssign) {
        if self.found {
            return;
        }
        visit::visit_expr_assign(self, ea);
        if self.found {
            return;
        }
        if let Expr::Path(ep) = unwrap_expr_parens_groups(&ea.left)
            && ep.qself.is_none()
            && let Some(id) = ep.path.get_ident()
        {
            let is_ct = expr_is_ct_cmp_result(&ea.right, self.ct_calls, &self.ct_locals);
            self.ct_locals.bind(ident_to_owned_stripped(id), is_ct);
        }
    }

    fn visit_expr_if(&mut self, ei: &'ast syn::ExprIf) {
        if self.found {
            return;
        }
        let else_e = ei.else_branch.as_ref().map(|(_, e)| e.as_ref());
        if matches!(
            unwrap_expr_parens_groups(&ei.cond),
            Expr::Lit(syn::ExprLit { lit: syn::Lit::Bool(b), .. }) if !b.value
        ) {
            if let Some(e) = else_e {
                self.visit_expr(e);
            }
            return;
        }
        if expr_is_ct_cmp_result(&ei.cond, self.ct_calls, &self.ct_locals) {
            let then_has = block_contains_ct_call(&ei.then_branch, self.ct_calls);
            let else_has = else_e.is_some_and(|e| expr_contains_ct_call(e, self.ct_calls));
            if (then_has || else_has)
                && (then_has != else_has
                    || block_has_early_exit(&ei.then_branch, false)
                    || else_e.is_some_and(|e| expr_has_early_exit(e, false)))
            {
                self.found = true;
                return;
            }
        }
        visit::visit_expr_if(self, ei);
    }

    fn visit_expr_match(&mut self, em: &'ast syn::ExprMatch) {
        if self.found {
            return;
        }
        if expr_is_ct_cmp_result(&em.expr, self.ct_calls, &self.ct_locals)
            && em
                .arms
                .iter()
                .any(|a| expr_contains_ct_call(&a.body, self.ct_calls))
            && em
                .arms
                .iter()
                .any(|a| !expr_contains_ct_call(&a.body, self.ct_calls))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_match(self, em);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
        if self.found {
            return;
        }
        if ident_in_raw(&mc.method, LAZY_COMBINATORS)
            && expr_is_ct_cmp_result(&mc.receiver, self.ct_calls, &self.ct_locals)
            && mc
                .args
                .iter()
                .any(|arg| expr_contains_ct_call(arg, self.ct_calls))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, mc);
    }

    fn visit_expr_closure(&mut self, ec: &'ast syn::ExprClosure) {
        if self.found {
            return;
        }
        with_owner_scope(
            self,
            |s| &mut s.ct_locals,
            |this| {
                for pat in &ec.inputs {
                    this.ct_locals.bind_pat(pat, false);
                }
                this.visit_expr(&ec.body);
            },
        );
    }
}

fn is_mac_verifier_fn_name(name: &str) -> bool {
    MAC_VERIFIER_PREFIXES.iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
    })
}

fn is_non_secret_time_or_meta_ident(ident: &str) -> bool {
    crate::secret_taxonomy::is_non_secret_metadata_or_public_field(ident)
        || ident.eq_ignore_ascii_case("now")
        || ident.split('_').any(|seg| {
            seg.eq_ignore_ascii_case("now")
                || seg.eq_ignore_ascii_case("unix")
                || seg.eq_ignore_ascii_case("epoch")
        })
}

fn collect_sig_seed_idents(sig: &Signature) -> Vec<String> {
    let mut seeds = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(_) => {
                if !seeds.iter().any(|s| s == "self") {
                    seeds.push("self".to_string());
                }
            }
            FnArg::Typed(pat_ty) => {
                let mut param_idents = Vec::new();
                collect_pat_idents(&pat_ty.pat, &mut param_idents);
                for id in param_idents {
                    if !is_non_secret_time_or_meta_ident(&id) {
                        seeds.push(id);
                    }
                }
            }
        }
    }
    seeds
}

fn check_mac_verifier_fn(
    sig: &Signature,
    attrs: &[Attribute],
    block: &Block,
    parsed: &ParsedSource,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if attrs_have_test_fn_attr(attrs)
        || !with_stripped_ident(&sig.ident, is_mac_verifier_fn_name)
        || block_is_pure_stub(block)
    {
        return;
    }
    let name = ident_to_owned_stripped(&sig.ident);
    let seeds = collect_sig_seed_idents(sig);
    let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
    let unshadowed_ct_calls: Vec<&str> = SAFE_CT_CALLS
        .iter()
        .copied()
        .filter(|&c| !parsed_shadows_value_or_type(parsed, c))
        .collect();
    let finding = if has_reachable_short_circuit_on_tainted_bindings_with_source(
        block,
        Some(parsed),
        &seed_refs,
        &[],
        &[],
        &unshadowed_ct_calls,
    ) {
        Some((
            "mac_verifier_short_circuit_eq",
            format!(
                "mac-verifier-ct lint: `{name}` compares MAC/signature with short-circuiting `==`/`!=` without constant-time delegation (`ct_eq` / `subtle::ConstantTimeEq` / `verify_slice`)"
            ),
        ))
    } else {
        let mut ct_visitor = CtShortCircuitVisitor {
            ct_calls: &unshadowed_ct_calls,
            ct_locals: LexicalScopeStack::new(),
            found: false,
        };
        ct_visitor.visit_block(block);
        ct_visitor.found.then(|| {
            (
                "mac_verifier_short_circuit_ct",
                format!(
                    "mac-verifier-ct lint: `{name}` short-circuits two constant-time equality checks via `&&`/`||`, `?`, `let-else`, or lazy combinators (`and_then`/`or_else`/`map`/`then`); combine `subtle::Choice` values with bitwise `&`/`|` (e.g. `constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d)`)"
                ),
            )
        })
    };
    if let Some((kind, detail)) = finding {
        findings.push(SecurityAuditFinding {
            audit: "mac_verifier_ct",
            kind,
            line: sig.ident.span().start().line,
            item_name: name,
            detail,
        });
    }
}

/// يدقّق دوال التحقق من MAC/HMAC/التوقيع (`verify_hmac*`, `verify_signature*`, `verify_mac*`, `verify_tag*`)
/// لضمان عدم استخدام مقارنات قصيرة الدائرة على المعاملات دون تفويض إلى مقارنة بالزمن الثابت.
#[must_use]
pub fn audit_mac_verifier_ct(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Fn(f) => check_mac_verifier_fn(&f.sig, &f.attrs, &f.block, parsed, &mut findings),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_mac_verifier_fn(&m.sig, &m.attrs, &m.block, parsed, &mut findings);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(blk) = &m.default
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_mac_verifier_fn(&m.sig, &m.attrs, blk, parsed, &mut findings);
                }
            }
        }
        _ => {}
    });
    findings
}
