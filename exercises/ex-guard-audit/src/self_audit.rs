//! قواعد التدقيق الذاتي المضاد للتراجع البنيوي في حزم الحراسة (`ex-ast-core` و`ex-guard-audit`).
//!
//! تمنع هذه القواعد:
//! 1. إعادة إدخال أي أغلفة عامة مكرّرة تنتهي بـ `_with_cfg` أو `_with_context_and_cfg` بدل [`AuditContext`].
//! 2. إعادة إدخال وحدات تدقيق مستودعية (`safety`، `security`، `lifetime_audit`، `verifier_audit`،
//!    `secret_taxonomy`، ...) داخل نواة `ex-ast-core/src/lib.rs`.
//! 3. إعادة إدخال أكثر من موزّع `walk_expr_default` واحد لـ `syn::Expr` داخل `ex-ast-core`.
//! 4. إعادة إدخال مقيّمات تظليل `#[cfg]` متوازية عبر أكثر من وحدة داخل `ex-ast-core`.

use std::collections::HashSet;

use syn::{Block, Expr, ImplItem, Item, Pat, TraitItem, Visibility};

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_file_prunable};
use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, path_last_ident_eq,
    unwrap_expr_parens_groups, with_stripped_ident,
};

use crate::audit_context::AuditContext;
use crate::security_audit::{FindingSink, SecurityAuditFinding};

/// الوحدات الوحيدة المسموح بها في الجذر العام لنواة `ex-ast-core/src/lib.rs`.
pub const ALLOWED_AST_CORE_MODULES: &[&str] = &["ast", "index", "shared"];

const CFG_SHADOWING_EVAL_CALLEES: &[&str] = &[
    "check_item_slice_shadowing",
    "check_item_ref_slice_shadowing",
    "collect_prod_impl_methods",
    "pair_set_contains",
];

fn is_forbidden_wrapper_name(name: &str) -> bool {
    name.ends_with("_with_cfg") || name.ends_with("_with_context_and_cfg")
}

/// يرصد أي دالة عامة تنتهي بـ `_with_cfg` أو `_with_context_and_cfg` لتجنّب تكرار الأغلفة.
#[must_use]
pub fn audit_no_with_cfg_wrappers(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Fn(func) if !matches!(func.vis, Visibility::Inherited) => {
            with_stripped_ident(&func.sig.ident, |name| {
                if is_forbidden_wrapper_name(name) {
                    findings.push(SecurityAuditFinding {
                        audit: "self_audit",
                        kind: "forbidden_with_cfg_wrapper",
                        line: func.sig.ident.span().start().line.max(1),
                        item_name: name.to_owned(),
                        detail: format!(
                            "self-audit: public `*_with_cfg` wrapper `{name}` is forbidden; accept `&AuditContext<'_>` or `CfgTestPolicy` instead"
                        ),
                    });
                }
            });
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !matches!(m.vis, Visibility::Inherited)
                {
                    with_stripped_ident(&m.sig.ident, |name| {
                        if is_forbidden_wrapper_name(name) {
                            findings.push(SecurityAuditFinding {
                                audit: "self_audit",
                                kind: "forbidden_with_cfg_wrapper",
                                line: m.sig.ident.span().start().line.max(1),
                                item_name: name.to_owned(),
                                detail: format!(
                                    "self-audit: public `*_with_cfg` wrapper method `{name}` is forbidden; accept `&AuditContext<'_>` or `CfgTestPolicy` instead"
                                ),
                            });
                        }
                    });
                }
            }
        }
        _ => {}
    });
    findings
}

/// يتحقق من أن جذر `ex-ast-core/src/lib.rs` يصدّر وحدات النواة الخالصة فقط (`ast`, `index`, `shared`).
#[must_use]
pub fn audit_ast_core_pure_kernel(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    for item in &ctx.parsed.file().items {
        if let Item::Mod(m) = item {
            with_stripped_ident(&m.ident, |name| {
                if !ALLOWED_AST_CORE_MODULES.contains(&name) {
                    findings.push(SecurityAuditFinding {
                        audit: "self_audit",
                        kind: "forbidden_ast_core_audit_module",
                        line: m.ident.span().start().line.max(1),
                        item_name: name.to_owned(),
                        detail: format!(
                            "self-audit: non-kernel module `mod {name}` is forbidden in `ex-ast-core/src/lib.rs`; allowed kernel modules: {ALLOWED_AST_CORE_MODULES:?}"
                        ),
                    });
                }
            });
        }
    }
    findings
}

fn pat_matches_expr_variant(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => pts
            .path
            .segments
            .iter()
            .any(|seg| ident_eq_raw(&seg.ident, "Expr")),
        Pat::Struct(ps) => ps
            .path
            .segments
            .iter()
            .any(|seg| ident_eq_raw(&seg.ident, "Expr")),
        Pat::Path(pp) => pp
            .path
            .segments
            .iter()
            .any(|seg| ident_eq_raw(&seg.ident, "Expr")),
        Pat::Or(po) => po.cases.iter().any(pat_matches_expr_variant),
        Pat::Paren(pp) => pat_matches_expr_variant(&pp.pat),
        _ => false,
    }
}

fn block_dispatches_expr_variants(block: &Block) -> bool {
    walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::ExprMatch(em) if em.arms.iter().any(|arm| pat_matches_expr_variant(&arm.pat)) => {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    })
}

/// يرصد وجود أكثر من تعريف غير مفوِّض لـ `walk_expr_default` يفكّك عقد `syn::Expr` داخل `ex-ast-core`.
#[must_use]
pub fn audit_no_duplicate_ast_walkers(
    files: &[(&str, &ParsedSource)],
) -> Vec<SecurityAuditFinding> {
    let mut dispatchers: Vec<(&str, usize)> = Vec::new();
    let opts = ItemWalkOptions::default();

    for &(rel_path, parsed) in files {
        walk_expanded_items(parsed, opts, &mut |item, _| match item {
            Item::Fn(func)
                if ident_eq_raw(&func.sig.ident, "walk_expr_default")
                    && block_dispatches_expr_variants(&func.block) =>
            {
                dispatchers.push((rel_path, func.sig.ident.span().start().line.max(1)));
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && ident_eq_raw(&m.sig.ident, "walk_expr_default")
                        && let Some(block) = &m.default
                        && block_dispatches_expr_variants(block)
                    {
                        dispatchers.push((rel_path, m.sig.ident.span().start().line.max(1)));
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && ident_eq_raw(&m.sig.ident, "walk_expr_default")
                        && block_dispatches_expr_variants(&m.block)
                    {
                        dispatchers.push((rel_path, m.sig.ident.span().start().line.max(1)));
                    }
                }
            }
            _ => {}
        });
    }

    if dispatchers.len() <= 1 {
        return Vec::new();
    }

    let (canonical_path, canonical_line) = dispatchers[0];
    dispatchers
        .into_iter()
        .skip(1)
        .map(|(path, line)| SecurityAuditFinding {
            audit: "self_audit",
            kind: "duplicate_walk_expr_default",
            line,
            item_name: path.to_owned(),
            detail: format!(
                "self-audit: duplicate `walk_expr_default` `syn::Expr` dispatcher in `{path}:{line}` (canonical kernel already defined at `{canonical_path}:{canonical_line}`); delegate to `AstTraversalKernel`"
            ),
        })
        .collect()
}

fn first_cfg_shadowing_call(parsed: &ParsedSource) -> Option<(usize, &'static str)> {
    let mut hit: Option<(usize, &'static str)> = None;
    let _ = walk_file_prunable(parsed.file(), true, |ev, _| {
        if let AstEvent::ExprCall(ec) = ev
            && let Expr::Path(ep) = ec.func.as_ref()
            && let Some(seg) = ep.path.segments.last()
        {
            for &callee in CFG_SHADOWING_EVAL_CALLEES {
                if ident_eq_raw(&seg.ident, callee) {
                    hit = Some((seg.ident.span().start().line.max(1), callee));
                    return WalkAction::Break;
                }
            }
        }
        WalkAction::Continue
    });
    hit
}

/// يرصد وجود مقيّمات تظليل `#[cfg]` متوازية عبر أكثر من وحدة داخل `ex-ast-core`.
#[must_use]
pub fn audit_no_parallel_cfg_shadowing_evaluators(
    files: &[(&str, &ParsedSource)],
) -> Vec<SecurityAuditFinding> {
    let mut evaluators: Vec<(&str, usize, &'static str)> = Vec::new();

    for &(rel_path, parsed) in files {
        if rel_path.ends_with("ast/cfg/shadowing.rs") || rel_path.contains("ast/cfg/shadowing/") {
            continue;
        }
        if let Some((line, callee)) = first_cfg_shadowing_call(parsed) {
            evaluators.push((rel_path, line, callee));
        }
    }

    if evaluators.len() <= 1 {
        return Vec::new();
    }

    let (canonical_path, canonical_line, _) = evaluators[0];
    evaluators
        .into_iter()
        .skip(1)
        .map(|(path, line, callee)| SecurityAuditFinding {
            audit: "self_audit",
            kind: "parallel_cfg_shadowing_evaluator",
            line,
            item_name: path.to_owned(),
            detail: format!(
                "self-audit: parallel `#[cfg]` shadowing evaluator `{callee}` in `{path}:{line}` (canonical evaluator already in `{canonical_path}:{canonical_line}`); route through `CfgPolicyEvaluator`"
            ),
        })
        .collect()
}

/// الأسماء القديمة للدوال المساعدة للـ AST المحظور إعادة تعريفها محليًا في `ex-guard-audit`.
pub const LEGACY_DUPLICATE_AST_HELPER_ALIASES: &[&str] = &[
    "path_last",
    "is_single_ident",
    "has_derive",
    "attrs_has_derive",
    "meta_has_derive",
    "use_tree_mentions",
    "strip_wrappers",
    "strip_parens",
];

/// قائمة الوحدات غير المهاجَرة بعد في `security_audit/` المسموح لها بنداء `walk_file*` مؤقتًا.
pub const ALLOWED_SECURITY_AUDIT_FILE_WALKS: &[&str] = &[
    "security_audit/clock_guards.rs",
    "security_audit/level_hygiene.rs",
    "security_audit/monotonic_l5.rs",
    "security_audit/monotonic_replay.rs",
    "security_audit/past_and_hygiene.rs",
    "security_audit/primitive_facade.rs",
    "security_audit/security_drift_global.rs",
];

/// يجمع أسماء جميع دوال `pub fn` المصدَّرة من `ex_ast_core::shared` ديناميكيًا.
#[must_use]
pub fn collect_shared_pub_fns(shared_files: &[(&str, &ParsedSource)]) -> HashSet<String> {
    let mut names = HashSet::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    for &(_, parsed) in shared_files {
        walk_expanded_items(parsed, opts, &mut |item, _| {
            if let Item::Fn(func) = item
                && matches!(func.vis, Visibility::Public(_))
            {
                names.insert(ident_to_owned_stripped(&func.sig.ident));
            }
        });
    }
    names
}

fn is_finding_builder_name(name: &str) -> bool {
    name == "push" || name == "record" || name.starts_with("push_") || name.starts_with("record_")
}

fn block_constructs_security_finding(block: &Block) -> bool {
    walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Expr(Expr::Struct(es))
            if path_last_ident_eq(&es.path, "SecurityAuditFinding") =>
        {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    })
}

fn is_to_token_stream_to_string(mc: &syn::ExprMethodCall) -> bool {
    if !ident_eq_raw(&mc.method, "to_string") || !mc.args.is_empty() {
        return false;
    }
    match mc.receiver.as_ref() {
        Expr::MethodCall(inner) => ident_eq_raw(&inner.method, "to_token_stream"),
        Expr::Call(ec) => {
            matches!(ec.func.as_ref(), Expr::Path(ep) if path_last_ident_eq(&ep.path, "to_token_stream"))
        }
        _ => false,
    }
}

/// يدقّق حزمة `ex-guard-audit/src` ضد تكرار مساعدات `ex_ast_core::shared` وبناة النتائج و`to_token_stream().to_string()` والتجوالات غير المعتمدة.
#[must_use]
pub fn audit_guard_audit_dedup(
    files: &[(&str, &ParsedSource)],
    shared_pub_fns: &HashSet<String>,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut sink = FindingSink::new("self_audit", &mut findings);
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);

    for &(rel_path, parsed) in files {
        walk_expanded_items(parsed, opts, &mut |item, _| match item {
            Item::Fn(func) => {
                let line = func.sig.ident.span().start().line.max(1);
                with_stripped_ident(&func.sig.ident, |name| {
                    if shared_pub_fns.contains(name)
                        || LEGACY_DUPLICATE_AST_HELPER_ALIASES.contains(&name)
                    {
                        sink.push(
                            "duplicate_shared_ast_helper",
                            line,
                            format!("{rel_path}::{name}"),
                            format!(
                                "self-audit: `{rel_path}:{line}` redefines AST helper `fn {name}`; import from `ex_ast_core::shared` instead"
                            ),
                        );
                    }
                    if is_finding_builder_name(name)
                        && block_constructs_security_finding(&func.block)
                    {
                        sink.push(
                            "duplicate_finding_builder",
                            line,
                            format!("{rel_path}::{name}"),
                            format!(
                                "self-audit: `{rel_path}:{line}` defines local finding builder `fn {name}`; use `FindingSink` instead"
                            ),
                        );
                    }
                });
            }
            Item::Impl(imp) => {
                let is_finding_sink_impl = rel_path == "security_audit/mod.rs"
                    && matches!(imp.self_ty.as_ref(), syn::Type::Path(tp) if path_last_ident_eq(&tp.path, "FindingSink"));
                if is_finding_sink_impl {
                    return;
                }
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        let line = m.sig.ident.span().start().line.max(1);
                        with_stripped_ident(&m.sig.ident, |name| {
                            if is_finding_builder_name(name)
                                && block_constructs_security_finding(&m.block)
                            {
                                sink.push(
                                    "duplicate_finding_builder",
                                    line,
                                    format!("{rel_path}::{name}"),
                                    format!(
                                        "self-audit: `{rel_path}:{line}` defines local finding builder method `fn {name}`; use `FindingSink` instead"
                                    ),
                                );
                            }
                        });
                    }
                }
            }
            _ => {}
        });

        let check_file_walk = rel_path.starts_with("security_audit/")
            && !ALLOWED_SECURITY_AUDIT_FILE_WALKS.contains(&rel_path);
        let _ = walk_file_prunable(parsed.file(), true, |ev, _| {
            match ev {
                AstEvent::Expr(Expr::MethodCall(mc)) if is_to_token_stream_to_string(mc) => {
                    sink.push(
                        "forbidden_to_token_stream_to_string",
                        mc.method.span().start().line.max(1),
                        rel_path,
                        format!(
                            "self-audit: `{rel_path}` calls `.to_token_stream().to_string()`; use structural `syn` predicates or `ex_ast_core::shared::format_tokens_display`"
                        ),
                    );
                }
                AstEvent::Expr(Expr::Call(ec)) if check_file_walk => {
                    if let Expr::Path(ep) = ec.func.as_ref()
                        && (path_last_ident_eq(&ep.path, "walk_file")
                            || path_last_ident_eq(&ep.path, "walk_file_prunable"))
                    {
                        sink.push(
                            "unapproved_security_audit_file_walk",
                            ec.func
                                .span_line_fallback()
                                .unwrap_or(1),
                            rel_path,
                            format!(
                                "self-audit: `{rel_path}` calls `walk_file*` directly; implement `AstPassRule` to share the multiplexed pass"
                            ),
                        );
                    }
                }
                _ => {}
            }
            WalkAction::Continue
        });
    }

    findings
}

trait ExprSpanLine {
    fn span_line_fallback(&self) -> Option<usize>;
}

impl ExprSpanLine for Expr {
    fn span_line_fallback(&self) -> Option<usize> {
        use syn::spanned::Spanned;
        Some(self.span().start().line.max(1))
    }
}

const RAW_IDENT_SENSITIVE_LIST: &str = "\
cfg,cfg_attr,derive,allow,expect,forbid,deny,path,test,repr,\
non_exhaustive,unsafe,unsafe_code,no_std,proc_macro,proc_macro_derive,\
proc_macro_attribute,kani,deprecated,target_feature,black_box,wrapping_neg,\
wrapping_sub,wrapping_add,wrapping_mul,bitand,bitor,bitxor,not,eq,ne,\
Signer,vec,Vec,Default,to_vec,sign,saturating_add,append_audit_log,\
drop,ok,is_ok,is_err,clone,ttl_store,keyed,KeyedTtlStore,KeyBlinder,ignore,global_allocator,doc";

fn is_flagged_raw_ident(rel_path: &str, lit: &str) -> bool {
    let exempt = matches!(
        lit,
        "self" | "Self" | "super" | "crate" | "fn" | "struct" | "as" | "_"
    ) || (rel_path.ends_with("verifier_audit/drop_audit.rs") && lit == "drop")
        || (rel_path.ends_with("ast/taint/expr_taint.rs")
            && matches!(lit, "black_box" | "bitor" | "bitxor"))
        || (rel_path.ends_with("ast/taint/provenance.rs") && lit == "expect");
    !exempt && RAW_IDENT_SENSITIVE_LIST.split(',').any(|n| n == lit)
}

fn expr_str_lit_value(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) => Some(s.value()),
        _ => None,
    }
}

fn expr_is_ident_field(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Field(ef) if matches!(&ef.member, syn::Member::Named(id) if ident_in_raw(id, &["ident", "method", "rename"]))
    )
}

fn expr_is_attr_or_meta_path(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) if ident_eq_raw(&mc.method, "path") && mc.args.is_empty() => true,
        Expr::Field(ef) if matches!(&ef.member, syn::Member::Named(id) if ident_eq_raw(id, "path")) =>
        {
            matches!(ef.base.as_ref(), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                ident_in_raw(&s.ident, &["list", "nested", "nv", "meta", "attr", "inner"])
            }))
        }
        _ => false,
    }
}

fn pat_matches_use_tree_glob(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => {
            pts.path
                .segments
                .last()
                .is_some_and(|s| ident_eq_raw(&s.ident, "Glob"))
                && pts
                    .path
                    .segments
                    .iter()
                    .any(|s| ident_eq_raw(&s.ident, "UseTree"))
        }
        Pat::Or(po) => po.cases.iter().any(pat_matches_use_tree_glob),
        Pat::Paren(pp) => pat_matches_use_tree_glob(&pp.pat),
        _ => false,
    }
}

fn expr_is_bool_false(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Bool(b),
            ..
        }) => !b.value,
        Expr::Block(eb) if eb.block.stmts.len() == 1 => {
            matches!(&eb.block.stmts[0], syn::Stmt::Expr(e, None) if expr_is_bool_false(e))
        }
        _ => false,
    }
}

/// يرصد استدعاءات `.is_ident(...)` المباشرة ومقارنات `.ident`/`.method`/`.rename` غير المطبّعة
/// وأذرع `UseTree::Glob(_) => false` المفتوحة عند الفشل عبر حزم `ex-ast-core` و`ex-guard-kit` و`ex-guard-audit`.
#[must_use]
pub fn audit_no_raw_ident_attr_bypasses(
    files: &[(&str, &ParsedSource)],
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut sink = FindingSink::new("self_audit", &mut findings);

    for &(rel_path, parsed) in files {
        let _ = walk_file_prunable(parsed.file(), true, |ev, _| {
            match ev {
                AstEvent::Expr(Expr::MethodCall(mc))
                    if ident_eq_raw(&mc.method, "is_ident") && mc.args.len() == 1 =>
                {
                    let arg = &mc.args[0];
                    let flagged = expr_str_lit_value(arg).map_or_else(
                        || expr_is_attr_or_meta_path(&mc.receiver) && matches!(arg, Expr::Path(_)),
                        |lit| is_flagged_raw_ident(rel_path, &lit),
                    );
                    if flagged {
                        let line = mc.method.span().start().line.max(1);
                        sink.push(
                            "raw_ident_attr_bypass",
                            line,
                            rel_path,
                            format!("self-audit: `{rel_path}:{line}` calls `.is_ident(...)` directly; use `ex_ast_core::shared::path_is_ident_raw` instead"),
                        );
                    }
                }
                AstEvent::Expr(Expr::Binary(bin))
                    if matches!(bin.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) =>
                {
                    let pair = if expr_is_ident_field(&bin.left) {
                        expr_str_lit_value(&bin.right)
                    } else if expr_is_ident_field(&bin.right) {
                        expr_str_lit_value(&bin.left)
                    } else {
                        None
                    };
                    if let Some(lit) = pair
                        && is_flagged_raw_ident(rel_path, &lit)
                    {
                        let line = bin.left.span_line_fallback().unwrap_or(1);
                        sink.push(
                            "raw_ident_attr_bypass",
                            line,
                            rel_path,
                            format!("self-audit: `{rel_path}:{line}` compares `.ident`/`.method`/`.rename` directly against `\"{lit}\"`; use `ident_eq_raw` or `ident_in_raw` instead"),
                        );
                    }
                }
                AstEvent::Arm(arm)
                    if !rel_path.ends_with("shared/predicates.rs")
                        && pat_matches_use_tree_glob(&arm.pat)
                        && expr_is_bool_false(&arm.body) =>
                {
                    let line = arm.body.span_line_fallback().unwrap_or(1);
                    sink.push(
                        "fail_open_use_tree_glob",
                        line,
                        rel_path,
                        format!("self-audit: `{rel_path}:{line}` has fail-open `UseTree::Glob(_) => false`; use `use_tree_shadows_ident` or fail closed"),
                    );
                }
                _ => {}
            }
            WalkAction::Continue
        });
    }

    findings
}
