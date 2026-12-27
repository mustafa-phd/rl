//! تدقيق تصفير الحقول السرية الخام داخل تنفيذات `Drop::drop` في AST.
//!
//! يتحقق من أن كل حقل سري خام مملوك غير مغلَّف يصل إلى مصرف تصفير مقاوم لحذف
//! المخازن الميتة (DSE-resistant) دون شروط:
//! `zeroize()` أو `zeroize_slice()` أو `volatile_zeroize()` أو `write_volatile`
//! مقترنًا بـ `compiler_fence`.

use std::collections::{HashMap, HashSet};

use syn::{Block, Expr, ImplItem, Item, ItemImpl, Member, Pat, Stmt};

use super::{
    GuardedStructInfo, debug_impl_reads_secret_field, expr_root_ident, extend_pat_idents,
    extract_type_ident, partial_eq_impl_has_short_circuit_secret_cmp, unwrap_expr,
};
use crate::ast::{collect_pat_idents, ident_matches_with_aliases, visit_prod_items};
use crate::shared::strip_raw_ident;

#[rustfmt::skip]
const AUDITED_SECRET_TRAITS: &[&str] = &[
    "Copy", "Clone", "Debug", "Display", "PartialEq", "Eq", "Hash", "Serialize",
];

pub(super) fn resolve_audited_secret_trait(
    trait_path: &syn::Path,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<&'static str> {
    let ident = &trait_path.segments.last()?.ident;
    AUDITED_SECRET_TRAITS
        .iter()
        .copied()
        .find(|&tr| ident_matches_with_aliases(ident, tr, aliases))
}

pub(super) fn manual_secret_trait_detail(
    tr: &str,
    struct_name: &str,
    node: &ItemImpl,
    info: &GuardedStructInfo,
    safe_partial_eq_structs: &HashSet<String>,
) -> Option<String> {
    match tr {
        "Copy" | "Clone" if info.secret_kind.has_owned => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `{tr}` يدويًا مع حقل سري خام؛ يؤدي النسخ إلى مضاعفة المادة السرية في الذاكرة وإفشال التصفير الحتمي."
        )),
        "Debug" if debug_impl_reads_secret_field(node, info) => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Debug` يدويًا مع قراءة حقل سري خام داخل `fmt`؛ احجب الحقول السرية بـ `\"[REDACTED]\"` دون قراءة قيمتها."
        )),
        "Display" if debug_impl_reads_secret_field(node, info) => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Display` يدويًا مع قراءة حقل سري خام داخل `fmt`؛ احجب الحقول السرية بـ `\"[REDACTED]\"` دون قراءة قيمتها."
        )),
        "Serialize" if debug_impl_reads_secret_field(node, info) => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Serialize` يدويًا مع قراءة حقل سري خام؛ احجب الحقول السرية أو استبعدها دون تسريب قيمتها الخام."
        )),
        "Hash" if debug_impl_reads_secret_field(node, info) => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Hash` يدويًا مع قراءة حقل سري خام؛ تجنّب تجزئة المادة السرية الخام عبر `Hash` غير التشفيري."
        )),
        "PartialEq" if partial_eq_impl_has_short_circuit_secret_cmp(node, info) => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `PartialEq` يدويًا بمقارنة غير ثابتة الزمن (`==`/`!=`/`.eq`/`.ne`) على حقل سري خام؛ استخدم دالة مقارنة ثابتة الزمن."
        )),
        "Eq" if !safe_partial_eq_structs.contains(struct_name) => Some(format!(
            "البنية الحاملة للأسرار `{struct_name}` تنفّذ `Eq` يدويًا دون تنفيذ `PartialEq` ثابت الزمن وآمن في نفس الملف."
        )),
        _ => None,
    }
}

/// حالة تصفير `Drop` لكل بنية/تعداد خاضع للتدقيق في الملف.
#[derive(Default)]
pub(super) struct DropScrubAudit {
    /// الأنواع التي تُصفَّر جميع حقولها السرية الخام بأمان عبر `ZeroizeOnDrop` أو `Drop` سليم.
    pub(super) scrubbed: HashSet<String>,
    /// الأنواع التي تملك `impl Drop` لكنها تركت حقلًا سريًا واحدًا أو أكثر بلا تصفير مقاوم لـ DSE.
    pub(super) unscrubbed_by_type: HashMap<String, Vec<String>>,
}

pub(super) fn audit_drop_scrubbing(
    file: &syn::File,
    guarded: &HashMap<String, GuardedStructInfo>,
    aliases: &HashMap<String, Vec<String>>,
) -> DropScrubAudit {
    let mut result = DropScrubAudit::default();
    let mut zod_types: HashSet<String> = HashSet::new();

    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && let Some(name) = extract_type_ident(&node.self_ty)
            && ident_matches_with_aliases(&last.ident, "ZeroizeOnDrop", aliases)
        {
            zod_types.insert(name.clone());
            result.scrubbed.insert(name);
        }
    });

    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && let Some(name) = extract_type_ident(&node.self_ty)
            && ident_matches_with_aliases(&last.ident, "Drop", aliases)
        {
            if zod_types.contains(&name) {
                return;
            }
            let Some(info) = guarded.get(&name) else {
                return;
            };
            if info.unwrapped_owned_secret_fields.is_empty() {
                return;
            }
            let missing = drop_impl_unscrubbed_fields(node, info, aliases);
            if missing.is_empty() {
                result.scrubbed.insert(name.clone());
                result.unscrubbed_by_type.remove(&name);
            } else {
                result.unscrubbed_by_type.insert(name, missing);
            }
        }
    });

    result
}

fn drop_impl_unscrubbed_fields(
    node: &ItemImpl,
    info: &GuardedStructInfo,
    aliases: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let Some(drop_fn) = node.items.iter().find_map(|ii| match ii {
        ImplItem::Fn(m) if m.sig.ident == "drop" => Some(m),
        _ => None,
    }) else {
        return sorted_fields(&info.unwrapped_owned_secret_fields);
    };

    let mut env = DropEnv::new(info, aliases);
    let outcome = analyze_block(&drop_fn.block, &mut env);

    let mut effective_scrubbed = outcome.scrubbed;
    if outcome.has_fence {
        effective_scrubbed.extend(outcome.volatile_written);
    }

    let mut missing: Vec<String> = info
        .unwrapped_owned_secret_fields
        .iter()
        .filter(|f| !effective_scrubbed.contains(*f))
        .cloned()
        .collect();
    missing.sort();
    missing
}

fn sorted_fields(fields: &HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = fields.iter().cloned().collect();
    out.sort();
    out
}

#[derive(Clone, Default)]
struct DropOutcome {
    /// الحقول التي وصلت بلا شرط إلى مصرف تصفير مكتمل (`zeroize` / `zeroize_slice` / `volatile_zeroize`).
    scrubbed: HashSet<String>,
    /// الحقول التي كُتبت بـ `write_volatile` بلا شرط (تكتمل عند اقترانها بـ `compiler_fence`).
    volatile_written: HashSet<String>,
    /// هل وصل المسار بلا شرط إلى `compiler_fence(...)`.
    has_fence: bool,
    /// هل ينتهي هذا التعبير بإنهاء مبكر (`return`)؟
    exits_early: bool,
}

impl DropOutcome {
    fn seq(mut self, next: Self) -> Self {
        if self.exits_early {
            return self;
        }
        self.scrubbed.extend(next.scrubbed);
        self.volatile_written.extend(next.volatile_written);
        self.has_fence |= next.has_fence;
        self.exits_early = next.exits_early;
        self
    }

    fn intersect(self, other: Self) -> Self {
        if self.exits_early && !other.exits_early {
            return other;
        }
        if other.exits_early && !self.exits_early {
            return self;
        }
        let scrubbed = self
            .scrubbed
            .intersection(&other.scrubbed)
            .cloned()
            .collect();
        let volatile_written = self
            .volatile_written
            .intersection(&other.volatile_written)
            .cloned()
            .collect();
        Self {
            scrubbed,
            volatile_written,
            has_fence: self.has_fence && other.has_fence,
            exits_early: self.exits_early && other.exits_early,
        }
    }
}

struct DropEnv<'a> {
    info: &'a GuardedStructInfo,
    aliases: &'a HashMap<String, Vec<String>>,
    /// أسماء متغيرات تشير إلى `self`.
    self_aliases: HashSet<String>,
    /// ربط اسم متغير محلي بحقل سري مملوك (عبر `let p = &mut self.secret` أو التفكيك).
    field_bindings: HashMap<String, String>,
}

impl<'a> DropEnv<'a> {
    fn new(info: &'a GuardedStructInfo, aliases: &'a HashMap<String, Vec<String>>) -> Self {
        Self {
            info,
            aliases,
            self_aliases: HashSet::from(["self".to_owned()]),
            field_bindings: HashMap::new(),
        }
    }

    fn clone_scope(&self) -> Self {
        Self {
            info: self.info,
            aliases: self.aliases,
            self_aliases: self.self_aliases.clone(),
            field_bindings: self.field_bindings.clone(),
        }
    }

    fn is_owned_secret_field(&self, field: &str) -> bool {
        self.info.unwrapped_owned_secret_fields.contains(field)
    }

    fn bind_destructured_pat(&mut self, pat: &Pat) {
        match pat {
            Pat::Reference(p) => self.bind_destructured_pat(&p.pat),
            Pat::Paren(p) => self.bind_destructured_pat(&p.pat),
            Pat::Type(p) => self.bind_destructured_pat(&p.pat),
            Pat::Ident(pi) => {
                if let Some((_, sub)) = &pi.subpat {
                    self.bind_destructured_pat(sub);
                }
            }
            Pat::Struct(ps) => {
                for fp in &ps.fields {
                    if let Member::Named(id) = &fp.member {
                        let key = strip_raw_ident(id);
                        if self.is_owned_secret_field(&key) {
                            let mut names = Vec::new();
                            collect_pat_idents(&fp.pat, &mut names);
                            for name in names {
                                self.field_bindings.insert(name, key.clone());
                            }
                        }
                    }
                }
            }
            Pat::TupleStruct(pts) => {
                for (i, elem) in pts.elems.iter().enumerate() {
                    let key = i.to_string();
                    if self.is_owned_secret_field(&key) {
                        let mut names = Vec::new();
                        collect_pat_idents(elem, &mut names);
                        for name in names {
                            self.field_bindings.insert(name, key.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// يعيد اسم الحقل السري الخام الذي يشير إليه التعبير (مباشرةً أو عبر تحويلات مؤشر/شريحة).
    fn expr_secret_field(&self, expr: &Expr) -> Option<String> {
        match unwrap_expr(expr) {
            Expr::Field(ef) => {
                let base_is_self =
                    expr_root_ident(&ef.base).is_some_and(|id| self.self_aliases.contains(&id));
                if !base_is_self {
                    return None;
                }
                let key = match &ef.member {
                    Member::Named(id) => strip_raw_ident(id),
                    Member::Unnamed(idx) => idx.index.to_string(),
                };
                self.is_owned_secret_field(&key).then_some(key)
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                let id = ep.path.get_ident()?.to_string();
                self.field_bindings.get(&id).cloned()
            }
            Expr::MethodCall(mc) => {
                let m = mc.method.to_string();
                if matches!(
                    m.as_str(),
                    "as_mut_slice"
                        | "as_mut_ptr"
                        | "as_bytes_mut"
                        | "as_mut"
                        | "as_mut_vec"
                        | "iter_mut"
                        | "deref_mut"
                        | "add"
                        | "offset"
                        | "wrapping_add"
                        | "cast"
                ) {
                    self.expr_secret_field(&mc.receiver)
                } else {
                    None
                }
            }
            Expr::Index(ei) => self.expr_secret_field(&ei.expr),
            Expr::Cast(ec) => self.expr_secret_field(&ec.expr),
            Expr::RawAddr(ra) => self.expr_secret_field(&ra.expr),
            Expr::Unsafe(eu) if eu.block.stmts.len() == 1 => {
                if let Some(Stmt::Expr(e, None)) = eu.block.stmts.first() {
                    self.expr_secret_field(e)
                } else {
                    None
                }
            }
            Expr::Block(eb) if eb.block.stmts.len() == 1 => {
                if let Some(Stmt::Expr(e, None)) = eb.block.stmts.first() {
                    self.expr_secret_field(e)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn expr_is_self(&self, expr: &Expr) -> bool {
        expr_root_ident(expr).is_some_and(|id| self.self_aliases.contains(&id))
    }

    fn path_matches(&self, path: &syn::Path, target: &str) -> bool {
        path.segments
            .last()
            .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, self.aliases))
    }
}

fn analyze_block(block: &Block, env: &mut DropEnv<'_>) -> DropOutcome {
    let mut acc = DropOutcome::default();
    for stmt in &block.stmts {
        let so = match stmt {
            Stmt::Local(local) => {
                let mut init_out = DropOutcome::default();
                if let Some(init) = &local.init {
                    init_out = analyze_expr(&init.expr, env);
                    if env.expr_is_self(&init.expr) {
                        extend_pat_idents(&local.pat, &mut env.self_aliases);
                        env.bind_destructured_pat(&local.pat);
                    } else if let Some(field) = env.expr_secret_field(&init.expr) {
                        let mut names = Vec::new();
                        collect_pat_idents(&local.pat, &mut names);
                        for name in names {
                            env.field_bindings.insert(name, field.clone());
                        }
                    }
                    if let Some((_, div)) = &init.diverge {
                        let _ = analyze_expr(div, env);
                    }
                }
                init_out
            }
            Stmt::Expr(expr, _) => analyze_expr(expr, env),
            Stmt::Item(_) | Stmt::Macro(_) => DropOutcome::default(),
        };
        acc = acc.seq(so);
        if acc.exits_early {
            break;
        }
    }
    acc
}

fn analyze_expr(expr: &Expr, env: &mut DropEnv<'_>) -> DropOutcome {
    match unwrap_expr(expr) {
        Expr::Return(_) => DropOutcome {
            exits_early: true,
            ..DropOutcome::default()
        },
        Expr::Block(eb) => {
            let mut sub = env.clone_scope();
            analyze_block(&eb.block, &mut sub)
        }
        Expr::Unsafe(eu) => {
            let mut sub = env.clone_scope();
            analyze_block(&eu.block, &mut sub)
        }
        Expr::MethodCall(mc) => analyze_method_call(mc, env),
        Expr::Call(ec) => analyze_call(ec, env),
        Expr::ForLoop(ef) => analyze_for_loop(ef, env),
        Expr::While(ew) => {
            // حلقة `while` قد لا تنفّذ إلا إذا ربطت مؤشرًا، لكن نسمح بـ `write_volatile` داخلها
            // عندما يمسح الشرط نفس الحقل عبر `i < self.field.len()` مثل حلقات `for`.
            let mut sub = env.clone_scope();
            let body_out = analyze_block(&ew.body, &mut sub);
            DropOutcome {
                volatile_written: body_out.volatile_written,
                ..DropOutcome::default()
            }
        }
        Expr::If(eif) => analyze_if(eif, env),
        Expr::Match(em) => analyze_match(em, env),
        _ => DropOutcome::default(),
    }
}

fn analyze_method_call(mc: &syn::ExprMethodCall, env: &mut DropEnv<'_>) -> DropOutcome {
    let mut out = analyze_expr(&mc.receiver, env);
    for arg in &mc.args {
        out = out.seq(analyze_expr(arg, env));
    }
    let m = mc.method.to_string();
    if matches!(m.as_str(), "zeroize" | "zeroize_slice" | "volatile_zeroize") {
        if let Some(field) = env.expr_secret_field(&mc.receiver) {
            out.scrubbed.insert(field);
        } else if env.expr_is_self(&mc.receiver) && m == "zeroize" {
            out.scrubbed
                .extend(env.info.unwrapped_owned_secret_fields.iter().cloned());
        }
    } else if m == "write_volatile"
        && let Some(field) = env.expr_secret_field(&mc.receiver)
    {
        out.volatile_written.insert(field);
    }
    out
}

fn analyze_call(ec: &syn::ExprCall, env: &mut DropEnv<'_>) -> DropOutcome {
    let mut out = DropOutcome::default();
    for arg in &ec.args {
        out = out.seq(analyze_expr(arg, env));
    }
    let Expr::Path(ep) = unwrap_expr(&ec.func) else {
        return out;
    };
    if env.path_matches(&ep.path, "compiler_fence") {
        out.has_fence = true;
        return out;
    }
    if env.path_matches(&ep.path, "zeroize")
        || env.path_matches(&ep.path, "zeroize_slice")
        || env.path_matches(&ep.path, "zeroize_bytes")
        || env.path_matches(&ep.path, "volatile_zeroize")
    {
        if let Some(first) = ec.args.first() {
            if let Some(field) = env.expr_secret_field(first) {
                out.scrubbed.insert(field);
            } else if env.expr_is_self(first) && env.path_matches(&ep.path, "zeroize") {
                out.scrubbed
                    .extend(env.info.unwrapped_owned_secret_fields.iter().cloned());
            }
        }
        return out;
    }
    if env.path_matches(&ep.path, "write_volatile")
        && let Some(first) = ec.args.first()
        && let Some(field) = env.expr_secret_field(first)
    {
        out.volatile_written.insert(field);
    }
    out
}

fn analyze_for_loop(ef: &syn::ExprForLoop, env: &mut DropEnv<'_>) -> DropOutcome {
    let mut sub = env.clone_scope();
    if let Some(field) = env.expr_secret_field(&ef.expr) {
        let mut names = Vec::new();
        collect_pat_idents(&ef.pat, &mut names);
        for name in names {
            sub.field_bindings.insert(name, field.clone());
        }
    }
    let body_out = analyze_block(&ef.body, &mut sub);
    DropOutcome {
        scrubbed: body_out.scrubbed,
        volatile_written: body_out.volatile_written,
        has_fence: false,
        exits_early: false,
    }
}

fn analyze_if(eif: &syn::ExprIf, env: &mut DropEnv<'_>) -> DropOutcome {
    // دعم `if let Some(x) = &mut self.secret { x.zeroize(); }` لحقول `Option<Secret>`.
    if let Expr::Let(el) = unwrap_expr(&eif.cond)
        && let Some(field) = env.expr_secret_field(&el.expr)
        && pat_is_option_some(&el.pat)
        && eif.else_branch.is_none()
    {
        let mut sub = env.clone_scope();
        let mut names = Vec::new();
        collect_pat_idents(&el.pat, &mut names);
        for name in names {
            sub.field_bindings.insert(name, field.clone());
        }
        return analyze_block(&eif.then_branch, &mut sub);
    }

    let Some((_, else_expr)) = &eif.else_branch else {
        // `if cond { ... }` بلا `else` (بما في ذلك `if std::thread::panicking()`) ليس غير مشروط.
        return DropOutcome::default();
    };
    let mut then_env = env.clone_scope();
    let then_out = analyze_block(&eif.then_branch, &mut then_env);
    let mut else_env = env.clone_scope();
    let else_out = analyze_expr(else_expr, &mut else_env);
    then_out.intersect(else_out)
}

fn analyze_match(em: &syn::ExprMatch, env: &mut DropEnv<'_>) -> DropOutcome {
    if em.arms.is_empty() {
        return DropOutcome::default();
    }
    // تفكيك تعداد (`match self { Variant::A { raw_key } => raw_key.zeroize(), ... }`):
    if env.expr_is_self(&em.expr) {
        let mut combined = DropOutcome::default();
        let mut all_arms_fence = true;
        for arm in &em.arms {
            let mut arm_env = env.clone_scope();
            arm_env.bind_destructured_pat(&arm.pat);
            let arm_out = analyze_expr(&arm.body, &mut arm_env);
            let bound_fields: HashSet<String> = arm_env
                .field_bindings
                .values()
                .filter(|f| !env.field_bindings.values().any(|old| old == *f))
                .cloned()
                .collect();
            for f in &bound_fields {
                if arm_out.scrubbed.contains(f) {
                    combined.scrubbed.insert(f.clone());
                }
                if arm_out.volatile_written.contains(f) {
                    combined.volatile_written.insert(f.clone());
                }
            }
            all_arms_fence &= arm_out.has_fence;
        }
        combined.has_fence = all_arms_fence;
        return combined;
    }

    let mut acc: Option<DropOutcome> = None;
    let secret_scrut = env.expr_secret_field(&em.expr);
    for arm in &em.arms {
        if secret_scrut.is_some() && pat_is_option_none(&arm.pat) {
            continue;
        }
        let mut arm_env = env.clone_scope();
        if let Some(ref field) = secret_scrut {
            let mut names = Vec::new();
            collect_pat_idents(&arm.pat, &mut names);
            for name in names {
                arm_env.field_bindings.insert(name, field.clone());
            }
        }
        let arm_out = analyze_expr(&arm.body, &mut arm_env);
        acc = Some(match acc {
            None => arm_out,
            Some(prev) => prev.intersect(arm_out),
        });
    }
    acc.unwrap_or_default()
}

fn pat_is_option_some(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => pts.path.segments.last().is_some_and(|s| s.ident == "Some"),
        Pat::Reference(r) => pat_is_option_some(&r.pat),
        Pat::Paren(p) => pat_is_option_some(&p.pat),
        _ => false,
    }
}

fn pat_is_option_none(pat: &Pat) -> bool {
    match pat {
        Pat::Path(pp) => pp.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Wild(_) => true,
        _ => false,
    }
}
