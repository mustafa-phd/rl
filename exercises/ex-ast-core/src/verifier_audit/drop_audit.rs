//! تدقيق تصفير الحقول السرية الخام داخل تنفيذات `Drop::drop` في AST.
//!
//! يتحقق من أن كل حقل سري خام مملوك غير مغلَّف يصل إلى مصرف تصفير مقاوم لحذف
//! المخازن الميتة (DSE-resistant) دون شروط:
//! `zeroize()` أو `zeroize_slice()` أو `volatile_zeroize()` أو `write_volatile`
//! مقترنًا بـ `compiler_fence`.

mod branches;
use branches::{analyze_for_loop, analyze_if, analyze_match, expr_is_proven_zero};

use std::collections::{HashMap, HashSet};

use syn::{Block, Expr, ImplItem, Item, ItemImpl, Member, Pat, Stmt};

use super::{
    FIELD_OPTION, FIELD_UNWRAPPED_OWNED, GuardedStructInfo, debug_impl_reads_secret_field,
    expr_root_ident, last_type_ident_str, partial_eq_impl_has_short_circuit_secret_cmp,
    unwrap_expr,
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

    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && let Some(name) = last_type_ident_str(&node.self_ty)
            && ident_matches_with_aliases(&last.ident, "Drop", aliases)
        {
            let Some(info) = guarded.get(&name) else {
                return;
            };
            if info.unwrapped_owned_fields().next().is_none() {
                return;
            }
            let missing = drop_impl_unscrubbed_fields(node, info, aliases);
            if missing.is_empty() {
                result.unscrubbed_by_type.remove(&name);
                result.scrubbed.insert(name);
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
        let mut out: Vec<String> = info.unwrapped_owned_fields().map(str::to_owned).collect();
        out.sort();
        return out;
    };

    let mut env = DropEnv::new(info, aliases);
    let outcome = analyze_block(&drop_fn.block, &mut env);

    let mut missing: Vec<String> = info
        .unwrapped_owned_fields()
        .filter(|&f| outcome.state(f) != FieldScrubState::Scrubbed)
        .map(str::to_owned)
        .collect();
    missing.sort();
    missing
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum FieldScrubState {
    Unscrubbed = 0,
    PendingVolatileZero = 1,
    Scrubbed = 2,
}

#[derive(Default)]
struct DropOutcome<'a> {
    /// حالة تصفير كل حقل بالترتيب الزمني (الغائب = `Unscrubbed`).
    fields: HashMap<&'a str, FieldScrubState>,
    /// هل ينفّذ هذا التعبير `compiler_fence(...)` دون شروط (يرقّي `PendingVolatileZero` السابقة إلى `Scrubbed`).
    has_fence: bool,
    /// هل ينتهي هذا التعبير بإنهاء مبكر (`return`)؟
    exits_early: bool,
}

impl<'a> DropOutcome<'a> {
    fn state(&self, field: &str) -> FieldScrubState {
        self.fields
            .get(field)
            .copied()
            .unwrap_or(FieldScrubState::Unscrubbed)
    }

    fn set_state(&mut self, field: &'a str, st: FieldScrubState) {
        if st == FieldScrubState::Unscrubbed {
            return;
        }
        self.fields
            .entry(field)
            .and_modify(|cur| *cur = (*cur).max(st))
            .or_insert(st);
    }

    fn mark_scrubbed(&mut self, field: &'a str) {
        self.set_state(field, FieldScrubState::Scrubbed);
    }

    fn mark_pending_volatile(&mut self, field: &'a str) {
        self.set_state(field, FieldScrubState::PendingVolatileZero);
    }

    fn promote_pending(&mut self) {
        for st in self.fields.values_mut() {
            if *st == FieldScrubState::PendingVolatileZero {
                *st = FieldScrubState::Scrubbed;
            }
        }
    }

    fn seq(mut self, next: Self) -> Self {
        if self.exits_early {
            return self;
        }
        if next.has_fence {
            self.promote_pending();
        }
        for (field, st) in next.fields {
            self.set_state(field, st);
        }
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
        let mut fields = HashMap::new();
        for (field, st_a) in self.fields {
            let st_b = other.state(field);
            let merged = st_a.min(st_b);
            if merged != FieldScrubState::Unscrubbed {
                fields.insert(field, merged);
            }
        }
        Self {
            fields,
            has_fence: self.has_fence && other.has_fence,
            exits_early: self.exits_early && other.exits_early,
        }
    }
}

struct DropEnv<'a> {
    info: &'a GuardedStructInfo,
    aliases: &'a HashMap<String, Vec<String>>,
    /// أسماء متغيرات تشير إلى `self` (كدس نطاقات يُقتطع عند الخروج).
    self_aliases: Vec<String>,
    /// ربط اسم متغير محلي بحقل سري مملوك (عبر `let p = &mut self.secret` أو التفكيك).
    field_bindings: Vec<(String, &'a str)>,
    /// ربط اسم متغير محلي بطول حقل سري (`let len = self.secret.len()`).
    len_bindings: Vec<(String, &'a str)>,
    /// أسماء متغيرات محلية مهيَّأة بالقيمة `0` (`let mut i = 0;`).
    zero_init_locals: Vec<String>,
}

impl<'a> DropEnv<'a> {
    fn new(info: &'a GuardedStructInfo, aliases: &'a HashMap<String, Vec<String>>) -> Self {
        Self {
            info,
            aliases,
            self_aliases: vec!["self".to_owned()],
            field_bindings: Vec::new(),
            len_bindings: Vec::new(),
            zero_init_locals: Vec::new(),
        }
    }

    fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let alias_mark = self.self_aliases.len();
        let binding_mark = self.field_bindings.len();
        let len_mark = self.len_bindings.len();
        let zero_mark = self.zero_init_locals.len();
        let out = f(self);
        self.self_aliases.truncate(alias_mark);
        self.field_bindings.truncate(binding_mark);
        self.len_bindings.truncate(len_mark);
        self.zero_init_locals.truncate(zero_mark);
        out
    }

    fn owned_secret_field(&self, field: &str) -> Option<&'a str> {
        self.info
            .secret_fields
            .get_key_value(field)
            .and_then(|(k, &f)| (f & FIELD_UNWRAPPED_OWNED != 0).then_some(k.as_str()))
    }

    fn field_is_option(&self, field: &str) -> bool {
        self.info
            .secret_fields
            .get(field)
            .is_some_and(|&f| f & FIELD_OPTION != 0)
    }

    fn is_self_alias(&self, id: &str) -> bool {
        self.self_aliases.iter().any(|alias| alias == id)
    }

    fn is_zero_init_local(&self, id: &str) -> bool {
        self.zero_init_locals.iter().any(|z| z == id)
    }

    fn bind_pat_to_field(&mut self, pat: &Pat, field: &'a str) {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.field_bindings.push((name, field));
        }
    }

    fn bind_pat_to_len(&mut self, pat: &Pat, field: &'a str) {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.len_bindings.push((name, field));
        }
    }

    fn expr_is_field_len(&self, expr: &Expr) -> Option<&'a str> {
        match unwrap_expr(expr) {
            Expr::MethodCall(mc) if mc.args.is_empty() && mc.method == "len" => {
                self.expr_secret_field(&mc.receiver)
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                let id = ep.path.get_ident()?.to_string();
                self.len_bindings
                    .iter()
                    .rev()
                    .find_map(|(k, v)| (k == &id).then_some(*v))
            }
            _ => None,
        }
    }

    fn for_range_full_field(&self, expr: &Expr) -> Option<&'a str> {
        let Expr::Range(er) = unwrap_expr(expr) else {
            return None;
        };
        if !matches!(er.limits, syn::RangeLimits::HalfOpen(_)) {
            return None;
        }
        let start = er.start.as_deref()?;
        let end = er.end.as_deref()?;
        if !expr_is_proven_zero(start) {
            return None;
        }
        self.expr_is_field_len(end)
    }

    fn while_cond_full_field(&self, cond: &Expr) -> Option<&'a str> {
        let Expr::Binary(eb) = unwrap_expr(cond) else {
            return None;
        };
        if !matches!(eb.op, syn::BinOp::Lt(_)) {
            return None;
        }
        let lhs_id = expr_root_ident(&eb.left)?;
        if !self.is_zero_init_local(&lhs_id) {
            return None;
        }
        self.expr_is_field_len(&eb.right)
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
                        if let Some(field) = self.owned_secret_field(&key) {
                            self.bind_pat_to_field(&fp.pat, field);
                        }
                    }
                }
            }
            Pat::TupleStruct(pts) => {
                for (i, elem) in pts.elems.iter().enumerate() {
                    let key = i.to_string();
                    if let Some(field) = self.owned_secret_field(&key) {
                        self.bind_pat_to_field(elem, field);
                    }
                }
            }
            _ => {}
        }
    }

    /// يعيد اسم الحقل السري الخام الذي يشير إليه التعبير (مباشرةً أو عبر تحويلات مؤشر/شريحة).
    fn expr_secret_field(&self, expr: &Expr) -> Option<&'a str> {
        match unwrap_expr(expr) {
            Expr::Field(ef) => {
                let base_is_self =
                    expr_root_ident(&ef.base).is_some_and(|id| self.is_self_alias(&id));
                if !base_is_self {
                    return None;
                }
                let key = match &ef.member {
                    Member::Named(id) => strip_raw_ident(id),
                    Member::Unnamed(idx) => idx.index.to_string(),
                };
                self.owned_secret_field(&key)
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                let id = ep.path.get_ident()?.to_string();
                self.field_bindings
                    .iter()
                    .rev()
                    .find_map(|(k, v)| (k == &id).then_some(*v))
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
        expr_root_ident(expr).is_some_and(|id| self.is_self_alias(&id))
    }

    fn path_matches(&self, path: &syn::Path, target: &str) -> bool {
        path.segments
            .last()
            .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, self.aliases))
    }
}

fn analyze_block<'a>(block: &Block, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut acc = DropOutcome::default();
    for stmt in &block.stmts {
        let so = match stmt {
            Stmt::Local(local) => {
                let mut init_out = DropOutcome::default();
                if let Some(init) = &local.init {
                    init_out = analyze_expr(&init.expr, env);
                    if env.expr_is_self(&init.expr) {
                        collect_pat_idents(&local.pat, &mut env.self_aliases);
                        env.bind_destructured_pat(&local.pat);
                    } else if let Some(field) = env.expr_secret_field(&init.expr) {
                        env.bind_pat_to_field(&local.pat, field);
                    } else if let Some(field) = env.expr_is_field_len(&init.expr) {
                        env.bind_pat_to_len(&local.pat, field);
                    } else if expr_is_proven_zero(&init.expr) {
                        collect_pat_idents(&local.pat, &mut env.zero_init_locals);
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

fn analyze_expr<'a>(expr: &Expr, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    match unwrap_expr(expr) {
        Expr::Return(_) => DropOutcome {
            exits_early: true,
            ..DropOutcome::default()
        },
        Expr::Block(eb) => env.in_scope(|sub| analyze_block(&eb.block, sub)),
        Expr::Unsafe(eu) => env.in_scope(|sub| analyze_block(&eu.block, sub)),
        Expr::MethodCall(mc) => analyze_method_call(mc, env),
        Expr::Call(ec) => analyze_call(ec, env),
        Expr::ForLoop(ef) => analyze_for_loop(ef, env),
        Expr::While(ew) => {
            let Some(field) = env.while_cond_full_field(&ew.cond) else {
                return DropOutcome::default();
            };
            let body_out = env.in_scope(|sub| analyze_block(&ew.body, sub));
            let mut out = DropOutcome::default();
            out.set_state(field, body_out.state(field));
            out
        }
        Expr::If(eif) => analyze_if(eif, env),
        Expr::Match(em) => analyze_match(em, env),
        _ => DropOutcome::default(),
    }
}

fn analyze_method_call<'a>(mc: &syn::ExprMethodCall, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut out = analyze_expr(&mc.receiver, env);
    for arg in &mc.args {
        out = out.seq(analyze_expr(arg, env));
    }
    let m = mc.method.to_string();
    if matches!(m.as_str(), "zeroize" | "zeroize_slice" | "volatile_zeroize") {
        if let Some(field) = env.expr_secret_field(&mc.receiver) {
            out.mark_scrubbed(field);
        } else if env.expr_is_self(&mc.receiver) && m == "zeroize" {
            for f in env.info.unwrapped_owned_fields() {
                out.mark_scrubbed(f);
            }
        }
    } else if m == "write_volatile"
        && mc.args.len() == 1
        && expr_is_proven_zero(&mc.args[0])
        && let Some(field) = env.expr_secret_field(&mc.receiver)
    {
        out.mark_pending_volatile(field);
    }
    out
}

fn analyze_call<'a>(ec: &syn::ExprCall, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut out = DropOutcome::default();
    for arg in &ec.args {
        out = out.seq(analyze_expr(arg, env));
    }
    let Expr::Path(ep) = unwrap_expr(&ec.func) else {
        return out;
    };
    if env.path_matches(&ep.path, "compiler_fence") {
        out.promote_pending();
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
                out.mark_scrubbed(field);
            } else if env.expr_is_self(first) && env.path_matches(&ep.path, "zeroize") {
                for f in env.info.unwrapped_owned_fields() {
                    out.mark_scrubbed(f);
                }
            }
        }
        return out;
    }
    if env.path_matches(&ep.path, "write_volatile")
        && ec.args.len() == 2
        && expr_is_proven_zero(&ec.args[1])
        && let Some(field) = env.expr_secret_field(&ec.args[0])
    {
        out.mark_pending_volatile(field);
    }
    out
}
