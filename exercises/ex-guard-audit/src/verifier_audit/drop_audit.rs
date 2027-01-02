//! تدقيق تصفير الحقول السرية الخام داخل تنفيذات `Drop::drop` في AST.
//!
//! يتحقق من أن كل حقل سري خام مملوك غير مغلَّف يصل إلى مصرف تصفير مقاوم لحذف
//! المخازن الميتة (DSE-resistant) دون شروط:
//! `zeroize()` أو `zeroize_slice()` أو `volatile_zeroize()` أو `write_volatile`
//! مقترنًا بـ `compiler_fence`.

mod analyzer;
mod branches;
mod helpers;
mod outcome;
mod wrapper_guards;
use analyzer::{analyze_block, analyze_expr};
use branches::expr_is_proven_zero;
use ex_ast_core::shared::is_compound_assign_op;
use helpers::{DropHelperIndex, collect_drop_helpers};
use outcome::{DropOutcome, FieldScrubState, merge_early_returns};

use std::collections::{HashMap, HashSet};

use syn::{Expr, ImplItem, Item, ItemImpl, Member, Pat};

use super::guarded::{with_tuple_index_key, with_variant_field_key};
use super::{
    FIELD_MOVE_ONLY_HEAP, FIELD_OPTION, FIELD_UNWRAPPED_OWNED, GuardedStructInfo,
    debug_impl_reads_secret_field, expr_root_ident, partial_eq_impl_has_short_circuit_secret_cmp,
    unwrap_expr,
};
use ex_ast_core::ast::ident_matches_with_aliases;
use ex_ast_core::shared::{last_type_ident, with_stripped_ident};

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
    view: &ex_ast_core::ast::FilteredAstView<'_>,
    guarded: &HashMap<String, GuardedStructInfo>,
) -> DropScrubAudit {
    let mut result = DropScrubAudit::default();
    let file = view.file();
    let helpers = collect_drop_helpers(file, view.use_aliases());

    super::visit_view_prod_items(view, &mut |item, aliases| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && let Some(self_ident) = last_type_ident(&node.self_ty)
            && ident_matches_with_aliases(&last.ident, "Drop", aliases)
        {
            with_stripped_ident(self_ident, |name| {
                let Some(info) = guarded.get(name) else {
                    return;
                };
                if info.unwrapped_owned_fields().next().is_none() {
                    return;
                }
                let missing =
                    drop_impl_unscrubbed_fields(file, name, node, info, aliases, &helpers);
                if missing.is_empty() {
                    result.unscrubbed_by_type.remove(name);
                    result.scrubbed.insert(name.to_owned());
                } else {
                    result.unscrubbed_by_type.insert(name.to_owned(), missing);
                }
            });
        }
    });

    result
}

fn drop_impl_unscrubbed_fields<'a>(
    file: &'a syn::File,
    struct_name: &'a str,
    node: &'a ItemImpl,
    info: &'a GuardedStructInfo,
    aliases: &'a HashMap<String, Vec<String>>,
    helpers: &'a DropHelperIndex<'a>,
) -> Vec<String> {
    let Some(drop_fn) = node.items.iter().find_map(|ii| match ii {
        ImplItem::Fn(m) if m.sig.ident == "drop" => Some(m),
        _ => None,
    }) else {
        let mut out: Vec<String> = info.unwrapped_owned_fields().map(str::to_owned).collect();
        out.sort();
        return out;
    };

    let mut env = DropEnv::new(file, struct_name, info, aliases, helpers);
    let outcome = analyze_block(&drop_fn.block, &mut env);

    let mut missing: Vec<String> = info
        .unwrapped_owned_fields()
        .filter(|&f| {
            outcome.final_state(f) != FieldScrubState::Scrubbed
                || env.leaked_wrapper_fields.contains(f)
        })
        .map(str::to_owned)
        .collect();
    missing.sort();
    missing
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VolatileTargetGranularity {
    WholeField,
    LoopElement,
    FixedElement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DropBinding<'a> {
    SelfAlias,
    Field(&'a str),
    FieldPtr(&'a str),
    LoopElem(&'a str),
    LoopIndex(&'a str),
    FieldLen(&'a str),
    ZeroInit,
    ZeroizingWrapper(&'a str),
    Other,
}

#[derive(Clone, Copy)]
pub(super) enum BlockZeroizeItem<'a> {
    FreeFn(&'a syn::Signature, &'a syn::Block),
    TraitMethod,
    FieldImpl(&'a syn::Block),
    TraitFieldImpl(&'a syn::Block),
}

struct DropEnv<'a> {
    file: &'a syn::File,
    struct_name: &'a str,
    info: &'a GuardedStructInfo,
    aliases: &'a HashMap<String, Vec<String>>,
    helpers: &'a DropHelperIndex<'a>,
    active_helpers: Vec<String>,
    /// مكدس نطاقات معجمي موحّد لتتبّع أسماء `self` والحقول السرية وأطوالها والمتغيرات الصفرية.
    bindings: ex_ast_core::ast::LexicalScopeStack<DropBinding<'a>>,
    /// تتبّع التظليل المحلّي داخل كتل `Drop::drop` للتحقق من المسارات القياسية.
    shadows: ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
    /// دوال وسمات وتنفيذات `zeroize` المعلَنة محليًا داخل كتل `Drop::drop`.
    local_items: ex_ast_core::ast::LexicalScopeStack<BlockZeroizeItem<'a>>,
    /// الحقول التي مُرّر غلاف `Zeroizing`/`Secret*` الخاص بها إلى `mem::forget`/`ManuallyDrop::new`/`Box::leak`.
    leaked_wrapper_fields: HashSet<&'a str>,
}

impl<'a> DropEnv<'a> {
    fn new(
        file: &'a syn::File,
        struct_name: &'a str,
        info: &'a GuardedStructInfo,
        aliases: &'a HashMap<String, Vec<String>>,
        helpers: &'a DropHelperIndex<'a>,
    ) -> Self {
        let mut bindings = ex_ast_core::ast::LexicalScopeStack::new();
        bindings.bind("self".to_owned(), DropBinding::SelfAlias);
        Self {
            file,
            struct_name,
            info,
            aliases,
            helpers,
            active_helpers: Vec::new(),
            bindings,
            shadows: ex_ast_core::ast::symbol_resolver::LexicalShadowScope::new(),
            local_items: ex_ast_core::ast::LexicalScopeStack::new(),
            leaked_wrapper_fields: HashSet::new(),
        }
    }

    fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        ex_ast_core::ast::with_dual_owner_scope(
            self,
            |s| &mut s.bindings,
            |s| s.shadows.stack_mut(),
            |s| ex_ast_core::ast::with_owner_scope(s, |s| &mut s.local_items, f),
        )
    }

    pub(super) fn lookup_local_free_zeroize_fn(
        &self,
        name: &str,
    ) -> Option<(&'a syn::Signature, &'a syn::Block)> {
        self.local_items
            .names()
            .iter()
            .zip(self.local_items.values())
            .rev()
            .find_map(|(entry_name, &item)| match item {
                BlockZeroizeItem::FreeFn(sig, block) if entry_name == name => Some((sig, block)),
                _ => None,
            })
    }

    pub(super) fn has_local_zeroize_trait_method(&self, name: &str) -> bool {
        self.local_items
            .names()
            .iter()
            .zip(self.local_items.values())
            .any(|(entry_name, &item)| {
                entry_name == name
                    && matches!(
                        item,
                        BlockZeroizeItem::TraitMethod | BlockZeroizeItem::TraitFieldImpl(_)
                    )
            })
    }

    pub(super) fn collect_local_field_zeroize_impls(
        &self,
        name: &str,
        out: &mut Vec<&'a syn::Block>,
    ) {
        for (entry_name, &item) in self
            .local_items
            .names()
            .iter()
            .zip(self.local_items.values())
        {
            if entry_name == name
                && let BlockZeroizeItem::FieldImpl(block) | BlockZeroizeItem::TraitFieldImpl(block) =
                    item
            {
                out.push(block);
            }
        }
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

    fn field_is_move_only_heap(&self, field: &str) -> bool {
        self.info
            .secret_fields
            .get(field)
            .is_some_and(|&f| f & FIELD_MOVE_ONLY_HEAP != 0)
    }

    fn is_self_alias(&self, id: &str) -> bool {
        self.bindings.lookup_str(id) == Some(DropBinding::SelfAlias)
    }

    fn is_zero_init_local(&self, id: &str) -> bool {
        self.bindings.lookup_str(id) == Some(DropBinding::ZeroInit)
    }

    pub(super) fn invalidate_zero_init(&mut self, id: &str) {
        if self.is_zero_init_local(id) {
            self.bindings.assign_with(id, DropBinding::Other, |old, _| {
                old == DropBinding::ZeroInit
            });
        }
    }

    fn lookup_loop_index_field(&self, ident: &proc_macro2::Ident) -> Option<&'a str> {
        match self.bindings.lookup(ident) {
            Some(DropBinding::LoopIndex(f)) => Some(f),
            _ => None,
        }
    }

    fn lookup_len_binding(&self, ident: &proc_macro2::Ident) -> Option<&'a str> {
        match self.bindings.lookup(ident) {
            Some(DropBinding::FieldLen(f)) => Some(f),
            _ => None,
        }
    }

    fn bind_pat_to_field(&mut self, pat: &Pat, field: &'a str) {
        self.bindings.bind_pat(pat, DropBinding::Field(field));
    }

    fn bind_pat_to_field_ptr(&mut self, pat: &Pat, field: &'a str) {
        self.bindings.bind_pat(pat, DropBinding::FieldPtr(field));
    }

    fn bind_pat_to_loop_elem(&mut self, pat: &Pat, field: &'a str) {
        self.bindings.bind_pat(pat, DropBinding::LoopElem(field));
    }

    fn bind_pat_to_loop_index(&mut self, pat: &Pat, field: &'a str) {
        self.bindings.bind_pat(pat, DropBinding::LoopIndex(field));
    }

    fn bind_pat_to_len(&mut self, pat: &Pat, field: &'a str) {
        self.bindings.bind_pat(pat, DropBinding::FieldLen(field));
    }

    fn expr_is_field_len(&self, expr: &Expr) -> Option<&'a str> {
        match unwrap_expr(expr) {
            Expr::MethodCall(mc) if mc.args.is_empty() && mc.method == "len" => {
                self.expr_secret_field(&mc.receiver)
            }
            Expr::Path(ep) if ep.qself.is_none() => self.lookup_len_binding(ep.path.get_ident()?),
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
        if !expr_is_proven_zero(start, self) {
            return None;
        }
        self.expr_is_field_len(end)
    }

    fn while_cond_full_field(&self, cond: &Expr) -> Option<(String, &'a str)> {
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
        let field = self.expr_is_field_len(&eb.right)?;
        Some((lhs_id, field))
    }

    fn resolve_pat_secret_field(&self, path: &syn::Path, bare: &str) -> Option<&'a str> {
        if let Some(last) = path.segments.last()
            && let Some(field) = with_stripped_ident(&last.ident, |variant| {
                with_variant_field_key(variant, bare, |key| self.owned_secret_field(key))
            })
        {
            return Some(field);
        }
        self.owned_secret_field(bare)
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
                    if let Member::Named(id) = &fp.member
                        && let Some(field) = with_stripped_ident(id, |key| {
                            self.resolve_pat_secret_field(&ps.path, key)
                        })
                    {
                        self.bind_pat_to_field(&fp.pat, field);
                    }
                }
            }
            Pat::TupleStruct(pts) => {
                for (i, elem) in pts.elems.iter().enumerate() {
                    if let Some(field) =
                        with_tuple_index_key(i, |key| self.resolve_pat_secret_field(&pts.path, key))
                    {
                        self.bind_pat_to_field(elem, field);
                    }
                }
            }
            _ => {}
        }
    }
}
