//! تدقيق تصفير الحقول السرية الخام داخل تنفيذات `Drop::drop` في AST.
//!
//! يتحقق من أن كل حقل سري خام مملوك غير مغلَّف يصل إلى مصرف تصفير مقاوم لحذف
//! المخازن الميتة (DSE-resistant) دون شروط:
//! `zeroize()` أو `zeroize_slice()` أو `volatile_zeroize()` أو `write_volatile`
//! مقترنًا بـ `compiler_fence`.

mod analyzer;
mod branches;
mod wrapper_guards;
use analyzer::{analyze_block, analyze_expr};
use branches::expr_is_proven_zero;

use std::collections::{HashMap, HashSet};

use syn::{Block, Expr, ImplItem, Item, ItemImpl, Member, Pat, Signature};

use super::{
    FIELD_MOVE_ONLY_HEAP, FIELD_OPTION, FIELD_UNWRAPPED_OWNED, GuardedStructInfo,
    debug_impl_reads_secret_field, expr_root_ident, partial_eq_impl_has_short_circuit_secret_cmp,
    unwrap_expr,
};
use crate::ast::{ident_matches_with_aliases, visit_prod_items};
use crate::shared::{last_type_ident, strip_raw_ident};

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

pub(super) struct DropHelperIndex<'a> {
    pub(super) derive_zeroize_types: HashSet<String>,
    pub(super) inherent_zeroize_methods: HashMap<(String, String), &'a Block>,
    pub(super) trait_zeroize_impls: HashMap<String, &'a Block>,
    pub(super) local_free_zeroize_fns: HashMap<String, (&'a Signature, &'a Block)>,
}

fn is_zeroize_helper_name(name: &str) -> bool {
    name == "zeroize"
        || name == "volatile_zeroize"
        || name.starts_with("zeroize_")
        || name.starts_with("volatile_zeroize_")
}

fn attrs_derive_zeroize(attrs: &[syn::Attribute], aliases: &HashMap<String, Vec<String>>) -> bool {
    let mut found = false;
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        let _ = attr.parse_nested_meta(|meta| {
            if let Some(last) = meta.path.segments.last()
                && ident_matches_with_aliases(&last.ident, "Zeroize", aliases)
            {
                found = true;
            }
            Ok(())
        });
        if found {
            return true;
        }
    }
    false
}

fn collect_drop_helpers_slice<'a>(
    items: &'a [Item],
    aliases: &HashMap<String, Vec<String>>,
    idx: &mut DropHelperIndex<'a>,
) {
    for item in items {
        let attrs = crate::shared::item_attrs(item);
        if crate::ast::attrs_is_test_only(attrs) || crate::ast::attrs_is_false_in_prod(attrs) {
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_drop_helpers_slice(inner, aliases, idx);
                }
            }
            Item::Struct(st) if attrs_derive_zeroize(&st.attrs, aliases) => {
                idx.derive_zeroize_types.insert(strip_raw_ident(&st.ident));
            }
            Item::Enum(en) if attrs_derive_zeroize(&en.attrs, aliases) => {
                idx.derive_zeroize_types.insert(strip_raw_ident(&en.ident));
            }
            Item::Fn(f) => {
                let name = strip_raw_ident(&f.sig.ident);
                if is_zeroize_helper_name(&name) {
                    idx.local_free_zeroize_fns.insert(name, (&f.sig, &f.block));
                }
            }
            Item::Impl(imp) => {
                let Some(ty_name) = last_type_ident(&imp.self_ty).map(strip_raw_ident) else {
                    continue;
                };
                if let Some((None, trait_path, _)) = &imp.trait_ {
                    if let Some(last) = trait_path.segments.last()
                        && ident_matches_with_aliases(&last.ident, "Zeroize", aliases)
                        && let Some(m) = imp.items.iter().find_map(|ii| match ii {
                            ImplItem::Fn(f) if f.sig.ident == "zeroize" => Some(f),
                            _ => None,
                        })
                    {
                        idx.trait_zeroize_impls.insert(ty_name, &m.block);
                    }
                } else if imp.trait_.is_none() {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            let mname = strip_raw_ident(&m.sig.ident);
                            if is_zeroize_helper_name(&mname) {
                                idx.inherent_zeroize_methods
                                    .insert((ty_name.clone(), mname), &m.block);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_drop_helpers<'a>(
    file: &'a syn::File,
    aliases: &HashMap<String, Vec<String>>,
) -> DropHelperIndex<'a> {
    let mut idx = DropHelperIndex {
        derive_zeroize_types: HashSet::new(),
        inherent_zeroize_methods: HashMap::new(),
        trait_zeroize_impls: HashMap::new(),
        local_free_zeroize_fns: HashMap::new(),
    };
    collect_drop_helpers_slice(&file.items, aliases, &mut idx);
    idx
}

pub(super) fn audit_drop_scrubbing(
    file: &syn::File,
    guarded: &HashMap<String, GuardedStructInfo>,
    aliases: &HashMap<String, Vec<String>>,
) -> DropScrubAudit {
    let mut result = DropScrubAudit::default();
    let helpers = collect_drop_helpers(file, aliases);

    visit_prod_items(&file.items, &mut |item| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && let Some(last) = trait_path.segments.last()
            && let Some(name) = last_type_ident(&node.self_ty).map(strip_raw_ident)
            && ident_matches_with_aliases(&last.ident, "Drop", aliases)
        {
            let Some(info) = guarded.get(&name) else {
                return;
            };
            if info.unwrapped_owned_fields().next().is_none() {
                return;
            }
            let missing = drop_impl_unscrubbed_fields(file, &name, node, info, aliases, &helpers);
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
    file: &syn::File,
    struct_name: &str,
    node: &ItemImpl,
    info: &GuardedStructInfo,
    aliases: &HashMap<String, Vec<String>>,
    helpers: &DropHelperIndex<'_>,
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
            outcome.state(f) != FieldScrubState::Scrubbed || env.leaked_wrapper_fields.contains(f)
        })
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
}

struct DropEnv<'a> {
    file: &'a syn::File,
    struct_name: &'a str,
    info: &'a GuardedStructInfo,
    aliases: &'a HashMap<String, Vec<String>>,
    helpers: &'a DropHelperIndex<'a>,
    active_helpers: Vec<String>,
    /// مكدس نطاقات معجمي موحّد لتتبّع أسماء `self` والحقول السرية وأطوالها والمتغيرات الصفرية.
    bindings: crate::ast::LexicalScopeStack<DropBinding<'a>>,
    /// تتبّع التظليل المحلّي داخل كتل `Drop::drop` للتحقق من المسارات القياسية.
    shadows: crate::ast::symbol_resolver::LexicalShadowScope,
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
        let mut bindings = crate::ast::LexicalScopeStack::new();
        bindings.bind("self".to_owned(), DropBinding::SelfAlias);
        Self {
            file,
            struct_name,
            info,
            aliases,
            helpers,
            active_helpers: Vec::new(),
            bindings,
            shadows: crate::ast::symbol_resolver::LexicalShadowScope::new(),
            leaked_wrapper_fields: HashSet::new(),
        }
    }

    fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let mark = self.bindings.enter_scope();
        let shadow_mark = self.shadows.enter_scope();
        let result = f(self);
        self.shadows.leave_scope(shadow_mark);
        self.bindings.leave_scope(mark);
        result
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
        if !expr_is_proven_zero(start) {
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
}
