//! فحص تظليل `#[cfg(test)]` عبر العناصر ومفاتيح البحث الزوجية المستعارة بلا تخصيص (`PairKey`).

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use syn::{Attribute, Expr, ForeignItem, ImplItem, Item, ItemImpl, Stmt, TraitItem};

use super::super::type_root_ident;
use super::{CfgOutcome, eval_attrs_cfg};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct OwnedPair(pub(super) Rc<str>, pub(super) Box<str>);

trait PairKey {
    fn as_pair(&self) -> (&str, &str);
}

impl PairKey for OwnedPair {
    fn as_pair(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

impl PairKey for (&str, &str) {
    fn as_pair(&self) -> (&str, &str) {
        *self
    }
}

impl PartialEq for dyn PairKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_pair() == other.as_pair()
    }
}

impl Eq for dyn PairKey + '_ {}

impl Hash for dyn PairKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_pair().hash(state);
    }
}

impl<'a> Borrow<dyn PairKey + 'a> for OwnedPair {
    fn borrow(&self) -> &(dyn PairKey + 'a) {
        self
    }
}

#[inline]
pub(super) fn pair_set_contains(set: &HashSet<OwnedPair>, first: &str, second: &str) -> bool {
    let key: &dyn PairKey = &(first, second);
    set.contains(key)
}

fn format_const_expr_key(expr: &Expr, out: &mut String) {
    match expr {
        Expr::Paren(ep) => format_const_expr_key(&ep.expr, out),
        Expr::Group(eg) => format_const_expr_key(&eg.expr, out),
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => out.push_str(li.base10_digits()),
            syn::Lit::Bool(lb) => out.push_str(if lb.value { "true" } else { "false" }),
            syn::Lit::Char(lc) => {
                out.push('\'');
                out.push(lc.value());
                out.push('\'');
            }
            _ => out.push_str("_lit"),
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            out.push('-');
            format_const_expr_key(&eu.expr, out);
        }
        Expr::Path(ep) => {
            if let Some(seg) = ep.path.segments.last() {
                out.push_str(&seg.ident.to_string());
            } else {
                out.push('_');
            }
        }
        _ => out.push('_'),
    }
}

fn format_type_key(ty: &syn::Type, out: &mut String) {
    match ty {
        syn::Type::Paren(p) => format_type_key(&p.elem, out),
        syn::Type::Group(g) => format_type_key(&g.elem, out),
        syn::Type::Path(tp) => {
            if let Some(seg) = tp.path.segments.last() {
                format_path_segment_key(seg, out);
            } else {
                out.push('_');
            }
        }
        syn::Type::Reference(tr) => {
            out.push('&');
            if tr.mutability.is_some() {
                out.push_str("mut ");
            }
            format_type_key(&tr.elem, out);
        }
        syn::Type::Ptr(tp) => {
            out.push_str(if tp.mutability.is_some() {
                "*mut "
            } else {
                "*const "
            });
            format_type_key(&tp.elem, out);
        }
        syn::Type::Slice(ts) => {
            out.push('[');
            format_type_key(&ts.elem, out);
            out.push(']');
        }
        syn::Type::Array(ta) => {
            out.push('[');
            format_type_key(&ta.elem, out);
            out.push(';');
            format_const_expr_key(&ta.len, out);
            out.push(']');
        }
        syn::Type::Tuple(tt) => {
            out.push('(');
            for (idx, elem) in tt.elems.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                format_type_key(elem, out);
            }
            out.push(')');
        }
        syn::Type::Never(_) => out.push('!'),
        syn::Type::Infer(_) => out.push('_'),
        _ => out.push_str("_ty"),
    }
}

fn format_path_segment_key(seg: &syn::PathSegment, out: &mut String) {
    out.push_str(&seg.ident.to_string());
    match &seg.arguments {
        syn::PathArguments::None => {}
        syn::PathArguments::AngleBracketed(ab) => {
            let mut wrote_any = false;
            for arg in &ab.args {
                if matches!(arg, syn::GenericArgument::Lifetime(_)) {
                    continue;
                }
                out.push(if wrote_any { ',' } else { '<' });
                wrote_any = true;
                match arg {
                    syn::GenericArgument::Type(t) => format_type_key(t, out),
                    syn::GenericArgument::Const(c) => format_const_expr_key(c, out),
                    syn::GenericArgument::AssocType(at) => {
                        out.push_str(&at.ident.to_string());
                        out.push('=');
                        format_type_key(&at.ty, out);
                    }
                    syn::GenericArgument::AssocConst(ac) => {
                        out.push_str(&ac.ident.to_string());
                        out.push('=');
                        format_const_expr_key(&ac.value, out);
                    }
                    syn::GenericArgument::Constraint(c) => {
                        out.push_str(&c.ident.to_string());
                    }
                    syn::GenericArgument::Lifetime(_) => {}
                    _ => out.push('_'),
                }
            }
            if wrote_any {
                out.push('>');
            }
        }
        syn::PathArguments::Parenthesized(pa) => {
            out.push('(');
            for (idx, input) in pa.inputs.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                format_type_key(input, out);
            }
            out.push(')');
            if let syn::ReturnType::Type(_, ret_ty) = &pa.output {
                out.push_str("->");
                format_type_key(ret_ty, out);
            }
        }
    }
}

pub(super) fn impl_trait_and_self_key(imp: &ItemImpl) -> Option<(Option<String>, String)> {
    let self_ty = type_root_ident(&imp.self_ty)?;
    let trait_name = imp.trait_.as_ref().and_then(|(_, path, _)| {
        path.segments.last().map(|s| {
            let mut key = String::new();
            format_path_segment_key(s, &mut key);
            key
        })
    });
    Some((trait_name, self_ty))
}

pub(super) fn collect_prod_impl_methods(
    items: &[Item],
    outcomes: &[CfgOutcome],
) -> HashSet<OwnedPair> {
    let mut prod_methods = HashSet::new();
    for (item, outcome) in items.iter().zip(outcomes) {
        if outcome.is_false_in_prod() {
            continue;
        }
        if let Item::Impl(imp) = item
            && let Some((_, self_ty)) = impl_trait_and_self_key(imp)
        {
            let shared_self_ty: Rc<str> = Rc::from(self_ty);
            for ii in &imp.items {
                if let Ok(ii_outcome) = eval_attrs_cfg(impl_item_attrs(ii))
                    && !ii_outcome.is_false_in_prod()
                    && let ImplItem::Fn(m) = ii
                {
                    prod_methods.insert(OwnedPair(
                        Rc::clone(&shared_self_ty),
                        m.sig.ident.to_string().into_boxed_str(),
                    ));
                }
            }
        }
    }
    prod_methods
}

pub(super) fn check_item_slice_shadowing(
    items: &[Item],
    outcomes: &[CfgOutcome],
) -> Result<(), String> {
    let refs: Vec<&Item> = items.iter().collect();
    check_item_ref_slice_shadowing(&refs, outcomes)
}

#[derive(Default)]
struct ProdSymbolSets {
    fns: HashSet<String>,
    values: HashSet<String>,
    types: HashSet<String>,
    traits: HashSet<String>,
    mods: HashSet<String>,
    impls: HashMap<String, (HashSet<String>, HashSet<String>)>,
}

fn collect_prod_symbols(items: &[&Item], outcomes: &[CfgOutcome]) -> ProdSymbolSets {
    let mut prod = ProdSymbolSets::default();
    for (&item, outcome) in items.iter().zip(outcomes) {
        if outcome.is_false_in_prod() {
            continue;
        }
        match item {
            Item::Fn(f) => {
                prod.fns.insert(f.sig.ident.to_string());
            }
            Item::Const(c) => {
                prod.values.insert(c.ident.to_string());
            }
            Item::Static(s) => {
                prod.values.insert(s.ident.to_string());
            }
            Item::Struct(s) => {
                prod.types.insert(s.ident.to_string());
            }
            Item::Enum(e) => {
                prod.types.insert(e.ident.to_string());
            }
            Item::Union(u) => {
                prod.types.insert(u.ident.to_string());
            }
            Item::Type(t) => {
                prod.types.insert(t.ident.to_string());
            }
            Item::Trait(tr) => {
                prod.traits.insert(tr.ident.to_string());
            }
            Item::TraitAlias(ta) => {
                prod.traits.insert(ta.ident.to_string());
            }
            Item::Mod(m) => {
                prod.mods.insert(m.ident.to_string());
            }
            Item::Impl(imp) => {
                if let Some((trait_opt, self_ty)) = impl_trait_and_self_key(imp) {
                    let (traits, methods) = prod.impls.entry(self_ty).or_default();
                    if let Some(tr) = trait_opt {
                        traits.insert(tr);
                    }
                    for ii in &imp.items {
                        if let Ok(ii_outcome) = eval_attrs_cfg(impl_item_attrs(ii))
                            && !ii_outcome.is_false_in_prod()
                            && let ImplItem::Fn(m) = ii
                        {
                            methods.insert(m.sig.ident.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    prod
}

fn check_test_item_shadowing(item: &Item, prod: &ProdSymbolSets) -> Result<(), String> {
    match item {
        Item::Fn(f) => {
            let name = f.sig.ident.to_string();
            if prod.fns.contains(&name) || prod.values.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف دالة `#[cfg(test)] fn {name}` تظلّل الدالة الإنتاجية بالاسم نفسه."
                ));
            }
        }
        Item::Const(c) => {
            let name = c.ident.to_string();
            if prod.values.contains(&name) || prod.fns.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {name}` يظلّل رمزًا إنتاجيًا بالاسم نفسه."
                ));
            }
        }
        Item::Static(s) => {
            let name = s.ident.to_string();
            if prod.values.contains(&name) || prod.fns.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف عنصر `#[cfg(test)] static {name}` يظلّل رمزًا إنتاجيًا بالاسم نفسه."
                ));
            }
        }
        Item::Struct(s) => {
            let name = s.ident.to_string();
            if prod.types.contains(&name) || prod.traits.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف بنية `#[cfg(test)] struct {name}` تظلّل نوعًا إنتاجيًا بالاسم نفسه."
                ));
            }
        }
        Item::Enum(e) => {
            let name = e.ident.to_string();
            if prod.types.contains(&name) || prod.traits.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف تعداد `#[cfg(test)] enum {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                ));
            }
        }
        Item::Union(u) => {
            let name = u.ident.to_string();
            if prod.types.contains(&name) || prod.traits.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اتحاد `#[cfg(test)] union {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                ));
            }
        }
        Item::Type(t) => {
            let name = t.ident.to_string();
            if prod.types.contains(&name) || prod.traits.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اسم بديل `#[cfg(test)] type {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                ));
            }
        }
        Item::Trait(tr) => {
            let name = tr.ident.to_string();
            if prod.traits.contains(&name) || prod.types.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة `#[cfg(test)] trait {name}` تظلّل سمة إنتاجية بالاسم نفسه."
                ));
            }
        }
        Item::TraitAlias(ta) => {
            let name = ta.ident.to_string();
            if prod.traits.contains(&name) || prod.types.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة بديلة `#[cfg(test)] trait {name}` تظلّل سمة إنتاجية بالاسم نفسه."
                ));
            }
        }
        Item::Mod(m) => {
            let name = m.ident.to_string();
            if prod.mods.contains(&name) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف وحدة `#[cfg(test)] mod {name}` تظلّل وحدة إنتاجية بالاسم نفسه."
                ));
            }
        }
        Item::Impl(imp) => {
            if let Some((trait_opt, self_ty)) = impl_trait_and_self_key(imp)
                && let Some((traits, methods)) = prod.impls.get(&self_ty)
            {
                if let Some(tr) = trait_opt {
                    if traits.contains(&tr) {
                        return Err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف `#[cfg(test)] impl {tr} for {self_ty}` يظلّل تطبيقًا إنتاجيًا."
                        ));
                    }
                } else {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            let mname = m.sig.ident.to_string();
                            if methods.contains(&mname) {
                                return Err(format!(
                                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {self_ty}::{mname}` يظلّل أسلوبًا إنتاجيًا."
                                ));
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn check_item_ref_slice_shadowing(
    items: &[&Item],
    outcomes: &[CfgOutcome],
) -> Result<(), String> {
    let prod = collect_prod_symbols(items, outcomes);
    for (&item, outcome) in items.iter().zip(outcomes) {
        if outcome.is_test_only() {
            check_test_item_shadowing(item, &prod)?;
        }
    }
    Ok(())
}

pub(in crate::ast) use crate::shared::item_attrs;

pub(super) fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

pub(super) fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

pub(super) fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(i) => &i.attrs,
        ForeignItem::Static(i) => &i.attrs,
        ForeignItem::Type(i) => &i.attrs,
        ForeignItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

pub(in crate::ast) fn stmt_attrs(stmt: &Stmt) -> &[Attribute] {
    match stmt {
        Stmt::Local(l) => &l.attrs,
        Stmt::Item(item) => item_attrs(item),
        Stmt::Expr(expr, _) => expr_attrs(expr),
        Stmt::Macro(m) => &m.attrs,
    }
}

pub(in crate::ast) fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}
