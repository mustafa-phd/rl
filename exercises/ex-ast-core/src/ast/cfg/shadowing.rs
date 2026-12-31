//! فحص تظليل `#[cfg(test)]` عبر العناصر ومفاتيح البحث الزوجية المستعارة بلا تخصيص (`PairKey`).

mod attrs;
pub(in crate::ast) use attrs::{expr_attrs, stmt_attrs};
pub(super) use attrs::{foreign_item_attrs, impl_item_attrs, trait_item_attrs};

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use syn::{Expr, ImplItem, Item, ItemImpl};

use super::super::type_root_ident;
use super::{CfgOutcome, eval_attrs_cfg};
use crate::shared::{ident_in_string_set, ident_to_owned, push_ident};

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
                push_ident(&seg.ident, out);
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
    push_ident(&seg.ident, out);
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
                        push_ident(&at.ident, out);
                        out.push('=');
                        format_type_key(&at.ty, out);
                    }
                    syn::GenericArgument::AssocConst(ac) => {
                        push_ident(&ac.ident, out);
                        out.push('=');
                        format_const_expr_key(&ac.value, out);
                    }
                    syn::GenericArgument::Constraint(c) => {
                        push_ident(&c.ident, out);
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
    let self_ty = crate::ast::ident_name(type_root_ident(&imp.self_ty)?);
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
                        ident_to_owned(&m.sig.ident).into_boxed_str(),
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
                prod.fns.insert(ident_to_owned(&f.sig.ident));
            }
            Item::Const(c) => {
                prod.values.insert(ident_to_owned(&c.ident));
            }
            Item::Static(s) => {
                prod.values.insert(ident_to_owned(&s.ident));
            }
            Item::Struct(s) => {
                prod.types.insert(ident_to_owned(&s.ident));
            }
            Item::Enum(e) => {
                prod.types.insert(ident_to_owned(&e.ident));
            }
            Item::Union(u) => {
                prod.types.insert(ident_to_owned(&u.ident));
            }
            Item::Type(t) => {
                prod.types.insert(ident_to_owned(&t.ident));
            }
            Item::Trait(tr) => {
                prod.traits.insert(ident_to_owned(&tr.ident));
            }
            Item::TraitAlias(ta) => {
                prod.traits.insert(ident_to_owned(&ta.ident));
            }
            Item::Mod(m) => {
                prod.mods.insert(ident_to_owned(&m.ident));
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
                            methods.insert(ident_to_owned(&m.sig.ident));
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
            if ident_in_string_set(&f.sig.ident, &prod.fns)
                || ident_in_string_set(&f.sig.ident, &prod.values)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف دالة `#[cfg(test)] fn {}` تظلّل الدالة الإنتاجية بالاسم نفسه.",
                    f.sig.ident
                ));
            }
        }
        Item::Const(c) => {
            if ident_in_string_set(&c.ident, &prod.values)
                || ident_in_string_set(&c.ident, &prod.fns)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {}` يظلّل رمزًا إنتاجيًا بالاسم نفسه.",
                    c.ident
                ));
            }
        }
        Item::Static(s) => {
            if ident_in_string_set(&s.ident, &prod.values)
                || ident_in_string_set(&s.ident, &prod.fns)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف عنصر `#[cfg(test)] static {}` يظلّل رمزًا إنتاجيًا بالاسم نفسه.",
                    s.ident
                ));
            }
        }
        Item::Struct(s) => {
            if ident_in_string_set(&s.ident, &prod.types)
                || ident_in_string_set(&s.ident, &prod.traits)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف بنية `#[cfg(test)] struct {}` تظلّل نوعًا إنتاجيًا بالاسم نفسه.",
                    s.ident
                ));
            }
        }
        Item::Enum(e) => {
            if ident_in_string_set(&e.ident, &prod.types)
                || ident_in_string_set(&e.ident, &prod.traits)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف تعداد `#[cfg(test)] enum {}` يظلّل نوعًا إنتاجيًا بالاسم نفسه.",
                    e.ident
                ));
            }
        }
        Item::Union(u) => {
            if ident_in_string_set(&u.ident, &prod.types)
                || ident_in_string_set(&u.ident, &prod.traits)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اتحاد `#[cfg(test)] union {}` يظلّل نوعًا إنتاجيًا بالاسم نفسه.",
                    u.ident
                ));
            }
        }
        Item::Type(t) => {
            if ident_in_string_set(&t.ident, &prod.types)
                || ident_in_string_set(&t.ident, &prod.traits)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اسم بديل `#[cfg(test)] type {}` يظلّل نوعًا إنتاجيًا بالاسم نفسه.",
                    t.ident
                ));
            }
        }
        Item::Trait(tr) => {
            if ident_in_string_set(&tr.ident, &prod.traits)
                || ident_in_string_set(&tr.ident, &prod.types)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة `#[cfg(test)] trait {}` تظلّل سمة إنتاجية بالاسم نفسه.",
                    tr.ident
                ));
            }
        }
        Item::TraitAlias(ta) => {
            if ident_in_string_set(&ta.ident, &prod.traits)
                || ident_in_string_set(&ta.ident, &prod.types)
            {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة بديلة `#[cfg(test)] trait {}` تظلّل سمة إنتاجية بالاسم نفسه.",
                    ta.ident
                ));
            }
        }
        Item::Mod(m) => {
            if ident_in_string_set(&m.ident, &prod.mods) {
                return Err(format!(
                    "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف وحدة `#[cfg(test)] mod {}` تظلّل وحدة إنتاجية بالاسم نفسه.",
                    m.ident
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
                        if let ImplItem::Fn(m) = ii
                            && ident_in_string_set(&m.sig.ident, methods)
                        {
                            return Err(format!(
                                "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {self_ty}::{}` يظلّل أسلوبًا إنتاجيًا.",
                                m.sig.ident
                            ));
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
