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

pub(super) fn impl_trait_and_self_key(imp: &ItemImpl) -> Option<(Option<String>, String)> {
    let self_ty = type_root_ident(&imp.self_ty)?;
    let trait_name = imp
        .trait_
        .as_ref()
        .and_then(|(_, path, _)| path.segments.last().map(|s| s.ident.to_string()));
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

pub(super) fn check_item_ref_slice_shadowing(
    items: &[&Item],
    outcomes: &[CfgOutcome],
) -> Result<(), String> {
    let mut prod_fns = HashSet::new();
    let mut prod_values = HashSet::new();
    let mut prod_types = HashSet::new();
    let mut prod_traits = HashSet::new();
    let mut prod_mods = HashSet::new();
    let mut prod_impls: HashMap<String, (HashSet<String>, HashSet<String>)> = HashMap::new();

    for (&item, outcome) in items.iter().zip(outcomes) {
        if outcome.is_false_in_prod() {
            continue;
        }
        match item {
            Item::Fn(f) => {
                prod_fns.insert(f.sig.ident.to_string());
            }
            Item::Const(c) => {
                prod_values.insert(c.ident.to_string());
            }
            Item::Static(s) => {
                prod_values.insert(s.ident.to_string());
            }
            Item::Struct(s) => {
                prod_types.insert(s.ident.to_string());
            }
            Item::Enum(e) => {
                prod_types.insert(e.ident.to_string());
            }
            Item::Union(u) => {
                prod_types.insert(u.ident.to_string());
            }
            Item::Type(t) => {
                prod_types.insert(t.ident.to_string());
            }
            Item::Trait(tr) => {
                prod_traits.insert(tr.ident.to_string());
            }
            Item::TraitAlias(ta) => {
                prod_traits.insert(ta.ident.to_string());
            }
            Item::Mod(m) => {
                prod_mods.insert(m.ident.to_string());
            }
            Item::Impl(imp) => {
                if let Some((trait_opt, self_ty)) = impl_trait_and_self_key(imp) {
                    let (traits, methods) = prod_impls.entry(self_ty).or_default();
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

    for (&item, outcome) in items.iter().zip(outcomes) {
        if !outcome.is_test_only() {
            continue;
        }
        match item {
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                if prod_fns.contains(&name) || prod_values.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف دالة `#[cfg(test)] fn {name}` تظلّل الدالة الإنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::Const(c) => {
                let name = c.ident.to_string();
                if prod_values.contains(&name) || prod_fns.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {name}` يظلّل رمزًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Static(s) => {
                let name = s.ident.to_string();
                if prod_values.contains(&name) || prod_fns.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف عنصر `#[cfg(test)] static {name}` يظلّل رمزًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Struct(s) => {
                let name = s.ident.to_string();
                if prod_types.contains(&name) || prod_traits.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف بنية `#[cfg(test)] struct {name}` تظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Enum(e) => {
                let name = e.ident.to_string();
                if prod_types.contains(&name) || prod_traits.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف تعداد `#[cfg(test)] enum {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Union(u) => {
                let name = u.ident.to_string();
                if prod_types.contains(&name) || prod_traits.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اتحاد `#[cfg(test)] union {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                if prod_types.contains(&name) || prod_traits.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اسم بديل `#[cfg(test)] type {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Trait(tr) => {
                let name = tr.ident.to_string();
                if prod_traits.contains(&name) || prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة `#[cfg(test)] trait {name}` تظلّل سمة إنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::TraitAlias(ta) => {
                let name = ta.ident.to_string();
                if prod_traits.contains(&name) || prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة بديلة `#[cfg(test)] trait {name}` تظلّل سمة إنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::Mod(m) => {
                let name = m.ident.to_string();
                if prod_mods.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف وحدة `#[cfg(test)] mod {name}` تظلّل وحدة إنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::Impl(imp) => {
                if let Some((trait_opt, self_ty)) = impl_trait_and_self_key(imp)
                    && let Some((traits, methods)) = prod_impls.get(&self_ty)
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
    }

    Ok(())
}

pub(in crate::ast) fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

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

pub(super) fn stmt_attrs(stmt: &Stmt) -> &[Attribute] {
    match stmt {
        Stmt::Local(l) => &l.attrs,
        Stmt::Item(item) => item_attrs(item),
        Stmt::Expr(expr, _) => expr_attrs(expr),
        Stmt::Macro(m) => &m.attrs,
    }
}

pub(super) fn expr_attrs(expr: &Expr) -> &[Attribute] {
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
