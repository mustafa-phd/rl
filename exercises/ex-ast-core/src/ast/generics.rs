//! فحص قيود السمات والقيود عالية الرتبة (HRTB) في تواقيع الدوال.

use syn::{FnArg, GenericParam, Signature, Type, TypeParamBound, WherePredicate};

use super::walker::{AstEvent, any_in_signature};

/// يتحقق من وجود قيد عالي الرتبة (HRTB) مثل `for<'r> FromRow<'r>` في توقيع الدالة.
pub(super) fn sig_has_hrtb_trait_bound(sig: &Signature, trait_name: &str) -> bool {
    any_in_signature(sig, |ev| {
        let AstEvent::TypeParamBound(TypeParamBound::Trait(tb)) = ev else {
            return false;
        };
        tb.lifetimes.as_ref().is_some_and(|lt| {
            lt.lifetimes
                .iter()
                .any(|gp| matches!(gp, GenericParam::Lifetime(_)))
        }) && tb
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == trait_name)
    })
}

/// يتحقق بشكل مستقل عن الترتيب من وجود جميع قيود السمات المطلوبة (ومدة `'static` اختياريًا)
/// على أحد معاملات النوع في التوقيع (سواء ضمن قائمة المعاملات العامة، أو جملة `where`، أو `impl Trait`).
pub(super) fn sig_has_type_param_bounds(
    sig: &Signature,
    required_traits: &[&str],
    require_static: bool,
) -> bool {
    let bounds_satisfy = |bounds: &[&TypeParamBound]| -> bool {
        let has_all_traits = required_traits.iter().all(|req| {
            bounds.iter().any(|b| match b {
                TypeParamBound::Trait(tb) => {
                    tb.path.segments.last().is_some_and(|seg| seg.ident == req)
                }
                _ => false,
            })
        });
        let has_static = !require_static
            || bounds.iter().any(|b| match b {
                TypeParamBound::Lifetime(lt) => lt.ident == "static",
                _ => false,
            });
        has_all_traits && has_static
    };

    // 1) فحص كل معامل نوع عام (بدمج قيوده المضمَّنة وقيود `where` الخاصة به)
    for gp in &sig.generics.params {
        let GenericParam::Type(tp) = gp else {
            continue;
        };
        let mut combined: Vec<&TypeParamBound> = tp.bounds.iter().collect();
        if let Some(wc) = &sig.generics.where_clause {
            for pred in &wc.predicates {
                if let WherePredicate::Type(pt) = pred
                    && let Type::Path(tp_path) = &pt.bounded_ty
                    && tp_path.qself.is_none()
                    && tp_path.path.is_ident(&tp.ident)
                {
                    combined.extend(pt.bounds.iter());
                }
            }
        }
        if bounds_satisfy(&combined) {
            return true;
        }
    }

    // 2) فحص معاملات `impl Trait` (مباشرةً أو خلف `&` / `&mut` / أقواس)
    fn check_impl_trait_ty(
        ty: &Type,
        bounds_satisfy: &impl Fn(&[&TypeParamBound]) -> bool,
    ) -> bool {
        match ty {
            Type::ImplTrait(it) => {
                let collected: Vec<&TypeParamBound> = it.bounds.iter().collect();
                bounds_satisfy(&collected)
            }
            Type::Reference(r) => check_impl_trait_ty(&r.elem, bounds_satisfy),
            Type::Paren(p) => check_impl_trait_ty(&p.elem, bounds_satisfy),
            Type::Group(g) => check_impl_trait_ty(&g.elem, bounds_satisfy),
            _ => false,
        }
    }

    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && check_impl_trait_ty(&pt.ty, &bounds_satisfy)
        {
            return true;
        }
    }

    false
}

/// يجتاز جميع تواقيع الدوال والأساليب داخل الملف (بما فيها العناصر المتداخلة داخل الوحدات والكتل)
/// مع تمرير شريحة المعاملات العامة المحيطة (`Item::Impl.generics` و`Item::Trait.generics`).
pub fn walk_fns_with_enclosing_generics(
    file: &syn::File,
    on_fn: &mut impl FnMut(&Signature, &[&syn::Generics]),
) {
    fn walk_block(
        block: &syn::Block,
        enclosing: &[&syn::Generics],
        on_fn: &mut impl FnMut(&Signature, &[&syn::Generics]),
    ) {
        let _ = super::walker::walk_block_prunable(block, true, |ev, _| {
            if let AstEvent::Stmt(syn::Stmt::Item(item)) = ev {
                let mut nested: Vec<&syn::Generics> = enclosing.to_vec();
                walk_item(item, &mut nested, on_fn);
                super::walker::WalkAction::SkipChildren
            } else {
                super::walker::WalkAction::Continue
            }
        });
    }

    fn walk_item<'a>(
        item: &'a syn::Item,
        enclosing: &mut Vec<&'a syn::Generics>,
        on_fn: &mut impl FnMut(&Signature, &[&syn::Generics]),
    ) {
        match item {
            syn::Item::Fn(f) => {
                on_fn(&f.sig, enclosing);
                walk_block(&f.block, enclosing, on_fn);
            }
            syn::Item::Impl(imp) => {
                enclosing.push(&imp.generics);
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(m) = ii {
                        on_fn(&m.sig, enclosing);
                        walk_block(&m.block, enclosing, on_fn);
                    }
                }
                enclosing.pop();
            }
            syn::Item::Trait(tr) => {
                enclosing.push(&tr.generics);
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti {
                        on_fn(&m.sig, enclosing);
                        if let Some(b) = &m.default {
                            walk_block(b, enclosing, on_fn);
                        }
                    }
                }
                enclosing.pop();
            }
            syn::Item::Mod(m) => {
                if let Some((_, items)) = &m.content {
                    for sub in items {
                        walk_item(sub, enclosing, on_fn);
                    }
                }
            }
            _ => {}
        }
    }

    let mut enclosing = Vec::new();
    for item in &file.items {
        walk_item(item, &mut enclosing, on_fn);
    }
}
