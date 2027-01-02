//! مدقّق مدد الصلاحية غير المقيدة (`Unbounded Lifetimes`) على دوال `pub unsafe fn` عبر `syn` 2 AST.
//!
//! يرصد أي دالة عامة `pub unsafe fn` (حرّة أو أسلوبًا داخل `impl`) تُرجع مرجعًا أو نوعًا يحمل
//! مدة صلاحية `'a` غير مرتبطة بأي مرجع مُدخل أو بنوع `Self`، ما يسمح للمستدعي بترقيتها
//! صامتًا إلى `'static` (ثغرة Use-After-Free).
//! يقبل التواقيع المحصّنة بإغلاقات الرتبة العليا (`for<'a> FnOnce(&'a ...) -> R`) والدوال
//! التي تقرن مدة الصلاحية بمرجع مُدخل أو بعمر مرتبط بـ `Self` أو بـ `'static`.

mod collect;
use collect::{collect_input_lifetimes, collect_return_lifetimes, record_bound_lt};

use std::collections::HashSet;

use syn::{
    FnArg, GenericParam, Generics, ImplItem, Item, ItemFn, ReturnType, Signature, TraitItem, Type,
    Visibility, WherePredicate,
};

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};

/// مخالفة واحدة لدالة `pub unsafe fn` تُرجع مدة صلاحية غير مقيدة بمدخلاتها.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnboundedLifetimeFinding {
    /// رقم السطر (1-based).
    pub line: usize,
    /// اسم الدالة أو الأسلوب المخالف.
    pub item_name: String,
    /// مدة الصلاحية غير المقيدة في نوع الإرجاع (مثل `'a` أو `'_`).
    pub lifetime: String,
    /// وصف تفصيلي للمخالفة.
    pub detail: String,
}

/// يدقّق جميع دوال وأساليب `pub unsafe fn` (وكذلك `unsafe fn` داخل `impl Trait for T`
/// والدوال الافتراضية داخل `trait`) في [`ParsedSource`] لرصد مدد الصلاحية غير المقيدة
/// في نوع الإرجاع، بما في ذلك العناصر داخل الماكروات و`include!` و`#[path = ...]`.
#[must_use]
pub fn audit_unbounded_unsafe_lifetimes(parsed: &ParsedSource) -> Vec<UnboundedLifetimeFinding> {
    let mut findings = Vec::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, _ctx| match item {
            Item::Fn(ItemFn { vis, sig, .. }) => {
                if matches!(vis, Visibility::Public(_)) && sig.unsafety.is_some() {
                    ex_ast_core::shared::with_raw_ident(&sig.ident, |name| {
                        check_unsafe_fn_sig(name, sig, None, None, &mut findings);
                    });
                }
            }
            Item::Impl(imp) => {
                let is_trait_impl = imp.trait_.is_some();
                let type_name = ex_ast_core::shared::last_type_ident(&imp.self_ty)
                    .map(ex_ast_core::shared::ident_to_owned);
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && (is_trait_impl || matches!(m.vis, Visibility::Public(_)))
                        && m.sig.unsafety.is_some()
                    {
                        match &type_name {
                            Some(ty) => {
                                let name = format!("{ty}::{}", m.sig.ident);
                                check_unsafe_fn_sig(
                                    &name,
                                    &m.sig,
                                    Some(&imp.generics),
                                    Some(&imp.self_ty),
                                    &mut findings,
                                );
                            }
                            None => {
                                ex_ast_core::shared::with_raw_ident(&m.sig.ident, |name| {
                                    check_unsafe_fn_sig(
                                        name,
                                        &m.sig,
                                        Some(&imp.generics),
                                        Some(&imp.self_ty),
                                        &mut findings,
                                    );
                                });
                            }
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && m.default.is_some()
                        && m.sig.unsafety.is_some()
                    {
                        let name = format!("{}::{}", tr.ident, m.sig.ident);
                        check_unsafe_fn_sig(&name, &m.sig, Some(&tr.generics), None, &mut findings);
                    }
                }
            }
            _ => {}
        },
    );
    findings
}

/// يحلّل مصدر Rust 2024 ويتحقق من خلوّه من أي `pub unsafe fn` ذات مدة صلاحية غير مقيدة.
pub fn check_unbounded_unsafe_lifetimes(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    let findings = audit_unbounded_unsafe_lifetimes(&parsed);
    if let Some(first) = findings.into_iter().next() {
        return Err(first.detail);
    }
    Ok(())
}

fn check_unsafe_fn_sig(
    item_name: &str,
    sig: &Signature,
    parent_generics: Option<&Generics>,
    parent_self_ty: Option<&Type>,
    findings: &mut Vec<UnboundedLifetimeFinding>,
) {
    let ReturnType::Type(_, ret_ty) = &sig.output else {
        return;
    };

    let mut bound_lifetimes: HashSet<String> = HashSet::new();
    let mut has_elided_input_ref = false;
    let mut shadow_stack: Vec<String> = Vec::new();

    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(r) => {
                if let Some((_, opt_lt)) = &r.reference {
                    has_elided_input_ref = true;
                    if let Some(lt) = opt_lt {
                        record_bound_lt(lt, &shadow_stack, &mut bound_lifetimes);
                    }
                }
                if let Some(self_ty) = parent_self_ty {
                    collect_input_lifetimes(
                        self_ty,
                        &mut shadow_stack,
                        &mut bound_lifetimes,
                        &mut has_elided_input_ref,
                    );
                }
            }
            FnArg::Typed(pt) => {
                collect_input_lifetimes(
                    &pt.ty,
                    &mut shadow_stack,
                    &mut bound_lifetimes,
                    &mut has_elided_input_ref,
                );
            }
        }
    }

    // نشر قيود التطاول (`'bound: 'ret`): إذا كانت `'bound` مرتبطة بمدخل فإن `'ret` مقيدة بها.
    loop {
        let before = bound_lifetimes.len();
        propagate_outlives(&sig.generics, &mut bound_lifetimes);
        if let Some(pg) = parent_generics {
            propagate_outlives(pg, &mut bound_lifetimes);
        }
        if bound_lifetimes.len() == before {
            break;
        }
    }

    let mut ret_lifetimes: Vec<String> = Vec::new();
    let mut has_elided_ret_ref = false;
    collect_return_lifetimes(
        ret_ty,
        &mut shadow_stack,
        &mut ret_lifetimes,
        &mut has_elided_ret_ref,
    );

    let line = sig.ident.span().start().line;
    let start_len = findings.len();

    for lt in ret_lifetimes {
        if !bound_lifetimes.contains(&lt)
            && !findings.iter().skip(start_len).any(|f| f.lifetime == lt)
        {
            let detail = format!(
                "انتهاك سلامة مدد الصلاحية (السطر {line}): الدالة العامة `pub unsafe fn {item_name}` تُرجع مدة صلاحية غير مقيدة `{lt}` غير مرتبطة بأي مرجع مُدخل؛ استخدم إغلاقًا مقيّد النطاق `for<'a> FnOnce(&'a ...) -> R` أو اربط العمر بمرجع مُدخل."
            );
            findings.push(UnboundedLifetimeFinding {
                line,
                item_name: item_name.to_owned(),
                detail,
                lifetime: lt,
            });
        }
    }

    if has_elided_ret_ref && !has_elided_input_ref && bound_lifetimes.is_empty() {
        findings.push(UnboundedLifetimeFinding {
            line,
            item_name: item_name.to_owned(),
            lifetime: "'_".to_owned(),
            detail: format!(
                "انتهاك سلامة مدد الصلاحية (السطر {line}): الدالة العامة `pub unsafe fn {item_name}` تُرجع مرجعًا مختصرًا دون أي مرجع مُدخل يقيّد عمره."
            ),
        });
    }
}

fn propagate_outlives(generics: &Generics, bound: &mut HashSet<String>) {
    let mut changed = true;
    while changed {
        changed = false;
        for param in &generics.params {
            if let GenericParam::Lifetime(lp) = param {
                let lhs = format!("'{}", lp.lifetime.ident);
                if bound.contains(&lhs) {
                    for b in &lp.bounds {
                        let rhs = format!("'{}", b.ident);
                        if rhs != "'static" && rhs != "'_" && bound.insert(rhs) {
                            changed = true;
                        }
                    }
                }
            }
        }
        if let Some(wc) = &generics.where_clause {
            for pred in &wc.predicates {
                if let WherePredicate::Lifetime(lp) = pred {
                    let lhs = format!("'{}", lp.lifetime.ident);
                    if bound.contains(&lhs) {
                        for b in &lp.bounds {
                            let rhs = format!("'{}", b.ident);
                            if rhs != "'static" && rhs != "'_" && bound.insert(rhs) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }
}
