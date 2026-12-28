//! تدقيق بوابات `unsafe fn` الآمنة مع اجتياز `impl Trait` و`dyn Trait` وفك الأسماء المستعارة المحلية.

use std::collections::HashSet;

use crate::ast::cfg::attrs_is_test_only;
use crate::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use crate::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use crate::shared::LocalTypeResolver;

use super::SafetyAuditFinding;

/// علامة تعريفية ثابتة داخل وصف المخالفة لتمييز بوابات `unsafe fn` الآمنة.
pub const SAFE_UNSAFE_FN_TRAMPOLINE_TAG: &str = "[safe-unsafe-fn-trampoline]";

fn path_contains_unsafe_bare_fn(
    path: &syn::Path,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    path.segments.iter().any(|s| match &s.arguments {
        syn::PathArguments::AngleBracketed(ab) => ab.args.iter().any(|a| match a {
            syn::GenericArgument::Type(i) => {
                type_contains_unsafe_bare_fn(i, mod_path, resolver, visiting)
            }
            syn::GenericArgument::AssocType(at) => {
                type_contains_unsafe_bare_fn(&at.ty, mod_path, resolver, visiting)
            }
            _ => false,
        }),
        syn::PathArguments::Parenthesized(p) => {
            p.inputs
                .iter()
                .any(|i| type_contains_unsafe_bare_fn(i, mod_path, resolver, visiting))
                || matches!(&p.output, syn::ReturnType::Type(_, r) if type_contains_unsafe_bare_fn(r, mod_path, resolver, visiting))
        }
        syn::PathArguments::None => false,
    })
}

fn bound_contains_unsafe_bare_fn(
    bound: &syn::TypeParamBound,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    matches!(
        bound,
        syn::TypeParamBound::Trait(tb)
            if path_contains_unsafe_bare_fn(&tb.path, mod_path, resolver, visiting)
    )
}

fn type_contains_unsafe_bare_fn(
    ty: &syn::Type,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    if let Some((alias, def_mod, target)) =
        resolver.resolve_alias_type_in_scope_with_mod(ty, mod_path, visiting)
    {
        let hit = type_contains_unsafe_bare_fn(target.as_ref(), def_mod, resolver, visiting);
        visiting.remove(&alias);
        if hit {
            return true;
        }
    }
    match ty {
        syn::Type::BareFn(bf) => {
            bf.unsafety.is_some()
                || bf
                    .inputs
                    .iter()
                    .any(|a| type_contains_unsafe_bare_fn(&a.ty, mod_path, resolver, visiting))
                || matches!(&bf.output, syn::ReturnType::Type(_, r) if type_contains_unsafe_bare_fn(r, mod_path, resolver, visiting))
        }
        syn::Type::Reference(r) => {
            type_contains_unsafe_bare_fn(&r.elem, mod_path, resolver, visiting)
        }
        syn::Type::Ptr(p) => type_contains_unsafe_bare_fn(&p.elem, mod_path, resolver, visiting),
        syn::Type::Slice(s) => type_contains_unsafe_bare_fn(&s.elem, mod_path, resolver, visiting),
        syn::Type::Array(a) => type_contains_unsafe_bare_fn(&a.elem, mod_path, resolver, visiting),
        syn::Type::Paren(p) => type_contains_unsafe_bare_fn(&p.elem, mod_path, resolver, visiting),
        syn::Type::Group(g) => type_contains_unsafe_bare_fn(&g.elem, mod_path, resolver, visiting),
        syn::Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_unsafe_bare_fn(e, mod_path, resolver, visiting)),
        syn::Type::ImplTrait(it) => it
            .bounds
            .iter()
            .any(|b| bound_contains_unsafe_bare_fn(b, mod_path, resolver, visiting)),
        syn::Type::TraitObject(to) => to
            .bounds
            .iter()
            .any(|b| bound_contains_unsafe_bare_fn(b, mod_path, resolver, visiting)),
        syn::Type::Path(tp) => {
            resolver.qself_matches_in_scope(tp, mod_path, visiting, &mut |q, v| {
                type_contains_unsafe_bare_fn(q, mod_path, resolver, v)
            }) || path_contains_unsafe_bare_fn(&tp.path, mod_path, resolver, visiting)
        }
        _ => false,
    }
}

fn check_sig_for_unsafe_fn_trampoline(
    sig: &syn::Signature,
    enclosing_generics: &[&syn::Generics],
    mod_path: &[String],
    resolver: &LocalTypeResolver<'_>,
    out: &mut Vec<SafetyAuditFinding>,
) {
    let generics_have_unsafe = |g: &syn::Generics| {
        LocalTypeResolver::any_generic_type_or_bound_in(
            g,
            |ty| type_contains_unsafe_bare_fn(ty, mod_path, resolver, &mut HashSet::new()),
            |bound| bound_contains_unsafe_bare_fn(bound, mod_path, resolver, &mut HashSet::new()),
        )
    };
    let bad = sig.unsafety.is_none()
        && (sig.inputs.iter().any(|i| {
            matches!(
                i,
                syn::FnArg::Typed(pt)
                    if type_contains_unsafe_bare_fn(&pt.ty, mod_path, resolver, &mut HashSet::new())
            )
        }) || generics_have_unsafe(&sig.generics)
            || enclosing_generics.iter().any(|g| generics_have_unsafe(g)));
    if bad {
        let s = sig.ident.span().start();
        let detail = format!(
            "{SAFE_UNSAFE_FN_TRAMPOLINE_TAG} انتهاك بوابة الأمان (السطر {}): الدالة الآمنة `{}` تقبل مؤشر `unsafe fn` عشوائيًا؛ استبدلها بواجهة تغليف مربوطة برمز قدرة ملموس.",
            s.line, sig.ident
        );
        out.push(SafetyAuditFinding {
            line: s.line,
            column: s.column,
            detail,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_nested_block(
    block: &syn::Block,
    enclosing: &[&syn::Generics],
    mod_path: &[String],
    skip_cfg_test: bool,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
    out: &mut Vec<SafetyAuditFinding>,
) {
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(syn::Stmt::Item(item)) => {
            let mut nested = enclosing.to_vec();
            walk_item_for_trampolines(
                item,
                &mut nested,
                mod_path,
                true,
                skip_cfg_test,
                parsed,
                resolver,
                out,
            );
            WalkAction::SkipChildren
        }
        AstEvent::Stmt(syn::Stmt::Macro(sm)) => {
            if !(skip_cfg_test && attrs_is_test_only(&sm.attrs)) {
                let mut nested = enclosing.to_vec();
                expand_macro_for_trampolines(
                    &sm.mac,
                    &mut nested,
                    mod_path,
                    skip_cfg_test,
                    parsed,
                    resolver,
                    out,
                );
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}

#[allow(clippy::too_many_arguments)]
fn expand_macro_for_trampolines(
    mac: &syn::Macro,
    enclosing: &mut Vec<&syn::Generics>,
    mod_path: &[String],
    skip_cfg_test: bool,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
    out: &mut Vec<SafetyAuditFinding>,
) {
    if mac.path.is_ident("macro_rules") {
        return;
    }
    for stream in parsed.macro_index().expand_invocation_streams(mac) {
        if let Ok(file) = syn::parse2::<syn::File>(stream) {
            let mut local_enclosing: Vec<&syn::Generics> = enclosing.to_vec();
            for item in &file.items {
                walk_item_for_trampolines(
                    item,
                    &mut local_enclosing,
                    mod_path,
                    true,
                    skip_cfg_test,
                    parsed,
                    resolver,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_item_for_trampolines<'a>(
    item: &'a syn::Item,
    enclosing: &mut Vec<&'a syn::Generics>,
    mod_path: &[String],
    descend_mods: bool,
    skip_cfg_test: bool,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
    out: &mut Vec<SafetyAuditFinding>,
) {
    if skip_cfg_test && attrs_is_test_only(crate::shared::item_attrs(item)) {
        return;
    }
    match item {
        syn::Item::Fn(f) => {
            check_sig_for_unsafe_fn_trampoline(&f.sig, enclosing, mod_path, resolver, out);
            walk_nested_block(
                &f.block,
                enclosing,
                mod_path,
                skip_cfg_test,
                parsed,
                resolver,
                out,
            );
        }
        syn::Item::Impl(imp) => {
            enclosing.push(&imp.generics);
            for ii in &imp.items {
                if let syn::ImplItem::Fn(m) = ii {
                    if skip_cfg_test && attrs_is_test_only(&m.attrs) {
                        continue;
                    }
                    check_sig_for_unsafe_fn_trampoline(&m.sig, enclosing, mod_path, resolver, out);
                    walk_nested_block(
                        &m.block,
                        enclosing,
                        mod_path,
                        skip_cfg_test,
                        parsed,
                        resolver,
                        out,
                    );
                }
            }
            enclosing.pop();
        }
        syn::Item::Trait(tr) => {
            enclosing.push(&tr.generics);
            for ti in &tr.items {
                if let syn::TraitItem::Fn(m) = ti {
                    if skip_cfg_test && attrs_is_test_only(&m.attrs) {
                        continue;
                    }
                    check_sig_for_unsafe_fn_trampoline(&m.sig, enclosing, mod_path, resolver, out);
                    if let Some(b) = &m.default {
                        walk_nested_block(
                            b,
                            enclosing,
                            mod_path,
                            skip_cfg_test,
                            parsed,
                            resolver,
                            out,
                        );
                    }
                }
            }
            enclosing.pop();
        }
        syn::Item::Mod(m) if descend_mods => {
            if let Some((_, items)) = &m.content {
                let mut child_path = mod_path.to_vec();
                child_path.push(crate::shared::strip_raw_ident(&m.ident));
                for sub in items {
                    walk_item_for_trampolines(
                        sub,
                        enclosing,
                        &child_path,
                        true,
                        skip_cfg_test,
                        parsed,
                        resolver,
                        out,
                    );
                }
            }
        }
        syn::Item::Macro(im) => {
            expand_macro_for_trampolines(
                &im.mac,
                enclosing,
                mod_path,
                skip_cfg_test,
                parsed,
                resolver,
                out,
            );
        }
        _ => {}
    }
}

/// يدقّق الدوال الآمنة لاكتشاف أي دالة تقبل مؤشر `unsafe fn` عشوائيًا (بوابة تمرير غير سليمة)،
/// بما في ذلك قيود المعاملات العامة المحيطة في `impl` و`trait` والدوال المولَّدة بالماكرو.
#[must_use]
pub fn audit_safe_unsafe_fn_trampolines_for_parsed(
    parsed: &ParsedSource,
) -> Vec<SafetyAuditFinding> {
    audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_safe_unsafe_fn_trampolines_for_parsed`].
#[must_use]
pub fn audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SafetyAuditFinding> {
    let resolver = parsed.local_type_resolver();
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        let mut enclosing = Vec::new();
        walk_item_for_trampolines(
            item,
            &mut enclosing,
            ctx.mod_path,
            false,
            skip_cfg_test,
            parsed,
            resolver,
            &mut findings,
        );
    });
    findings
}

/// يتحقق من خلو الشيفرة الإنتاجية من أي دالة آمنة تقبل مؤشر `unsafe fn`.
pub fn check_safe_unsafe_fn_trampolines(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    let first = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed)
        .into_iter()
        .next();
    first.map_or(Ok(()), |f| Err(f.detail))
}
