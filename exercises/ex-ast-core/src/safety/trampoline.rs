//! تدقيق بوابات `unsafe fn` الآمنة مع اجتياز `impl Trait` و`dyn Trait` وفك الأسماء المستعارة المحلية.

use std::collections::HashSet;

use crate::ast::ParsedSource;
use crate::ast::walker::{AstEvent, any_in_file};
use crate::shared::LocalTypeResolver;

use super::SafetyAuditFinding;

/// علامة تعريفية ثابتة داخل وصف المخالفة لتمييز بوابات `unsafe fn` الآمنة.
pub const SAFE_UNSAFE_FN_TRAMPOLINE_TAG: &str = "[safe-unsafe-fn-trampoline]";

fn path_contains_unsafe_bare_fn(
    path: &syn::Path,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    path.segments.iter().any(|s| match &s.arguments {
        syn::PathArguments::AngleBracketed(ab) => ab.args.iter().any(|a| match a {
            syn::GenericArgument::Type(i) => type_contains_unsafe_bare_fn(i, resolver, visiting),
            syn::GenericArgument::AssocType(at) => {
                type_contains_unsafe_bare_fn(&at.ty, resolver, visiting)
            }
            _ => false,
        }),
        syn::PathArguments::Parenthesized(p) => {
            p.inputs
                .iter()
                .any(|i| type_contains_unsafe_bare_fn(i, resolver, visiting))
                || matches!(&p.output, syn::ReturnType::Type(_, r) if type_contains_unsafe_bare_fn(r, resolver, visiting))
        }
        syn::PathArguments::None => false,
    })
}

fn bound_contains_unsafe_bare_fn(
    bound: &syn::TypeParamBound,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    matches!(
        bound,
        syn::TypeParamBound::Trait(tb)
            if path_contains_unsafe_bare_fn(&tb.path, resolver, visiting)
    )
}

fn type_contains_unsafe_bare_fn(
    ty: &syn::Type,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    if let Some((alias, target)) = resolver.resolve_alias_path(ty, visiting) {
        let hit = type_contains_unsafe_bare_fn(target, resolver, visiting);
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
                    .any(|a| type_contains_unsafe_bare_fn(&a.ty, resolver, visiting))
                || matches!(&bf.output, syn::ReturnType::Type(_, r) if type_contains_unsafe_bare_fn(r, resolver, visiting))
        }
        syn::Type::Reference(r) => type_contains_unsafe_bare_fn(&r.elem, resolver, visiting),
        syn::Type::Ptr(p) => type_contains_unsafe_bare_fn(&p.elem, resolver, visiting),
        syn::Type::Slice(s) => type_contains_unsafe_bare_fn(&s.elem, resolver, visiting),
        syn::Type::Array(a) => type_contains_unsafe_bare_fn(&a.elem, resolver, visiting),
        syn::Type::Paren(p) => type_contains_unsafe_bare_fn(&p.elem, resolver, visiting),
        syn::Type::Group(g) => type_contains_unsafe_bare_fn(&g.elem, resolver, visiting),
        syn::Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_unsafe_bare_fn(e, resolver, visiting)),
        syn::Type::ImplTrait(it) => it
            .bounds
            .iter()
            .any(|b| bound_contains_unsafe_bare_fn(b, resolver, visiting)),
        syn::Type::TraitObject(to) => to
            .bounds
            .iter()
            .any(|b| bound_contains_unsafe_bare_fn(b, resolver, visiting)),
        syn::Type::Path(tp) => {
            resolver.qself_matches(tp, visiting, &mut |q, v| {
                type_contains_unsafe_bare_fn(q, resolver, v)
            }) || path_contains_unsafe_bare_fn(&tp.path, resolver, visiting)
        }
        _ => false,
    }
}

fn check_sig_for_unsafe_fn_trampoline(
    sig: &syn::Signature,
    resolver: &LocalTypeResolver<'_>,
    out: &mut Vec<SafetyAuditFinding>,
) {
    let bad = sig.unsafety.is_none()
        && (sig.inputs.iter().any(|i| {
            matches!(
                i,
                syn::FnArg::Typed(pt)
                    if type_contains_unsafe_bare_fn(&pt.ty, resolver, &mut HashSet::new())
            )
        }) || LocalTypeResolver::any_generic_type_or_bound_in(
            &sig.generics,
            |ty| type_contains_unsafe_bare_fn(ty, resolver, &mut HashSet::new()),
            |bound| bound_contains_unsafe_bare_fn(bound, resolver, &mut HashSet::new()),
        ));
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

/// يدقّق الدوال الآمنة لاكتشاف أي دالة تقبل مؤشر `unsafe fn` عشوائيًا (بوابة تمرير غير سليمة).
#[must_use]
pub fn audit_safe_unsafe_fn_trampolines_for_parsed(
    parsed: &ParsedSource,
) -> Vec<SafetyAuditFinding> {
    let resolver = LocalTypeResolver::from_file(parsed.file());
    let mut findings = Vec::new();
    let _ = any_in_file(parsed.file(), |ev| {
        match ev {
            AstEvent::ItemFn(f) => {
                check_sig_for_unsafe_fn_trampoline(&f.sig, &resolver, &mut findings);
            }
            AstEvent::ImplItemFn(f) => {
                check_sig_for_unsafe_fn_trampoline(&f.sig, &resolver, &mut findings);
            }
            AstEvent::TraitItemFn(f) => {
                check_sig_for_unsafe_fn_trampoline(&f.sig, &resolver, &mut findings);
            }
            _ => {}
        }
        false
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
