//! تدقيق بوابات `unsafe fn` الآمنة مع اجتياز `impl Trait` و`dyn Trait` وفك الأسماء المستعارة المحلية
//! وحقول البنى المغلّفة وماكروهات `impl`/`trait` وتخطّي شيفرة `#[cfg(any())]` الميتة.

mod stacks;

use proc_macro2::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};

use self::stacks::{ActiveMacroStack, EnclosingGenerics};
use crate::ast::cfg::{attrs_is_false_in_prod, attrs_is_test_only};
use crate::ast::macros::MAX_MACRO_RECURSION_DEPTH;
use crate::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use crate::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use crate::security::pointer::TypeCapabilityScanner;
use crate::shared::LocalTypeResolver;

use super::SafetyAuditFinding;

/// علامة تعريفية ثابتة داخل وصف المخالفة لتمييز بوابات `unsafe fn` الآمنة.
pub const SAFE_UNSAFE_FN_TRAMPOLINE_TAG: &str = "[safe-unsafe-fn-trampoline]";

fn check_sig_for_unsafe_fn_trampoline(
    sig: &syn::Signature,
    enclosing_generics: &EnclosingGenerics<'_>,
    impl_header_has_unsafe: bool,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'_>,
    out: &mut Vec<SafetyAuditFinding>,
) {
    let scanner = TypeCapabilityScanner::new(resolver);
    let generics_have_unsafe = |g: &syn::Generics| {
        LocalTypeResolver::any_generic_type_or_bound_in(
            g,
            |ty| scanner.type_contains_unsafe_bare_fn(ty, mod_path),
            |bound| scanner.bound_contains_unsafe_bare_fn(bound, mod_path),
        )
    };
    let bad = sig.unsafety.is_none()
        && (impl_header_has_unsafe
            || sig.inputs.iter().any(|i| {
                matches!(
                    i,
                    syn::FnArg::Typed(pt)
                        if scanner.type_contains_unsafe_bare_fn(&pt.ty, mod_path)
                )
            })
            || generics_have_unsafe(&sig.generics)
            || enclosing_generics.any(generics_have_unsafe));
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

struct TrampolineWalkCtx<'a> {
    skip_cfg_test: bool,
    parsed: &'a ParsedSource,
    resolver: &'a LocalTypeResolver<'a>,
    active_macros: ActiveMacroStack,
    out: Vec<SafetyAuditFinding>,
}

impl TrampolineWalkCtx<'_> {
    fn is_skipped(&self, attrs: &[syn::Attribute]) -> bool {
        attrs_is_false_in_prod(attrs) || (self.skip_cfg_test && attrs_is_test_only(attrs))
    }
}

fn wrap_tokens_in_block(kw: &str, name: &str, body: TokenStream) -> TokenStream {
    let mut ts = TokenStream::new();
    ts.extend([
        TokenTree::Ident(Ident::new(kw, Span::call_site())),
        TokenTree::Ident(Ident::new(name, Span::call_site())),
        TokenTree::Group(Group::new(Delimiter::Brace, body)),
    ]);
    ts
}

fn walk_nested_block(
    block: &syn::Block,
    enclosing: &EnclosingGenerics<'_>,
    mod_path: &mut Vec<String>,
    macro_depth: usize,
    ctx: &mut TrampolineWalkCtx<'_>,
) {
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(syn::Stmt::Item(item)) => {
            let mut nested = enclosing.reborrow();
            walk_item_for_trampolines(item, &mut nested, mod_path, true, macro_depth, ctx);
            WalkAction::SkipChildren
        }
        AstEvent::Stmt(syn::Stmt::Macro(sm)) => {
            if !ctx.is_skipped(&sm.attrs) {
                expand_macro_for_trampolines(&sm.mac, enclosing, mod_path, macro_depth, ctx);
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}

fn expand_macro_for_trampolines(
    mac: &syn::Macro,
    enclosing: &EnclosingGenerics<'_>,
    mod_path: &mut Vec<String>,
    macro_depth: usize,
    ctx: &mut TrampolineWalkCtx<'_>,
) {
    if mac.path.is_ident("macro_rules") || macro_depth >= MAX_MACRO_RECURSION_DEPTH {
        return;
    }
    let Some(last) = mac.path.segments.last() else {
        return;
    };
    if !ctx.active_macros.push(&last.ident) {
        return;
    }
    for stream in ctx.parsed.macro_index().expand_invocation_streams(mac) {
        if let Ok(file) = syn::parse2::<syn::File>(stream) {
            let mut local_enclosing = enclosing.reborrow();
            for item in &file.items {
                walk_item_for_trampolines(
                    item,
                    &mut local_enclosing,
                    mod_path,
                    true,
                    macro_depth + 1,
                    ctx,
                );
            }
        }
    }
    ctx.active_macros.pop(&last.ident);
}

fn walk_impl_items<'a>(
    items: &'a [syn::ImplItem],
    enclosing: &mut EnclosingGenerics<'a>,
    impl_header_has_unsafe: bool,
    mod_path: &mut Vec<String>,
    macro_depth: usize,
    ctx: &mut TrampolineWalkCtx<'_>,
) {
    for ii in items {
        match ii {
            syn::ImplItem::Fn(m) => {
                if ctx.is_skipped(&m.attrs) {
                    continue;
                }
                check_sig_for_unsafe_fn_trampoline(
                    &m.sig,
                    enclosing,
                    impl_header_has_unsafe,
                    mod_path,
                    ctx.resolver,
                    &mut ctx.out,
                );
                walk_nested_block(&m.block, enclosing, mod_path, macro_depth, ctx);
            }
            syn::ImplItem::Macro(im) => {
                if ctx.is_skipped(&im.attrs) || macro_depth >= MAX_MACRO_RECURSION_DEPTH {
                    continue;
                }
                let Some(last) = im.mac.path.segments.last() else {
                    continue;
                };
                if !ctx.active_macros.push(&last.ident) {
                    continue;
                }
                for stream in ctx.parsed.macro_index().expand_invocation_streams(&im.mac) {
                    let wrapped = wrap_tokens_in_block("impl", "__TrampolineExpand", stream);
                    if let Ok(parsed_impl) = syn::parse2::<syn::ItemImpl>(wrapped) {
                        let mut local_enclosing = enclosing.reborrow();
                        walk_impl_items(
                            &parsed_impl.items,
                            &mut local_enclosing,
                            impl_header_has_unsafe,
                            mod_path,
                            macro_depth + 1,
                            ctx,
                        );
                    }
                }
                ctx.active_macros.pop(&last.ident);
            }
            _ => {}
        }
    }
}

fn walk_trait_items<'a>(
    items: &'a [syn::TraitItem],
    enclosing: &mut EnclosingGenerics<'a>,
    mod_path: &mut Vec<String>,
    macro_depth: usize,
    ctx: &mut TrampolineWalkCtx<'_>,
) {
    for ti in items {
        match ti {
            syn::TraitItem::Fn(m) => {
                if ctx.is_skipped(&m.attrs) {
                    continue;
                }
                check_sig_for_unsafe_fn_trampoline(
                    &m.sig,
                    enclosing,
                    false,
                    mod_path,
                    ctx.resolver,
                    &mut ctx.out,
                );
                if let Some(b) = &m.default {
                    walk_nested_block(b, enclosing, mod_path, macro_depth, ctx);
                }
            }
            syn::TraitItem::Macro(tm) => {
                if ctx.is_skipped(&tm.attrs) || macro_depth >= MAX_MACRO_RECURSION_DEPTH {
                    continue;
                }
                let Some(last) = tm.mac.path.segments.last() else {
                    continue;
                };
                if !ctx.active_macros.push(&last.ident) {
                    continue;
                }
                for stream in ctx.parsed.macro_index().expand_invocation_streams(&tm.mac) {
                    let wrapped = wrap_tokens_in_block("trait", "__TrampolineExpand", stream);
                    if let Ok(parsed_trait) = syn::parse2::<syn::ItemTrait>(wrapped) {
                        let mut local_enclosing = enclosing.reborrow();
                        walk_trait_items(
                            &parsed_trait.items,
                            &mut local_enclosing,
                            mod_path,
                            macro_depth + 1,
                            ctx,
                        );
                    }
                }
                ctx.active_macros.pop(&last.ident);
            }
            _ => {}
        }
    }
}

fn walk_item_for_trampolines<'a>(
    item: &'a syn::Item,
    enclosing: &mut EnclosingGenerics<'a>,
    mod_path: &mut Vec<String>,
    descend_mods: bool,
    macro_depth: usize,
    ctx: &mut TrampolineWalkCtx<'_>,
) {
    if ctx.is_skipped(crate::shared::item_attrs(item)) {
        return;
    }
    match item {
        syn::Item::Fn(f) => {
            check_sig_for_unsafe_fn_trampoline(
                &f.sig,
                enclosing,
                false,
                mod_path,
                ctx.resolver,
                &mut ctx.out,
            );
            walk_nested_block(&f.block, enclosing, mod_path, macro_depth, ctx);
        }
        syn::Item::Impl(imp) => {
            let scanner = TypeCapabilityScanner::new(ctx.resolver);
            let impl_header_has_unsafe = scanner
                .type_contains_unsafe_bare_fn(&imp.self_ty, mod_path)
                || imp.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                    scanner.path_contains_unsafe_bare_fn(trait_path, mod_path)
                });
            enclosing.push(&imp.generics);
            walk_impl_items(
                &imp.items,
                enclosing,
                impl_header_has_unsafe,
                mod_path,
                macro_depth,
                ctx,
            );
            enclosing.pop();
        }
        syn::Item::Trait(tr) => {
            enclosing.push(&tr.generics);
            walk_trait_items(&tr.items, enclosing, mod_path, macro_depth, ctx);
            enclosing.pop();
        }
        syn::Item::Mod(m) if descend_mods => {
            if let Some((_, items)) = &m.content {
                mod_path.push(crate::shared::strip_raw_ident(&m.ident));
                for sub in items {
                    walk_item_for_trampolines(sub, enclosing, mod_path, true, macro_depth, ctx);
                }
                mod_path.pop();
            }
        }
        syn::Item::Macro(im) => {
            expand_macro_for_trampolines(&im.mac, enclosing, mod_path, macro_depth, ctx);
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
    let mut walk_ctx = TrampolineWalkCtx {
        skip_cfg_test,
        parsed,
        resolver: parsed.local_type_resolver(),
        active_macros: ActiveMacroStack::new(),
        out: Vec::new(),
    };
    let mut mod_path_buf = Vec::new();
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        mod_path_buf.clear();
        if !ctx.mod_path.is_empty() {
            mod_path_buf.extend(ctx.mod_path.iter().cloned());
        }
        let mut enclosing = EnclosingGenerics::new();
        walk_item_for_trampolines(
            item,
            &mut enclosing,
            &mut mod_path_buf,
            false,
            0,
            &mut walk_ctx,
        );
    });
    walk_ctx.out
}

/// يتحقق من خلو الشيفرة الإنتاجية من أي دالة آمنة تقبل مؤشر `unsafe fn`.
pub fn check_safe_unsafe_fn_trampolines(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    let first = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed)
        .into_iter()
        .next();
    first.map_or(Ok(()), |f| Err(f.detail))
}
