//! فحص تصفير المخازن المؤقتة على المكدس (`stack_buf_zeroize`) عبر محرّك التلويث غير المتطاير.

use super::*;
use ex_ast_core::ast::{
    ItemWalkOptions, block_has_non_volatile_write_to_locals_in_source_ignoring_fields,
    block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields, collect_pat_idents,
    walk_expanded_items,
};
use ex_ast_core::shared::strip_raw_ident;

/// أسماء الحقول القياسية الشائعة لطول/مؤشّر المخزن التي لا تحمل بايتات سرّية بحد ذاتها
/// (مثل `self.len = 0` في `stack-buf-primitives` بعد `volatile_zeroize(&mut self.data)`).
const SCALAR_METADATA_FIELD_NAMES: &[&str] = &[
    "len",
    "length",
    "pos",
    "idx",
    "index",
    "cursor",
    "offset",
    "count",
    "head",
    "tail",
    "used",
    "written",
    "cap",
    "capacity",
    "read_pos",
    "write_pos",
    "active_slots",
    "initialized_len",
];

fn type_is_scalar_metadata(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_scalar_metadata(&g.elem),
        Type::Paren(p) => type_is_scalar_metadata(&p.elem),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|s| {
            matches!(
                s.ident.to_string().as_str(),
                "usize"
                    | "isize"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "bool"
                    | "char"
                    | "AtomicUsize"
                    | "AtomicU64"
                    | "AtomicU32"
                    | "AtomicBool"
            )
        }),
        _ => false,
    }
}

fn impl_self_type_ident(self_ty: &Type) -> Option<String> {
    match self_ty {
        Type::Group(g) => impl_self_type_ident(&g.elem),
        Type::Paren(p) => impl_self_type_ident(&p.elem),
        Type::Path(tp) => tp.path.segments.last().map(|s| strip_raw_ident(&s.ident)),
        _ => None,
    }
}

fn receiver_ty_is_mut(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => receiver_ty_is_mut(&g.elem),
        Type::Paren(p) => receiver_ty_is_mut(&p.elem),
        Type::Reference(r) => r.mutability.is_some(),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let id = strip_raw_ident(&seg.ident);
            matches!(id.as_str(), "Pin" | "Box")
                && matches!(
                    &seg.arguments,
                    syn::PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|arg| matches!(
                            arg,
                            syn::GenericArgument::Type(inner) if receiver_ty_is_mut(inner)
                        ))
                )
        }),
        _ => false,
    }
}

fn collect_typed_pat_buf_seeds(
    pat: &syn::Pat,
    ty: Option<&Type>,
    is_drop_or_zeroize: bool,
    seeds: &mut Vec<String>,
) {
    match pat {
        syn::Pat::Paren(pp) => collect_typed_pat_buf_seeds(&pp.pat, ty, is_drop_or_zeroize, seeds),
        syn::Pat::Reference(pr) => {
            let inner_ty = ty.map(|t| match t {
                Type::Reference(r) => r.elem.as_ref(),
                _ => t,
            });
            collect_typed_pat_buf_seeds(&pr.pat, inner_ty, is_drop_or_zeroize, seeds);
        }
        syn::Pat::Type(pt) => {
            collect_typed_pat_buf_seeds(&pt.pat, Some(&pt.ty), is_drop_or_zeroize, seeds);
        }
        syn::Pat::Tuple(pt) => {
            let tuple_tys = ty.and_then(|t| match t {
                Type::Tuple(tt) => Some(&tt.elems),
                _ => None,
            });
            for (idx, elem) in pt.elems.iter().enumerate() {
                let elem_ty = tuple_tys.and_then(|elems| elems.iter().nth(idx));
                collect_typed_pat_buf_seeds(elem, elem_ty, is_drop_or_zeroize, seeds);
            }
        }
        syn::Pat::Ident(pi) => {
            if is_drop_or_zeroize || ty.is_some_and(type_is_byte_buf) {
                push_unique_seed(seeds, strip_raw_ident(&pi.ident));
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_typed_pat_buf_seeds(sub, ty, is_drop_or_zeroize, seeds);
            }
        }
        other => {
            if is_drop_or_zeroize || ty.is_some_and(type_is_byte_buf) {
                let mut names = Vec::new();
                collect_pat_idents(other, &mut names);
                for n in names {
                    push_unique_seed(seeds, n);
                }
            }
        }
    }
}

fn collect_ignored_scalar_fields(parsed: &ParsedSource, self_ty_name: Option<&str>) -> Vec<String> {
    let mut non_metadata_fields = Vec::new();
    let mut ignored: Vec<String> = Vec::new();

    if let Some(struct_name) = self_ty_name {
        walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
            if let Item::Struct(st) = item
                && st.ident == struct_name
                && let syn::Fields::Named(named) = &st.fields
            {
                for field in &named.named {
                    if let Some(ident) = &field.ident {
                        let fname = ident.to_string();
                        if type_is_byte_buf(&field.ty) || !type_is_scalar_metadata(&field.ty) {
                            non_metadata_fields.push(fname);
                        }
                    }
                }
            }
        });
    }

    for &name in SCALAR_METADATA_FIELD_NAMES {
        if !non_metadata_fields.iter().any(|b| b == name) && !ignored.iter().any(|x| x == name) {
            ignored.push(name.to_owned());
        }
    }
    ignored
}

fn is_zeroize_fn_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "drop"
        || ["zeroize", "wipe", "scrub", "zero_out", "burn_secret"]
            .iter()
            .any(|kw| lower.contains(kw))
}

fn type_is_byte_buf(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_byte_buf(&g.elem),
        Type::Paren(p) => type_is_byte_buf(&p.elem),
        Type::Reference(r) => type_is_byte_buf(&r.elem),
        Type::Array(a) => matches!(&*a.elem, Type::Path(p) if p.path.is_ident("u8")),
        Type::Slice(s) => matches!(&*s.elem, Type::Path(p) if p.path.is_ident("u8")),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|s| {
            let id = s.ident.to_string();
            id == "Vec" || id == "String" || id == "str"
        }),
        _ => false,
    }
}

fn expr_init_is_byte_array(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_init_is_byte_array(&p.expr),
        Expr::Group(g) => expr_init_is_byte_array(&g.expr),
        Expr::Repeat(rep) => matches!(
            &*rep.expr,
            Expr::Lit(el) if matches!(&el.lit, syn::Lit::Int(_) | syn::Lit::Byte(_))
        ),
        Expr::Array(arr) => {
            !arr.elems.is_empty()
                && arr.elems.iter().all(|e| {
                    matches!(e, Expr::Lit(el) if matches!(&el.lit, syn::Lit::Int(_) | syn::Lit::Byte(_)))
                })
        }
        _ => false,
    }
}

fn push_unique_seed(seeds: &mut Vec<String>, name: String) {
    if !seeds.iter().any(|s| s == &name) {
        seeds.push(name);
    }
}

fn collect_buf_seed_idents(
    sig: &syn::Signature,
    block: &Block,
    is_drop_or_zeroize: bool,
) -> Vec<String> {
    let mut seeds = Vec::new();
    for input in &sig.inputs {
        match input {
            syn::FnArg::Receiver(r)
                if is_drop_or_zeroize && (r.mutability.is_some() || receiver_ty_is_mut(&r.ty)) =>
            {
                push_unique_seed(&mut seeds, "self".to_owned());
            }
            syn::FnArg::Typed(pt) => {
                collect_typed_pat_buf_seeds(&pt.pat, Some(&pt.ty), is_drop_or_zeroize, &mut seeds);
            }
            _ => {}
        }
    }
    let _ = walk_block_prod_prunable(block, true, |ev, _| {
        if let AstEvent::Local(loc) = ev {
            let init_buf = loc
                .init
                .as_ref()
                .is_some_and(|i| expr_init_is_byte_array(&i.expr));
            if let syn::Pat::Type(pt) = &loc.pat {
                collect_typed_pat_buf_seeds(&pt.pat, Some(&pt.ty), is_drop_or_zeroize, &mut seeds);
            }
            let mut bound = Vec::new();
            collect_pat_idents(&loc.pat, &mut bound);
            for name in bound {
                let secret_named = [
                    "secret", "key", "token", "digest", "nonce", "mac", "buf", "hash",
                ]
                .iter()
                .any(|kw| name.contains(kw));
                if is_drop_or_zeroize || init_buf || secret_named {
                    push_unique_seed(&mut seeds, name);
                }
            }
        }
        WalkAction::Continue
    });
    seeds
}

fn check_fn_stack_buf_zeroize(
    parsed: &ParsedSource,
    sig: &syn::Signature,
    block: &Block,
    in_drop_impl: bool,
    self_ty_name: Option<&str>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = strip_raw_ident(&sig.ident);
    let is_drop_or_zeroize = in_drop_impl || is_zeroize_fn_name(&fn_name);
    let seeds = collect_buf_seed_idents(sig, block, is_drop_or_zeroize);
    if seeds.is_empty() {
        return;
    }
    let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
    let ignored_owned = collect_ignored_scalar_fields(parsed, self_ty_name);
    let ignored_refs: Vec<&str> = ignored_owned.iter().map(String::as_str).collect();
    let flagged = if is_drop_or_zeroize {
        block_has_non_volatile_write_to_locals_in_source_ignoring_fields(
            parsed,
            block,
            &seed_refs,
            &ignored_refs,
        )
    } else {
        block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields(
            parsed,
            block,
            &seed_refs,
            &ignored_refs,
        )
    };
    if flagged {
        findings.push(SecurityAuditFinding {
            line: line_of(sig.ident.span()),
            kind: "non_volatile_fill_zero",
            item_name: fn_name,
            detail: "secret buffer cleared with non-volatile write instead of `Zeroizing` / volatile zeroize".to_owned(),
            audit: "stack_buf_zeroize",
        });
    }
}

/// 5) فحص تصفير المخازن المؤقتة على المكدس (`stack_buf_zeroize`) عبر محرّك التلويث غير المتطاير.
#[must_use]
pub fn audit_stack_buf_zeroize(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_stack_buf_zeroize_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_stack_buf_zeroize`].
#[must_use]
pub fn audit_stack_buf_zeroize_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
            Item::Fn(func) if !is_skipped_prod_attrs(&func.attrs) => {
                check_fn_stack_buf_zeroize(
                    parsed,
                    &func.sig,
                    &func.block,
                    false,
                    None,
                    &mut findings,
                );
            }
            Item::Impl(imp) if !is_skipped_prod_attrs(&imp.attrs) => {
                let is_drop_impl = imp.trait_.as_ref().is_some_and(|(_, path, _)| {
                    path.segments
                        .last()
                        .is_some_and(|s| strip_raw_ident(&s.ident) == "Drop")
                });
                let self_ty_name = impl_self_type_ident(&imp.self_ty);
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !is_skipped_prod_attrs(&m.attrs)
                    {
                        let in_drop = is_drop_impl && strip_raw_ident(&m.sig.ident) == "drop";
                        check_fn_stack_buf_zeroize(
                            parsed,
                            &m.sig,
                            &m.block,
                            in_drop,
                            self_ty_name.as_deref(),
                            &mut findings,
                        );
                    }
                }
            }
            Item::Trait(tr) if !is_skipped_prod_attrs(&tr.attrs) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && !is_skipped_prod_attrs(&m.attrs)
                        && let Some(block) = &m.default
                    {
                        check_fn_stack_buf_zeroize(
                            parsed,
                            &m.sig,
                            block,
                            false,
                            None,
                            &mut findings,
                        );
                    }
                }
            }
            _ => {}
        },
    );
    findings
}
