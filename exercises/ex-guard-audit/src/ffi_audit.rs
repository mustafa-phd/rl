//! وضع فحص كتل FFI (`Item::ForeignMod`) ودوال التصدير (`extern "C" fn`) عبر `syn` 2 AST
//! لـ Rust 2024:
//! - كتل `extern` الواردة: يرصد غياب `unsafe extern`، و`static mut` الخارجية، والدوال المتغيّرة
//!   الوسائط (`...`)، وغياب ABI صريح.
//! - دوال `extern "C" fn` (أو `#[unsafe(no_mangle)]` / `#[export_name]`) الصادرة: يرصد غياب
//!   حارس `catch_unwind`، والأنواع غير المتوافقة مع C ABI، وغياب توثيق `# Safety` على `unsafe extern "C" fn`.

use std::collections::HashMap;
use std::sync::Arc;

use ex_guard_kit::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{
    Attribute, BinOp, Block, Expr, FnArg, ForeignItem, GenericArgument, Item, ItemFn, Lit, Meta,
    PathArguments, ReturnType, Stmt, Type, UnOp,
};

use crate::security_audit::SecurityAuditFinding;

/// ملخّص دالة خارجية معلَنة داخل كتلة `extern`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignFnInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_unsafe_block: bool,
    pub is_variadic: bool,
    pub line: usize,
}

/// ملخّص متغيّر `static` خارجي معلَن داخل كتلة `extern`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignStaticInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_mut: bool,
    pub is_unsafe_block: bool,
    pub line: usize,
}

/// ملخّص شامل لجميع كتل `Item::ForeignMod` الإنتاجية في ملف مصدري.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForeignModSummary {
    pub foreign_block_count: usize,
    pub functions: Vec<ForeignFnInfo>,
    pub statics: Vec<ForeignStaticInfo>,
}

/// يفحص جميع كتل `Item::ForeignMod` في الكود الإنتاجي ويُعيد ملخّصها البنيوي.
#[must_use]
pub fn inspect_foreign_mods(parsed: &ParsedSource) -> ForeignModSummary {
    let mut summary = ForeignModSummary::default();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(true),
        &mut |item, _ctx| {
            let Item::ForeignMod(fm) = item else { return };
            summary.foreign_block_count += 1;
            let abi: Option<Arc<str>> = fm.abi.name.as_ref().map(|lit| Arc::from(lit.value()));
            let is_unsafe_block = fm.unsafety.is_some();
            for fi in &fm.items {
                match fi {
                    ForeignItem::Fn(ffn) => summary.functions.push(ForeignFnInfo {
                        name: ffn.sig.ident.to_string(),
                        abi: abi.as_ref().map(Arc::clone),
                        is_unsafe_block,
                        is_variadic: ffn.sig.variadic.is_some(),
                        line: ffn.sig.ident.span().start().line.max(1),
                    }),
                    ForeignItem::Static(fst) => summary.statics.push(ForeignStaticInfo {
                        name: fst.ident.to_string(),
                        abi: abi.as_ref().map(Arc::clone),
                        is_mut: matches!(fst.mutability, syn::StaticMutability::Mut(_)),
                        is_unsafe_block,
                        line: fst.ident.span().start().line.max(1),
                    }),
                    _ => {}
                }
            }
        },
    );
    summary
}

/// يدقّق كتل `Item::ForeignMod` الواردة ودوال `extern "C" fn` الصادرة وفق قواعد أمان Rust 2024 FFI.
#[must_use]
pub fn audit_foreign_mod_ffi(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let file_ctx = FileFfiContext::collect(parsed);
    let mut findings = Vec::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(true),
        &mut |item, _ctx| match item {
            Item::ForeignMod(fm) => audit_foreign_mod_item(fm, &mut findings),
            Item::Fn(item_fn) => audit_outbound_ffi_fn(item_fn, &file_ctx, &mut findings),
            _ => {}
        },
    );
    findings
}

fn push_finding(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: String,
    detail: String,
) {
    findings.push(SecurityAuditFinding {
        audit: "ffi_audit",
        kind,
        line,
        item_name,
        detail,
    });
}

fn audit_foreign_mod_item(fm: &syn::ItemForeignMod, findings: &mut Vec<SecurityAuditFinding>) {
    let block_line = fm.abi.extern_token.span.start().line.max(1);
    if fm.unsafety.is_none() {
        let abi_label = fm.abi.name.as_ref().map_or_else(
            || "extern".to_owned(),
            |s| format!("extern \"{}\"", s.value()),
        );
        let detail = format!(
            "Rust 2024 FFI lint: `{abi_label} {{ ... }}` must be declared `unsafe {abi_label} {{ ... }}`"
        );
        push_finding(
            findings,
            "ffi_bare_extern_block",
            block_line,
            abi_label,
            detail,
        );
    }
    if fm.abi.name.is_none() {
        let detail =
            "FFI lint: `extern` block omits explicit ABI (specify e.g. `unsafe extern \"C\"`)"
                .to_owned();
        push_finding(
            findings,
            "ffi_missing_abi",
            block_line,
            "extern".to_owned(),
            detail,
        );
    }
    for fi in &fm.items {
        match fi {
            ForeignItem::Fn(ffn) if ffn.sig.variadic.is_some() => {
                let name = ffn.sig.ident.to_string();
                let line = ffn.sig.ident.span().start().line.max(1);
                let detail = format!(
                    "FFI lint: variadic extern function `{name}(...)` bypasses argument type checking"
                );
                push_finding(findings, "ffi_variadic_extern_fn", line, name, detail);
            }
            ForeignItem::Static(fst) if matches!(fst.mutability, syn::StaticMutability::Mut(_)) => {
                let name = fst.ident.to_string();
                let line = fst.span().start().line.max(1);
                let detail = format!(
                    "FFI lint: foreign `static mut {name}` invites unsynchronized global mutable aliasing"
                );
                push_finding(findings, "ffi_extern_mut_static", line, name, detail);
            }
            _ => {}
        }
    }
}

struct FileFfiContext {
    is_no_std: bool,
    local_repr_safe: HashMap<String, bool>,
    local_aliases: HashMap<String, Type>,
    test_fn_lines: Vec<(usize, usize)>,
}

impl FileFfiContext {
    fn collect(parsed: &ParsedSource) -> Self {
        let mut ctx = Self {
            is_no_std: attrs_has_no_std(&parsed.file().attrs),
            local_repr_safe: HashMap::new(),
            local_aliases: HashMap::new(),
            test_fn_lines: Vec::new(),
        };
        walk_expanded_items(
            parsed,
            ItemWalkOptions::default().with_skip_cfg_test(true),
            &mut |item, _| {
                let repr_item = match item {
                    Item::Struct(s) => Some((&s.ident, &s.attrs)),
                    Item::Enum(e) => Some((&e.ident, &e.attrs)),
                    Item::Union(u) => Some((&u.ident, &u.attrs)),
                    Item::Type(t) => {
                        ctx.local_aliases
                            .insert(t.ident.to_string(), t.ty.as_ref().clone());
                        None
                    }
                    Item::Fn(f) if attrs_has_test_attr(&f.attrs) => {
                        let s = f.span();
                        ctx.test_fn_lines.push((s.start().line, s.end().line));
                        None
                    }
                    _ => None,
                };
                if let Some((ident, attrs)) = repr_item {
                    ctx.local_repr_safe
                        .insert(ident.to_string(), attrs_has_ffi_repr(attrs));
                }
            },
        );
        ctx
    }
}

fn audit_outbound_ffi_fn(
    item_fn: &ItemFn,
    file_ctx: &FileFfiContext,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let abi_name = item_fn.sig.abi.as_ref().map(|abi| {
        abi.name
            .as_ref()
            .map_or_else(String::new, syn::LitStr::value)
    });
    let has_foreign_abi = abi_name.as_deref().is_some_and(|name| name != "Rust");
    if !has_foreign_abi && !attrs_has_export_symbol(&item_fn.attrs) {
        return;
    }

    let fn_line = item_fn.sig.ident.span().start().line.max(1);
    if attrs_has_test_attr(&item_fn.attrs)
        || file_ctx
            .test_fn_lines
            .iter()
            .any(|&(s, e)| fn_line >= s && fn_line <= e)
    {
        return;
    }
    let fn_name = item_fn.sig.ident.to_string();
    let is_unwind_abi = abi_name
        .as_deref()
        .is_some_and(|name| name.ends_with("-unwind"));
    let is_diverging = matches!(
        &item_fn.sig.output,
        ReturnType::Type(_, ty) if matches!(ty.as_ref(), Type::Never(_))
    );

    if !file_ctx.is_no_std
        && !is_diverging
        && !block_is_trivially_infallible(&item_fn.block)
        && !block_calls_catch_unwind(&item_fn.block)
    {
        let detail = if is_unwind_abi {
            (!attrs_doc_matches(
                &item_fn.attrs,
                &["unwind", "panic", "# safety", "safety:", "تفريغ", "ذعر"],
            ))
            .then(|| {
                format!(
                    "FFI lint: outbound `extern \"C-unwind\" fn {fn_name}` with fallible body must document its unwind invariant (or wrap fallible logic in `catch_unwind`)"
                )
            })
        } else {
            Some(format!(
                "FFI lint: outbound `extern \"C\" fn {fn_name}` lacks a `std::panic::catch_unwind` guard (panicking across `extern \"C\"` aborts or causes UB)"
            ))
        };
        if let Some(detail) = detail {
            push_finding(
                findings,
                "ffi_missing_catch_unwind",
                fn_line,
                fn_name.clone(),
                detail,
            );
        }
    }

    for arg in &item_fn.sig.inputs {
        if let FnArg::Typed(pat_ty) = arg
            && !is_ffi_safe_type(&pat_ty.ty, file_ctx, 0)
        {
            let ty_str = pat_ty.ty.to_token_stream().to_string();
            let detail = format!(
                "FFI lint: outbound `extern \"C\" fn {fn_name}` parameter uses non-FFI-safe type `{ty_str}` (use FFI primitives, raw pointers, `Option<extern \"C\" fn(...)>`, or `#[repr(C)]`/`#[repr(transparent)]`)"
            );
            push_finding(
                findings,
                "ffi_non_repr_c_type",
                pat_ty.ty.span().start().line.max(1),
                fn_name.clone(),
                detail,
            );
        }
    }
    if let ReturnType::Type(_, ret_ty) = &item_fn.sig.output
        && !is_ffi_safe_type(ret_ty, file_ctx, 0)
    {
        let ty_str = ret_ty.to_token_stream().to_string();
        let detail = format!(
            "FFI lint: outbound `extern \"C\" fn {fn_name}` return type `{ty_str}` is not FFI-safe (use FFI primitives, raw pointers, `Option<extern \"C\" fn(...)>`, or `#[repr(C)]`/`#[repr(transparent)]`)"
        );
        push_finding(
            findings,
            "ffi_non_repr_c_type",
            ret_ty.span().start().line.max(1),
            fn_name.clone(),
            detail,
        );
    }

    if item_fn.sig.unsafety.is_some()
        && !attrs_doc_matches(&item_fn.attrs, &["# safety", "safety:"])
    {
        let detail = format!(
            "FFI lint: `unsafe extern \"C\" fn {fn_name}` must document caller invariants with `/// # Safety` or `// SAFETY:`"
        );
        push_finding(
            findings,
            "ffi_unsafe_fn_missing_safety_doc",
            fn_line,
            fn_name,
            detail,
        );
    }
}

fn attrs_has_test_attr(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"))
}

fn attrs_has_no_std(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("no_std")
            || (a.path().is_ident("cfg_attr") && attr_nested_has(a, &["no_std"]))
    })
}

fn attr_nested_has(attr: &Attribute, targets: &[&str]) -> bool {
    let mut found = false;
    let _ = attr.parse_nested_meta(|m| {
        if targets.iter().any(|t| m.path.is_ident(t)) {
            found = true;
            if m.input.peek(syn::Token![=]) {
                let _: syn::Expr = m.value()?.parse()?;
            }
        }
        Ok(())
    });
    found
}

fn parse_nested_targets(meta: &syn::meta::ParseNestedMeta<'_>, targets: &[&str]) -> bool {
    let mut found = false;
    let _ = meta.parse_nested_meta(|inner| {
        if targets.iter().any(|t| inner.path.is_ident(t)) {
            found = true;
            if inner.input.peek(syn::Token![=]) {
                let _: syn::Expr = inner.value()?.parse()?;
            }
        }
        Ok(())
    });
    found
}

fn attrs_has_export_symbol(attrs: &[Attribute]) -> bool {
    const SYMS: &[&str] = &["no_mangle", "export_name"];
    attrs.iter().any(|a| {
        SYMS.iter().any(|t| a.path().is_ident(t))
            || ((a.path().is_ident("unsafe") || a.path().is_ident("cfg_attr")) && {
                let mut found = attr_nested_has(a, SYMS);
                if !found && a.path().is_ident("cfg_attr") {
                    let _ = a.parse_nested_meta(|m| {
                        if m.path.is_ident("unsafe") {
                            found |= parse_nested_targets(&m, SYMS);
                        }
                        Ok(())
                    });
                }
                found
            })
    })
}

fn attrs_has_ffi_repr(attrs: &[Attribute]) -> bool {
    const REPRS: &[&str] = &["C", "transparent"];
    attrs.iter().any(|a| {
        (a.path().is_ident("repr") && attr_nested_has(a, REPRS))
            || (a.path().is_ident("cfg_attr") && {
                let mut found = false;
                let _ = a.parse_nested_meta(|m| {
                    if m.path.is_ident("repr") {
                        found |= parse_nested_targets(&m, REPRS);
                    }
                    Ok(())
                });
                found
            })
    })
}

fn attrs_doc_matches(attrs: &[Attribute], needles: &[&str]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("doc")
            && matches!(&a.meta, Meta::NameValue(nv) if matches!(&nv.value, Expr::Lit(el) if matches!(&el.lit, Lit::Str(s) if {
                let v = s.value();
                let low = v.to_ascii_lowercase();
                needles.iter().any(|n| low.contains(n) || v.contains(n))
            })))
    })
}

#[rustfmt::skip]
const FFI_SAFE_PRIMITIVES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
    "f32", "f64", "bool", "c_char", "c_schar", "c_uchar", "c_short", "c_ushort", "c_int",
    "c_uint", "c_long", "c_ulong", "c_longlong", "c_ulonglong", "c_float", "c_double",
    "c_void", "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
];

#[rustfmt::skip]
const NON_FFI_STD_TYPES: &[&str] = &[
    "String", "Vec", "Box", "Result", "str", "char", "CStr", "CString", "OsStr", "OsString",
    "Path", "PathBuf", "HashMap", "BTreeMap", "Arc", "Rc", "Cow",
];

#[rustfmt::skip]
const INFALLIBLE_METHODS: &[&str] = &[
    "swap_bytes", "rotate_left", "rotate_right", "to_be", "to_le", "from_be", "from_le",
    "count_ones", "count_zeros", "leading_zeros", "trailing_zeros", "cast_unsigned",
    "cast_signed", "is_null", "is_aligned", "cast", "unwrap_or",
];

fn is_ffi_safe_type(ty: &Type, ctx: &FileFfiContext, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match ty {
        Type::Never(_) | Type::Ptr(_) => true,
        Type::Tuple(t) => t.elems.is_empty(),
        Type::Paren(p) => is_ffi_safe_type(&p.elem, ctx, depth + 1),
        Type::Group(g) => is_ffi_safe_type(&g.elem, ctx, depth + 1),
        Type::Reference(r) => {
            !matches!(
                r.elem.as_ref(),
                Type::Slice(_) | Type::TraitObject(_) | Type::ImplTrait(_)
            ) && is_ffi_safe_type(&r.elem, ctx, depth + 1)
        }
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, depth + 1),
        Type::Path(tp) => is_ffi_safe_type_path(tp, ctx, depth + 1),
        _ => false,
    }
}

fn is_ffi_safe_bare_fn(bf: &syn::TypeBareFn, ctx: &FileFfiContext, depth: usize) -> bool {
    let has_foreign_abi = bf
        .abi
        .as_ref()
        .is_some_and(|abi| abi.name.as_ref().is_none_or(|s| s.value() != "Rust"));
    has_foreign_abi
        && bf
            .inputs
            .iter()
            .all(|arg| is_ffi_safe_type(&arg.ty, ctx, depth + 1))
        && match &bf.output {
            ReturnType::Default => true,
            ReturnType::Type(_, ret) => is_ffi_safe_type(ret, ctx, depth + 1),
        }
}

fn is_ffi_safe_type_path(tp: &syn::TypePath, ctx: &FileFfiContext, depth: usize) -> bool {
    if tp.qself.is_some() {
        return false;
    }
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    let ident = last.ident.to_string();
    if ident == "Option" {
        return is_ffi_safe_option_arg(&last.arguments, ctx, depth + 1);
    }
    if ident == "NonNull" || FFI_SAFE_PRIMITIVES.contains(&ident.as_str()) {
        return true;
    }
    if NON_FFI_STD_TYPES.contains(&ident.as_str()) {
        return false;
    }
    if let Some(aliased) = ctx.local_aliases.get(&ident) {
        return is_ffi_safe_type(aliased, ctx, depth + 1);
    }
    ctx.local_repr_safe.get(&ident).copied().unwrap_or(true)
}

fn is_ffi_safe_option_arg(args: &PathArguments, ctx: &FileFfiContext, depth: usize) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    let Some(GenericArgument::Type(inner)) = ab.args.first() else {
        return false;
    };
    match inner {
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, depth + 1),
        Type::Reference(r) => is_ffi_safe_type(&Type::Reference(r.clone()), ctx, depth + 1),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|last| {
            let ident = last.ident.to_string();
            ident == "NonNull"
                || ctx
                    .local_aliases
                    .get(&ident)
                    .is_some_and(|aliased| is_ffi_safe_type(aliased, ctx, depth + 1))
        }),
        _ => false,
    }
}

fn block_calls_catch_unwind(block: &Block) -> bool {
    let mut found = false;
    walk_block_prod_prunable(block, true, |ev, _ctx| match ev {
        AstEvent::ItemFn(_) => WalkAction::SkipChildren,
        AstEvent::ExprCall(c) if matches!(c.func.as_ref(), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "catch_unwind")) =>
        {
            found = true;
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    });
    found
}

fn block_is_trivially_infallible(block: &Block) -> bool {
    block.stmts.iter().all(|stmt| match stmt {
        Stmt::Expr(expr, _) => expr_is_trivially_infallible(expr),
        Stmt::Local(l) => l
            .init
            .as_ref()
            .is_none_or(|i| i.diverge.is_none() && expr_is_trivially_infallible(&i.expr)),
        Stmt::Item(_) => true,
        Stmt::Macro(_) => false,
    })
}

fn expr_is_trivially_infallible(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) | Expr::Path(_) => true,
        Expr::Paren(p) => expr_is_trivially_infallible(&p.expr),
        Expr::Group(g) => expr_is_trivially_infallible(&g.expr),
        Expr::Cast(c) => expr_is_trivially_infallible(&c.expr),
        Expr::Field(f) => expr_is_trivially_infallible(&f.base),
        Expr::Reference(r) => expr_is_trivially_infallible(&r.expr),
        Expr::Tuple(t) => t.elems.iter().all(expr_is_trivially_infallible),
        Expr::Array(a) => a.elems.iter().all(expr_is_trivially_infallible),
        Expr::Struct(s) => {
            s.fields
                .iter()
                .all(|f| expr_is_trivially_infallible(&f.expr))
                && s.rest.as_deref().is_none_or(expr_is_trivially_infallible)
        }
        Expr::Block(b) => block_is_trivially_infallible(&b.block),
        Expr::Unary(u) => match u.op {
            UnOp::Not(_) => expr_is_trivially_infallible(&u.expr),
            UnOp::Neg(_) => matches!(u.expr.as_ref(), Expr::Lit(_)),
            _ => false,
        },
        Expr::Binary(b) => {
            #[rustfmt::skip]
            let safe_op = matches!(
                b.op,
                BinOp::BitXor(_) | BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::And(_) | BinOp::Or(_)
                    | BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
            );
            safe_op
                && expr_is_trivially_infallible(&b.left)
                && expr_is_trivially_infallible(&b.right)
        }
        Expr::MethodCall(mc) => method_call_is_trivially_infallible(mc),
        _ => false,
    }
}

fn method_call_is_trivially_infallible(mc: &syn::ExprMethodCall) -> bool {
    if !expr_is_trivially_infallible(&mc.receiver)
        || !mc.args.iter().all(expr_is_trivially_infallible)
    {
        return false;
    }
    let name = mc.method.to_string();
    if name == "clamp" {
        return mc.args.len() == 2 && mc.args.iter().all(|a| matches!(a, Expr::Lit(_)));
    }
    ["wrapping_", "saturating_", "checked_", "overflowing_"]
        .iter()
        .any(|p| name.starts_with(p))
        || INFALLIBLE_METHODS.contains(&name.as_str())
}
