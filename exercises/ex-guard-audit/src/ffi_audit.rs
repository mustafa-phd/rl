//! وضع فحص كتل FFI (`Item::ForeignMod`) ودوال التصدير (`extern "C" fn`) عبر `syn` 2 AST لـ Rust 2024.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ex_guard_kit::ast::walker::WalkAction;
use ex_guard_kit::ast::{
    ItemWalkOptions, ParsedSource, ReachableEvent, attrs_is_false_in_prod, attrs_is_test_only,
    pat_binds_ident, walk_expanded_items, walk_reachable_block, walk_reachable_expr,
};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{
    Attribute, BinOp, Block, Expr, FnArg, ForeignItem, GenericArgument, Item, ItemFn, Lit, Meta,
    PathArguments, ReturnType, Stmt, Type, UnOp, UseTree,
};

use crate::security_audit::SecurityAuditFinding;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignFnInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_unsafe_block: bool,
    pub is_variadic: bool,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignStaticInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_mut: bool,
    pub is_unsafe_block: bool,
    pub line: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForeignModSummary {
    pub foreign_block_count: usize,
    pub functions: Vec<ForeignFnInfo>,
    pub statics: Vec<ForeignStaticInfo>,
}

/// يفحص جميع كتل `Item::ForeignMod` في الكود الإنتاجي ويُعيد ملخّصها البنيوي.
#[must_use]
pub fn inspect_foreign_mods(parsed: &ParsedSource) -> ForeignModSummary {
    let mut out = ForeignModSummary::default();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |it, _| {
        let Item::ForeignMod(fm) = it else { return };
        out.foreign_block_count += 1;
        let abi: Option<Arc<str>> = fm.abi.name.as_ref().map(|l| Arc::from(l.value()));
        let is_unsafe_block = fm.unsafety.is_some();
        for fi in &fm.items {
            match fi {
                ForeignItem::Fn(f) => out.functions.push(ForeignFnInfo {
                    name: f.sig.ident.to_string(),
                    abi: abi.as_ref().map(Arc::clone),
                    is_unsafe_block,
                    is_variadic: f.sig.variadic.is_some(),
                    line: f.sig.ident.span().start().line.max(1),
                }),
                ForeignItem::Static(s) => out.statics.push(ForeignStaticInfo {
                    name: s.ident.to_string(),
                    abi: abi.as_ref().map(Arc::clone),
                    is_mut: matches!(s.mutability, syn::StaticMutability::Mut(_)),
                    is_unsafe_block,
                    line: s.ident.span().start().line.max(1),
                }),
                _ => {}
            }
        }
    });
    out
}

/// يدقّق كتل `Item::ForeignMod` الواردة ودوال `extern "C" fn` الصادرة وفق قواعد أمان Rust 2024 FFI.
#[must_use]
pub fn audit_foreign_mod_ffi(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut ctx = FileFfiContext {
        is_no_std: attrs_match(&parsed.file().attrs, "", &["no_std"], true),
        ..FileFfiContext::default()
    };
    ctx.collect_items(&parsed.file().items);
    let mut out = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |it, _| match it {
        Item::ForeignMod(fm) => audit_foreign_mod_item(fm, &mut out),
        Item::Fn(f) => audit_outbound_ffi_fn(f, &ctx, &mut out),
        _ => {}
    });
    out
}

fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: String,
    detail: String,
) {
    out.push(SecurityAuditFinding {
        audit: "ffi_audit",
        kind,
        line,
        item_name,
        detail,
    });
}

fn audit_foreign_mod_item(fm: &syn::ItemForeignMod, out: &mut Vec<SecurityAuditFinding>) {
    let ln = fm.abi.extern_token.span.start().line.max(1);
    if fm.unsafety.is_none() {
        let abi = fm
            .abi
            .name
            .as_ref()
            .map_or_else(|| "extern".into(), |s| format!("extern \"{}\"", s.value()));
        let d = format!(
            "Rust 2024 FFI lint: `{abi} {{ ... }}` must be declared `unsafe {abi} {{ ... }}`"
        );
        push(out, "ffi_bare_extern_block", ln, abi, d);
    }
    if fm.abi.name.is_none() {
        let d = "FFI lint: `extern` block omits explicit ABI (specify e.g. `unsafe extern \"C\"`)"
            .into();
        push(out, "ffi_missing_abi", ln, "extern".into(), d);
    }
    for fi in &fm.items {
        match fi {
            ForeignItem::Fn(f) if f.sig.variadic.is_some() => {
                let (n, fl) = (
                    f.sig.ident.to_string(),
                    f.sig.ident.span().start().line.max(1),
                );
                let d = format!(
                    "FFI lint: variadic extern function `{n}(...)` bypasses argument type checking"
                );
                push(out, "ffi_variadic_extern_fn", fl, n, d);
            }
            ForeignItem::Static(s) if matches!(s.mutability, syn::StaticMutability::Mut(_)) => {
                let (n, sl) = (s.ident.to_string(), s.span().start().line.max(1));
                let d = format!(
                    "FFI lint: foreign `static mut {n}` invites unsynchronized global mutable aliasing"
                );
                push(out, "ffi_extern_mut_static", sl, n, d);
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct FileFfiContext<'a> {
    is_no_std: bool,
    local_repr_safe: HashMap<String, bool>,
    local_aliases: HashMap<String, &'a Type>,
    test_fn_lines: Vec<(usize, usize)>,
    shadowed_catch_unwind: bool,
    local_panic_mod: bool,
    local_infallible_fns: HashSet<String>,
}

impl<'a> FileFfiContext<'a> {
    fn collect_items(&mut self, items: &'a [Item]) {
        for item in items {
            let a = ex_guard_kit::shared::item_attrs(item);
            if attrs_is_false_in_prod(a) || attrs_is_test_only(a) {
                continue;
            }
            match item {
                Item::Struct(syn::ItemStruct { ident, attrs, .. })
                | Item::Enum(syn::ItemEnum { ident, attrs, .. })
                | Item::Union(syn::ItemUnion { ident, attrs, .. }) => {
                    self.local_repr_safe.insert(
                        ident.to_string(),
                        attrs_match(attrs, "repr", &["C", "transparent"], false),
                    );
                }
                Item::Type(t) => {
                    self.local_aliases.insert(t.ident.to_string(), &t.ty);
                }
                Item::Fn(f)
                    if f.attrs
                        .iter()
                        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test")) =>
                {
                    self.test_fn_lines
                        .push((f.span().start().line, f.span().end().line));
                }
                Item::Fn(f) => {
                    let n = f.sig.ident.to_string();
                    if n == "catch_unwind" {
                        self.shadowed_catch_unwind = true;
                    } else if block_is_unwind_safe(&f.block, &FileFfiContext::default(), true) {
                        self.local_infallible_fns.insert(n);
                    }
                }
                Item::Const(c) if c.ident == "catch_unwind" => self.shadowed_catch_unwind = true,
                Item::Static(s) if s.ident == "catch_unwind" => self.shadowed_catch_unwind = true,
                Item::Use(u) if use_tree_shadows_catch_unwind(&u.tree, false) => {
                    self.shadowed_catch_unwind = true;
                }
                Item::Mod(m) => {
                    self.local_panic_mod |= m.ident == "panic";
                    if let Some((_, sub)) = &m.content {
                        self.collect_items(sub);
                    }
                }
                _ => {}
            }
        }
    }
}

const FFI_TYPE_HINT: &str = "(use FFI primitives, raw pointers, `Option<extern \"C\" fn(...)>`, or `#[repr(C)]`/`#[repr(transparent)]`)";

fn audit_outbound_ffi_fn(
    item_fn: &ItemFn,
    ctx: &FileFfiContext<'_>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let abi = item_fn
        .sig
        .abi
        .as_ref()
        .map(|a| a.name.as_ref().map_or_else(String::new, syn::LitStr::value));
    let exp = attrs_match(
        &item_fn.attrs,
        "unsafe",
        &["no_mangle", "export_name"],
        true,
    );
    if !abi.as_deref().is_some_and(|n| n != "Rust") && !exp {
        return;
    }
    let ln = item_fn.sig.ident.span().start().line.max(1);
    let is_test = item_fn
        .attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
    if is_test || ctx.test_fn_lines.iter().any(|&(s, e)| ln >= s && ln <= e) {
        return;
    }
    let name = &item_fn.sig.ident;
    let is_unwind = abi.as_deref().is_some_and(|n| n.ends_with("-unwind"));
    let is_div = matches!(&item_fn.sig.output, ReturnType::Type(_, t) if matches!(t.as_ref(), Type::Never(_)));
    let param_sh = item_fn
        .sig
        .inputs
        .iter()
        .any(|a| matches!(a, FnArg::Typed(p) if pat_binds_ident(&p.pat, "catch_unwind")));
    if !ctx.is_no_std && !is_div && !block_is_unwind_safe(&item_fn.block, ctx, param_sh) {
        let d = if is_unwind {
            (!attrs_doc_matches(&item_fn.attrs, &["unwind", "panic", "# safety", "safety:", "تفريغ", "ذعر"]))
                .then(|| format!("FFI lint: outbound `extern \"C-unwind\" fn {name}` with fallible body must document its unwind invariant (or wrap fallible logic in `catch_unwind`)"))
        } else {
            Some(format!(
                "FFI lint: outbound `extern \"C\" fn {name}` lacks a `std::panic::catch_unwind` guard (panicking across `extern \"C\"` aborts or causes UB)"
            ))
        };
        if let Some(d) = d {
            push(out, "ffi_missing_catch_unwind", ln, name.to_string(), d);
        }
    }
    let mut check_ty = |ty: &Type, is_ret: bool| {
        if !is_ffi_safe_type(ty, ctx, 0) {
            let (s, tl) = (
                ty.to_token_stream().to_string(),
                ty.span().start().line.max(1),
            );
            let what = if is_ret {
                format!("return type `{s}` is not FFI-safe")
            } else {
                format!("parameter uses non-FFI-safe type `{s}`")
            };
            let d = format!("FFI lint: outbound `extern \"C\" fn {name}` {what} {FFI_TYPE_HINT}");
            push(out, "ffi_non_repr_c_type", tl, name.to_string(), d);
        }
    };
    for arg in &item_fn.sig.inputs {
        if let FnArg::Typed(pt) = arg {
            check_ty(&pt.ty, false);
        }
    }
    if let ReturnType::Type(_, ret_ty) = &item_fn.sig.output {
        check_ty(ret_ty, true);
    }
    if item_fn.sig.unsafety.is_some()
        && !attrs_doc_matches(&item_fn.attrs, &["# safety", "safety:"])
    {
        let d = format!(
            "FFI lint: `unsafe extern \"C\" fn {name}` must document caller invariants with `/// # Safety` or `// SAFETY:`"
        );
        push(
            out,
            "ffi_unsafe_fn_missing_safety_doc",
            ln,
            name.to_string(),
            d,
        );
    }
}

fn parse_nested_keys(
    m: &syn::meta::ParseNestedMeta<'_>,
    keys: &[&str],
    found: &mut bool,
) -> syn::Result<()> {
    if keys.iter().any(|k| m.path.is_ident(k)) {
        *found = true;
        if m.input.peek(syn::Token![=]) {
            let _: Expr = m.value()?.parse()?;
        }
    }
    Ok(())
}

fn attrs_match(attrs: &[Attribute], wrap: &str, keys: &[&str], direct: bool) -> bool {
    attrs.iter().any(|a| {
        if direct && keys.iter().any(|k| a.path().is_ident(k)) {
            return true;
        }
        let mut found = false;
        if !wrap.is_empty() && a.path().is_ident(wrap) {
            let _ = a.parse_nested_meta(|m| parse_nested_keys(&m, keys, &mut found));
        } else if a.path().is_ident("cfg_attr") {
            let _ = a.parse_nested_meta(|m| {
                if direct {
                    parse_nested_keys(&m, keys, &mut found)?;
                }
                if !found && !wrap.is_empty() && m.path.is_ident(wrap) {
                    let _ =
                        m.parse_nested_meta(|inner| parse_nested_keys(&inner, keys, &mut found));
                }
                Ok(())
            });
        }
        found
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
    "cast_signed", "is_null", "is_aligned", "cast", "unwrap_or", "map_or",
];

fn is_ffi_safe_type(ty: &Type, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    if d > 8 {
        return false;
    }
    match ty {
        Type::Never(_) | Type::Ptr(_) => true,
        Type::Tuple(t) => t.elems.is_empty(),
        Type::Paren(p) => is_ffi_safe_type(&p.elem, ctx, d + 1),
        Type::Group(g) => is_ffi_safe_type(&g.elem, ctx, d + 1),
        Type::Reference(r) => {
            !matches!(
                r.elem.as_ref(),
                Type::Slice(_) | Type::TraitObject(_) | Type::ImplTrait(_)
            ) && is_ffi_safe_type(&r.elem, ctx, d + 1)
        }
        Type::BareFn(bf) => is_ffi_safe_bare_fn(bf, ctx, d + 1),
        Type::Path(tp) => is_ffi_safe_type_path(tp, ctx, d + 1),
        _ => false,
    }
}

fn is_ffi_safe_bare_fn(bf: &syn::TypeBareFn, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    let foreign = bf
        .abi
        .as_ref()
        .is_some_and(|a| a.name.as_ref().is_none_or(|s| s.value() != "Rust"));
    let out_ok = match &bf.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ret) => is_ffi_safe_type(ret, ctx, d + 1),
    };
    foreign
        && out_ok
        && bf
            .inputs
            .iter()
            .all(|a| is_ffi_safe_type(&a.ty, ctx, d + 1))
}

fn is_ffi_safe_type_path(tp: &syn::TypePath, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    let (None, Some(last)) = (&tp.qself, tp.path.segments.last()) else {
        return false;
    };
    let id = last.ident.to_string();
    if id == "Option" {
        return is_ffi_safe_option_arg(&last.arguments, ctx, d + 1);
    }
    if id == "NonNull" || FFI_SAFE_PRIMITIVES.contains(&id.as_str()) {
        return true;
    }
    if NON_FFI_STD_TYPES.contains(&id.as_str()) {
        return false;
    }
    ctx.local_aliases.get(&id).map_or_else(
        || ctx.local_repr_safe.get(&id).copied().unwrap_or(true),
        |a| is_ffi_safe_type(a, ctx, d + 1),
    )
}

fn is_ffi_safe_option_arg(args: &PathArguments, ctx: &FileFfiContext<'_>, d: usize) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    match ab.args.first() {
        Some(GenericArgument::Type(Type::BareFn(bf))) => is_ffi_safe_bare_fn(bf, ctx, d + 1),
        Some(GenericArgument::Type(inner @ Type::Reference(_))) => {
            is_ffi_safe_type(inner, ctx, d + 1)
        }
        Some(GenericArgument::Type(Type::Path(tp))) => tp.path.segments.last().is_some_and(|l| {
            let id = l.ident.to_string();
            id == "NonNull"
                || ctx
                    .local_aliases
                    .get(&id)
                    .is_some_and(|a| is_ffi_safe_type(a, ctx, d + 1))
        }),
        _ => false,
    }
}

fn use_tree_shadows_catch_unwind(tree: &UseTree, seen_panic: bool) -> bool {
    match tree {
        UseTree::Path(p) => {
            use_tree_shadows_catch_unwind(&p.tree, p.ident == "panic" && !seen_panic)
        }
        UseTree::Name(n) => n.ident == "catch_unwind" && !seen_panic,
        UseTree::Rename(r) => {
            r.rename == "catch_unwind" && !(seen_panic && r.ident == "catch_unwind")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_catch_unwind(t, seen_panic)),
        UseTree::Glob(_) => false,
    }
}

fn unwrap_pg(mut expr: &Expr) -> &Expr {
    while let Expr::Paren(p) = expr {
        expr = &p.expr;
    }
    if let Expr::Group(g) = expr {
        unwrap_pg(&g.expr)
    } else {
        expr
    }
}

fn is_genuine_catch_unwind(ec: &syn::ExprCall, ctx: &FileFfiContext<'_>, sh: bool) -> bool {
    let (1, Expr::Path(ep)) = (ec.args.len(), unwrap_pg(&ec.func)) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let mut rev = ep.path.segments.iter().rev().map(|s| &s.ident);
    match (rev.next(), rev.next(), rev.next()) {
        (Some(a), None, _) if a == "catch_unwind" => !sh && !ctx.shadowed_catch_unwind,
        (Some(a), Some(b), None) if a == "catch_unwind" && b == "panic" => !ctx.local_panic_mod,
        (Some(a), Some(b), Some(c)) if a == "catch_unwind" && b == "panic" && c == "std" => true,
        _ => false,
    }
}

fn call_is_safe_helper(ec: &syn::ExprCall, ctx: &FileFfiContext<'_>) -> bool {
    #[rustfmt::skip]
    const SAFE: &[&str] = &["Ok", "Err", "Some", "AssertUnwindSafe", "null", "null_mut", "size_of", "align_of"];
    let Expr::Path(ep) = unwrap_pg(&ec.func) else {
        return false;
    };
    ep.qself.is_none()
        && ep.path.segments.last().is_some_and(|s| {
            let n = s.ident.to_string();
            SAFE.contains(&n.as_str())
                || (ep.path.segments.len() == 1 && ctx.local_infallible_fns.contains(&n))
        })
}

fn catch_unwind_wraps_closure(arg: &Expr) -> bool {
    let mut inner = unwrap_pg(arg);
    if let Expr::Call(w) = inner
        && w.args.len() == 1
        && matches!(unwrap_pg(&w.func), Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "AssertUnwindSafe"))
    {
        inner = unwrap_pg(&w.args[0]);
    }
    matches!(inner, Expr::Closure(_))
}

fn block_is_unwind_safe(block: &Block, ctx: &FileFfiContext<'_>, parent_sh: bool) -> bool {
    let mut sh = parent_sh || block.stmts.iter().any(stmt_shadows_catch_unwind);
    !walk_reachable_block(block, 0, |ev, _| unwind_event_action(ev, ctx, &mut sh))
}

fn unwind_event_action(
    ev: ReachableEvent<'_>,
    ctx: &FileFfiContext<'_>,
    sh: &mut bool,
) -> WalkAction {
    let so = |c, alt| if c { WalkAction::SkipChildren } else { alt };
    match ev {
        ReachableEvent::Macro(_) => WalkAction::Break,
        ReachableEvent::Stmt(s) => {
            if let Stmt::Local(l) = s {
                *sh |= pat_binds_ident(&l.pat, "catch_unwind");
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(e) => match e {
            Expr::Block(b) if b.block.stmts.iter().any(stmt_shadows_catch_unwind) => {
                so(block_is_unwind_safe(&b.block, ctx, true), WalkAction::Break)
            }
            Expr::Closure(c) => {
                let mut csh = *sh;
                let bad =
                    walk_reachable_expr(&c.body, 0, |ce, _| unwind_event_action(ce, ctx, &mut csh));
                so(!bad, WalkAction::Break)
            }
            Expr::Match(em) => {
                *sh |= em
                    .arms
                    .iter()
                    .any(|a| pat_binds_ident(&a.pat, "catch_unwind"));
                WalkAction::Continue
            }
            Expr::Call(ec) if is_genuine_catch_unwind(ec, ctx, *sh) => so(
                catch_unwind_wraps_closure(&ec.args[0]),
                WalkAction::Continue,
            ),
            Expr::Call(ec) if call_is_safe_helper(ec, ctx) => WalkAction::Continue,
            Expr::MethodCall(mc) if method_name_is_infallible(mc) => WalkAction::Continue,
            e if is_infallible_expr(e) => WalkAction::Continue,
            _ => WalkAction::Break,
        },
    }
}

#[rustfmt::skip]
fn is_infallible_expr(e: &Expr) -> bool {
    match e {
        Expr::Unary(u) => matches!(u.op, UnOp::Not(_)) || (matches!(u.op, UnOp::Neg(_)) && matches!(*u.expr, Expr::Lit(_))),
        Expr::Binary(b) => matches!(b.op, BinOp::BitXor(_) | BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::And(_) | BinOp::Or(_)
            | BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)),
        _ => matches!(e, Expr::Lit(_) | Expr::Path(_) | Expr::Paren(_) | Expr::Group(_) | Expr::Cast(_)
            | Expr::Field(_) | Expr::Reference(_) | Expr::Return(_) | Expr::Let(_) | Expr::Tuple(_)
            | Expr::Array(_) | Expr::Struct(_) | Expr::Block(_) | Expr::If(_) | Expr::While(_)
            | Expr::ForLoop(_) | Expr::Match(_)),
    }
}

fn stmt_shadows_catch_unwind(s: &Stmt) -> bool {
    matches!(s, Stmt::Item(Item::Fn(f)) if f.sig.ident == "catch_unwind")
        || matches!(s, Stmt::Item(Item::Const(c)) if c.ident == "catch_unwind")
        || matches!(s, Stmt::Item(Item::Static(s)) if s.ident == "catch_unwind")
        || matches!(s, Stmt::Item(Item::Use(u)) if use_tree_shadows_catch_unwind(&u.tree, false))
}

fn method_name_is_infallible(mc: &syn::ExprMethodCall) -> bool {
    const PFX: &[&str] = &["wrapping_", "saturating_", "checked_", "overflowing_"];
    let n = mc.method.to_string();
    (n == "clamp" && mc.args.len() == 2 && mc.args.iter().all(|a| matches!(a, Expr::Lit(_))))
        || PFX.iter().any(|p| n.starts_with(p))
        || INFALLIBLE_METHODS.contains(&n.as_str())
}
