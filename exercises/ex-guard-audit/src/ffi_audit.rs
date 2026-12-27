//! وضع فحص كتل FFI (`Item::ForeignMod`) ودوال التصدير (`extern "C" fn`) عبر `syn` 2 AST لـ Rust 2024.

mod infallible;
mod type_layout;
mod unwind;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, ReachableEvent, attrs_is_false_in_prod, attrs_is_test_only,
    pat_binds_ident, walk_expanded_items, walk_reachable_block, walk_reachable_expr,
};
use ex_ast_core::shared::strip_raw_ident;
use infallible::method_name_is_infallible;
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{
    Attribute, BinOp, Block, Expr, FnArg, ForeignItem, ImplItem, Item, Lit, Meta, ReturnType,
    Signature, Stmt, TraitItem, Type, UnOp,
};
use type_layout::is_ffi_safe_type;
use unwind::{
    UnwindShadow, is_genuine_catch_unwind, stmt_adds_any_shadow, stmt_shadow_update, unwrap_pg,
    use_tree_shadows_catch_unwind, use_tree_shadows_panic, use_tree_shadows_std,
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
    ctx.collect_ffi_items(&parsed.file().items);
    let mut out = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |it, _| match it {
        Item::ForeignMod(fm) => audit_foreign_mod_item(fm, &ctx, &mut out),
        Item::Fn(f) => audit_outbound_ffi_fn(&f.attrs, &f.sig, Some(&f.block), &ctx, &mut out),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !attrs_is_test_only(&m.attrs)
                {
                    audit_outbound_ffi_fn(&m.attrs, &m.sig, Some(&m.block), &ctx, &mut out);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !attrs_is_test_only(&m.attrs)
                {
                    audit_outbound_ffi_fn(&m.attrs, &m.sig, m.default.as_ref(), &ctx, &mut out);
                }
            }
        }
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

fn check_ffi_sig_types(
    sig: &Signature,
    ctx: &FileFfiContext<'_>,
    direction: &str,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let name = &sig.ident;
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
            let d =
                format!("FFI lint: {direction} `extern \"C\" fn {name}` {what} {FFI_TYPE_HINT}");
            push(out, "ffi_non_repr_c_type", tl, name.to_string(), d);
        }
    };
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            check_ty(&pt.ty, false);
        }
    }
    if let ReturnType::Type(_, ret_ty) = &sig.output {
        check_ty(ret_ty, true);
    }
}

fn audit_foreign_mod_item(
    fm: &syn::ItemForeignMod,
    ctx: &FileFfiContext<'_>,
    out: &mut Vec<SecurityAuditFinding>,
) {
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
            ForeignItem::Fn(f) => {
                if f.sig.variadic.is_some() {
                    let (n, fl) = (
                        f.sig.ident.to_string(),
                        f.sig.ident.span().start().line.max(1),
                    );
                    let d = format!(
                        "FFI lint: variadic extern function `{n}(...)` bypasses argument type checking"
                    );
                    push(out, "ffi_variadic_extern_fn", fl, n, d);
                }
                check_ffi_sig_types(&f.sig, ctx, "inbound", out);
            }
            ForeignItem::Static(s) => {
                let sl = s.span().start().line.max(1);
                if matches!(s.mutability, syn::StaticMutability::Mut(_)) {
                    let n = s.ident.to_string();
                    let d = format!(
                        "FFI lint: foreign `static mut {n}` invites unsynchronized global mutable aliasing"
                    );
                    push(out, "ffi_extern_mut_static", sl, n, d);
                }
                if !is_ffi_safe_type(&s.ty, ctx, 0) {
                    let n = s.ident.to_string();
                    let ty_str = s.ty.to_token_stream().to_string();
                    let d = format!(
                        "FFI lint: foreign `static {n}` uses non-FFI-safe type `{ty_str}` {FFI_TYPE_HINT}"
                    );
                    push(
                        out,
                        "ffi_non_repr_c_type",
                        s.ty.span().start().line.max(1),
                        n,
                        d,
                    );
                }
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct FileFfiContext<'a> {
    is_no_std: bool,
    local_types: HashMap<String, (bool, Vec<&'a Type>)>,
    local_aliases: HashMap<String, &'a Type>,
    test_fn_lines: Vec<(usize, usize)>,
    shadowed_catch_unwind: bool,
    shadowed_panic: bool,
    shadowed_std: bool,
    extern_std_shadowed: bool,
    local_infallible_fns: HashSet<String>,
}

const FFI_ENUM_REPRS: &[&str] = &[
    "C",
    "transparent",
    "i8",
    "i16",
    "i32",
    "i64",
    "isize",
    "u8",
    "u16",
    "u32",
    "u64",
    "usize",
];

impl<'a> FileFfiContext<'a> {
    fn collect_ffi_items(&mut self, items: &'a [Item]) {
        for item in items {
            let a = ex_ast_core::shared::item_attrs(item);
            if attrs_is_false_in_prod(a) || attrs_is_test_only(a) {
                continue;
            }
            match item {
                Item::Struct(st) => {
                    let name = strip_raw_ident(&st.ident);
                    let repr_ok = attrs_match(&st.attrs, "repr", &["C", "transparent"], false);
                    let fields = st.fields.iter().map(|f| &f.ty).collect();
                    self.local_types.insert(name, (repr_ok, fields));
                }
                Item::Enum(en) => {
                    let name = strip_raw_ident(&en.ident);
                    let repr_ok = attrs_match(&en.attrs, "repr", FFI_ENUM_REPRS, false);
                    let fields = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter().map(|f| &f.ty))
                        .collect();
                    self.local_types.insert(name, (repr_ok, fields));
                }
                Item::Union(un) => {
                    let name = strip_raw_ident(&un.ident);
                    let repr_ok = attrs_match(&un.attrs, "repr", &["C", "transparent"], false);
                    let fields = un.fields.named.iter().map(|f| &f.ty).collect();
                    self.local_types.insert(name, (repr_ok, fields));
                }
                Item::Type(t) => {
                    self.local_aliases.insert(strip_raw_ident(&t.ident), &t.ty);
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
                    let n = strip_raw_ident(&f.sig.ident);
                    if n == "catch_unwind" {
                        self.shadowed_catch_unwind = true;
                    } else if block_is_unwind_safe(
                        &f.block,
                        &FileFfiContext::default(),
                        UnwindShadow {
                            catch_unwind: true,
                            panic: true,
                            std_mod: true,
                        },
                    ) {
                        self.local_infallible_fns.insert(n);
                    }
                    self.collect_block_ffi_types(&f.block);
                }
                Item::Const(c) if strip_raw_ident(&c.ident) == "catch_unwind" => {
                    self.shadowed_catch_unwind = true;
                }
                Item::Static(s) if strip_raw_ident(&s.ident) == "catch_unwind" => {
                    self.shadowed_catch_unwind = true;
                }
                Item::ExternCrate(ec) => {
                    if let Some((_, alias)) = &ec.rename {
                        let a = strip_raw_ident(alias);
                        self.shadowed_panic |= a == "panic";
                        if a == "std" {
                            self.shadowed_std = true;
                            self.extern_std_shadowed = true;
                        }
                    }
                }
                Item::Use(u) => {
                    self.shadowed_catch_unwind |= use_tree_shadows_catch_unwind(&u.tree);
                    self.shadowed_panic |= use_tree_shadows_panic(&u.tree);
                    self.shadowed_std |= use_tree_shadows_std(&u.tree);
                }
                Item::Mod(m) => {
                    let mn = strip_raw_ident(&m.ident);
                    self.shadowed_panic |= mn == "panic";
                    self.shadowed_std |= mn == "std";
                    if let Some((_, sub)) = &m.content {
                        self.collect_ffi_items(sub);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_block_ffi_types(&mut self, block: &'a Block) {
        for stmt in &block.stmts {
            let Stmt::Item(item) = stmt else { continue };
            let a = ex_ast_core::shared::item_attrs(item);
            if attrs_is_false_in_prod(a) || attrs_is_test_only(a) {
                continue;
            }
            match item {
                Item::Struct(_) | Item::Enum(_) | Item::Union(_) | Item::Type(_) => {
                    self.collect_ffi_items(std::slice::from_ref(item));
                }
                Item::Mod(m) => {
                    if let Some((_, sub)) = &m.content {
                        self.collect_ffi_items(sub);
                    }
                }
                Item::Fn(f)
                    if !f.attrs.iter().any(|attr| {
                        attr.path()
                            .segments
                            .last()
                            .is_some_and(|s| s.ident == "test")
                    }) =>
                {
                    self.collect_block_ffi_types(&f.block);
                }
                _ => {}
            }
        }
    }
}

const FFI_TYPE_HINT: &str = "(use FFI primitives, raw pointers, `Option<extern \"C\" fn(...)>`, or `#[repr(C)]`/`#[repr(transparent)]`)";

fn audit_outbound_ffi_fn(
    attrs: &[Attribute],
    sig: &Signature,
    block: Option<&Block>,
    ctx: &FileFfiContext<'_>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let abi = sig
        .abi
        .as_ref()
        .map(|a| a.name.as_ref().map_or_else(String::new, syn::LitStr::value));
    let exp = attrs_match(attrs, "unsafe", &["no_mangle", "export_name"], true);
    if !abi.as_deref().is_some_and(|n| n != "Rust") && !exp {
        return;
    }
    let ln = sig.ident.span().start().line.max(1);
    let is_test = attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
    if is_test || ctx.test_fn_lines.iter().any(|&(s, e)| ln >= s && ln <= e) {
        return;
    }
    let name = &sig.ident;
    let is_unwind = abi.as_deref().is_some_and(|n| n.ends_with("-unwind"));
    let is_div =
        matches!(&sig.output, ReturnType::Type(_, t) if matches!(t.as_ref(), Type::Never(_)));
    let param_sh = UnwindShadow {
        catch_unwind: sig
            .inputs
            .iter()
            .any(|a| matches!(a, FnArg::Typed(p) if pat_binds_ident(&p.pat, "catch_unwind"))),
        ..UnwindShadow::default()
    };
    if let Some(block) = block
        && !ctx.is_no_std
        && !is_div
        && !block_is_unwind_safe(block, ctx, param_sh)
    {
        let d = if is_unwind {
            (!attrs_doc_matches(attrs, &["unwind", "panic", "# safety", "safety:", "تفريغ", "ذعر"]))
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
    check_ffi_sig_types(sig, ctx, "outbound", out);
    if sig.unsafety.is_some() && !attrs_doc_matches(attrs, &["# safety", "safety:"]) {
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

fn block_is_unwind_safe(block: &Block, ctx: &FileFfiContext<'_>, parent_sh: UnwindShadow) -> bool {
    let mut sh = parent_sh;
    for stmt in &block.stmts {
        stmt_shadow_update(stmt, &mut sh);
    }
    !walk_reachable_block(block, 0, |ev, _| unwind_event_action(ev, ctx, &mut sh))
}

fn unwind_event_action(
    ev: ReachableEvent<'_>,
    ctx: &FileFfiContext<'_>,
    sh: &mut UnwindShadow,
) -> WalkAction {
    let so = |c, alt| if c { WalkAction::SkipChildren } else { alt };
    match ev {
        ReachableEvent::Macro(_) => WalkAction::Break,
        ReachableEvent::Stmt(s) => {
            stmt_shadow_update(s, sh);
            if let Stmt::Local(l) = s {
                sh.catch_unwind |= pat_binds_ident(&l.pat, "catch_unwind");
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(e) => match e {
            Expr::Block(b) if b.block.stmts.iter().any(stmt_adds_any_shadow) => {
                so(block_is_unwind_safe(&b.block, ctx, *sh), WalkAction::Break)
            }
            Expr::Closure(c) => {
                let mut csh = *sh;
                let bad =
                    walk_reachable_expr(&c.body, 0, |ce, _| unwind_event_action(ce, ctx, &mut csh));
                so(!bad, WalkAction::Break)
            }
            Expr::Match(em) => {
                sh.catch_unwind |= em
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
        Expr::Unary(u) => matches!(u.op, UnOp::Not(_)) || (matches!(u.op, UnOp::Neg(_)) && matches!(unwrap_pg(&u.expr), Expr::Lit(_))),
        Expr::Binary(b) => matches!(b.op, BinOp::BitXor(_) | BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::And(_) | BinOp::Or(_)
            | BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)),
        _ => matches!(e, Expr::Lit(_) | Expr::Path(_) | Expr::Paren(_) | Expr::Group(_) | Expr::Cast(_)
            | Expr::Field(_) | Expr::Reference(_) | Expr::Return(_) | Expr::Let(_) | Expr::Tuple(_)
            | Expr::Array(_) | Expr::Struct(_) | Expr::Block(_) | Expr::If(_) | Expr::While(_)
            | Expr::ForLoop(_) | Expr::Match(_)),
    }
}
