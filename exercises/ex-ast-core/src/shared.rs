//! دوال مساعدة مشتركة موحّدة تُستخدم عبر `ex-guard-kit` و`ex-guard-audit`
//! لمنع التكرار الحرفي بين وحدات التدقيق البنيوي.

mod ident;
mod predicates;
mod type_resolver;
pub use ident::{
    StackIdentBuf, ident_eq_raw, ident_in_raw, ident_in_string_set, ident_in_stripped_string_set,
    ident_to_owned, ident_to_owned_stripped, push_ident, push_stripped_ident, with_raw_ident,
    with_stripped_ident,
};
#[cfg(feature = "quote-display")]
pub use predicates::format_tokens_display;
pub use predicates::{
    expr_has_method_chain, has_derive_attr, is_method_chain_on_ident, is_self_field_expr,
    is_single_ident_expr, macro_has_zero_arg_method, pat_mentions_any_ident, path_last_ident,
    path_last_ident_eq, sig_mentions_any_ident, type_has_borrowed_lifetime,
    type_has_ident_matching, type_mentions_any_ident, type_mentions_ident,
    use_tree_mentions_any_ident, use_tree_mentions_ident,
};
pub use type_resolver::{
    LocalTypeResolver, ModArena, ModId, ModTable, attrs_have_derive_zeroize_on_drop,
};

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use syn::{Attribute, Item, Type};

use crate::ast::{attrs_is_false_in_prod, attrs_is_test_only};

/// يعيد شريحة السمات (`#[...]`) المرفقة بعنصر `syn::Item`.
#[must_use]
pub fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

/// يتحقق مما إذا كانت السمات تحتوي سمة اختبار مثل `#[test]` أو `#[tokio::test]`.
#[must_use]
pub fn attrs_have_test_fn_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

/// يعيد رقم السطر (1-based) لعقدة `proc_macro2::Span` بحد أدنى 1.
#[must_use]
pub fn line_of(span: proc_macro2::Span) -> usize {
    span.start().line.max(1)
}

/// يتحقق مما إذا كانت السمات تستبعد العنصر في الإنتاج (`#[cfg(test)]` أو `#[cfg(false)]` أو `#[test]`).
#[must_use]
pub fn attrs_is_skipped_in_prod(attrs: &[Attribute]) -> bool {
    attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)
}

/// يتحقق مما إذا كان العنصر مخصّصًا للاختبار فقط أو مستبعَدًا في الإنتاج.
#[must_use]
pub fn item_is_skipped_in_prod(item: &Item) -> bool {
    attrs_is_skipped_in_prod(item_attrs(item))
}

/// يتجوّل عبر العناصر الإنتاجية على مستوى الوحدات (`Item::Mod`) دون الدخول داخل أجسام الدوال،
/// مع تخطّي العناصر الموسومة بـ `#[cfg(test)]` أو `#[test]` أو شروط `cfg` كاذبة في الإنتاج.
pub fn visit_prod_mod_items(items: &[Item], f: &mut impl FnMut(&Item)) {
    for item in items {
        if item_is_skipped_in_prod(item) {
            continue;
        }
        f(item);
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            visit_prod_mod_items(inner, f);
        }
    }
}

/// يستخرج المعرّف الأخير من نوع مساري بعد فك أغلفة `Group` و`Paren` فقط (دون فك المراجع `&T`).
#[must_use]
pub fn last_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => last_type_ident(&g.elem),
        Type::Paren(p) => last_type_ident(&p.elem),
        Type::Path(tp) => {
            let len = tp.path.segments.len();
            (len > 0).then(|| &tp.path.segments[len - 1].ident)
        }
        _ => None,
    }
}

/// يستخرج المعرّف الأخير من نوع مساري بعد فك أغلفة `Group` و`Paren` والمراجع `&T`/`&mut T`.
#[must_use]
pub fn extract_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => extract_type_ident(&g.elem),
        Type::Paren(p) => extract_type_ident(&p.elem),
        Type::Reference(r) => extract_type_ident(&r.elem),
        Type::Path(tp) => {
            let len = tp.path.segments.len();
            (len > 0).then(|| &tp.path.segments[len - 1].ident)
        }
        _ => None,
    }
}

/// يحسب حدود البايتات `(start, end)` لكل سطر (دون محرف نهاية السطر `\n`/`\r\n`).
#[must_use]
pub fn compute_line_ranges(src: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            ranges.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        let end = if bytes.len() > start && bytes[bytes.len() - 1] == b'\r' {
            bytes.len() - 1
        } else {
            bytes.len()
        };
        ranges.push((start, end));
    }
    ranges
}

/// يحوّل `(line_1based, col_0based_chars)` من `proc-macro2` إلى إزاحة بايت في `raw_src`.
#[must_use]
pub fn line_col_to_byte(
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    line_1based: usize,
    col_0based: usize,
) -> Option<usize> {
    if line_1based == 0 || line_1based > line_ranges.len() {
        return None;
    }
    let (line_start, line_end) = line_ranges[line_1based - 1];
    let line_str = &raw_src[line_start..line_end];
    let mut offset = line_start;
    for (idx, ch) in line_str.chars().enumerate() {
        if idx == col_0based {
            return Some(offset);
        }
        offset += ch.len_utf8();
    }
    Some(line_end)
}

/// يحسب إزاحة بايت بداية كل سطر في `src`.
#[must_use]
pub fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

/// يحوّل `proc_macro2::LineColumn` إلى إزاحة بايت محصورة ضمن `0..=src.len()`.
#[must_use]
pub fn line_col_to_byte_clamped(
    src: &str,
    line_starts: &[usize],
    lc: proc_macro2::LineColumn,
) -> usize {
    let line_idx = lc.line.saturating_sub(1);
    let Some(&base) = line_starts.get(line_idx) else {
        return src.len();
    };
    let rest = &src[base..];
    let mut offset = 0usize;
    for (ci, ch) in rest.chars().enumerate() {
        if ci >= lc.column {
            break;
        }
        offset += ch.len_utf8();
    }
    (base + offset).min(src.len())
}

/// يتحقق من احتواء `haystack` على `needle` بمقارنة ASCII غير حساسة لحالة الأحرف دون أي تخصيصات.
#[must_use]
pub fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nb = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

/// يزيل بادئة المعرّف الخام `r#` من سلسلة معرّف Rust إن وُجدت.
#[must_use]
pub fn strip_raw_ident_str(ident: &str) -> &str {
    ident.strip_prefix("r#").unwrap_or(ident)
}

/// يعيد اسم المعرّف بعد إزالة بادئة المعرّف الخام `r#` إن وُجدت.
#[deprecated(
    note = "use stack-buffered helpers (`with_stripped_ident`, `ident_eq_raw`, `ident_in_raw`) or explicit `ident_to_owned_stripped` for owned storage"
)]
#[must_use]
pub fn strip_raw_ident(ident: &syn::Ident) -> String {
    ident_to_owned_stripped(ident)
}

fn attrs_have_derive_ident(attrs: &[Attribute], target: &str) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|nested| {
            if nested
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == target)
            {
                found = true;
            }
            Ok(())
        });
        found
    })
}

/// يفكّ أغلفة `Type::Group` و`Type::Paren` المتداخلة حول نوع `syn::Type`.
#[must_use]
pub fn unwrap_type_parens_groups(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

/// يفكّ أغلفة `Group` و`Paren` المتداخلة حول تعبير `syn::Expr`.
#[must_use]
pub fn unwrap_expr_parens_groups(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            _ => return expr,
        }
    }
}

/// يفكّ أغلفة `Group` و`Paren` و`Reference` المتداخلة حول تعبير `syn::Expr`.
#[must_use]
pub fn unwrap_expr_ref_paren(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}

/// يفكّ أغلفة `Group` و`Paren` والكتل المفردة غير الموسومة حول تعبير `syn::Expr`.
#[must_use]
pub fn unwrap_expr_transparent_block(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Block(eb) if eb.attrs.is_empty() && eb.label.is_none() => {
                if let [syn::Stmt::Expr(inner, None)] = eb.block.stmts.as_slice() {
                    expr = inner;
                } else {
                    return expr;
                }
            }
            _ => return expr,
        }
    }
}

/// يتحقق مما إذا كان النوع يطابق `Option<...>` بعد فك الأسماء المستعارة المحلية عبر [`LocalTypeResolver`].
#[must_use]
pub fn type_is_option(ty: &Type, resolver: &LocalTypeResolver<'_>) -> bool {
    resolver.type_matches_resolved(ty, &mut HashSet::new(), &mut |t, _| {
        matches!(t, Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "Option"))
    })
}

/// يتحقق مما إذا كان النوع يطابق `Option<T>` (مع وسائط عامة) مراعيًا أسماء `use` المستعارة.
#[must_use]
pub fn type_is_option_with_aliases(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let is_opt = ident_eq_raw(&seg.ident, "Option")
                || (tp.path.segments.len() == 1
                    && !aliases.is_empty()
                    && with_stripped_ident(&seg.ident, |name| {
                        crate::ast::alias_resolves_to(name, "Option", aliases)
                    }));
            is_opt && matches!(seg.arguments, syn::PathArguments::AngleBracketed(_))
        }),
        _ => false,
    }
}

/// يفكّ أغلفة `Group` و`Paren` و`Reference` و`Unary(Deref)` المتداخلة حول تعبير `syn::Expr`.
#[must_use]
pub fn unwrap_expr(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

/// أسماء دوال التغليف القياسية ذات الوسيط الواحد التي قد تُغَلِّف إغلاقًا (`Box::new(|| ...)`, `Some(|| ...)`, `Ok(|| ...)`).
pub const CLOSURE_WRAPPER_CALLEES: &[&str] = &["new", "Some", "Ok"];

/// خيارات فكّ الأغلفة المحيطة بتعبير إغلاق في [`unwrap_closure_expr_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnwrapClosureOptions {
    pub unwrap_reference: bool,
    pub unwrap_cast: bool,
    pub unwrap_wrapper_calls: bool,
}

impl UnwrapClosureOptions {
    /// فكّ كامل يشمل الأقواس والمجموعات والمراجع (`&`) والتحويلات (`as`) ونداءات التغليف (`new`/`Some`/`Ok`).
    pub const ALL: Self = Self {
        unwrap_reference: true,
        unwrap_cast: true,
        unwrap_wrapper_calls: true,
    };

    /// فكّ صارم للأقواس والمجموعات فقط دون مراجع أو تحويلات أو نداءات تغليف.
    pub const PARENS_ONLY: Self = Self {
        unwrap_reference: false,
        unwrap_cast: false,
        unwrap_wrapper_calls: false,
    };
}

impl Default for UnwrapClosureOptions {
    fn default() -> Self {
        Self::ALL
    }
}

/// يفكّ الأغلفة الشفافة حول إغلاق `syn::ExprClosure` وفق خيارات [`UnwrapClosureOptions`].
#[must_use]
pub fn unwrap_closure_expr_with_options(
    mut expr: &syn::Expr,
    options: UnwrapClosureOptions,
) -> Option<&syn::ExprClosure> {
    loop {
        match unwrap_expr_parens_groups(expr) {
            syn::Expr::Closure(closure) => return Some(closure),
            syn::Expr::Reference(er) if options.unwrap_reference => expr = &er.expr,
            syn::Expr::Cast(ec) if options.unwrap_cast => expr = &ec.expr,
            syn::Expr::Call(ec) if options.unwrap_wrapper_calls && ec.args.len() == 1 => {
                let is_wrapper = matches!(
                    unwrap_expr_parens_groups(&ec.func),
                    syn::Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| {
                        ident_in_raw(&seg.ident, CLOSURE_WRAPPER_CALLEES)
                    })
                );
                if is_wrapper {
                    expr = &ec.args[0];
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// يفكّ الأغلفة القياسية حول إغلاق `syn::ExprClosure` (`Paren`, `Group`, `Reference`, `Cast`, و`CLOSURE_WRAPPER_CALLEES`).
#[must_use]
pub fn unwrap_closure_expr(expr: &syn::Expr) -> Option<&syn::ExprClosure> {
    unwrap_closure_expr_with_options(expr, UnwrapClosureOptions::ALL)
}

/// يستخرج المعرّف الوحيد البسيط من نمط `syn::Pat` (مع فك `Type`/`Paren`) وإشارة قابلية التعديل `mut`.
#[must_use]
pub fn pat_single_ident(mut pat: &syn::Pat) -> Option<(&syn::Ident, bool)> {
    loop {
        match pat {
            syn::Pat::Type(pt) => pat = &pt.pat,
            syn::Pat::Paren(pp) => pat = &pp.pat,
            syn::Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                return Some((&pi.ident, pi.mutability.is_some()));
            }
            _ => return None,
        }
    }
}

/// يتحقق مما إذا كان النوع يطابق معرّفًا بسيطًا (أو اسمًا مستعارًا عبر `use`) بعد فك `Group`/`Paren`.
#[must_use]
pub fn type_is_ident_with_aliases(
    ty: &Type,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::Path(tp) if tp.qself.is_none() => tp.path.segments.last().is_some_and(|seg| {
            ident_eq_raw(&seg.ident, target)
                || (tp.path.segments.len() == 1
                    && !aliases.is_empty()
                    && with_stripped_ident(&seg.ident, |name| {
                        crate::ast::alias_resolves_to(name, target, aliases)
                    }))
        }),
        _ => false,
    }
}

/// يتحقق مما إذا كان عامل ثنائي هو عامل إسناد مركّب (`+=`, `-=`, `*=`, ...).
#[must_use]
pub fn is_compound_assign_op(op: &syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

/// مرشّح معجمي سريع صفري التخصيص يحدّد ما إذا كان المصدر قد يحتوي رموز SLSA/إثبات مصدر/تجاوز توقيع.
#[must_use]
pub fn source_may_contain_slsa_tokens(raw_src: &str) -> bool {
    const SLSA_NEEDLES: &[&str] = &[
        "slsa",
        "provenance",
        "attest",
        "dsse",
        "buildpolicy",
        "imagedigest",
        "artifact",
        "signed",
        "verify_policy",
        "verify_bundle",
        "verify_build_policy",
        "verify_and_decode",
        "verify_envelope",
        "decode_verified",
        "sig_ok",
        "sig_valid",
        "sig_verified",
        "sig_passed",
        "verified_sig",
        "valid_sig",
        "signature_ok",
        "signature_valid",
        "signature_verified",
        "signature_passed",
        "mac_ok",
        "tag_ok",
    ];
    SLSA_NEEDLES
        .iter()
        .any(|needle| contains_ascii_case_insensitive(raw_src, needle))
}

/// يتحقق مما إذا كانت كتلة `syn::Block` فارغة دلاليًا (لا تنفّذ أي أثر)،
/// بما في ذلك `{}` و`{ () }` و`{ {} }` و`{ ; }` والتركيبات المتداخلة منها.
#[must_use]
pub fn block_is_noop(block: &syn::Block) -> bool {
    block.stmts.iter().all(stmt_is_noop)
}

fn stmt_is_noop(stmt: &syn::Stmt) -> bool {
    match stmt {
        syn::Stmt::Expr(expr, _) => expr_is_noop(expr),
        syn::Stmt::Local(_) | syn::Stmt::Item(_) | syn::Stmt::Macro(_) => false,
    }
}

fn expr_is_noop(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Group(g) => expr_is_noop(&g.expr),
        syn::Expr::Paren(p) => expr_is_noop(&p.expr),
        syn::Expr::Tuple(t) => t.elems.is_empty(),
        syn::Expr::Block(eb) => {
            eb.attrs.is_empty() && eb.label.is_none() && block_is_noop(&eb.block)
        }
        syn::Expr::Verbatim(ts) => ts.is_empty(),
        _ => false,
    }
}

/// يحسب مجموعة أسماء الدوال القابلة للوصول عَبر رسم الاستدعاءات انطلاقًا من `roots`.
#[must_use]
pub fn collect_reachable_fns<S, T>(
    roots: &HashSet<S>,
    call_graph: &HashMap<S, HashSet<T>>,
) -> HashSet<String>
where
    S: Borrow<str> + Eq + Hash,
    T: AsRef<str>,
{
    let mut visited: HashSet<&str> = roots.iter().map(Borrow::borrow).collect();
    let mut worklist: Vec<&str> = visited.iter().copied().collect();
    while let Some(cur) = worklist.pop() {
        if let Some(callees) = call_graph.get(cur) {
            for callee in callees {
                let callee_str = callee.as_ref();
                if visited.insert(callee_str) {
                    worklist.push(callee_str);
                }
            }
        }
    }
    visited.into_iter().map(str::to_owned).collect()
}

/// ينسّق تمثيل نوع `syn::Type` بصورة مدمجة خالية من المسافات الزائدة حول `<` و`>` و`::` و`(` و`)`.
#[cfg(feature = "quote-display")]
pub fn compact_type_display(ty: &Type) -> String {
    use quote::ToTokens;
    let raw = ty.to_token_stream().to_string();
    raw.replace(" < ", "<")
        .replace(" >", ">")
        .replace(" , ", ", ")
        .replace(" :: ", "::")
        .replace("( ", "(")
        .replace(" )", ")")
}
