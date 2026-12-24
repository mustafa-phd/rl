//! فاحص بنية التمارين عبر `syn` 2 AST لاستبدال ماسحات البايثون للـ stubs و`impl` و`trait`
//! والرموز العلوية وفك تهريب السلاسل النصية (`raw`, `str`, `concat!`, `format!`).

use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Lit, Macro, Pat, Stmt, TraitItem, Type, Visibility};

use crate::ast::ParsedSource;
use crate::security_audit::is_ct_equality_helper_name;

/// سلسلة نصية مستخرجة ومفكوكة التهريب من ملف تدريب أو اختبار.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillStringCandidate {
    pub line: usize,
    pub kind: &'static str,
    pub value: String,
    pub binding: Option<String>,
}

/// نتيجة فحص بنية التمارين لملف أو مقطع Rust 2024 واحد.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExerciseInspection {
    /// دوال `pub fn` العلوية ذات جسم stub غير محلول (`todo!`/`unimplemented!`/`panic!` stub/تعليق مكسور).
    pub todo_free_fns: Vec<String>,
    /// جميع الدوال الحرة `fn <name>` خارج كتل `impl`/`trait`.
    pub free_fns: Vec<String>,
    /// أزواج `(TypeName, method_name)` العلوية داخل `impl` ذات جسم stub غير محلول.
    pub todo_impl_methods: Vec<(String, String)>,
    /// جميع أزواج `(TypeName, method_name)` داخل كتل `impl`.
    pub impl_methods: Vec<(String, String)>,
    /// أزواج `(TraitName, method_name)` العلوية داخل `trait` ذات جسم افتراضي غير محلول.
    pub todo_trait_methods: Vec<(String, String)>,
    /// جميع أزواج `(TraitName, method_name)` داخل كتل `trait` و`impl Trait for Type`.
    pub trait_methods: Vec<(String, String)>,
    /// الرموز العلوية (`fn`, `struct`, `enum`, `trait`) خارج كتل `impl`/`trait`.
    pub top_level_symbols: Vec<String>,
    /// تعريفات دوال `ct_eq*`/`constant_time_eq` غير الاختبارية `(name, line)`.
    pub ct_eq_defs: Vec<(String, usize)>,
    /// السلاسل النصية المفكوكة التهريب (`raw`, `str`, `concat`, `format`) مع اسم الربط المحيط.
    pub string_candidates: Vec<DrillStringCandidate>,
}

/// يفحص شجرة [`ParsedSource`] والنص الخام ويعيد [`ExerciseInspection`] حتميًا ومرتبًا.
#[must_use]
pub fn inspect_exercise_ast(raw_src: &str, parsed: &ParsedSource) -> ExerciseInspection {
    let mut todo_free = BTreeSet::new();
    let mut free_fns = BTreeSet::new();
    let mut todo_impl = BTreeSet::new();
    let mut impl_methods = BTreeSet::new();
    let mut todo_trait = BTreeSet::new();
    let mut trait_methods = BTreeSet::new();
    let mut top_symbols = BTreeSet::new();
    let mut ct_eq_defs: Vec<(String, usize)> = Vec::new();
    let mut string_candidates: Vec<DrillStringCandidate> = Vec::new();

    let line_starts = compute_line_starts(raw_src);
    let items = &parsed.file().items;

    // 1. Top-level items only (depth == 0) for todo_*_fns/methods
    for item in items {
        match item {
            Item::Fn(f) => {
                if matches!(f.vis, Visibility::Public(_))
                    && block_is_unsolved_stub(&f.block, raw_src, &line_starts)
                {
                    todo_free.insert(f.sig.ident.to_string());
                }
            }
            Item::Impl(imp) => {
                if let Some(target) = extract_type_ident(&imp.self_ty) {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii
                            && block_is_unsolved_stub(&m.block, raw_src, &line_starts)
                        {
                            todo_impl.insert((target.clone(), m.sig.ident.to_string()));
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                let tname = tr.ident.to_string();
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                        && block_is_unsolved_stub(blk, raw_src, &line_starts)
                    {
                        todo_trait.insert((tname.clone(), m.sig.ident.to_string()));
                    }
                }
            }
            _ => {}
        }
    }

    // 2. Recursive collection across all nested items (mods, blocks, etc.)
    collect_recursive(
        items,
        raw_src,
        &mut free_fns,
        &mut impl_methods,
        &mut trait_methods,
        &mut top_symbols,
        &mut ct_eq_defs,
        &mut string_candidates,
    );

    for fn_name in &free_fns {
        top_symbols.insert(fn_name.to_owned());
    }

    ExerciseInspection {
        todo_free_fns: todo_free.into_iter().collect(),
        free_fns: free_fns.into_iter().collect(),
        todo_impl_methods: todo_impl.into_iter().collect(),
        impl_methods: impl_methods.into_iter().collect(),
        todo_trait_methods: todo_trait.into_iter().collect(),
        trait_methods: trait_methods.into_iter().collect(),
        top_level_symbols: top_symbols.into_iter().collect(),
        ct_eq_defs,
        string_candidates,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_recursive(
    items: &[Item],
    raw_src: &str,
    free_fns: &mut BTreeSet<String>,
    impl_methods: &mut BTreeSet<(String, String)>,
    trait_methods: &mut BTreeSet<(String, String)>,
    top_symbols: &mut BTreeSet<String>,
    ct_eq_defs: &mut Vec<(String, usize)>,
    string_candidates: &mut Vec<DrillStringCandidate>,
) {
    for item in items {
        match item {
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                let is_test = f
                    .attrs
                    .iter()
                    .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
                if !is_test && is_ct_equality_helper_name(&name) {
                    ct_eq_defs.push((f.sig.ident.to_string(), f.sig.ident.span().start().line));
                }
                free_fns.insert(name);
                collect_block_items_and_strings(
                    &f.block,
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
            Item::Struct(st) => {
                top_symbols.insert(st.ident.to_string());
            }
            Item::Enum(en) => {
                top_symbols.insert(en.ident.to_string());
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        trait_methods.insert((tr.ident.to_string(), m.sig.ident.to_string()));
                        collect_block_items_and_strings(
                            blk,
                            raw_src,
                            free_fns,
                            impl_methods,
                            trait_methods,
                            top_symbols,
                            ct_eq_defs,
                            string_candidates,
                        );
                    }
                }
                top_symbols.insert(tr.ident.to_string());
            }
            Item::Impl(imp) => {
                let target_opt = extract_type_ident(&imp.self_ty);
                let trait_opt = imp
                    .trait_
                    .as_ref()
                    .and_then(|(_, p, _)| p.segments.last().map(|s| s.ident.to_string()));
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        let mname = m.sig.ident.to_string();
                        let is_test = m
                            .attrs
                            .iter()
                            .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
                        if !is_test && is_ct_equality_helper_name(&mname) {
                            ct_eq_defs
                                .push((m.sig.ident.to_string(), m.sig.ident.span().start().line));
                        }
                        if let Some(target) = &target_opt {
                            let m = if trait_opt.is_some() {
                                m.sig.ident.to_string()
                            } else {
                                mname.to_owned()
                            };
                            impl_methods.insert((target.to_owned(), m));
                        }
                        if let Some(tname) = &trait_opt {
                            trait_methods.insert((tname.to_owned(), mname));
                        }
                        collect_block_items_and_strings(
                            &m.block,
                            raw_src,
                            free_fns,
                            impl_methods,
                            trait_methods,
                            top_symbols,
                            ct_eq_defs,
                            string_candidates,
                        );
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_recursive(
                        inner,
                        raw_src,
                        free_fns,
                        impl_methods,
                        trait_methods,
                        top_symbols,
                        ct_eq_defs,
                        string_candidates,
                    );
                }
            }
            Item::Const(c) => {
                let bname = Some(c.ident.to_string());
                collect_expr_strings(&c.expr, raw_src, bname.as_deref(), string_candidates);
            }
            Item::Static(s) => {
                let bname = Some(s.ident.to_string());
                collect_expr_strings(&s.expr, raw_src, bname.as_deref(), string_candidates);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_block_items_and_strings(
    block: &Block,
    raw_src: &str,
    free_fns: &mut BTreeSet<String>,
    impl_methods: &mut BTreeSet<(String, String)>,
    trait_methods: &mut BTreeSet<(String, String)>,
    top_symbols: &mut BTreeSet<String>,
    ct_eq_defs: &mut Vec<(String, usize)>,
    string_candidates: &mut Vec<DrillStringCandidate>,
) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                let bname = pat_binding_name(&loc.pat);
                if let Some(init) = &loc.init {
                    collect_expr_strings(&init.expr, raw_src, bname.as_deref(), string_candidates);
                    if let Some((_, div)) = &init.diverge {
                        collect_expr_strings(div, raw_src, bname.as_deref(), string_candidates);
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                collect_expr_strings(expr, raw_src, None, string_candidates);
                collect_nested_items_in_expr(
                    expr,
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
            Stmt::Macro(m) => {
                collect_macro_strings(&m.mac, raw_src, None, string_candidates);
            }
            Stmt::Item(item) => {
                collect_recursive(
                    std::slice::from_ref(item),
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_nested_items_in_expr(
    expr: &Expr,
    raw_src: &str,
    free_fns: &mut BTreeSet<String>,
    impl_methods: &mut BTreeSet<(String, String)>,
    trait_methods: &mut BTreeSet<(String, String)>,
    top_symbols: &mut BTreeSet<String>,
    ct_eq_defs: &mut Vec<(String, usize)>,
    string_candidates: &mut Vec<DrillStringCandidate>,
) {
    let mut visit_blk = |blk: &Block| {
        for stmt in &blk.stmts {
            match stmt {
                Stmt::Item(it) => collect_recursive(
                    std::slice::from_ref(it),
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                ),
                Stmt::Expr(e, _) => collect_nested_items_in_expr(
                    e,
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                ),
                Stmt::Local(l) => {
                    if let Some(init) = &l.init {
                        collect_nested_items_in_expr(
                            &init.expr,
                            raw_src,
                            free_fns,
                            impl_methods,
                            trait_methods,
                            top_symbols,
                            ct_eq_defs,
                            string_candidates,
                        );
                    }
                }
                Stmt::Macro(_) => {}
            }
        }
    };
    match expr {
        Expr::Block(b) => visit_blk(&b.block),
        Expr::Unsafe(u) => visit_blk(&u.block),
        Expr::Async(a) => visit_blk(&a.block),
        Expr::Loop(l) => visit_blk(&l.body),
        Expr::While(w) => visit_blk(&w.body),
        Expr::ForLoop(fl) => visit_blk(&fl.body),
        Expr::If(i) => {
            visit_blk(&i.then_branch);
            if let Some((_, eb)) = &i.else_branch {
                collect_nested_items_in_expr(
                    eb,
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
        }
        Expr::Match(m) => {
            for arm in &m.arms {
                collect_nested_items_in_expr(
                    &arm.body,
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
        }
        Expr::Closure(c) => collect_nested_items_in_expr(
            &c.body,
            raw_src,
            free_fns,
            impl_methods,
            trait_methods,
            top_symbols,
            ct_eq_defs,
            string_candidates,
        ),
        _ => {}
    }
}

fn collect_expr_strings(
    expr: &Expr,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    match expr {
        Expr::Lit(el) => {
            if let Lit::Str(ls) = &el.lit {
                let line = ls.span().start().line;
                let kind = if lit_str_is_raw(ls, raw_src) {
                    "raw"
                } else {
                    "str"
                };
                out.push(DrillStringCandidate {
                    line,
                    kind,
                    value: ls.value(),
                    binding: binding.map(ToOwned::to_owned),
                });
            }
        }
        Expr::Macro(m) => collect_macro_strings(&m.mac, raw_src, binding, out),
        Expr::Block(b) => {
            for stmt in &b.block.stmts {
                if let Stmt::Local(l) = stmt {
                    let bn = pat_binding_name(&l.pat);
                    if let Some(init) = &l.init {
                        collect_expr_strings(&init.expr, raw_src, bn.as_deref().or(binding), out);
                    }
                } else if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, binding, out);
                } else if let Stmt::Macro(m) = stmt {
                    collect_macro_strings(&m.mac, raw_src, binding, out);
                }
            }
        }
        Expr::Unsafe(u) => {
            for stmt in &u.block.stmts {
                if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, binding, out);
                }
            }
        }
        Expr::Async(a) => {
            for stmt in &a.block.stmts {
                if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, binding, out);
                }
            }
        }
        Expr::Call(c) => {
            collect_expr_strings(&c.func, raw_src, binding, out);
            for arg in &c.args {
                collect_expr_strings(arg, raw_src, binding, out);
            }
        }
        Expr::MethodCall(mc) => {
            collect_expr_strings(&mc.receiver, raw_src, binding, out);
            for arg in &mc.args {
                collect_expr_strings(arg, raw_src, binding, out);
            }
        }
        Expr::Reference(r) => collect_expr_strings(&r.expr, raw_src, binding, out),
        Expr::Unary(u) => collect_expr_strings(&u.expr, raw_src, binding, out),
        Expr::Paren(p) => collect_expr_strings(&p.expr, raw_src, binding, out),
        Expr::Group(g) => collect_expr_strings(&g.expr, raw_src, binding, out),
        Expr::Try(t) => collect_expr_strings(&t.expr, raw_src, binding, out),
        Expr::Await(a) => collect_expr_strings(&a.base, raw_src, binding, out),
        Expr::Cast(c) => collect_expr_strings(&c.expr, raw_src, binding, out),
        Expr::Binary(b) => {
            collect_expr_strings(&b.left, raw_src, binding, out);
            collect_expr_strings(&b.right, raw_src, binding, out);
        }
        Expr::Assign(a) => {
            collect_expr_strings(&a.left, raw_src, binding, out);
            collect_expr_strings(&a.right, raw_src, binding, out);
        }
        Expr::Tuple(t) => {
            for e in &t.elems {
                collect_expr_strings(e, raw_src, binding, out);
            }
        }
        Expr::Array(a) => {
            for e in &a.elems {
                collect_expr_strings(e, raw_src, binding, out);
            }
        }
        Expr::Repeat(r) => {
            collect_expr_strings(&r.expr, raw_src, binding, out);
            collect_expr_strings(&r.len, raw_src, binding, out);
        }
        Expr::Struct(s) => {
            for f in &s.fields {
                collect_expr_strings(&f.expr, raw_src, binding, out);
            }
            if let Some(r) = &s.rest {
                collect_expr_strings(r, raw_src, binding, out);
            }
        }
        Expr::If(i) => {
            collect_expr_strings(&i.cond, raw_src, binding, out);
            for stmt in &i.then_branch.stmts {
                if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, binding, out);
                }
            }
            if let Some((_, eb)) = &i.else_branch {
                collect_expr_strings(eb, raw_src, binding, out);
            }
        }
        Expr::ForLoop(fl) => {
            let bn = pat_binding_name(&fl.pat);
            collect_expr_strings(&fl.expr, raw_src, bn.as_deref().or(binding), out);
            for stmt in &fl.body.stmts {
                if let Stmt::Local(l) = stmt {
                    let lbn = pat_binding_name(&l.pat);
                    if let Some(init) = &l.init {
                        collect_expr_strings(&init.expr, raw_src, lbn.as_deref(), out);
                    }
                } else if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, None, out);
                } else if let Stmt::Macro(m) = stmt {
                    collect_macro_strings(&m.mac, raw_src, None, out);
                }
            }
        }
        Expr::While(w) => {
            collect_expr_strings(&w.cond, raw_src, binding, out);
            for stmt in &w.body.stmts {
                if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, None, out);
                }
            }
        }
        Expr::Loop(l) => {
            for stmt in &l.body.stmts {
                if let Stmt::Expr(e, _) = stmt {
                    collect_expr_strings(e, raw_src, None, out);
                }
            }
        }
        Expr::Match(m) => {
            collect_expr_strings(&m.expr, raw_src, binding, out);
            for arm in &m.arms {
                collect_expr_strings(&arm.body, raw_src, binding, out);
            }
        }
        Expr::Closure(cl) => collect_expr_strings(&cl.body, raw_src, binding, out),
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                collect_expr_strings(e, raw_src, binding, out);
            }
        }
        Expr::Let(l) => collect_expr_strings(&l.expr, raw_src, binding, out),
        _ => {}
    }
}

fn collect_macro_strings(
    mac: &Macro,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    let Some(last) = mac.path.segments.last() else {
        return;
    };
    let (is_concat, is_format) = (last.ident == "concat", last.ident == "format");
    let line = mac.path.span().start().line;

    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        if is_concat {
            let fork = input.fork();
            let (mut parts, mut valid) = (Vec::new(), true);
            while !fork.is_empty() {
                if let Ok(ls) = fork.parse::<syn::LitStr>() {
                    parts.push(ls.value());
                } else if fork.parse::<syn::Token![,]>().is_err() {
                    valid = false;
                    break;
                }
            }
            if valid && !parts.is_empty() {
                out.push(DrillStringCandidate {
                    line,
                    kind: "concat",
                    value: parts.concat(),
                    binding: binding.map(ToOwned::to_owned),
                });
                let _ = input.parse::<proc_macro2::TokenStream>();
                return Ok(());
            }
        }
        if is_format {
            let fork = input.fork();
            if let Ok(ls) = fork.parse::<syn::LitStr>() {
                out.push(DrillStringCandidate {
                    line,
                    kind: "format",
                    value: ls.value().replace("{{", "{").replace("}}", "}"),
                    binding: binding.map(ToOwned::to_owned),
                });
                collect_parse_stream_strings(&fork, raw_src, binding, out);
                let _ = input.parse::<proc_macro2::TokenStream>();
                return Ok(());
            }
        }
        collect_parse_stream_strings(input, raw_src, binding, out);
        Ok(())
    });
}

fn collect_parse_stream_strings(
    input: syn::parse::ParseStream<'_>,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    while let Ok(tt) = input.parse::<proc_macro2::TokenTree>() {
        match tt {
            proc_macro2::TokenTree::Group(g) => {
                let _ = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        collect_parse_stream_strings(inner, raw_src, binding, out);
                        Ok(())
                    },
                    g.stream(),
                );
            }
            proc_macro2::TokenTree::Literal(lit) => {
                if let Ok(ls) =
                    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                {
                    out.push(DrillStringCandidate {
                        line: ls.span().start().line,
                        kind: if lit_str_is_raw(&ls, raw_src) {
                            "raw"
                        } else {
                            "str"
                        },
                        value: ls.value(),
                        binding: binding.map(ToOwned::to_owned),
                    });
                }
            }
            _ => {}
        }
    }
}

fn lit_str_is_raw(ls: &syn::LitStr, _raw_src: &str) -> bool {
    ls.token().to_string().starts_with('r')
}

fn pat_binding_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => pat_binding_name(&pt.pat),
        Pat::Reference(pr) => pat_binding_name(&pr.pat),
        Pat::Paren(pp) => pat_binding_name(&pp.pat),
        _ => None,
    }
}

fn extract_type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Group(g) => extract_type_ident(&g.elem),
        Type::Paren(p) => extract_type_ident(&p.elem),
        Type::Reference(r) => extract_type_ident(&r.elem),
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Unsolved stub detection
// ---------------------------------------------------------------------------

fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_col_to_byte(src: &str, line_starts: &[usize], lc: proc_macro2::LineColumn) -> usize {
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

fn block_is_unsolved_stub(block: &Block, raw_src: &str, line_starts: &[usize]) -> bool {
    if block_has_stub_macro(block) {
        return true;
    }
    // Also check raw source span of the block for broken-stub comment markers.
    let start = line_col_to_byte(raw_src, line_starts, block.brace_token.span.open().start());
    let end = line_col_to_byte(raw_src, line_starts, block.brace_token.span.close().end());
    start < end && end <= raw_src.len() && slice_has_broken_stub_comment(&raw_src[start..end])
}

fn block_has_stub_macro(block: &Block) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    if expr_has_stub_macro(&init.expr) {
                        return true;
                    }
                    if let Some((_, d)) = &init.diverge
                        && expr_has_stub_macro(d)
                    {
                        return true;
                    }
                }
            }
            Stmt::Expr(e, _) => {
                if expr_has_stub_macro(e) {
                    return true;
                }
            }
            Stmt::Macro(m) => {
                if macro_is_stub(&m.mac) {
                    return true;
                }
            }
            Stmt::Item(_) => {}
        }
    }
    false
}

fn expr_has_stub_macro(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(m) => macro_is_stub(&m.mac),
        Expr::Block(b) => block_has_stub_macro(&b.block),
        Expr::Unsafe(u) => block_has_stub_macro(&u.block),
        Expr::Async(a) => block_has_stub_macro(&a.block),
        Expr::If(i) => {
            expr_has_stub_macro(&i.cond)
                || block_has_stub_macro(&i.then_branch)
                || i.else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_stub_macro(e))
        }
        Expr::Match(m) => {
            expr_has_stub_macro(&m.expr) || m.arms.iter().any(|a| expr_has_stub_macro(&a.body))
        }
        Expr::Loop(l) => block_has_stub_macro(&l.body),
        Expr::While(w) => expr_has_stub_macro(&w.cond) || block_has_stub_macro(&w.body),
        Expr::ForLoop(f) => expr_has_stub_macro(&f.expr) || block_has_stub_macro(&f.body),
        Expr::Closure(cl) => expr_has_stub_macro(&cl.body),
        Expr::Call(c) => expr_has_stub_macro(&c.func) || c.args.iter().any(expr_has_stub_macro),
        Expr::MethodCall(mc) => {
            expr_has_stub_macro(&mc.receiver) || mc.args.iter().any(expr_has_stub_macro)
        }
        Expr::Return(r) => r.expr.as_deref().is_some_and(expr_has_stub_macro),
        Expr::Paren(p) => expr_has_stub_macro(&p.expr),
        Expr::Group(g) => expr_has_stub_macro(&g.expr),
        Expr::Try(t) => expr_has_stub_macro(&t.expr),
        Expr::Await(a) => expr_has_stub_macro(&a.base),
        Expr::Reference(r) => expr_has_stub_macro(&r.expr),
        Expr::Unary(u) => expr_has_stub_macro(&u.expr),
        Expr::Binary(b) => expr_has_stub_macro(&b.left) || expr_has_stub_macro(&b.right),
        _ => false,
    }
}

fn macro_is_stub(mac: &Macro) -> bool {
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if name == "todo" || name == "unimplemented" {
        return true;
    }
    if name == "panic" {
        let text = mac.tokens.to_string();
        return text_has_panic_stub_phrase(&text);
    }
    false
}

fn text_has_panic_stub_phrase(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("not yet implemented") || contains_word(&lower, "unimplemented") {
        return true;
    }
    // Arabic: `غير منفذ بعد` (with optional diacritics)
    let stripped: String = text
        .chars()
        .filter(|&c| !('\u{064B}'..='\u{065F}').contains(&c))
        .collect();
    let collapsed: String = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.contains("غير منفذ بعد")
}

fn slice_has_broken_stub_comment(slice: &str) -> bool {
    // Only inspect comments inside the block slice.
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 1 < len {
        if bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if comment_has_broken_stub_phrase(&slice[start..i]) {
                return true;
            }
        } else if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if comment_has_broken_stub_phrase(&slice[start..i.min(len)]) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn comment_has_broken_stub_phrase(comment: &str) -> bool {
    let lower = comment.to_lowercase();
    if lower.contains("intentionally broken") || lower.contains("broken stub") {
        return true;
    }
    let stripped: String = comment
        .chars()
        .filter(|&c| !('\u{064B}'..='\u{065F}').contains(&c))
        .collect();
    let collapsed: String = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.contains("مكسور عمدا") || collapsed.contains("مكسورة عمدا")
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after = abs + word.len();
        let after_ok = after == haystack.len()
            || !haystack[after..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}
