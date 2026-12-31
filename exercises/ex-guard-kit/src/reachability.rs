//! مساعدات قابلية الوصول المشتركة: عدّ الاستدعاءات القابلة للوصول واجتياز الدوال المساعدة الخاصة.

use std::collections::HashSet;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    FnBody, ParsedSource, ReachableEvent, attrs_is_false_in_prod, ident_eq,
    ident_matches_with_aliases, walk_reachable_block,
};
use syn::{Expr, ImplItem, Item, Type, Visibility};

fn unwrap_parens_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(ep) => expr = &ep.expr,
            Expr::Group(eg) => expr = &eg.expr,
            _ => return expr,
        }
    }
}

/// يعدّ استدعاءات `callee` القابلة للوصول فقط داخل `body` (مع تشذيب الفروع الميتة ساكنًا
/// مثل `if false` و`while false` و`for _ in 0..0` وما بعد `return`/`break` والإغلاقات غير
/// المستدعاة، ومع حلّ الأسماء المستعارة `use ... as` من `parsed`).
///
/// ```
/// use ex_guard_kit::{ParsedSource, count_reachable_calls_in_source};
///
/// let src = r#"
/// pub fn f() {
///     work();
///     if false { work(); }
///     let _dead = || { work(); };
/// }
/// "#;
/// let parsed = ParsedSource::parse(src).expect("parse");
/// let body = parsed.fn_body("f").expect("f");
/// assert_eq!(count_reachable_calls_in_source(&parsed, &body, "work"), 1);
/// ```
pub fn count_reachable_calls_in_source(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    callee: &str,
) -> usize {
    let aliases = parsed.use_aliases();
    let mut count = 0usize;
    walk_reachable_block(body.block(), 0, |ev, _| {
        if let ReachableEvent::Expr(expr) = ev {
            match expr {
                Expr::Call(ec) => {
                    if let Expr::Path(ep) = unwrap_parens_groups(&ec.func)
                        && ep.path.segments.last().is_some_and(|seg| {
                            ident_matches_with_aliases(&seg.ident, callee, aliases)
                        })
                    {
                        count += 1;
                    }
                }
                Expr::MethodCall(mc) if ident_eq(&mc.method, callee) => {
                    count += 1;
                }
                _ => {}
            }
        }
        WalkAction::Continue
    });
    count
}

fn type_root_name(mut ty: &Type) -> Option<String> {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            Type::Reference(r) => ty = &r.elem,
            Type::Path(tp) => {
                return tp.path.segments.last().map(|s| s.ident.to_string());
            }
            _ => return None,
        }
    }
}

fn collect_private_helper_candidates(
    items: &[Item],
    fn_names: &mut Vec<String>,
    method_pairs: &mut Vec<(String, String)>,
) {
    for item in items {
        match item {
            Item::Fn(f) if !attrs_is_false_in_prod(&f.attrs) => {
                if !matches!(f.vis, Visibility::Public(_)) {
                    let name = f.sig.ident.to_string();
                    if !fn_names.contains(&name) {
                        fn_names.push(name);
                    }
                }
            }
            Item::Impl(imp) if !attrs_is_false_in_prod(&imp.attrs) => {
                if let Some(ty_name) = type_root_name(&imp.self_ty) {
                    for impl_item in &imp.items {
                        if let ImplItem::Fn(m) = impl_item
                            && !attrs_is_false_in_prod(&m.attrs)
                            && !matches!(m.vis, Visibility::Public(_))
                        {
                            let pair = (ty_name.clone(), m.sig.ident.to_string());
                            if !method_pairs.contains(&pair) {
                                method_pairs.push(pair);
                            }
                        }
                    }
                }
            }
            Item::Mod(m) if !attrs_is_false_in_prod(&m.attrs) => {
                if let Some((_, sub_items)) = &m.content {
                    collect_private_helper_candidates(sub_items, fn_names, method_pairs);
                }
            }
            _ => {}
        }
    }
}

/// يجمع جميع الدوال المساعدة المحلية غير العامة (الدوال الحرة والأساليب غير `pub`) القابلة للوصول
/// تعدّيًا انطلاقًا من `root` داخل نفس الملف `parsed`، مع تفادي الحلقات المتبادلة.
///
/// ```
/// use ex_guard_kit::{ParsedSource, reachable_private_helper_bodies};
///
/// let src = r#"
/// fn h2(x: usize) -> usize { x + 1 }
/// fn h1(x: usize) -> usize { h2(x) }
/// fn unused() { panic!("dead"); }
/// pub fn entry(x: usize) -> usize { h1(x) }
/// "#;
/// let parsed = ParsedSource::parse(src).expect("parse");
/// let entry = parsed.fn_body("entry").expect("entry");
/// let helpers = reachable_private_helper_bodies(&parsed, &entry);
/// let names: Vec<&str> = helpers.iter().map(|(n, _)| n.as_str()).collect();
/// assert_eq!(names, vec!["h1", "h2"]);
/// ```
pub fn reachable_private_helper_bodies<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
) -> Vec<(String, FnBody<'a>)> {
    let mut fn_names = Vec::new();
    let mut method_pairs = Vec::new();
    collect_private_helper_candidates(&parsed.file().items, &mut fn_names, &mut method_pairs);

    let mut visited_blocks: HashSet<usize> = HashSet::new();
    visited_blocks.insert(std::ptr::from_ref(root.block()) as usize);

    let mut out: Vec<(String, FnBody<'a>)> = Vec::new();
    let mut queue: Vec<FnBody<'a>> = vec![*root];
    let mut idx = 0usize;

    while idx < queue.len() {
        let cur = queue[idx];
        idx += 1;

        for name in &fn_names {
            if cur.contains_reachable_call_in_source(parsed, name) {
                for body in parsed.fn_bodies(name) {
                    if !body.is_pub()
                        && visited_blocks.insert(std::ptr::from_ref(body.block()) as usize)
                    {
                        out.push((name.clone(), body));
                        queue.push(body);
                    }
                }
            }
        }

        for (ty_name, method_name) in &method_pairs {
            if cur.contains_reachable_call_in_source(parsed, method_name) {
                for body in parsed.method_bodies(ty_name, method_name) {
                    if !body.is_pub()
                        && visited_blocks.insert(std::ptr::from_ref(body.block()) as usize)
                    {
                        out.push((format!("{ty_name}::{method_name}"), body));
                        queue.push(body);
                    }
                }
            }
        }
    }

    out
}
