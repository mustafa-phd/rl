//! مساعدات قابلية الوصول المشتركة: عدّ الاستدعاءات القابلة للوصول واجتياز الدوال المساعدة
//! والعناصر القابلة للاستدعاء عبر فهرس [`ex_ast_core::ast::CallableIndex`] الموحّد بزمن `O(1)`.

use std::collections::HashSet;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    CallableRef, FnBody, ParsedSource, ReachableEvent, collect_alias_candidates, ident_eq,
    ident_matches_with_aliases, walk_reachable_block,
};
use ex_ast_core::shared::with_stripped_ident;
use syn::Expr;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallableScope {
    PrivateOnly,
    AllCallables,
}

impl CallableScope {
    fn includes(self, entry: &CallableRef<'_>) -> bool {
        match self {
            Self::PrivateOnly => entry.is_private_helper(),
            Self::AllCallables => true,
        }
    }
}

fn format_callable_label(entry: &CallableRef<'_>, callee_name: &str) -> String {
    match entry.owner {
        Some(owner) => format!("{owner}::{callee_name}"),
        None => callee_name.to_owned(),
    }
}

fn reachable_bodies_with_scope<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
    scope: CallableScope,
) -> Vec<(String, FnBody<'a>)> {
    let index = parsed.callable_index();
    if index.is_empty() {
        return Vec::new();
    }

    let file = parsed.file();
    let aliases = parsed.use_aliases();
    let mut visited_blocks: HashSet<usize> = HashSet::new();
    visited_blocks.insert(std::ptr::from_ref(root.block()) as usize);

    let mut out: Vec<(String, FnBody<'a>)> = Vec::new();
    let mut queue: Vec<FnBody<'a>> = vec![*root];
    let mut idx = 0usize;

    let visit_callee = |callee_name: &str,
                        visited_blocks: &mut HashSet<usize>,
                        out: &mut Vec<(String, FnBody<'a>)>,
                        queue: &mut Vec<FnBody<'a>>| {
        for entry in index.resolve_by_name(file, callee_name) {
            if !scope.includes(&entry) {
                continue;
            }
            if visited_blocks.insert(std::ptr::from_ref(entry.body.block()) as usize) {
                out.push((format_callable_label(&entry, callee_name), entry.body));
                queue.push(entry.body);
            }
        }
    };

    while idx < queue.len() {
        let cur = queue[idx];
        idx += 1;

        walk_reachable_block(cur.block(), 0, |ev, _| {
            if let ReachableEvent::Expr(expr) = ev {
                match expr {
                    Expr::Call(ec) => {
                        if let Expr::Path(ep) = unwrap_parens_groups(&ec.func)
                            && let Some(seg) = ep.path.segments.last()
                        {
                            with_stripped_ident(&seg.ident, |name| {
                                visit_callee(name, &mut visited_blocks, &mut out, &mut queue);
                                if !aliases.is_empty() && aliases.contains_key(name) {
                                    for cand in
                                        collect_alias_candidates(name, aliases).into_iter().skip(1)
                                    {
                                        visit_callee(
                                            cand,
                                            &mut visited_blocks,
                                            &mut out,
                                            &mut queue,
                                        );
                                    }
                                }
                            });
                        }
                    }
                    Expr::MethodCall(mc) => {
                        with_stripped_ident(&mc.method, |name| {
                            visit_callee(name, &mut visited_blocks, &mut out, &mut queue);
                        });
                    }
                    _ => {}
                }
            }
            WalkAction::Continue
        });
    }

    out
}

/// يجمع جميع الدوال المساعدة المحلية غير العامة (الدوال الحرة والأساليب الذاتية غير `pub`) القابلة
/// للوصول تعدّيًا انطلاقًا من `root` داخل نفس الملف `parsed`، مع تفادي الحلقات المتبادلة.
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
    reachable_bodies_with_scope(parsed, root, CallableScope::PrivateOnly)
}

/// يجمع جميع العناصر القابلة للاستدعاء الإنتاجية داخل نفس الملف `parsed` القابلة للوصول تعدّيًا
/// انطلاقًا من `root` بغضّ النظر عن الرؤية (`pub` أو خاص) أو النوع (دالة حرة، أسلوب ذاتي،
/// أسلوب تطبيق سمة، أسلوب سمة افتراضي، أو دالة متداخلة داخل جسم دالة) بترتيب BFS حتمي.
pub fn reachable_callable_bodies<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
) -> Vec<(String, FnBody<'a>)> {
    reachable_bodies_with_scope(parsed, root, CallableScope::AllCallables)
}

/// مرادف موحّد لـ [`reachable_callable_bodies`] يجمع جميع الدوال والأساليب المحلية القابلة للوصول
/// (بما فيها `pub fn` والأساليب العامة وتطبيقات السمات والسمات الافتراضية والدوال المتداخلة)
/// عبر فهرس `CallableIndex` المشترك بزمن `O(1)`.
pub fn reachable_local_helper_bodies<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
) -> Vec<(String, FnBody<'a>)> {
    reachable_callable_bodies(parsed, root)
}
