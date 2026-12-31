//! مساعدات قابلية الوصول المشتركة: عدّ الاستدعاءات القابلة للوصول واجتياز الدوال المساعدة الخاصة.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    FnBody, ParsedSource, ReachableEvent, attrs_is_false_in_prod, collect_alias_candidates,
    ident_eq, ident_matches_with_aliases, walk_reachable_block,
};
use ex_ast_core::shared::{StackIdentBuf, ident_to_owned_stripped, with_stripped_ident};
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

enum IdentKey {
    Stack(StackIdentBuf),
    Heap(String),
}

impl IdentKey {
    fn from_ident(ident: &syn::Ident) -> Self {
        let buf = StackIdentBuf::format_ident(ident);
        if buf.as_stripped_str().is_some() {
            Self::Stack(buf)
        } else {
            Self::Heap(ident_to_owned_stripped(ident))
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Stack(buf) => buf.as_stripped_str().unwrap_or(""),
            Self::Heap(s) => s.as_str(),
        }
    }
}

impl Borrow<str> for IdentKey {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for IdentKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for IdentKey {}

impl Hash for IdentKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

struct HelperBucket<T> {
    first: T,
    rest: Vec<T>,
}

impl<T> HelperBucket<T> {
    fn new(first: T) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }

    fn push(&mut self, item: T) {
        self.rest.push(item);
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }
}

fn type_root_ident(mut ty: &Type) -> Option<&syn::Ident> {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            Type::Reference(r) => ty = &r.elem,
            Type::Path(tp) => return tp.path.segments.last().map(|s| &s.ident),
            _ => return None,
        }
    }
}

struct PrivateHelperIndex<'a> {
    free_fns: HashMap<IdentKey, HelperBucket<FnBody<'a>>>,
    methods: HashMap<IdentKey, HelperBucket<(&'a syn::Ident, FnBody<'a>)>>,
}

impl<'a> PrivateHelperIndex<'a> {
    fn build(items: &'a [Item]) -> Self {
        let mut index = Self {
            free_fns: HashMap::new(),
            methods: HashMap::new(),
        };
        index.collect_items(items);
        index
    }

    fn collect_items(&mut self, items: &'a [Item]) {
        for item in items {
            match item {
                Item::Fn(f)
                    if !attrs_is_false_in_prod(&f.attrs)
                        && !matches!(f.vis, Visibility::Public(_)) =>
                {
                    let key = IdentKey::from_ident(&f.sig.ident);
                    let body = FnBody::from_item_fn(f);
                    self.free_fns
                        .entry(key)
                        .and_modify(|b| b.push(body))
                        .or_insert_with(|| HelperBucket::new(body));
                }
                Item::Impl(imp) if imp.trait_.is_none() && !attrs_is_false_in_prod(&imp.attrs) => {
                    if let Some(ty_ident) = type_root_ident(&imp.self_ty) {
                        for impl_item in &imp.items {
                            if let ImplItem::Fn(m) = impl_item
                                && !attrs_is_false_in_prod(&m.attrs)
                                && !matches!(m.vis, Visibility::Public(_))
                            {
                                let key = IdentKey::from_ident(&m.sig.ident);
                                let entry = (ty_ident, FnBody::from_impl_fn(m));
                                self.methods
                                    .entry(key)
                                    .and_modify(|b| b.push(entry))
                                    .or_insert_with(|| HelperBucket::new(entry));
                            }
                        }
                    }
                }
                Item::Mod(m) if !attrs_is_false_in_prod(&m.attrs) => {
                    if let Some((_, sub_items)) = &m.content {
                        self.collect_items(sub_items);
                    }
                }
                _ => {}
            }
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
    let index = PrivateHelperIndex::build(&parsed.file().items);
    if index.free_fns.is_empty() && index.methods.is_empty() {
        return Vec::new();
    }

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
        if let Some(bucket) = index.free_fns.get(callee_name) {
            for &body in bucket.iter() {
                if visited_blocks.insert(std::ptr::from_ref(body.block()) as usize) {
                    out.push((callee_name.to_owned(), body));
                    queue.push(body);
                }
            }
        }
        if let Some(bucket) = index.methods.get(callee_name) {
            for &(ty_ident, body) in bucket.iter() {
                if visited_blocks.insert(std::ptr::from_ref(body.block()) as usize) {
                    let label = with_stripped_ident(ty_ident, |ty_name| {
                        format!("{ty_name}::{callee_name}")
                    });
                    out.push((label, body));
                    queue.push(body);
                }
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
