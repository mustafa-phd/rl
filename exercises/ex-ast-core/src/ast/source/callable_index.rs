//! فهرس الدوال والأساليب القابلة للاستدعاء (`CallableIndex`) المبني كسولًا عبر `OnceLock`.
//!
//! يفهرس جميع الدوال الحرة الإنتاجية، والأساليب الذاتية (`impl T`), وأساليب تطبيقات السمات
//! (`impl Trait for T`)، والأساليب الافتراضية داخل السمات (`trait T { fn f() { ... } }`)،
//! والدوال المتداخلة داخل أجسام الدوال — مع تخطّي عناصر `#[cfg(test)]`/`#[test]` والفروع الميتة
//! ساكنًا (`if false` / `while false`) وبصفر استنساخ لشجرة الـ AST.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprLit, File, ImplItem, Item, Lit, TraitItem, Visibility};

use super::super::cfg::{attrs_is_false_in_prod, attrs_is_test_only};
use super::super::fn_body::FnBody;
use super::super::pat_expr::type_root_ident;
use crate::shared::{
    StackIdentBuf, attrs_have_test_fn_attr, ident_to_owned_stripped, unwrap_expr_parens_groups,
};

enum IdentSlot {
    Stack(StackIdentBuf),
    Heap(String),
}

impl IdentSlot {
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

impl Borrow<str> for IdentSlot {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for IdentSlot {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for IdentSlot {}

impl Hash for IdentSlot {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

struct EntryBucket {
    first: usize,
    rest: Vec<usize>,
}

impl EntryBucket {
    fn new(first: usize) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }

    fn push(&mut self, idx: usize) {
        self.rest.push(idx);
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        std::iter::once(self.first).chain(self.rest.iter().copied())
    }
}

/// تصنيف العنصر القابل للاستدعاء داخل فهرس [`CallableIndex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallableKind {
    /// دالة حرة على مستوى الملف أو وحدة `mod`.
    FreeFn,
    /// أسلوب داخل كتلة `impl Type { ... }` ذاتية.
    InherentMethod,
    /// أسلوب داخل كتلة `impl Trait for Type { ... }`.
    TraitImplMethod,
    /// أسلوب افتراضي له جسم داخل `trait Trait { fn m() { ... } }`.
    TraitDefaultMethod,
    /// دالة أو أسلوب متداخل داخل جسم دالة أخرى.
    NestedFn,
}

/// عرض مستعار لعنصر قابل للاستدعاء مسترجع من [`CallableIndex`] بزمن ثابت `O(1)`.
#[derive(Clone, Copy)]
pub struct CallableRef<'a> {
    pub name: &'a str,
    pub owner: Option<&'a str>,
    pub kind: CallableKind,
    pub is_public: bool,
    pub body: FnBody<'a>,
}

impl CallableRef<'_> {
    /// يعيد `true` فقط للدوال الحرة والأساليب الذاتية غير العامة (عقد `reachable_private_helper_bodies`).
    #[must_use]
    pub const fn is_private_helper(&self) -> bool {
        match self.kind {
            CallableKind::FreeFn => !self.is_public,
            CallableKind::InherentMethod => !self.is_public && self.owner.is_some(),
            CallableKind::TraitImplMethod
            | CallableKind::TraitDefaultMethod
            | CallableKind::NestedFn => false,
        }
    }
}

enum ModPath {
    Inline { len: u8, idxs: [usize; 4] },
    Heap(Box<[usize]>),
}

impl ModPath {
    fn from_slice(slice: &[usize]) -> Self {
        if slice.len() <= 4 {
            let mut idxs = [0usize; 4];
            idxs[..slice.len()].copy_from_slice(slice);
            Self::Inline {
                len: slice.len() as u8,
                idxs,
            }
        } else {
            Self::Heap(slice.into())
        }
    }

    fn as_slice(&self) -> &[usize] {
        match self {
            Self::Inline { len, idxs } => &idxs[..usize::from(*len)],
            Self::Heap(b) => b.as_ref(),
        }
    }
}

enum CallableLoc {
    RootFn(usize),
    RootImplFn(usize, usize),
    RootTraitFn(usize, usize),
    ModFn {
        mods: ModPath,
        item_idx: usize,
    },
    ModImplFn {
        mods: ModPath,
        item_idx: usize,
        member_idx: usize,
    },
    ModTraitFn {
        mods: ModPath,
        item_idx: usize,
        member_idx: usize,
    },
    NestedInCallable {
        host_entry: usize,
        ordinal: usize,
    },
}

struct CallableMeta {
    name: IdentSlot,
    owner: Option<IdentSlot>,
    kind: CallableKind,
    is_public: bool,
    loc: CallableLoc,
}

/// فهرس موحّد بزمن `O(1)` لجميع العناصر القابلة للاستدعاء الإنتاجية داخل [`crate::ParsedSource`].
pub struct CallableIndex {
    entries: Vec<CallableMeta>,
    by_name: HashMap<IdentSlot, EntryBucket>,
}

fn is_skipped_callable_attrs(attrs: &[syn::Attribute]) -> bool {
    attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)
}

fn expr_is_bool_lit_false(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(ExprLit {
            lit: Lit::Bool(lb),
            ..
        }) if !lb.value
    )
}

struct NestedCallableVisitor<'p, 'ast> {
    on_callable: &'p mut dyn FnMut(&'ast syn::Ident, Option<&'ast syn::Ident>, bool, FnBody<'ast>),
    stop: bool,
}

impl<'ast> Visit<'ast> for NestedCallableVisitor<'_, 'ast> {
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.stop {
            return;
        }
        self.visit_expr(&node.cond);
        if !expr_is_bool_lit_false(&node.cond) {
            self.visit_block(&node.then_branch);
        }
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        if self.stop {
            return;
        }
        self.visit_expr(&node.cond);
        if !expr_is_bool_lit_false(&node.cond) {
            self.visit_block(&node.body);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.stop || is_skipped_callable_attrs(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if self.stop || is_skipped_callable_attrs(&node.attrs) {
            return;
        }
        let is_pub = matches!(node.vis, Visibility::Public(_));
        (self.on_callable)(&node.sig.ident, None, is_pub, FnBody::from_item_fn(node));
        if !self.stop {
            visit::visit_block(self, &node.block);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if self.stop || is_skipped_callable_attrs(&node.attrs) {
            return;
        }
        let owner = type_root_ident(&node.self_ty).or_else(|| {
            node.trait_
                .as_ref()
                .and_then(|(_, path, _)| path.segments.last().map(|s| &s.ident))
        });
        for item in &node.items {
            if self.stop {
                return;
            }
            if let ImplItem::Fn(m) = item
                && !is_skipped_callable_attrs(&m.attrs)
            {
                let is_pub = matches!(m.vis, Visibility::Public(_));
                (self.on_callable)(&m.sig.ident, owner, is_pub, FnBody::from_impl_fn(m));
                if !self.stop {
                    visit::visit_block(self, &m.block);
                }
            }
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if self.stop || is_skipped_callable_attrs(&node.attrs) {
            return;
        }
        for item in &node.items {
            if self.stop {
                return;
            }
            if let TraitItem::Fn(m) = item
                && !is_skipped_callable_attrs(&m.attrs)
                && let Some(default_block) = &m.default
            {
                let body = FnBody {
                    vis: None,
                    sig: Some(&m.sig),
                    attrs: &m.attrs,
                    block: default_block,
                };
                (self.on_callable)(&m.sig.ident, Some(&node.ident), true, body);
                if !self.stop {
                    visit::visit_block(self, default_block);
                }
            }
        }
    }
}

fn items_at_mod_path<'a>(file: &'a File, mod_path: &[usize]) -> Option<&'a [Item]> {
    let mut items = file.items.as_slice();
    for &idx in mod_path {
        let Item::Mod(m) = items.get(idx)? else {
            return None;
        };
        let (_, sub) = m.content.as_ref()?;
        items = sub.as_slice();
    }
    Some(items)
}

impl CallableIndex {
    /// يبني فهرسًا موحّدًا لجميع الدوال والأساليب الإنتاجية القابلة للاستدعاء في `file`.
    pub(crate) fn build(file: &File) -> Self {
        let approx = file.items.len();
        let mut index = Self {
            entries: Vec::with_capacity(approx),
            by_name: HashMap::with_capacity(approx),
        };
        let mut mod_stack = Vec::new();
        index.collect_items(&file.items, &mut mod_stack);
        index
    }

    fn push_entry(
        &mut self,
        ident: &syn::Ident,
        owner: Option<&syn::Ident>,
        kind: CallableKind,
        is_public: bool,
        loc: CallableLoc,
    ) -> usize {
        let entry_idx = self.entries.len();
        let key = IdentSlot::from_ident(ident);
        self.entries.push(CallableMeta {
            name: IdentSlot::from_ident(ident),
            owner: owner.map(IdentSlot::from_ident),
            kind,
            is_public,
            loc,
        });
        self.by_name
            .entry(key)
            .and_modify(|b| b.push(entry_idx))
            .or_insert_with(|| EntryBucket::new(entry_idx));
        entry_idx
    }

    fn collect_nested_in_block(&mut self, host_entry: usize, block: &Block) {
        let mut ordinal = 0usize;
        let mut on_callable =
            |ident: &syn::Ident, owner: Option<&syn::Ident>, is_pub: bool, _body: FnBody<'_>| {
                let loc = CallableLoc::NestedInCallable {
                    host_entry,
                    ordinal,
                };
                ordinal += 1;
                self.push_entry(ident, owner, CallableKind::NestedFn, is_pub, loc);
            };
        let mut visitor = NestedCallableVisitor {
            on_callable: &mut on_callable,
            stop: false,
        };
        visitor.visit_block(block);
    }

    fn collect_items(&mut self, items: &[Item], mod_stack: &mut Vec<usize>) {
        for (item_idx, item) in items.iter().enumerate() {
            match item {
                Item::Fn(f) if !is_skipped_callable_attrs(&f.attrs) => {
                    let loc = if mod_stack.is_empty() {
                        CallableLoc::RootFn(item_idx)
                    } else {
                        CallableLoc::ModFn {
                            mods: ModPath::from_slice(mod_stack),
                            item_idx,
                        }
                    };
                    let host = self.push_entry(
                        &f.sig.ident,
                        None,
                        CallableKind::FreeFn,
                        matches!(f.vis, Visibility::Public(_)),
                        loc,
                    );
                    self.collect_nested_in_block(host, &f.block);
                }
                Item::Impl(imp) if !is_skipped_callable_attrs(&imp.attrs) => {
                    let is_trait_impl = imp.trait_.is_some();
                    let kind = if is_trait_impl {
                        CallableKind::TraitImplMethod
                    } else {
                        CallableKind::InherentMethod
                    };
                    let owner = type_root_ident(&imp.self_ty).or_else(|| {
                        imp.trait_
                            .as_ref()
                            .and_then(|(_, path, _)| path.segments.last().map(|s| &s.ident))
                    });
                    for (member_idx, impl_item) in imp.items.iter().enumerate() {
                        if let ImplItem::Fn(m) = impl_item
                            && !is_skipped_callable_attrs(&m.attrs)
                        {
                            let loc = if mod_stack.is_empty() {
                                CallableLoc::RootImplFn(item_idx, member_idx)
                            } else {
                                CallableLoc::ModImplFn {
                                    mods: ModPath::from_slice(mod_stack),
                                    item_idx,
                                    member_idx,
                                }
                            };
                            let host = self.push_entry(
                                &m.sig.ident,
                                owner,
                                kind,
                                is_trait_impl || matches!(m.vis, Visibility::Public(_)),
                                loc,
                            );
                            self.collect_nested_in_block(host, &m.block);
                        }
                    }
                }
                Item::Trait(tr) if !is_skipped_callable_attrs(&tr.attrs) => {
                    for (member_idx, trait_item) in tr.items.iter().enumerate() {
                        if let TraitItem::Fn(m) = trait_item
                            && !is_skipped_callable_attrs(&m.attrs)
                            && let Some(default_block) = &m.default
                        {
                            let loc = if mod_stack.is_empty() {
                                CallableLoc::RootTraitFn(item_idx, member_idx)
                            } else {
                                CallableLoc::ModTraitFn {
                                    mods: ModPath::from_slice(mod_stack),
                                    item_idx,
                                    member_idx,
                                }
                            };
                            let host = self.push_entry(
                                &m.sig.ident,
                                Some(&tr.ident),
                                CallableKind::TraitDefaultMethod,
                                true,
                                loc,
                            );
                            self.collect_nested_in_block(host, default_block);
                        }
                    }
                }
                Item::Mod(m) if !is_skipped_callable_attrs(&m.attrs) => {
                    if let Some((_, sub_items)) = &m.content {
                        mod_stack.push(item_idx);
                        self.collect_items(sub_items, mod_stack);
                        mod_stack.pop();
                    }
                }
                _ => {}
            }
        }
    }

    fn resolve_loc<'a>(&self, file: &'a File, loc: &CallableLoc) -> Option<FnBody<'a>> {
        match loc {
            CallableLoc::RootFn(item_idx) => match file.items.get(*item_idx)? {
                Item::Fn(f) => Some(FnBody::from_item_fn(f)),
                _ => None,
            },
            CallableLoc::RootImplFn(item_idx, member_idx) => match file.items.get(*item_idx)? {
                Item::Impl(imp) => match imp.items.get(*member_idx)? {
                    ImplItem::Fn(m) => Some(FnBody::from_impl_fn(m)),
                    _ => None,
                },
                _ => None,
            },
            CallableLoc::RootTraitFn(item_idx, member_idx) => match file.items.get(*item_idx)? {
                Item::Trait(tr) => match tr.items.get(*member_idx)? {
                    TraitItem::Fn(m) => m.default.as_ref().map(|block| FnBody {
                        vis: None,
                        sig: Some(&m.sig),
                        attrs: &m.attrs,
                        block,
                    }),
                    _ => None,
                },
                _ => None,
            },
            CallableLoc::ModFn { mods, item_idx } => {
                let items = items_at_mod_path(file, mods.as_slice())?;
                match items.get(*item_idx)? {
                    Item::Fn(f) => Some(FnBody::from_item_fn(f)),
                    _ => None,
                }
            }
            CallableLoc::ModImplFn {
                mods,
                item_idx,
                member_idx,
            } => {
                let items = items_at_mod_path(file, mods.as_slice())?;
                match items.get(*item_idx)? {
                    Item::Impl(imp) => match imp.items.get(*member_idx)? {
                        ImplItem::Fn(m) => Some(FnBody::from_impl_fn(m)),
                        _ => None,
                    },
                    _ => None,
                }
            }
            CallableLoc::ModTraitFn {
                mods,
                item_idx,
                member_idx,
            } => {
                let items = items_at_mod_path(file, mods.as_slice())?;
                match items.get(*item_idx)? {
                    Item::Trait(tr) => match tr.items.get(*member_idx)? {
                        TraitItem::Fn(m) => m.default.as_ref().map(|block| FnBody {
                            vis: None,
                            sig: Some(&m.sig),
                            attrs: &m.attrs,
                            block,
                        }),
                        _ => None,
                    },
                    _ => None,
                }
            }
            CallableLoc::NestedInCallable {
                host_entry,
                ordinal,
            } => {
                let host_meta = self.entries.get(*host_entry)?;
                let host_body = self.resolve_loc(file, &host_meta.loc)?;
                let mut seen = 0usize;
                let mut found: Option<FnBody<'a>> = None;
                let mut on_callable = |_ident: &syn::Ident,
                                       _owner: Option<&syn::Ident>,
                                       _is_pub: bool,
                                       body: FnBody<'a>| {
                    if seen == *ordinal {
                        found = Some(body);
                    }
                    seen += 1;
                };
                let mut visitor = NestedCallableVisitor {
                    on_callable: &mut on_callable,
                    stop: false,
                };
                visitor.visit_block(host_body.block());
                found
            }
        }
    }

    /// يعيد `true` إذا لم يحتوِ الفهرس أي عنصر قابل للاستدعاء.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يعيد إجمالي عدد العناصر القابلة للاستدعاء المفهرسة.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يكرّر أسماء جميع العناصر القابلة للاستدعاء بترتيب الظهور الحتمي في الملف.
    pub fn callable_names(&self) -> impl Iterator<Item = &str> + '_ {
        self.entries.iter().map(|e| e.name.as_str())
    }

    /// يسترجع جميع العناصر القابلة للاستدعاء التي تحمل الاسم `name` بزمن `O(1)` عبر جدول التجزئة.
    pub fn resolve_by_name<'a>(
        &'a self,
        file: &'a File,
        name: &str,
    ) -> impl Iterator<Item = CallableRef<'a>> + 'a {
        let stripped = name.strip_prefix("r#").unwrap_or(name);
        self.by_name
            .get(stripped)
            .into_iter()
            .flat_map(move |bucket| {
                bucket.iter().filter_map(move |idx| {
                    let meta = self.entries.get(idx)?;
                    let body = self.resolve_loc(file, &meta.loc)?;
                    Some(CallableRef {
                        name: meta.name.as_str(),
                        owner: meta.owner.as_ref().map(IdentSlot::as_str),
                        kind: meta.kind,
                        is_public: meta.is_public,
                        body,
                    })
                })
            })
    }
}
