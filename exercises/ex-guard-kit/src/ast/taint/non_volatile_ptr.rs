//! فحص الوصول غير المتطاير للمؤشرات داخل كتل `unsafe` مع مراعاة:
//! - توسعة استدعاءات الماكرو وتعريفات `macro_rules!` في الملف نفسه.
//! - تظليل المتغيّرات المحلية حتى لا تُعامل كدوال شقيقة (`sibling_fn`).
//! - التمييز بين فك مرجعية مرجع آمن (`&T` / `&mut T`) وفك مرجعية مؤشّر خام (`*const T` / `*mut T`).

use std::collections::HashSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::{Block, Expr, ImplItem, Item, Signature, Stmt, TraitItem};

use super::super::walker::{AstEvent, ScopeStack, WalkAction, walk_expr_prunable};
use super::super::{
    ParsedSource, collect_alias_candidates, ident_eq, ident_name, unwrap_transparent_expr,
};
use super::expr_taint::{MAX_HELPER_DEPTH, expr_call_last_ident_in};
use super::non_volatile_ptr_receiver::{
    LocalBinding, ReceiverKind, bind_local, bind_pat, expr_is_safe_ref, expr_receiver_kind,
    pat_explicit_safe_ref, peel_raw_addr_place, seed_sig_locals, sig_return_receiver_kind,
    sig_returns_safe_ref,
};

#[rustfmt::skip]
pub(super) const NON_VOLATILE_PTR_FREE_CALLS: &[&str] = &[
    "read", "write", "write_bytes", "read_unaligned", "write_unaligned", "copy",
    "copy_nonoverlapping", "replace", "swap", "swap_nonoverlapping", "from_raw_parts",
    "from_raw_parts_mut", "slice_from_raw_parts", "slice_from_raw_parts_mut",
    "from_ptr", "transmute", "transmute_copy",
];

pub(super) const NON_VOLATILE_PTR_METHOD_CALLS: &[&str] = &[
    "read",
    "write",
    "write_bytes",
    "read_unaligned",
    "write_unaligned",
    "copy_to",
    "copy_to_nonoverlapping",
    "copy_from",
    "copy_from_nonoverlapping",
    "replace",
    "swap",
    "as_ref",
    "as_mut",
    "as_ref_unchecked",
    "as_mut_unchecked",
];

fn is_unary_deref_star(trees: &[TokenTree], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    match &trees[idx - 1] {
        TokenTree::Punct(p) => !matches!(p.as_char(), '?' | ')'),
        TokenTree::Ident(id) => matches!(
            id.to_string().as_str(),
            "return" | "let" | "unsafe" | "in" | "if" | "match" | "while" | "as"
        ),
        TokenTree::Group(g) => g.delimiter() == Delimiter::Brace,
        TokenTree::Literal(_) => false,
    }
}

fn parse_token_trees(input: syn::parse::ParseStream<'_>) -> syn::Result<Vec<TokenTree>> {
    let mut trees = Vec::new();
    while !input.is_empty() {
        trees.push(input.parse::<TokenTree>()?);
    }
    Ok(trees)
}

fn token_trees_have_non_volatile_ptr_access(trees: &[TokenTree], in_unsafe: bool) -> bool {
    let mut idx = 0;
    while idx < trees.len() {
        match &trees[idx] {
            TokenTree::Ident(id) if id == "unsafe" => {
                if let Some(TokenTree::Group(g)) = trees.get(idx + 1)
                    && g.delimiter() == Delimiter::Brace
                {
                    if tokens_have_non_volatile_ptr_access(g.stream(), true) {
                        return true;
                    }
                    idx += 2;
                    continue;
                }
            }
            TokenTree::Punct(p) if in_unsafe && p.as_char() == '*' => {
                if is_unary_deref_star(trees, idx) {
                    return true;
                }
            }
            TokenTree::Ident(id) if in_unsafe => {
                let name = ident_name(id);
                let is_call_like = matches!(
                    trees.get(idx + 1),
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                ) || matches!(
                    (trees.get(idx + 1), trees.get(idx + 2)),
                    (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
                        if p1.as_char() == ':' && p2.as_char() == ':'
                );
                if is_call_like {
                    let preceded_by_dot = idx > 0
                        && matches!(&trees[idx - 1], TokenTree::Punct(p) if p.as_char() == '.');
                    if (preceded_by_dot && NON_VOLATILE_PTR_METHOD_CALLS.iter().any(|&m| m == name))
                        || (!preceded_by_dot
                            && NON_VOLATILE_PTR_FREE_CALLS.iter().any(|&f| f == name))
                    {
                        return true;
                    }
                }
            }
            TokenTree::Group(g) if tokens_have_non_volatile_ptr_access(g.stream(), in_unsafe) => {
                return true;
            }
            _ => {}
        }
        idx += 1;
    }
    false
}

fn tokens_have_non_volatile_ptr_access(tokens: TokenStream, in_unsafe: bool) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    token_trees_have_non_volatile_ptr_access(&trees, in_unsafe)
}

fn macro_rules_item_has_non_volatile_ptr_access(im: &syn::ItemMacro, in_unsafe: bool) -> bool {
    im.mac
        .parse_body_with(parse_token_trees)
        .is_ok_and(|trees| {
            trees.windows(3).any(|win| {
                matches!(
                    win,
                    [TokenTree::Punct(p1), TokenTree::Punct(p2), TokenTree::Group(body)]
                        if p1.as_char() == '='
                            && p2.as_char() == '>'
                            && tokens_have_non_volatile_ptr_access(body.stream(), in_unsafe)
                )
            })
        })
}

fn macro_rules_body_has_non_volatile_ptr_access(
    macro_name: &str,
    parsed: &ParsedSource,
    in_unsafe: bool,
) -> bool {
    fn check_block(block: &Block, macro_name: &str, in_unsafe: bool) -> bool {
        super::super::walker::any_in_block(block, |ev| match ev {
            AstEvent::Item(item) => check_item(item, macro_name, in_unsafe),
            _ => false,
        })
    }
    fn check_item(item: &Item, macro_name: &str, in_unsafe: bool) -> bool {
        match item {
            Item::Macro(im)
                if im.mac.path.is_ident("macro_rules")
                    && im.ident.as_ref().is_some_and(|id| id == macro_name) =>
            {
                macro_rules_item_has_non_volatile_ptr_access(im, in_unsafe)
            }
            Item::Mod(m) => m
                .content
                .as_ref()
                .is_some_and(|(_, sub)| sub.iter().any(|i| check_item(i, macro_name, in_unsafe))),
            Item::Fn(f) => check_block(&f.block, macro_name, in_unsafe),
            Item::Impl(imp) => imp.items.iter().any(|ii| {
                matches!(ii, ImplItem::Fn(m) if check_block(&m.block, macro_name, in_unsafe))
            }),
            Item::Trait(tr) => tr.items.iter().any(|ti| {
                matches!(
                    ti,
                    TraitItem::Fn(m) if m.default.as_ref().is_some_and(|b| check_block(b, macro_name, in_unsafe))
                )
            }),
            _ => false,
        }
    }
    parsed
        .file()
        .items
        .iter()
        .any(|i| check_item(i, macro_name, in_unsafe))
}

fn check_macro_invocation(
    mac: &syn::Macro,
    in_unsafe: bool,
    file_source: Option<&ParsedSource>,
) -> bool {
    if in_unsafe
        && mac
            .parse_body_with(parse_token_trees)
            .is_ok_and(|trees| token_trees_have_non_volatile_ptr_access(&trees, true))
    {
        return true;
    }
    if let Some(parsed) = file_source
        && let Some(seg) = mac.path.segments.last()
        && macro_rules_body_has_non_volatile_ptr_access(&seg.ident.to_string(), parsed, in_unsafe)
    {
        return true;
    }
    false
}

struct NonVolatilePtrScan<'src> {
    file_source: Option<&'src ParsedSource>,
    visited: HashSet<usize>,
    depth: usize,
}

impl NonVolatilePtrScan<'_> {
    fn sibling_fn(&mut self, ident_name: &str) -> bool {
        let Some(parsed) = self.file_source else {
            return false;
        };
        if self.depth >= MAX_HELPER_DEPTH
            || matches!(ident_name, "read_volatile" | "write_volatile" | "spin_loop")
        {
            return false;
        }
        for candidate in collect_alias_candidates(ident_name, parsed.use_aliases()) {
            for body in parsed.fn_bodies(candidate) {
                let block_id = std::ptr::from_ref(body.block) as usize;
                if !self.visited.insert(block_id) {
                    continue;
                }
                let mut locals = ScopeStack::new();
                if let Some(sig) = body.sig {
                    seed_sig_locals(sig, &mut locals);
                }
                self.depth += 1;
                let hit = self.block(body.block, body.is_unsafe_fn(), &mut locals);
                self.depth -= 1;
                self.visited.remove(&block_id);
                if hit {
                    return true;
                }
            }
        }
        false
    }

    fn path_triggers_sibling(
        &mut self,
        ep: &syn::ExprPath,
        locals: &ScopeStack<LocalBinding>,
    ) -> bool {
        let Some(seg) = ep.path.segments.last() else {
            return false;
        };
        let is_shadowed = ep.qself.is_none()
            && ep
                .path
                .get_ident()
                .is_some_and(|id| locals.lookup(id).is_some());
        !is_shadowed && self.sibling_fn(&ident_name(&seg.ident))
    }

    fn expr(
        &mut self,
        expr: &Expr,
        in_unsafe: bool,
        locals: &mut ScopeStack<LocalBinding>,
    ) -> bool {
        match expr {
            Expr::Block(eb) => self.block(&eb.block, in_unsafe, &mut locals.push_scope()),
            Expr::Unsafe(eu) => self.block(&eu.block, true, &mut locals.push_scope()),
            Expr::Closure(ec) => {
                let mut inner = locals.push_scope();
                for pat in &ec.inputs {
                    bind_pat(
                        pat,
                        pat_explicit_safe_ref(pat),
                        ReceiverKind::Unknown,
                        &mut inner,
                    );
                }
                self.expr(&ec.body, in_unsafe, &mut inner)
            }
            Expr::Unary(eu) if in_unsafe && matches!(eu.op, syn::UnOp::Deref(_)) => {
                !expr_is_safe_ref(&eu.expr, locals, self.file_source)
                    || self.expr(&eu.expr, in_unsafe, locals)
            }
            Expr::RawAddr(ra) => {
                let mut idx_exprs = Vec::new();
                let base = peel_raw_addr_place(&ra.expr, &mut idx_exprs);
                idx_exprs
                    .into_iter()
                    .any(|i| self.expr(i, in_unsafe, locals))
                    || self.expr(base, in_unsafe, locals)
            }
            Expr::Macro(em) => check_macro_invocation(&em.mac, in_unsafe, self.file_source),
            Expr::Call(ec) => {
                if in_unsafe {
                    if expr_call_last_ident_in(ec, NON_VOLATILE_PTR_FREE_CALLS) {
                        return true;
                    }
                    if let Some(parsed) = self.file_source
                        && let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                        && let Some(seg) = ep.path.segments.last()
                    {
                        let name = ident_name(&seg.ident);
                        if NON_VOLATILE_PTR_FREE_CALLS
                            .iter()
                            .any(|&t| crate::ast::alias_resolves_to(&name, t, parsed.use_aliases()))
                        {
                            return true;
                        }
                    }
                }
                if let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                    && self.path_triggers_sibling(ep, locals)
                {
                    return true;
                }
                self.expr(&ec.func, in_unsafe, locals)
                    || ec.args.iter().any(|a| self.expr(a, in_unsafe, locals))
            }
            Expr::MethodCall(mc) => {
                if in_unsafe
                    && NON_VOLATILE_PTR_METHOD_CALLS
                        .iter()
                        .any(|&name| ident_eq(&mc.method, name))
                    && expr_receiver_kind(&mc.receiver, locals, self.file_source)
                        != ReceiverKind::SafeNonPtr
                {
                    return true;
                }
                if self.sibling_fn(&ident_name(&mc.method)) {
                    return true;
                }
                self.expr(&mc.receiver, in_unsafe, locals)
                    || mc.args.iter().any(|a| self.expr(a, in_unsafe, locals))
            }
            Expr::Path(ep) => self.path_triggers_sibling(ep, locals),
            _ => {
                let mut hit = false;
                let _ = walk_expr_prunable(expr, false, |ev, _| {
                    if hit {
                        return WalkAction::Break;
                    }
                    let found = match ev {
                        AstEvent::Expr(child) if !std::ptr::eq(child, expr) => {
                            self.expr(child, in_unsafe, locals)
                        }
                        AstEvent::Block(b) => self.block(b, in_unsafe, &mut locals.push_scope()),
                        AstEvent::Stmt(Stmt::Item(item)) => self.item(item, in_unsafe),
                        _ => return WalkAction::Continue,
                    };
                    if found {
                        hit = true;
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    }
                });
                hit
            }
        }
    }

    fn scan_fn_block(&mut self, sig: &Signature, block: &Block) -> bool {
        if self.depth >= MAX_HELPER_DEPTH {
            return false;
        }
        let fn_block_id = std::ptr::from_ref(block) as usize;
        if !self.visited.insert(fn_block_id) {
            return false;
        }
        let mut fn_locals = ScopeStack::new();
        seed_sig_locals(sig, &mut fn_locals);
        self.depth += 1;
        let hit = self.block(block, sig.unsafety.is_some(), &mut fn_locals);
        self.depth -= 1;
        self.visited.remove(&fn_block_id);
        hit
    }

    fn item(&mut self, item: &Item, in_unsafe: bool) -> bool {
        match item {
            Item::Fn(item_fn) => self.scan_fn_block(&item_fn.sig, item_fn.block.as_ref()),
            Item::Macro(im) => {
                if im.mac.path.is_ident("macro_rules") {
                    macro_rules_item_has_non_volatile_ptr_access(im, in_unsafe)
                } else {
                    check_macro_invocation(&im.mac, in_unsafe, self.file_source)
                }
            }
            Item::Mod(m) if self.depth < MAX_HELPER_DEPTH => {
                let Some((_, sub)) = &m.content else {
                    return false;
                };
                self.depth += 1;
                let hit = sub.iter().any(|sub_item| self.item(sub_item, false));
                self.depth -= 1;
                hit
            }
            Item::Impl(imp) if self.depth < MAX_HELPER_DEPTH => imp
                .items
                .iter()
                .any(|ii| matches!(ii, ImplItem::Fn(m) if self.scan_fn_block(&m.sig, &m.block))),
            Item::Trait(tr) if self.depth < MAX_HELPER_DEPTH => tr.items.iter().any(|ti| {
                matches!(
                    ti,
                    TraitItem::Fn(m) if m.default.as_ref().is_some_and(|b| self.scan_fn_block(&m.sig, b))
                )
            }),
            _ => false,
        }
    }

    fn block(
        &mut self,
        block: &Block,
        in_unsafe: bool,
        locals: &mut ScopeStack<LocalBinding>,
    ) -> bool {
        for stmt in &block.stmts {
            if let Stmt::Item(Item::Fn(item_fn)) = stmt
                && item_fn.sig.unsafety.is_none()
            {
                let is_safe_ref_fn = sig_returns_safe_ref(&item_fn.sig);
                let ret_kind = sig_return_receiver_kind(&item_fn.sig);
                if is_safe_ref_fn || ret_kind != ReceiverKind::Unknown {
                    locals.bind(
                        item_fn.sig.ident.to_string(),
                        LocalBinding {
                            is_safe_ref: false,
                            is_safe_ref_fn,
                            receiver_kind: ReceiverKind::Unknown,
                            fn_return_receiver_kind: ret_kind,
                        },
                    );
                }
            }
        }
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        if self.expr(&init.expr, in_unsafe, locals) {
                            return true;
                        }
                        if let Some((_, diverge)) = &init.diverge
                            && self.expr(diverge, in_unsafe, locals)
                        {
                            return true;
                        }
                    }
                    bind_local(local, locals, self.file_source);
                }
                Stmt::Expr(expr, _) if self.expr(expr, in_unsafe, locals) => return true,
                Stmt::Macro(sm) if check_macro_invocation(&sm.mac, in_unsafe, self.file_source) => {
                    return true;
                }
                Stmt::Item(item) if self.item(item, in_unsafe) => return true,
                Stmt::Expr(..) | Stmt::Macro(_) | Stmt::Item(_) => {}
            }
        }
        false
    }
}

pub(super) fn block_has_non_volatile_ptr_access_in_unsafe_with_sig(
    block: &Block,
    in_unsafe: bool,
    sig: Option<&Signature>,
    file_source: Option<&ParsedSource>,
) -> bool {
    let mut visited = HashSet::new();
    visited.insert(std::ptr::from_ref(block) as usize);
    let mut locals = ScopeStack::new();
    if let Some(s) = sig {
        seed_sig_locals(s, &mut locals);
    }
    NonVolatilePtrScan {
        file_source,
        visited,
        depth: 0,
    }
    .block(block, in_unsafe, &mut locals)
}

fn path_matches_segs(path: &syn::Path, expected: &[&str]) -> bool {
    path.segments.len() == expected.len()
        && path
            .segments
            .iter()
            .zip(expected.iter())
            .all(|(s, &e)| ident_eq(&s.ident, e))
}

fn file_shadows_default(src: &ParsedSource) -> bool {
    src.file().items.iter().any(|item| match item {
        Item::Trait(i) => ident_eq(&i.ident, "Default"),
        Item::Struct(i) => ident_eq(&i.ident, "Default"),
        Item::Enum(i) => ident_eq(&i.ident, "Default"),
        Item::Type(i) => ident_eq(&i.ident, "Default"),
        Item::Mod(i) => ident_eq(&i.ident, "Default"),
        Item::Fn(i) => ident_eq(&i.sig.ident, "Default"),
        _ => false,
    }) || src.use_aliases().contains_key("Default")
}

pub(super) fn is_std_default_zero_call(
    ec: &syn::ExprCall,
    file_source: Option<&ParsedSource>,
) -> bool {
    if !ec.args.is_empty() {
        return false;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    let shadowed = file_source.is_some_and(file_shadows_default);
    if let Some(qself) = &ep.qself {
        let is_u8 = matches!(
            super::super::pat_expr::unwrap_transparent_type(&qself.ty),
            syn::Type::Path(tp) if tp.qself.is_none() && path_matches_segs(&tp.path, &["u8"])
        );
        return is_u8
            && (path_matches_segs(&ep.path, &["core", "default", "Default", "default"])
                || path_matches_segs(&ep.path, &["std", "default", "Default", "default"])
                || (!shadowed && path_matches_segs(&ep.path, &["Default", "default"])));
    }
    path_matches_segs(&ep.path, &["core", "default", "Default", "default"])
        || path_matches_segs(&ep.path, &["std", "default", "Default", "default"])
        || (!shadowed
            && (path_matches_segs(&ep.path, &["Default", "default"])
                || path_matches_segs(&ep.path, &["u8", "default"])))
}

pub(super) fn call_matches_write_volatile(
    ec: &syn::ExprCall,
    file_source: Option<&ParsedSource>,
) -> bool {
    if super::expr_taint::expr_call_last_ident_in(ec, &["write_volatile"]) {
        return true;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    ep.path.segments.last().is_some_and(|seg| {
        ident_eq(&seg.ident, "write_volatile")
            || file_source.is_some_and(|s| {
                super::super::aliases::ident_matches_with_aliases(
                    &seg.ident,
                    "write_volatile",
                    s.use_aliases(),
                )
            })
    })
}

pub(super) fn expr_const_int_opt(
    expr: &Expr,
    env: Option<&super::const_eval::ConstBoolLookup<'_>>,
) -> Option<i128> {
    use syn::BinOp;
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<i128>().ok(),
            syn::Lit::Byte(lb) => Some(i128::from(lb.value())),
            _ => None,
        },
        Expr::Cast(c) => expr_const_int_opt(&c.expr, env),
        Expr::Path(ep) if ep.qself.is_none() => env.and_then(|e| {
            ep.path
                .get_ident()
                .and_then(|id| e.lookup_int(id).flatten())
        }),
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            expr_const_int_opt(&eu.expr, env).and_then(i128::checked_neg)
        }
        Expr::Binary(eb) => {
            let l = expr_const_int_opt(&eb.left, env)?;
            let r = expr_const_int_opt(&eb.right, env)?;
            match eb.op {
                BinOp::Add(_) => l.checked_add(r),
                BinOp::Sub(_) => l.checked_sub(r),
                BinOp::Mul(_) => l.checked_mul(r),
                BinOp::Div(_) => l.checked_div(r),
                BinOp::Rem(_) => l.checked_rem(r),
                BinOp::BitAnd(_) => Some(l & r),
                BinOp::BitOr(_) => Some(l | r),
                BinOp::BitXor(_) => Some(l ^ r),
                BinOp::Shl(_) => u32::try_from(r).ok().and_then(|s| l.checked_shl(s)),
                BinOp::Shr(_) => u32::try_from(r).ok().and_then(|s| l.checked_shr(s)),
                _ => None,
            }
        }
        _ => None,
    }
}
