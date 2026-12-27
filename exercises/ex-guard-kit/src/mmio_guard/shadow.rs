//! فاحص تظليل رموز MMIO بالتدفق المباشر لتيار الرموز (دون تجميع `Vec<TokenTree>` أو استنساخ
//! `TokenStream`) مع كشف التظليل عبر الماكرو المُعامَل (`macro_rules! def { ($n:ident) => { fn $n() {} }; }`)
//! ودعم استدعاءات UFCS المتطايرة في Rust 2024 (`<*const T>::read_volatile` / `<*mut T>::write_volatile`).

use proc_macro2::{TokenStream, TokenTree};
use syn::{Expr, Item, Type};

use crate::ParsedSource;
use crate::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use crate::ast::{FnBody, ident_eq, visit_prod_items};

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    None,
    ItemKw,
    AsKw,
}

fn is_item_decl_kw(ident: &proc_macro2::Ident) -> bool {
    ident == "fn" || ident == "struct" || ident == "const" || ident == "static" || ident == "type"
}

/// يفحص تيار رموز بالتدفق المباشر (O(1) ذاكرة إضافية لكل مستوى تداخل) دون تخصيص `Vec<TokenTree>`
/// لكشف إعلان عنصر (`fn`/`struct`/`const`/`static`/`type`) أو إعادة تسمية (`as <sym>`) يظلّل أحد الرموز.
pub(super) fn stream_emits_shadow_item(tokens: TokenStream, symbols: &[&str]) -> bool {
    let mut prev = PrevToken::None;
    for tt in tokens {
        match tt {
            TokenTree::Group(g) => {
                if stream_emits_shadow_item(g.stream(), symbols) {
                    return true;
                }
                prev = PrevToken::None;
            }
            TokenTree::Ident(id) => {
                if matches!(prev, PrevToken::ItemKw | PrevToken::AsKw)
                    && symbols.iter().any(|&sym| ident_eq(&id, sym))
                {
                    return true;
                }
                if is_item_decl_kw(&id) {
                    prev = PrevToken::ItemKw;
                } else if id == "as" {
                    prev = PrevToken::AsKw;
                } else {
                    prev = PrevToken::None;
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {
                prev = PrevToken::None;
            }
        }
    }
    false
}

/// يفحص وجود تظليل عبر `struct` أو متغير `enum` أو `macro_rules!` أو استدعاء ماكرو مُعامَل
/// (مثل `def!(read_volatile)`) في العناصر الإنتاجية لـ [`ParsedSource`].
pub(super) fn parsed_has_type_or_macro_shadow(parsed: &ParsedSource, symbols: &[&str]) -> bool {
    let macro_index = parsed.macro_index();
    let mut found = false;
    visit_prod_items(&parsed.file().items, &mut |item| {
        if found {
            return;
        }
        match item {
            Item::Struct(st) if symbols.iter().any(|&sym| ident_eq(&st.ident, sym)) => {
                found = true;
            }
            Item::Enum(en)
                if en
                    .variants
                    .iter()
                    .any(|v| symbols.iter().any(|&sym| ident_eq(&v.ident, sym))) =>
            {
                found = true;
            }
            Item::Macro(mac) => {
                let name_matches = mac
                    .ident
                    .as_ref()
                    .is_some_and(|id| symbols.iter().any(|&sym| ident_eq(id, sym)));
                if name_matches {
                    found = true;
                    return;
                }
                // فحص رموز استدعاء/تعريف الماكرو بالتدفق المباشر
                if !mac.mac.tokens.is_empty()
                    && stream_emits_shadow_item(mac.mac.tokens.clone(), symbols)
                {
                    found = true;
                    return;
                }
                // فحص التظليل عبر ماكرو مُعامَل مُعرَّف بـ `macro_rules!` في نفس الملف
                if !mac.mac.path.is_ident("macro_rules") && !macro_index.is_empty() {
                    for expanded in macro_index.expand_invocation_streams(&mac.mac) {
                        if stream_emits_shadow_item(expanded, symbols) {
                            found = true;
                            return;
                        }
                    }
                }
            }
            _ => {}
        }
    });
    found
}

fn type_is_raw_ptr(ty: &Type) -> bool {
    match ty {
        Type::Ptr(_) => true,
        Type::Group(g) => type_is_raw_ptr(&g.elem),
        Type::Paren(p) => type_is_raw_ptr(&p.elem),
        _ => false,
    }
}

fn parsed_shadows_non_null(parsed: &ParsedSource, body: &FnBody<'_>) -> bool {
    if parsed_has_type_or_macro_shadow(parsed, &["NonNull"])
        || parsed.use_aliases().contains_key("NonNull")
        || parsed.has_const_or_static_item("NonNull")
        || !parsed.fn_bodies("NonNull").is_empty()
        || body.has_local_binding("NonNull")
    {
        return true;
    }
    let mut type_shadow = false;
    visit_prod_items(&parsed.file().items, &mut |item| {
        if let Item::Type(ty_item) = item
            && ident_eq(&ty_item.ident, "NonNull")
        {
            type_shadow = true;
        }
    });
    type_shadow
}

fn path_is_unshadowed_non_null_prefix(
    segs: &[&syn::PathSegment],
    parsed: &ParsedSource,
    body: &FnBody<'_>,
) -> bool {
    let names: Vec<String> = segs
        .iter()
        .map(|s| crate::ast::ident_name(&s.ident))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["core", "ptr", "NonNull"] | ["std", "ptr", "NonNull"] => true,
        ["NonNull"] => {
            !parsed_shadows_non_null(parsed, body)
                && (parsed.has_use_path(&["core", "ptr", "NonNull"])
                    || parsed.has_use_path(&["std", "ptr", "NonNull"])
                    || parsed.has_use_glob(&["core", "ptr"])
                    || parsed.has_use_glob(&["std", "ptr"]))
        }
        [alias, "NonNull"] => {
            let core_aliases = parsed.use_aliases_for_path(&["core", "ptr"]);
            let std_aliases = parsed.use_aliases_for_path(&["std", "ptr"]);
            core_aliases
                .iter()
                .chain(std_aliases.iter())
                .any(|a| a == alias)
        }
        _ => false,
    }
}

fn type_is_unshadowed_non_null(ty: &Type, parsed: &ParsedSource, body: &FnBody<'_>) -> bool {
    match ty {
        Type::Group(g) => type_is_unshadowed_non_null(&g.elem, parsed, body),
        Type::Paren(p) => type_is_unshadowed_non_null(&p.elem, parsed, body),
        Type::Path(tp) if tp.qself.is_none() => {
            let segs: Vec<&syn::PathSegment> = tp.path.segments.iter().collect();
            path_is_unshadowed_non_null_prefix(&segs, parsed, body)
        }
        _ => false,
    }
}

/// يتحقق مما إذا كان جسم الدالة يحتوي استدعاء UFCS مباشرًا على مؤشر خام أو `NonNull` في Rust 2024،
/// مثل `<*const u32>::read_volatile(ptr)` أو `NonNull::read_volatile(ptr)` أو `NonNull::write_volatile(ptr, val)`.
pub(crate) fn body_has_ufcs_ptr_volatile_call(
    body: &FnBody<'_>,
    parsed: &ParsedSource,
    intrinsic: &str,
) -> bool {
    walk_block_prunable(body.block(), true, |ev, _| match ev {
        AstEvent::Expr(Expr::Call(ec)) => {
            let Expr::Path(ep) = ec.func.as_ref() else {
                return WalkAction::Continue;
            };
            let last_matches = ep
                .path
                .segments
                .last()
                .is_some_and(|seg| ident_eq(&seg.ident, intrinsic));
            if !last_matches {
                return WalkAction::Continue;
            }
            let matched = if let Some(qself) = &ep.qself {
                type_is_raw_ptr(&qself.ty) || type_is_unshadowed_non_null(&qself.ty, parsed, body)
            } else {
                let segs: Vec<&syn::PathSegment> = ep.path.segments.iter().collect();
                segs.len() >= 2
                    && path_is_unshadowed_non_null_prefix(&segs[..segs.len() - 1], parsed, body)
            };
            if matched {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        }
        _ => WalkAction::Continue,
    })
}

pub(super) fn unwrap_transparent(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Block(eb) if eb.attrs.is_empty() && eb.label.is_none() => {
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

pub(super) fn expr_is_self_ident(expr: &Expr) -> bool {
    matches!(
        unwrap_transparent(expr),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.is_ident("self")
    )
}

pub(super) fn call_matches_name(ec: &syn::ExprCall, target: &str, parsed: &ParsedSource) -> bool {
    let Expr::Path(ep) = unwrap_transparent(&ec.func) else {
        return false;
    };
    let Some(seg) = ep.path.segments.last() else {
        return false;
    };
    let name = crate::ast::ident_name(&seg.ident);
    name == target || crate::ast::alias_resolves_to(&name, target, parsed.use_aliases())
}

pub(super) fn macro_is_diverging(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            crate::ast::ident_name(&seg.ident).as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

pub(super) fn collect_while_exit_flags(cond: &Expr, out: &mut Vec<(String, bool)>) {
    match unwrap_transparent(cond) {
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            collect_while_exit_flags(&eb.left, out);
            collect_while_exit_flags(&eb.right, out);
        }
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            if let Expr::Path(ep) = unwrap_transparent(&eu.expr)
                && ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                out.push((crate::ast::ident_name(id), true));
            }
        }
        Expr::Path(ep) if ep.qself.is_none() => {
            if let Some(id) = ep.path.get_ident() {
                out.push((crate::ast::ident_name(id), false));
            }
        }
        _ => {}
    }
}

fn block_calls_unsafe_helper_depth(
    block: &syn::Block,
    parsed: &ParsedSource,
    visited: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> bool {
    if depth >= 16 {
        return false;
    }
    let check_name = |name: &str,
                      is_self_read: bool,
                      visited: &mut std::collections::HashSet<usize>|
     -> bool {
        if is_self_read {
            return false;
        }
        for cand in crate::ast::collect_alias_candidates(name, parsed.use_aliases()) {
            for helper in parsed.fn_bodies(cand) {
                if helper.is_unsafe_fn() || helper.has_unsafe_block() {
                    return true;
                }
                let id = std::ptr::from_ref(helper.block()) as usize;
                if visited.insert(id) {
                    let hit =
                        block_calls_unsafe_helper_depth(helper.block(), parsed, visited, depth + 1);
                    visited.remove(&id);
                    if hit {
                        return true;
                    }
                }
            }
        }
        false
    };
    walk_block_prunable(block, true, |ev, _| {
        let hit = match ev {
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                let name = crate::ast::ident_name(&mc.method);
                let is_self_read = expr_is_self_ident(&mc.receiver) && name == "read";
                check_name(&name, is_self_read, visited)
            }
            AstEvent::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = unwrap_transparent(&ec.func)
                    && let Some(seg) = ep.path.segments.last()
                {
                    let name = crate::ast::ident_name(&seg.ident);
                    let is_self_read = ec.args.first().is_some_and(expr_is_self_ident)
                        && call_matches_name(ec, "read", parsed);
                    check_name(&name, is_self_read, visited)
                } else {
                    false
                }
            }
            _ => false,
        };
        if hit {
            WalkAction::Break
        } else {
            WalkAction::Continue
        }
    })
}

pub(super) fn wait_ready_calls_unsafe_helper(body: &FnBody<'_>, parsed: &ParsedSource) -> bool {
    let mut visited = std::collections::HashSet::new();
    visited.insert(std::ptr::from_ref(body.block()) as usize);
    block_calls_unsafe_helper_depth(body.block(), parsed, &mut visited, 0)
}

pub(super) enum ExitFlagAssign {
    Triggers(u32),
    Clears(u32),
}

pub(super) fn assign_exit_flag_effect(
    assign: &syn::ExprAssign,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
) -> Option<ExitFlagAssign> {
    let Expr::Path(lhs) = unwrap_transparent(&assign.left) else {
        return None;
    };
    if lhs.qself.is_some() {
        return None;
    }
    let id = lhs.path.get_ident()?;
    let mut trigger_mask = 0u32;
    let mut clear_mask = 0u32;
    let rhs_bool = match unwrap_transparent(&assign.right) {
        Expr::Lit(rhs) => match &rhs.lit {
            syn::Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        _ => None,
    };
    for (idx, (name, exit_val)) in exit_flags.iter().enumerate() {
        if idx >= 32 || (shadowed_exit_mask & (1u32 << idx)) != 0 || !ident_eq(id, name) {
            continue;
        }
        let bit = 1u32 << idx;
        if rhs_bool == Some(*exit_val) {
            trigger_mask |= bit;
        } else {
            clear_mask |= bit;
        }
    }
    if trigger_mask != 0 && clear_mask == 0 {
        Some(ExitFlagAssign::Triggers(trigger_mask))
    } else if clear_mask != 0 {
        Some(ExitFlagAssign::Clears(clear_mask))
    } else {
        None
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ZeroizeOutcome {
    pub(crate) fallthrough_no_hit: bool,
    pub(crate) fallthrough_with_hit: bool,
    pub(crate) continue_no_hit: bool,
    pub(crate) continue_with_hit: bool,
    pub(crate) block_break_no_hit: u32,
    pub(crate) block_break_with_hit: u32,
}

impl ZeroizeOutcome {
    pub(crate) const fn exits() -> Self {
        Self {
            fallthrough_no_hit: false,
            fallthrough_with_hit: false,
            continue_no_hit: false,
            continue_with_hit: false,
            block_break_no_hit: 0,
            block_break_with_hit: 0,
        }
    }
    pub(crate) const fn no_hit() -> Self {
        Self {
            fallthrough_no_hit: true,
            ..Self::exits()
        }
    }
    pub(crate) const fn hit() -> Self {
        Self {
            fallthrough_with_hit: true,
            ..Self::exits()
        }
    }
    pub(crate) const fn continues_no_hit() -> Self {
        Self {
            continue_no_hit: true,
            ..Self::exits()
        }
    }
    pub(crate) const fn seq(self, next: Self) -> Self {
        let mut out = Self {
            fallthrough_no_hit: false,
            fallthrough_with_hit: false,
            continue_no_hit: self.continue_no_hit,
            continue_with_hit: self.continue_with_hit,
            block_break_no_hit: self.block_break_no_hit,
            block_break_with_hit: self.block_break_with_hit,
        };
        if self.fallthrough_no_hit {
            out.fallthrough_no_hit |= next.fallthrough_no_hit;
            out.fallthrough_with_hit |= next.fallthrough_with_hit;
            out.continue_no_hit |= next.continue_no_hit;
            out.continue_with_hit |= next.continue_with_hit;
            out.block_break_no_hit |= next.block_break_no_hit;
            out.block_break_with_hit |= next.block_break_with_hit;
        }
        if self.fallthrough_with_hit {
            out.fallthrough_with_hit |= next.fallthrough_no_hit || next.fallthrough_with_hit;
            out.continue_with_hit |= next.continue_no_hit || next.continue_with_hit;
            out.block_break_with_hit |= next.block_break_no_hit | next.block_break_with_hit;
        }
        out
    }
    pub(crate) const fn union(self, other: Self) -> Self {
        Self {
            fallthrough_no_hit: self.fallthrough_no_hit || other.fallthrough_no_hit,
            fallthrough_with_hit: self.fallthrough_with_hit || other.fallthrough_with_hit,
            continue_no_hit: self.continue_no_hit || other.continue_no_hit,
            continue_with_hit: self.continue_with_hit || other.continue_with_hit,
            block_break_no_hit: self.block_break_no_hit | other.block_break_no_hit,
            block_break_with_hit: self.block_break_with_hit | other.block_break_with_hit,
        }
    }
    pub(crate) const fn is_unconditional_on_continue(self) -> bool {
        (self.fallthrough_with_hit || self.continue_with_hit)
            && !self.fallthrough_no_hit
            && !self.continue_no_hit
            && self.block_break_no_hit == 0
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct FenceOutcome {
    // bit0: no_hit, bit1: dirty, bit2: hit, bit3: ret_hit, bit4: dirty_ret, bit5: ret_no_hit
    pub(super) ft: u8,
    pub(super) brk_no: u32,
    pub(super) brk_dirty: u32,
    pub(super) brk_hit: u32,
}

impl FenceOutcome {
    pub(super) const fn ft(ft: u8) -> Self {
        Self {
            ft,
            brk_no: 0,
            brk_dirty: 0,
            brk_hit: 0,
        }
    }
    pub(super) const fn exits() -> Self {
        Self::ft(0)
    }
    pub(super) const fn no_hit() -> Self {
        Self::ft(1)
    }
    pub(super) const fn dirty() -> Self {
        Self::ft(2)
    }
    pub(super) const fn hit() -> Self {
        Self::ft(4)
    }
    pub(super) const fn ret_no_hit() -> Self {
        Self::ft(32)
    }
    pub(super) const fn seq(self, n: Self) -> Self {
        let mut o = Self {
            ft: self.ft & 0b111000,
            brk_no: self.brk_no,
            brk_dirty: self.brk_dirty,
            brk_hit: self.brk_hit,
        };
        let n_pure_exit =
            (n.ft & 0b111111) == 0 && n.brk_no == 0 && n.brk_dirty == 0 && n.brk_hit == 0;
        if (self.ft & 1) != 0 {
            o.ft |= n.ft;
            o.brk_no |= n.brk_no;
            o.brk_dirty |= n.brk_dirty;
            o.brk_hit |= n.brk_hit;
        }
        if (self.ft & 2) != 0 {
            if (n.ft & 3) != 0 {
                o.ft |= 2;
            }
            o.ft |= n.ft & 0b011100;
            if (n.ft & 32) != 0 || n_pure_exit {
                o.ft |= 16;
            }
            o.brk_dirty |= n.brk_no | n.brk_dirty;
            o.brk_hit |= n.brk_hit;
        }
        if (self.ft & 4) != 0 {
            if (n.ft & 5) != 0 {
                o.ft |= 4;
            }
            o.ft |= n.ft & 0b011010;
            if (n.ft & 32) != 0 || n_pure_exit {
                o.ft |= 8;
            }
            o.brk_hit |= n.brk_no | n.brk_hit;
            o.brk_dirty |= n.brk_dirty;
        }
        o
    }
    pub(super) const fn union(self, b: Self) -> Self {
        Self {
            ft: self.ft | b.ft,
            brk_no: self.brk_no | b.brk_no,
            brk_dirty: self.brk_dirty | b.brk_dirty,
            brk_hit: self.brk_hit | b.brk_hit,
        }
    }
}

fn ident_matches_opt(ident: &syn::Ident, target: &str, source: Option<&ParsedSource>) -> bool {
    ident_eq(ident, target)
        || source
            .is_some_and(|s| crate::ast::ident_matches_with_aliases(ident, target, s.use_aliases()))
}

pub(super) fn call_is_compiler_fence_seq_cst(
    call: &syn::ExprCall,
    source: Option<&ParsedSource>,
) -> bool {
    let Expr::Path(ep) = unwrap_transparent(&call.func) else {
        return false;
    };
    if call.args.len() != 1
        || !ep
            .path
            .segments
            .last()
            .is_some_and(|s| ident_matches_opt(&s.ident, "compiler_fence", source))
    {
        return false;
    }
    let Expr::Path(arg_ep) = unwrap_transparent(&call.args[0]) else {
        return false;
    };
    if arg_ep.qself.is_some() {
        return false;
    }
    let segs: Vec<_> = arg_ep.path.segments.iter().collect();
    match segs.as_slice() {
        [only] => ident_matches_opt(&only.ident, "SeqCst", source),
        [.., p, l] => {
            ident_matches_opt(&p.ident, "Ordering", source) && ident_eq(&l.ident, "SeqCst")
        }
        _ => false,
    }
}
