//! فاحص تظليل رموز MMIO بالتدفق المباشر لتيار الرموز (دون تجميع `Vec<TokenTree>` أو استنساخ
//! `TokenStream`) مع كشف التظليل عبر الماكرو المُعامَل (`macro_rules! def { ($n:ident) => { fn $n() {} }; }`)
//! ودعم استدعاءات UFCS المتطايرة في Rust 2024 (`<*const T>::read_volatile` / `<*mut T>::write_volatile`).

use syn::{Expr, Item, Type};

use crate::ParsedSource;
use crate::symbol_shadow::parsed_has_type_or_macro_shadow;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{FnBody, ident_eq, visit_prod_items};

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
        .map(|s| ex_ast_core::ast::ident_name(&s.ident))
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
    let name = ex_ast_core::ast::ident_name(&seg.ident);
    name == target || ex_ast_core::ast::alias_resolves_to(&name, target, parsed.use_aliases())
}

pub(super) fn macro_is_diverging(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            ex_ast_core::ast::ident_name(&seg.ident).as_str(),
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
                out.push((ex_ast_core::ast::ident_name(id), true));
            }
        }
        Expr::Path(ep) if ep.qself.is_none() => {
            if let Some(id) = ep.path.get_ident() {
                out.push((ex_ast_core::ast::ident_name(id), false));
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
        for cand in ex_ast_core::ast::collect_alias_candidates(name, parsed.use_aliases()) {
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
    let mut skip_func_ptr: Option<*const Expr> = None;
    walk_block_prunable(block, true, |ev, _| {
        let hit = match ev {
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                let name = ex_ast_core::ast::ident_name(&mc.method);
                let is_self_read = expr_is_self_ident(&mc.receiver) && name == "read";
                check_name(&name, is_self_read, visited)
            }
            AstEvent::Expr(Expr::Call(ec)) => {
                let func_inner = unwrap_transparent(&ec.func);
                if let Expr::Path(ep) = func_inner
                    && let Some(seg) = ep.path.segments.last()
                {
                    let name = ex_ast_core::ast::ident_name(&seg.ident);
                    let is_self_read = ec.args.first().is_some_and(expr_is_self_ident)
                        && call_matches_name(ec, "read", parsed);
                    if is_self_read {
                        skip_func_ptr = Some(std::ptr::from_ref(func_inner));
                    }
                    check_name(&name, is_self_read, visited)
                } else {
                    false
                }
            }
            AstEvent::Expr(expr @ Expr::Path(ep)) => {
                if skip_func_ptr.is_some_and(|p| std::ptr::eq(p, expr)) {
                    skip_func_ptr = None;
                    false
                } else if let Some(seg) = ep.path.segments.last() {
                    let name = ex_ast_core::ast::ident_name(&seg.ident);
                    check_name(&name, false, visited)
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

fn collect_destructuring_lhs_exit_flag_mask(
    expr: &Expr,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
) -> u32 {
    match expr {
        Expr::Paren(ep) => {
            collect_destructuring_lhs_exit_flag_mask(&ep.expr, exit_flags, shadowed_exit_mask)
        }
        Expr::Group(eg) => {
            collect_destructuring_lhs_exit_flag_mask(&eg.expr, exit_flags, shadowed_exit_mask)
        }
        Expr::Path(ep) if ep.qself.is_none() => {
            let Some(id) = ep.path.get_ident() else {
                return 0;
            };
            let mut mask = 0u32;
            for (idx, (name, _)) in exit_flags.iter().enumerate() {
                if idx < 32 && (shadowed_exit_mask & (1u32 << idx)) == 0 && ident_eq(id, name) {
                    mask |= 1u32 << idx;
                }
            }
            mask
        }
        Expr::Tuple(et) => et.elems.iter().fold(0u32, |acc, elem| {
            acc | collect_destructuring_lhs_exit_flag_mask(elem, exit_flags, shadowed_exit_mask)
        }),
        Expr::Array(ea) => ea.elems.iter().fold(0u32, |acc, elem| {
            acc | collect_destructuring_lhs_exit_flag_mask(elem, exit_flags, shadowed_exit_mask)
        }),
        Expr::Struct(es) => {
            let fields_mask = es.fields.iter().fold(0u32, |acc, f| {
                acc | collect_destructuring_lhs_exit_flag_mask(
                    &f.expr,
                    exit_flags,
                    shadowed_exit_mask,
                )
            });
            es.rest.as_deref().map_or(fields_mask, |r| {
                fields_mask
                    | collect_destructuring_lhs_exit_flag_mask(r, exit_flags, shadowed_exit_mask)
            })
        }
        _ => 0,
    }
}

pub(super) fn assign_exit_flag_effect(
    assign: &syn::ExprAssign,
    exit_flags: &[(String, bool)],
    shadowed_exit_mask: u32,
) -> Option<ExitFlagAssign> {
    let lhs_inner = unwrap_transparent(&assign.left);
    let Expr::Path(lhs) = lhs_inner else {
        let clear_mask =
            collect_destructuring_lhs_exit_flag_mask(lhs_inner, exit_flags, shadowed_exit_mask);
        return (clear_mask != 0).then_some(ExitFlagAssign::Clears(clear_mask));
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
