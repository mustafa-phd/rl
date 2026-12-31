//! قواعد Anti-Golfing الموسّعة (Wave 33A):
//! - عناقيد المعرّفات أحادية الحرف غير الاصطلاحية (`anti_golfing_single_letter_bindings`).
//! - سلاسل الشروط المنطقية المكدّسة من 4 شروط فأكثر (`anti_golfing_chained_bool_guard`).
//! - أسماء مستعارة لصفوف مبهمة من 3 عناصر فأكثر (`anti_golfing_opaque_tuple_alias`).
//! - تأكيدات `assert_eq!((a, b), (c, d))` المكدّسة (`anti_golfing_packed_tuple_assert`).
//! - أغلفة التمرير التافهة داخل نفس كتلة `impl` (`anti_golfing_trivial_wrapper`).

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, unwrap_expr_parens_groups,
    unwrap_type_parens_groups, with_stripped_ident,
};
use syn::{BinOp, Block, Expr, FnArg, ImplItem, ItemImpl, Pat, Signature, Stmt, Type};

const ALLOWED_SINGLE_LETTER_NAMES: &[u8] = b"ijknxyz";

fn single_letter_non_allowed(ident: &syn::Ident) -> Option<u8> {
    with_stripped_ident(ident, |s| {
        let bytes = s.as_bytes();
        if bytes.len() == 1
            && bytes[0].is_ascii_lowercase()
            && !ALLOWED_SINGLE_LETTER_NAMES.contains(&bytes[0])
        {
            Some(bytes[0])
        } else {
            None
        }
    })
}

#[derive(Default)]
struct SmallByteSet {
    buf: [u8; 8],
    len: usize,
}

impl SmallByteSet {
    fn insert(&mut self, b: u8) {
        if self.buf[..self.len].contains(&b) {
            return;
        }
        if self.len < self.buf.len() {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }

    fn count(&self) -> usize {
        self.len
    }

    fn format_list(&self) -> String {
        let mut out = String::with_capacity(self.len * 4);
        for (idx, &b) in self.buf[..self.len].iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            out.push('`');
            out.push(b as char);
            out.push('`');
        }
        out
    }
}

fn collect_pat_single_letters(pat: &Pat, set: &mut SmallByteSet) {
    match pat {
        Pat::Ident(pi) => {
            if let Some(b) = single_letter_non_allowed(&pi.ident) {
                set.insert(b);
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_single_letters(sub, set);
            }
        }
        Pat::Type(pt) => collect_pat_single_letters(&pt.pat, set),
        Pat::Paren(pp) => collect_pat_single_letters(&pp.pat, set),
        Pat::Reference(pr) => collect_pat_single_letters(&pr.pat, set),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_single_letters(elem, set);
            }
        }
        _ => {}
    }
}

/// يرصد عناقيد المعرّفات أحادية الحرف غير الاصطلاحية في معاملات الدالة أو متغيّراتها المحلية.
pub(super) fn check_single_letter_bindings(
    sig: &Signature,
    block: &Block,
) -> Option<(usize, String)> {
    let mut params = SmallByteSet::default();
    let mut all = SmallByteSet::default();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            collect_pat_single_letters(&pt.pat, &mut params);
            collect_pat_single_letters(&pt.pat, &mut all);
        }
    }
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(_)) | AstEvent::ExprClosure(_) => WalkAction::SkipChildren,
        AstEvent::Local(local) => {
            collect_pat_single_letters(&local.pat, &mut all);
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
    let is_standard_ab_pair = params.count() == 2
        && all.count() == 2
        && params.buf[..2].contains(&b'a')
        && params.buf[..2].contains(&b'b');
    if (params.count() >= 2 && !is_standard_ab_pair) || all.count() >= 3 {
        let line = sig.ident.span().start().line.max(1);
        let detail = format!(
            "anti-golfing lint: cryptic single-letter bindings ({}) obscure intent; use descriptive domain names",
            all.format_list()
        );
        return Some((line, detail));
    }
    None
}

/// يعدّ شروط سلسلة منطقية متصلة عبر `&&` أو `||`.
pub(super) fn count_bool_chain(expr: &Expr) -> usize {
    match unwrap_expr_parens_groups(expr) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_) | BinOp::Or(_)) => {
            count_bool_chain(&eb.left) + count_bool_chain(&eb.right)
        }
        _ => 1,
    }
}

/// يرصد الاسم المستعار لصفّ مبهم مكوّن من 3 عناصر فأكثر (`type L3 = (A, B, C);`).
pub(super) fn opaque_tuple_alias_arity(ty: &Type) -> Option<usize> {
    if let Type::Tuple(tup) = unwrap_type_parens_groups(ty)
        && tup.elems.len() >= 3
    {
        return Some(tup.elems.len());
    }
    None
}

/// يرصد استدعاء `assert_eq!((a, b), (c, d))` المكدّس بالصفوف.
pub(super) fn is_packed_tuple_assert(mac: &syn::Macro) -> bool {
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    if !ident_in_raw(
        &last.ident,
        &[
            "assert_eq",
            "debug_assert_eq",
            "assert_ne",
            "debug_assert_ne",
        ],
    ) {
        return false;
    }
    let Ok((lhs, rhs)) = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        let lhs: Expr = input.parse()?;
        let _comma: syn::Token![,] = input.parse()?;
        let rhs: Expr = input.parse()?;
        let _ = input.parse::<proc_macro2::TokenStream>();
        Ok((lhs, rhs))
    }) else {
        return false;
    };
    matches!(
        (
            unwrap_expr_parens_groups(&lhs),
            unwrap_expr_parens_groups(&rhs)
        ),
        (Expr::Tuple(lt), Expr::Tuple(rt)) if lt.elems.len() >= 2 && rt.elems.len() >= 2
    )
}

fn single_body_expr(block: &Block) -> Option<&Expr> {
    let [stmt] = block.stmts.as_slice() else {
        return None;
    };
    match stmt {
        Stmt::Expr(expr, None) => Some(unwrap_expr_parens_groups(expr)),
        Stmt::Expr(expr, Some(_)) => match unwrap_expr_parens_groups(expr) {
            Expr::Return(ret) => ret.expr.as_deref().map(unwrap_expr_parens_groups),
            _ => None,
        },
        _ => None,
    }
}

fn single_pat_ident(pat: &Pat) -> Option<&syn::Ident> {
    match pat {
        Pat::Ident(pi) => Some(&pi.ident),
        Pat::Type(pt) => single_pat_ident(&pt.pat),
        Pat::Paren(pp) => single_pat_ident(&pp.pat),
        _ => None,
    }
}

fn expr_single_ident(expr: &Expr) -> Option<&syn::Ident> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(expr) else {
        return None;
    };
    if ep.qself.is_some() || ep.path.segments.len() != 1 {
        return None;
    }
    Some(&ep.path.segments[0].ident)
}

fn args_forward_params<'a>(
    args: impl Iterator<Item = &'a Expr>,
    expected_params: &[&syn::Ident],
) -> bool {
    let mut count = 0usize;
    for arg in args {
        let Some(ident) = expr_single_ident(arg) else {
            return false;
        };
        if !with_stripped_ident(ident, |s| {
            expected_params.iter().any(|p| ident_eq_raw(p, s))
        }) {
            return false;
        }
        count += 1;
    }
    count == expected_params.len()
}

/// يرصد أغلفة التمرير التافهة داخل نفس كتلة `impl` الأصيلة (`fn rot(&mut self, id) { self.rotate(id) }`).
pub(super) fn find_trivial_impl_wrappers(imp: &ItemImpl) -> Vec<(usize, String, String)> {
    if imp.trait_.is_some() {
        return Vec::new();
    }
    let method_idents: Vec<&syn::Ident> = imp
        .items
        .iter()
        .filter_map(|ii| match ii {
            ImplItem::Fn(m) => Some(&m.sig.ident),
            _ => None,
        })
        .collect();
    if method_idents.len() < 2 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for ii in &imp.items {
        let ImplItem::Fn(m) = ii else { continue };
        let Some(body_expr) = single_body_expr(&m.block) else {
            continue;
        };
        let has_receiver = m
            .sig
            .inputs
            .first()
            .is_some_and(|a| matches!(a, FnArg::Receiver(_)));
        let mut param_idents = Vec::new();
        let mut simple_params = true;
        for arg in &m.sig.inputs {
            if let FnArg::Typed(pt) = arg {
                if let Some(id) = single_pat_ident(&pt.pat) {
                    param_idents.push(id);
                } else {
                    simple_params = false;
                    break;
                }
            }
        }
        if !simple_params {
            continue;
        }
        let target_ident: Option<&syn::Ident> = match body_expr {
            Expr::MethodCall(mc)
                if has_receiver
                    && expr_single_ident(&mc.receiver)
                        .is_some_and(|id| ident_eq_raw(id, "self"))
                    && args_forward_params(mc.args.iter(), &param_idents) =>
            {
                Some(&mc.method)
            }
            Expr::Call(ec) if !has_receiver => {
                if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                    && ep.qself.is_none()
                    && ep.path.segments.len() == 2
                    && ident_eq_raw(&ep.path.segments[0].ident, "Self")
                    && args_forward_params(ec.args.iter(), &param_idents)
                {
                    Some(&ep.path.segments[1].ident)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(target_id) = target_ident {
            with_stripped_ident(target_id, |target_name| {
                if !ident_eq_raw(&m.sig.ident, target_name)
                    && method_idents
                        .iter()
                        .any(|mid| ident_eq_raw(mid, target_name))
                {
                    out.push((
                        m.sig.ident.span().start().line.max(1),
                        ident_to_owned_stripped(&m.sig.ident),
                        target_name.to_owned(),
                    ));
                }
            });
        }
    }
    out
}
