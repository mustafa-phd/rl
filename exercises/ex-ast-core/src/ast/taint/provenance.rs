//! قائمة السماح الصارمة لتتبّع أصل المؤشّر (`strict_pointer_provenance`).
//!
//! في وضع تتبّع أصل المؤشّر الصارم يُسمح فقط بانتقال التلوّث عبر:
//! - المعرّفات البذرية والمتغيّرات المحلية الملوَّثة (`Expr::Path`).
//! - التحويلات الشفافة (`Expr::Paren`، `Expr::Group`، `Expr::Cast`).
//! - الكتل وتدفق التحكم المحكوم بجميع الفروع الحيّة (`Expr::Block`، `Expr::Unsafe`، `Expr::If`، `Expr::Match`، `Expr::Loop`).
//! - المراجع والعناوين الخام المتجذّرة مباشرةً في بذرة (`&self.inner`، `&raw const self.inner`).
//! - حقول البنى وإسقاط الصفوف المُتتبَّعة مباشرةً (`(p, decoy).0` أو `self.0`).
//! - `with_addr` و`map_addr` بهوية عنوان غير مُعدَّلة، وأساليب تحويل/استخراج المؤشّر الآمنة (`get`, `cast`, `cast_const`, `cast_mut`, `as_ptr`, `as_mut_ptr`, `as_non_null_ptr`).
//!
//! تُرفض افتراضيًا أي استدعاءات دوال اعتباطية (`Expr::Call`) أو فهرسة (`Expr::Index`)
//! أو صفوف مربوطة بـ `let` غير متتبَّعة أو عمليات حسابية/بتّية أو فك مرجعية خام `*ptr`.

use syn::{Expr, Member};

use super::expr_taint::{TaintKind, expr_call_last_ident_in, unwrap_expr_and_single_tail_block};
use super::value_taint::{
    TaintLookup, TaintQuerySpec, combine_taint_kinds, eval_block_tail_taint, eval_if_taint,
    expr_root_is_seed_ident,
};
use super::value_taint_control::{
    eval_loop_taint, eval_map_addr_taint, eval_match_taint, expr_is_unmodified_provenance_addr,
};

const SAFE_PTR_CAST_METHODS: &[&str] = &[
    "get",
    "cast",
    "cast_const",
    "cast_mut",
    "as_ptr",
    "as_mut_ptr",
    "as_non_null_ptr",
];

const SAFE_PTR_FREE_ACCESSORS: &[&str] =
    &["get", "raw_get", "as_ptr", "as_mut_ptr", "as_non_null_ptr"];
const SAFE_PTR_FREE_REF_CONSTRUCTORS: &[&str] = &["from_ref", "from_mut"];
const STDLIB_PTR_ACCESSOR_PARENTS: &[&str] = &[
    "UnsafeCell",
    "Cell",
    "NonNull",
    "RefCell",
    "Box",
    "Vec",
    "String",
    "MaybeUninit",
    "ManuallyDrop",
    "ptr",
    "slice",
];

fn free_accessor_is_shadowed_or_user_defined(
    ec: &syn::ExprCall,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> bool {
    let Expr::Path(ep) = unwrap_expr_and_single_tail_block(&ec.func) else {
        return true;
    };
    let Some(last) = ep.path.segments.last() else {
        return true;
    };
    let name = crate::ast::ident_name(&last.ident);
    let is_unqualified = ep.qself.is_none() && ep.path.segments.len() == 1;
    if is_unqualified && locals.lookup(&last.ident).is_some() {
        return true;
    }
    let Some(src) = cfg.file_source else {
        return false;
    };
    if !is_unqualified
        && ep.qself.is_none()
        && ep.path.segments.len() >= 2
        && let Some(parent) = ep.path.segments.get(ep.path.segments.len() - 2)
    {
        let parent_name = crate::ast::ident_name(&parent.ident);
        if STDLIB_PTR_ACCESSOR_PARENTS.contains(&parent_name.as_str())
            && !src.use_aliases().contains_key(&parent_name)
        {
            return false;
        }
    }
    !src.fn_bodies(&name).is_empty()
        || src.use_aliases().contains_key(&name)
        || src.has_const_or_static_item(&name)
}

fn is_pointer_cast_type(mut ty: &syn::Type) -> bool {
    loop {
        match ty {
            syn::Type::Ptr(_) => return true,
            syn::Type::Paren(p) => ty = &p.elem,
            syn::Type::Group(g) => ty = &g.elem,
            _ => return false,
        }
    }
}

pub(super) fn eval_strict_pointer_provenance(
    expr: &Expr,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    match expr {
        Expr::Paren(ep) => eval_strict_pointer_provenance(&ep.expr, locals, cfg),
        Expr::Group(eg) => eval_strict_pointer_provenance(&eg.expr, locals, cfg),
        Expr::Cast(ec) => {
            if is_pointer_cast_type(&ec.ty) {
                eval_strict_pointer_provenance(&ec.expr, locals, cfg)
            } else {
                None
            }
        }
        Expr::Try(et) => eval_strict_pointer_provenance(&et.expr, locals, cfg),
        Expr::Block(eb) => eval_block_tail_taint(&eb.block, locals, None, cfg),
        Expr::Unsafe(eu) => eval_block_tail_taint(&eu.block, locals, None, cfg),
        Expr::If(eif) => eval_if_taint(eif, locals, cfg),
        Expr::Match(em) => eval_match_taint(em, locals, cfg),
        Expr::Loop(el) => eval_loop_taint(el, locals, cfg),
        Expr::Path(ep) => ep
            .path
            .get_ident()
            .and_then(|id| locals.lookup(id).flatten()),
        Expr::Reference(er) => {
            if expr_root_is_seed_ident(&er.expr, cfg.seed_idents) {
                eval_strict_pointer_provenance(&er.expr, locals, cfg)
            } else {
                None
            }
        }
        Expr::RawAddr(er) => {
            let mut _idx = Vec::new();
            let base = super::non_volatile_ptr_receiver::peel_raw_addr_place(&er.expr, &mut _idx);
            if expr_root_is_seed_ident(base, cfg.seed_idents) {
                eval_strict_pointer_provenance(base, locals, cfg)
            } else {
                None
            }
        }
        Expr::Field(ef) => match &ef.member {
            Member::Named(id) => {
                if cfg.source_fields.iter().any(|&f| id == f) {
                    Some(TaintKind::SecretSlice)
                } else {
                    eval_strict_pointer_provenance(&ef.base, locals, cfg)
                }
            }
            Member::Unnamed(idx) => {
                if let Expr::Tuple(tuple) = unwrap_expr_and_single_tail_block(&ef.base) {
                    return tuple
                        .elems
                        .iter()
                        .nth(idx.index as usize)
                        .and_then(|elem| eval_strict_pointer_provenance(elem, locals, cfg));
                }
                if expr_root_is_seed_ident(&ef.base, cfg.seed_idents) {
                    return eval_strict_pointer_provenance(&ef.base, locals, cfg);
                }
                None
            }
        },
        Expr::MethodCall(mc) => {
            if mc.method == "with_addr" {
                if mc.args.len() == 1
                    && let Some(arg0) = mc.args.first()
                    && let Some(recv_kind) =
                        eval_strict_pointer_provenance(&mc.receiver, locals, cfg)
                    && let Some(addr_kind) = expr_is_unmodified_provenance_addr(arg0, locals, cfg)
                {
                    return Some(combine_taint_kinds(recv_kind, addr_kind));
                }
                return None;
            }
            if mc.method == "map_addr" {
                if mc.args.len() == 1
                    && let Some(arg0) = mc.args.first()
                {
                    return eval_map_addr_taint(&mc.receiver, arg0, locals, cfg);
                }
                return None;
            }
            if mc.args.is_empty() && SAFE_PTR_CAST_METHODS.iter().any(|&m| mc.method == m) {
                return eval_strict_pointer_provenance(&mc.receiver, locals, cfg);
            }
            if (mc.method == "unwrap" && mc.args.is_empty())
                || (mc.method == "expect" && mc.args.len() == 1)
            {
                return eval_strict_pointer_provenance(&mc.receiver, locals, cfg);
            }
            None
        }
        Expr::Call(ec) => {
            if expr_call_last_ident_in(ec, &["with_addr"]) {
                if ec.args.len() == 2
                    && let (Some(arg0), Some(arg1)) = (ec.args.first(), ec.args.iter().nth(1))
                    && let Some(ptr_kind) = eval_strict_pointer_provenance(arg0, locals, cfg)
                    && let Some(addr_kind) = expr_is_unmodified_provenance_addr(arg1, locals, cfg)
                {
                    return Some(combine_taint_kinds(ptr_kind, addr_kind));
                }
                return None;
            }
            if expr_call_last_ident_in(ec, &["map_addr"]) {
                if ec.args.len() == 2
                    && let (Some(arg0), Some(arg1)) = (ec.args.first(), ec.args.iter().nth(1))
                {
                    return eval_map_addr_taint(arg0, arg1, locals, cfg);
                }
                return None;
            }
            if ec.args.len() == 1
                && let Some(arg0) = ec.args.first()
                && is_non_null_new_call(ec)
            {
                return eval_strict_pointer_provenance(arg0, locals, cfg);
            }
            if ec.args.len() == 1
                && let Some(arg0) = ec.args.first()
                && expr_call_last_ident_in(ec, SAFE_PTR_FREE_ACCESSORS)
                && !free_accessor_is_shadowed_or_user_defined(ec, locals, cfg)
            {
                return eval_strict_pointer_provenance(arg0, locals, cfg);
            }
            if ec.args.len() == 1
                && let Some(arg0) = ec.args.first()
                && expr_call_last_ident_in(ec, SAFE_PTR_FREE_REF_CONSTRUCTORS)
                && !free_accessor_is_shadowed_or_user_defined(ec, locals, cfg)
                && expr_root_is_seed_ident(arg0, cfg.seed_idents)
            {
                return eval_strict_pointer_provenance(arg0, locals, cfg);
            }
            None
        }
        _ => None,
    }
}

fn is_non_null_new_call(ec: &syn::ExprCall) -> bool {
    let Expr::Path(ep) = unwrap_expr_and_single_tail_block(&ec.func) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let mut pairs = ep.path.segments.pairs().rev();
    let Some(last) = pairs.next() else {
        return false;
    };
    let Some(prev) = pairs.next() else {
        return false;
    };
    prev.value().ident == "NonNull"
        && (last.value().ident == "new_unchecked" || last.value().ident == "new")
}
