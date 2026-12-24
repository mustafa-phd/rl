//! فحص الأنواع المُعمَّمة وقيود السمات والاستدعاءات المرتبطة بها مع تتبّع نطاقات المتغيّرات عبر `ScopeStack`.

use std::ops::ControlFlow;

use syn::visit::{self, Visit};
use syn::{
    Arm, Block, Expr, ExprCall, ExprClosure, FnArg, GenericArgument, GenericParam, Local, Macro,
    Pat, Path, PathArguments, Signature, Type, TypeParamBound, WherePredicate,
};

use super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::walker::{AstEvent, ScopeStack, any_in_signature, any_in_type};
use super::{collect_pat_idents, expr_plain_ident, type_root_ident};

/// يتحقق من وجود قيد عالي الرتبة (HRTB) مثل `for<'r> FromRow<'r>` في توقيع الدالة.
pub(super) fn sig_has_hrtb_trait_bound(sig: &Signature, trait_name: &str) -> bool {
    any_in_signature(sig, |ev| {
        let AstEvent::TypeParamBound(TypeParamBound::Trait(tb)) = ev else {
            return false;
        };
        tb.lifetimes.as_ref().is_some_and(|lt| {
            lt.lifetimes
                .iter()
                .any(|gp| matches!(gp, GenericParam::Lifetime(_)))
        }) && tb
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == trait_name)
    })
}

/// يتحقق بشكل مستقل عن الترتيب من وجود جميع قيود السمات المطلوبة (ومدة `'static` اختياريًا)
/// على أحد معاملات النوع في التوقيع (سواء ضمن قائمة المعاملات العامة، أو جملة `where`، أو `impl Trait`).
pub(super) fn sig_has_type_param_bounds(
    sig: &Signature,
    required_traits: &[&str],
    require_static: bool,
) -> bool {
    let bounds_satisfy = |bounds: &[&TypeParamBound]| -> bool {
        let has_all_traits = required_traits.iter().all(|req| {
            bounds.iter().any(|b| match b {
                TypeParamBound::Trait(tb) => {
                    tb.path.segments.last().is_some_and(|seg| seg.ident == req)
                }
                _ => false,
            })
        });
        let has_static = !require_static
            || bounds.iter().any(|b| match b {
                TypeParamBound::Lifetime(lt) => lt.ident == "static",
                _ => false,
            });
        has_all_traits && has_static
    };

    // 1) فحص كل معامل نوع عام (بدمج قيوده المضمَّنة وقيود `where` الخاصة به)
    for gp in &sig.generics.params {
        let GenericParam::Type(tp) = gp else {
            continue;
        };
        let mut combined: Vec<&TypeParamBound> = tp.bounds.iter().collect();
        if let Some(wc) = &sig.generics.where_clause {
            for pred in &wc.predicates {
                if let WherePredicate::Type(pt) = pred
                    && let Type::Path(tp_path) = &pt.bounded_ty
                    && tp_path.qself.is_none()
                    && tp_path.path.is_ident(&tp.ident)
                {
                    combined.extend(pt.bounds.iter());
                }
            }
        }
        if bounds_satisfy(&combined) {
            return true;
        }
    }

    // 2) فحص معاملات `impl Trait` (مباشرةً أو خلف `&` / `&mut` / أقواس)
    fn check_impl_trait_ty(
        ty: &Type,
        bounds_satisfy: &impl Fn(&[&TypeParamBound]) -> bool,
    ) -> bool {
        match ty {
            Type::ImplTrait(it) => {
                let collected: Vec<&TypeParamBound> = it.bounds.iter().collect();
                bounds_satisfy(&collected)
            }
            Type::Reference(r) => check_impl_trait_ty(&r.elem, bounds_satisfy),
            Type::Paren(p) => check_impl_trait_ty(&p.elem, bounds_satisfy),
            Type::Group(g) => check_impl_trait_ty(&g.elem, bounds_satisfy),
            _ => false,
        }
    }

    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && check_impl_trait_ty(&pt.ty, &bounds_satisfy)
        {
            return true;
        }
    }

    false
}

/// يتحقق من استخدام أو إنشاء نوع مُعمَّم `outer<inner>` داخل كتلة.
pub(super) fn block_has_generic_type_usage(block: &Block, outer: &str, inner: &str) -> bool {
    let mut finder = GenericTypeUsageFinder {
        outer,
        inner,
        found: false,
    };
    finder.visit_block(block);
    finder.found
}

/// يتحقق من وجود استدعاء للدالة `callee` يرتبط بالنوع المُعمَّم `outer<inner>` داخل كتلة.
pub(super) fn block_has_call_with_generic_type_arg(
    block: &Block,
    callee: &str,
    outer: &str,
    inner: &str,
) -> bool {
    let mut bound_locals = ScopeStack::new();
    let mut found = false;
    let mut finder = GenericCallFinder {
        callee,
        outer,
        inner,
        bound_locals: &mut bound_locals,
        found: &mut found,
    };
    finder.visit_block(block);
    found
}

fn path_has_generic_type_arg(path: &Path, outer: &str, inner: &str) -> bool {
    path.segments.iter().any(|seg| {
        if seg.ident != outer {
            return false;
        }
        let PathArguments::AngleBracketed(ab) = &seg.arguments else {
            return false;
        };
        ab.args.iter().any(|arg| {
            matches!(
                arg,
                GenericArgument::Type(ty) if type_root_ident(ty).as_deref() == Some(inner)
            )
        })
    })
}

fn type_has_generic_type_arg(ty: &Type, outer: &str, inner: &str) -> bool {
    any_in_type(
        ty,
        |ev| matches!(ev, AstEvent::Path(p) if path_has_generic_type_arg(p, outer, inner)),
    )
}

fn expr_has_generic_type_arg(expr: &Expr, outer: &str, inner: &str) -> bool {
    let mut finder = GenericTypeUsageFinder {
        outer,
        inner,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

fn pat_has_generic_type_arg(pat: &Pat, outer: &str, inner: &str) -> bool {
    match pat {
        Pat::Type(pt) => type_has_generic_type_arg(&pt.ty, outer, inner),
        Pat::Paren(pp) => pat_has_generic_type_arg(&pp.pat, outer, inner),
        Pat::Reference(pr) => pat_has_generic_type_arg(&pr.pat, outer, inner),
        _ => false,
    }
}

struct GenericTypeUsageFinder<'a> {
    outer: &'a str,
    inner: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for GenericTypeUsageFinder<'_> {
    fn visit_path(&mut self, node: &'ast Path) {
        if self.found {
            return;
        }
        if path_has_generic_type_arg(node, self.outer, self.inner) {
            self.found = true;
            return;
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.found {
            return;
        }
        let _ = walk_macro_tokens(
            &node.tokens,
            MacroWalkOptions::EXPRS_AND_STMTS,
            &mut |item| {
                match item {
                    MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                    MacroTokenItem::Stmt(stmt) => self.visit_stmt(stmt),
                    MacroTokenItem::Block(_)
                    | MacroTokenItem::File(_)
                    | MacroTokenItem::TokenTrees(_) => {}
                }
                if self.found {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        visit::visit_macro(self, node);
    }
}

struct GenericCallFinder<'a, 's> {
    callee: &'a str,
    outer: &'a str,
    inner: &'a str,
    bound_locals: &'s mut ScopeStack,
    found: &'s mut bool,
}

impl<'a> GenericCallFinder<'a, '_> {
    fn with_scoped<'b>(&'b mut self, f: impl FnOnce(&mut GenericCallFinder<'a, '_>)) {
        let mut guard = self.bound_locals.push_scope();
        let mut inner = GenericCallFinder {
            callee: self.callee,
            outer: self.outer,
            inner: self.inner,
            bound_locals: &mut guard,
            found: self.found,
        };
        f(&mut inner);
    }
}

impl<'ast> Visit<'ast> for GenericCallFinder<'_, '_> {
    fn visit_block(&mut self, node: &'ast Block) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| visit::visit_block(inner, node));
    }

    fn visit_arm(&mut self, node: &'ast Arm) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| {
            let mut names = Vec::new();
            collect_pat_idents(&node.pat, &mut names);
            for name in names {
                inner.bound_locals.bind(name, false);
            }
            visit::visit_arm(inner, node);
        });
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| {
            let mut names = Vec::new();
            for pat in &node.inputs {
                collect_pat_idents(pat, &mut names);
            }
            for name in names {
                inner.bound_locals.bind(name, false);
            }
            inner.visit_expr(&node.body);
        });
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if *self.found {
            return;
        }
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if *self.found {
                return;
            }
            if let Some((_, diverge)) = &init.diverge {
                self.with_scoped(|inner| inner.visit_expr(diverge));
                if *self.found {
                    return;
                }
            }
        }
        let binds_generic = pat_has_generic_type_arg(&node.pat, self.outer, self.inner)
            || node
                .init
                .as_ref()
                .is_some_and(|init| expr_has_generic_type_arg(&init.expr, self.outer, self.inner));
        let mut names = Vec::new();
        collect_pat_idents(&node.pat, &mut names);
        for name in names {
            self.bound_locals.bind(name, binds_generic);
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if *self.found {
            return;
        }
        if let Expr::Path(ep) = node.func.as_ref()
            && let Some(last_seg) = ep.path.segments.last()
            && last_seg.ident == self.callee
        {
            let turbofish_match = matches!(
                &last_seg.arguments,
                PathArguments::AngleBracketed(ab)
                    if ab.args.iter().any(|arg| matches!(
                        arg,
                        GenericArgument::Type(ty) if type_has_generic_type_arg(ty, self.outer, self.inner)
                    ))
            );
            let arg_inline_match = node
                .args
                .iter()
                .any(|arg| expr_has_generic_type_arg(arg, self.outer, self.inner));
            let arg_local_match = node.args.iter().any(|arg| {
                expr_plain_ident(arg).is_some_and(|id| self.bound_locals.is_ident_active(id))
            });
            if turbofish_match || arg_inline_match || arg_local_match {
                *self.found = true;
                return;
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if *self.found {
            return;
        }
        self.with_scoped(|inner| {
            let _ = walk_macro_tokens(
                &node.tokens,
                MacroWalkOptions::EXPRS_AND_STMTS,
                &mut |item| {
                    match item {
                        MacroTokenItem::Expr(expr) => inner.visit_expr(expr),
                        MacroTokenItem::Stmt(stmt) => inner.visit_stmt(stmt),
                        MacroTokenItem::Block(_)
                        | MacroTokenItem::File(_)
                        | MacroTokenItem::TokenTrees(_) => {}
                    }
                    if *inner.found {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                },
            );
        });
        visit::visit_macro(self, node);
    }
}
