//! فحوصات المسارات القياسية غير المظلَّلة وحماية أغلفة `Zeroizing`/`Secret*` من التسريب في `Drop`.

use syn::{Expr, Stmt};

use super::{DropBinding, DropEnv};
use crate::verifier_audit::unwrap_expr;
use ex_ast_core::ast::symbol_resolver::path_matches_canonical_in_file;

pub(super) const ATOMIC_PREFIXES: &[&[&str]] = &[
    &[],
    &["atomic"],
    &["sync", "atomic"],
    &["core", "sync", "atomic"],
    &["std", "sync", "atomic"],
];

pub(super) const PTR_PREFIXES: &[&[&str]] = &[&[], &["ptr"], &["core", "ptr"], &["std", "ptr"]];

const MEM_PREFIXES: &[&[&str]] = &[&[], &["mem"], &["core", "mem"], &["std", "mem"]];

const MANUALLY_DROP_PREFIXES: &[&[&str]] = &[
    &["ManuallyDrop"],
    &["mem", "ManuallyDrop"],
    &["core", "mem", "ManuallyDrop"],
    &["std", "mem", "ManuallyDrop"],
];

const MAYBE_UNINIT_PREFIXES: &[&[&str]] = &[
    &["MaybeUninit"],
    &["mem", "MaybeUninit"],
    &["core", "mem", "MaybeUninit"],
    &["std", "mem", "MaybeUninit"],
];

const BOX_PREFIXES: &[&[&str]] = &[
    &["Box"],
    &["boxed", "Box"],
    &["alloc", "boxed", "Box"],
    &["std", "boxed", "Box"],
];

const ARC_PREFIXES: &[&[&str]] = &[
    &["Arc"],
    &["sync", "Arc"],
    &["alloc", "sync", "Arc"],
    &["std", "sync", "Arc"],
];

const RC_PREFIXES: &[&[&str]] = &[
    &["Rc"],
    &["rc", "Rc"],
    &["alloc", "rc", "Rc"],
    &["std", "rc", "Rc"],
];

const WEAK_PREFIXES: &[&[&str]] = &[
    &["Weak"],
    &["sync", "Weak"],
    &["alloc", "sync", "Weak"],
    &["std", "sync", "Weak"],
    &["rc", "Weak"],
    &["alloc", "rc", "Weak"],
    &["std", "rc", "Weak"],
];

const ZEROIZING_NEW_PREFIXES: &[&[&str]] = &[&["Zeroizing"], &["zeroize", "Zeroizing"]];

const SECRET_STRING_NEW_PREFIXES: &[&[&str]] = &[
    &["SecretString"],
    &["secret_primitives", "SecretString"],
    &["secrecy", "SecretString"],
];

const SECRET_BUFFER_NEW_PREFIXES: &[&[&str]] = &[
    &["SecretBuffer"],
    &["secret_primitives", "SecretBuffer"],
    &["secrecy", "SecretBuffer"],
];

const SECRET_NEW_PREFIXES: &[&[&str]] = &[
    &["Secret"],
    &["secret_primitives", "Secret"],
    &["secrecy", "Secret"],
];

impl<'a> DropEnv<'a> {
    pub(super) fn path_matches_canonical(
        &self,
        ep: &syn::ExprPath,
        allowed_prefixes: &[&[&str]],
        target_last: &str,
    ) -> bool {
        path_matches_canonical_in_file(
            ep,
            allowed_prefixes,
            target_last,
            Some((self.file, self.aliases)),
            self.shadows.as_slice(),
        )
    }

    fn is_canonical_zeroizing_wrapper_ctor(&self, ep: &syn::ExprPath) -> bool {
        self.path_matches_canonical(ep, ZEROIZING_NEW_PREFIXES, "new")
            || self.path_matches_canonical(ep, SECRET_STRING_NEW_PREFIXES, "new")
            || self.path_matches_canonical(ep, SECRET_BUFFER_NEW_PREFIXES, "new")
            || self.path_matches_canonical(ep, SECRET_NEW_PREFIXES, "new")
    }

    pub(super) fn is_drop_suppressing_call(&self, ep: &syn::ExprPath) -> bool {
        self.path_matches_canonical(ep, MEM_PREFIXES, "forget")
            || self.path_matches_canonical(ep, MANUALLY_DROP_PREFIXES, "new")
            || self.path_matches_canonical(ep, MAYBE_UNINIT_PREFIXES, "new")
            || self.path_matches_canonical(ep, BOX_PREFIXES, "leak")
            || self.path_matches_canonical(ep, BOX_PREFIXES, "into_raw")
            || self.path_matches_canonical(ep, ARC_PREFIXES, "into_raw")
            || self.path_matches_canonical(ep, RC_PREFIXES, "into_raw")
            || self.path_matches_canonical(ep, WEAK_PREFIXES, "into_raw")
    }

    pub(super) fn zeroizing_take_move_only_field(&self, ec: &syn::ExprCall) -> Option<&'a str> {
        if ec.args.len() != 1 {
            return None;
        }
        let Expr::Path(ep) = unwrap_expr(&ec.func) else {
            return None;
        };
        if !self.is_canonical_zeroizing_wrapper_ctor(ep) {
            return None;
        }
        let Expr::Call(take_call) = unwrap_expr(ec.args.first()?) else {
            return None;
        };
        if take_call.args.len() != 1 {
            return None;
        }
        let Expr::Path(take_path) = unwrap_expr(&take_call.func) else {
            return None;
        };
        if !self.path_matches_canonical(take_path, MEM_PREFIXES, "take") {
            return None;
        }
        let field = self.expr_secret_field(take_call.args.first()?)?;
        self.field_is_move_only_heap(field).then_some(field)
    }

    pub(super) fn expr_zeroizing_wrapper_field(&self, expr: &Expr) -> Option<&'a str> {
        match unwrap_expr(expr) {
            Expr::Call(ec) => {
                if let Some(field) = self.zeroizing_take_move_only_field(ec) {
                    return Some(field);
                }
                ec.args
                    .iter()
                    .find_map(|arg| self.expr_zeroizing_wrapper_field(arg))
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                match self.bindings.lookup(ep.path.get_ident()?) {
                    Some(DropBinding::ZeroizingWrapper(field)) => Some(field),
                    _ => None,
                }
            }
            Expr::Tuple(et) => et
                .elems
                .iter()
                .find_map(|e| self.expr_zeroizing_wrapper_field(e)),
            Expr::Reference(er) => self.expr_zeroizing_wrapper_field(&er.expr),
            Expr::Block(eb) => eb.block.stmts.last().and_then(|s| match s {
                Stmt::Expr(e, None) => self.expr_zeroizing_wrapper_field(e),
                _ => None,
            }),
            _ => None,
        }
    }

    pub(super) fn record_leaked_wrappers(&mut self, expr: &Expr) {
        match unwrap_expr(expr) {
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident()
                    && let Some(DropBinding::ZeroizingWrapper(field)) = self.bindings.lookup(id)
                {
                    self.leaked_wrapper_fields.insert(field);
                }
            }
            Expr::Call(ec) => {
                if let Some(field) = self.zeroizing_take_move_only_field(ec) {
                    self.leaked_wrapper_fields.insert(field);
                }
                for arg in &ec.args {
                    self.record_leaked_wrappers(arg);
                }
            }
            Expr::MethodCall(mc) => {
                self.record_leaked_wrappers(&mc.receiver);
                for arg in &mc.args {
                    self.record_leaked_wrappers(arg);
                }
            }
            Expr::Tuple(et) => et.elems.iter().for_each(|e| self.record_leaked_wrappers(e)),
            Expr::Array(ea) => ea.elems.iter().for_each(|e| self.record_leaked_wrappers(e)),
            Expr::Struct(es) => es
                .fields
                .iter()
                .for_each(|f| self.record_leaked_wrappers(&f.expr)),
            Expr::Reference(er) => self.record_leaked_wrappers(&er.expr),
            Expr::Block(eb) => {
                for stmt in &eb.block.stmts {
                    match stmt {
                        Stmt::Local(loc) => {
                            if let Some(init) = &loc.init {
                                self.record_leaked_wrappers(&init.expr);
                            }
                        }
                        Stmt::Expr(e, _) => self.record_leaked_wrappers(e),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn scan_expr_for_leaks(&mut self, expr: &Expr) {
        match unwrap_expr(expr) {
            Expr::Call(ec) => {
                if let Expr::Path(ep) = unwrap_expr(&ec.func)
                    && self.is_drop_suppressing_call(ep)
                {
                    for arg in &ec.args {
                        self.record_leaked_wrappers(arg);
                    }
                    return;
                }
                for arg in &ec.args {
                    self.scan_expr_for_leaks(arg);
                }
            }
            Expr::MethodCall(mc) => {
                self.scan_expr_for_leaks(&mc.receiver);
                for arg in &mc.args {
                    self.scan_expr_for_leaks(arg);
                }
            }
            Expr::Tuple(et) => et.elems.iter().for_each(|e| self.scan_expr_for_leaks(e)),
            Expr::Array(ea) => ea.elems.iter().for_each(|e| self.scan_expr_for_leaks(e)),
            Expr::Struct(es) => es
                .fields
                .iter()
                .for_each(|f| self.scan_expr_for_leaks(&f.expr)),
            Expr::Assign(ea) => {
                self.scan_expr_for_leaks(&ea.left);
                self.scan_expr_for_leaks(&ea.right);
            }
            Expr::Closure(ec) => self.scan_expr_for_leaks(&ec.body),
            Expr::Reference(er) => self.scan_expr_for_leaks(&er.expr),
            Expr::Unary(eu) => self.scan_expr_for_leaks(&eu.expr),
            Expr::Binary(eb) => {
                self.scan_expr_for_leaks(&eb.left);
                self.scan_expr_for_leaks(&eb.right);
            }
            Expr::Cast(ec) => self.scan_expr_for_leaks(&ec.expr),
            Expr::Try(et) => self.scan_expr_for_leaks(&et.expr),
            Expr::Block(eb) => {
                for stmt in &eb.block.stmts {
                    match stmt {
                        Stmt::Local(loc) => {
                            if let Some(init) = &loc.init {
                                self.scan_expr_for_leaks(&init.expr);
                            }
                        }
                        Stmt::Expr(e, _) => self.scan_expr_for_leaks(e),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}
