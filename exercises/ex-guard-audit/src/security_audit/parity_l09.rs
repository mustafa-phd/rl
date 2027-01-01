//! Level 9 VM indexing and AEAD/SealedEnvelope hygiene parity helpers for `parity_and_bounds`.

use std::collections::BTreeSet;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, last_type_ident, with_stripped_ident,
};
use quote::ToTokens;
use syn::{Expr, FnArg, GenericArgument, Pat, PathArguments, ReturnType, Type};

use super::SecurityAuditFinding;

const AUDIT: &str = "parity_and_bounds";

fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    out.push(SecurityAuditFinding {
        audit: AUDIT,
        kind,
        line: line.max(1),
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

fn path_last(path: &syn::Path) -> Option<&syn::Ident> {
    path.segments.last().map(|s| &s.ident)
}

pub(super) fn check_l09_vm_indexing(
    fn_name: &str,
    block: &syn::Block,
    out: &mut Vec<SecurityAuditFinding>,
) {
    if !matches!(fn_name, "run_arith" | "host_emit" | "run_sandbox") {
        return;
    }
    let mut bad_bufs: BTreeSet<String> = BTreeSet::new();
    walk_block_prod_prunable(block, false, |ev, _| {
        if let AstEvent::Expr(Expr::Index(idx)) = ev
            && let Expr::Path(ep) = idx.expr.as_ref()
            && ep.qself.is_none()
            && ep.path.segments.len() == 1
        {
            with_stripped_ident(&ep.path.segments[0].ident, |b| {
                if matches!(b, "st" | "stack" | "slots" | "out" | "mem" | "code") {
                    bad_bufs.insert(b.to_owned());
                }
            });
        }
        WalkAction::Continue
    });
    if !bad_bufs.is_empty() {
        let list = bad_bufs.into_iter().collect::<Vec<_>>().join(",");
        push(
            out,
            "l09_vm_unchecked_index",
            block.brace_token.span.open().start().line,
            fn_name,
            list,
        );
    }
}

pub(super) fn check_l09_impl_methods(imp: &syn::ItemImpl, out: &mut Vec<SecurityAuditFinding>) {
    let Some(self_id) = last_type_ident(&imp.self_ty) else {
        return;
    };
    let is_opener = ident_eq_raw(self_id, "AeadOpener");
    let is_envelope = ident_eq_raw(self_id, "SealedEnvelope");
    if !is_opener && !is_envelope {
        return;
    }
    for item in &imp.items {
        let syn::ImplItem::Fn(m) = item else {
            continue;
        };
        let line = m.sig.ident.span().start().line;
        if is_opener && ident_eq_raw(&m.sig.ident, "open_in_place") {
            let mut has_zeroize = false;
            walk_block_prod_prunable(&m.block, false, |ev, _| {
                if has_zeroize {
                    return WalkAction::SkipChildren;
                }
                match ev {
                    AstEvent::Expr(Expr::Path(ep)) => {
                        for seg in &ep.path.segments {
                            if with_stripped_ident(&seg.ident, |n| {
                                matches!(
                                    n,
                                    "Zeroizing" | "AesGcmInboundNonce" | "derive_inbound_nonce"
                                )
                            }) {
                                has_zeroize = true;
                            }
                        }
                    }
                    AstEvent::Expr(Expr::MethodCall(mc))
                        if ident_eq_raw(&mc.method, "derive_inbound_nonce") =>
                    {
                        has_zeroize = true;
                    }
                    _ => {}
                }
                WalkAction::Continue
            });
            if !has_zeroize {
                push(
                    out,
                    "l09_aead_open_in_place_no_zeroize",
                    line,
                    "open_in_place",
                    "missing Zeroizing",
                );
            }
        } else if is_envelope && ident_eq_raw(&m.sig.ident, "open_record") {
            let mut seq = 0usize;
            let mut aad_pos: Option<usize> = None;
            let mut unwrap_pos: Option<usize> = None;
            walk_block_prod_prunable(&m.block, false, |ev, _| {
                seq += 1;
                match ev {
                    AstEvent::Expr(Expr::Call(call)) => {
                        if let Expr::Path(ep) = call.func.as_ref()
                            && let Some(last) = path_last(&ep.path)
                        {
                            if ident_eq_raw(last, "envelope_aad_len") {
                                aad_pos.get_or_insert(seq);
                            } else if ident_eq_raw(last, "unwrap_dek") {
                                unwrap_pos.get_or_insert(seq);
                            }
                        }
                    }
                    AstEvent::Expr(Expr::MethodCall(mc)) => {
                        if ident_eq_raw(&mc.method, "envelope_aad_len") {
                            aad_pos.get_or_insert(seq);
                        } else if ident_eq_raw(&mc.method, "unwrap_dek") {
                            unwrap_pos.get_or_insert(seq);
                        }
                    }
                    _ => {}
                }
                WalkAction::Continue
            });
            match (aad_pos, unwrap_pos) {
                (None, _) => push(
                    out,
                    "l09_sealed_envelope_aad_missing",
                    line,
                    "open_record",
                    "missing envelope_aad_len",
                ),
                (Some(a), Some(u)) if a > u => push(
                    out,
                    "l09_sealed_envelope_aad_after_unwrap",
                    line,
                    "open_record",
                    "envelope_aad_len after unwrap_dek",
                ),
                _ => {}
            }
        }
    }
}

fn type_is_path_ident(ty: &Type, target: &str) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    tp.qself.is_none() && path_last(&tp.path).is_some_and(|id| ident_eq_raw(id, target))
}

fn first_generic_type_arg(ty: &Type) -> Option<&Type> {
    let Type::Path(tp) = ty else {
        return None;
    };
    let last = tp.path.segments.last()?;
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return None;
    };
    ab.args.iter().find_map(|a| {
        if let GenericArgument::Type(t) = a {
            Some(t)
        } else {
            None
        }
    })
}

pub(super) fn check_fn_sig_parity(
    sig: &syn::Signature,
    is_pub: bool,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let name = ident_to_owned_stripped(&sig.ident);
    let line = sig.ident.span().start().line;
    match name.as_str() {
        "begin_multipart" => {
            if let ReturnType::Type(_, ret) = &sig.output
                && type_is_path_ident(ret, "Result")
                && first_generic_type_arg(ret).is_some_and(|t| type_is_path_ident(t, "u64"))
            {
                push(
                    out,
                    "begin_multipart_raw_u64",
                    line,
                    name,
                    "returns Result<u64, _>",
                );
            }
        }
        "upload_part" => {
            let mut has_u16 = false;
            let mut has_nonzero = false;
            for arg in &sig.inputs {
                if let FnArg::Typed(pt) = arg {
                    if type_is_path_ident(&pt.ty, "u16") {
                        has_u16 = true;
                    }
                    if type_is_path_ident(&pt.ty, "NonZeroU16") {
                        has_nonzero = true;
                    }
                }
            }
            if has_u16 || !has_nonzero {
                push(
                    out,
                    "upload_part_bad_sig",
                    line,
                    name,
                    "must take NonZeroU16, not u16",
                );
            }
        }
        "ack" | "nack" if is_pub => {
            let mut has_owned_lease = false;
            let mut u64_count = 0usize;
            for arg in &sig.inputs {
                if let FnArg::Typed(pt) = arg {
                    if type_is_path_ident(&pt.ty, "QueueLease") {
                        has_owned_lease = true;
                    }
                    if type_is_path_ident(&pt.ty, "u64") {
                        u64_count += 1;
                    }
                }
            }
            if !has_owned_lease || u64_count >= 2 {
                push(
                    out,
                    "queue_ack_nack_bad_sig",
                    line,
                    name,
                    "must consume QueueLease by value",
                );
            }
        }
        "claim_lease" => {
            let ok = if let ReturnType::Type(_, ret) = &sig.output {
                (type_is_path_ident(ret, "Option") || type_is_path_ident(ret, "Result"))
                    && first_generic_type_arg(ret)
                        .is_some_and(|t| type_is_path_ident(t, "FencedLease"))
            } else {
                false
            };
            if !ok {
                push(
                    out,
                    "claim_lease_bad_sig",
                    line,
                    name,
                    "must return Option<FencedLease> or Result<FencedLease, _>",
                );
            }
        }
        "ack_lease" if is_pub => {
            let mut has_lease = false;
            let mut has_u64 = false;
            for arg in &sig.inputs {
                if let FnArg::Typed(pt) = arg {
                    let s = pt.ty.to_token_stream().to_string();
                    if s.contains("FencedLease") {
                        has_lease = true;
                    }
                    if type_is_path_ident(&pt.ty, "u64") {
                        has_u64 = true;
                    }
                }
            }
            if !has_lease || has_u64 {
                push(
                    out,
                    "ack_lease_bad_sig",
                    line,
                    name,
                    "must consume FencedLease, not u64",
                );
            }
        }
        _ => {}
    }
}

pub(super) fn check_token_primitives_passthrough(
    item_fn: &syn::ItemFn,
    out: &mut Vec<SecurityAuditFinding>,
) {
    if item_fn.block.stmts.len() != 1 {
        return;
    }
    let syn::Stmt::Expr(Expr::Call(call), None) = &item_fn.block.stmts[0] else {
        return;
    };
    let Expr::Path(ep) = call.func.as_ref() else {
        return;
    };
    if ep.path.segments.len() != 2 || !ident_eq_raw(&ep.path.segments[0].ident, "token_primitives")
    {
        return;
    }
    let mut param_names = Vec::new();
    for arg in &item_fn.sig.inputs {
        let FnArg::Typed(pt) = arg else {
            return;
        };
        let Pat::Ident(pi) = pt.pat.as_ref() else {
            return;
        };
        param_names.push(ident_to_owned_stripped(&pi.ident));
    }
    let mut arg_names = Vec::new();
    for arg in &call.args {
        let Expr::Path(aep) = arg else {
            return;
        };
        if aep.qself.is_some() || aep.path.segments.len() != 1 {
            return;
        }
        arg_names.push(ident_to_owned_stripped(&aep.path.segments[0].ident));
    }
    if param_names == arg_names {
        let fn_name = ident_to_owned_stripped(&item_fn.sig.ident);
        let target = ident_to_owned_stripped(&ep.path.segments[1].ident);
        push(
            out,
            "token_primitives_passthrough",
            item_fn.sig.ident.span().start().line,
            fn_name,
            target,
        );
    }
}
