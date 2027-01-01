//! AST-backed monotonic watermark, saturating deadline, and horizon-pruning audit (`monotonic_replay`).

use std::collections::HashSet;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_file_prunable};
use ex_ast_core::shared::{attrs_is_skipped_in_prod, ident_to_owned_stripped, item_attrs, line_of};
use syn::{Expr, FnArg, GenericArgument, Item, PathArguments, Type};

use super::monotonic_body::inspect_monotonic_body;
use super::monotonic_l5::audit_monotonic_l5_invariants;
use crate::security_audit::SecurityAuditFinding;

const MONOTONIC_TYPES: &[&str] = &[
    "BlindedSessionRegistry",
    "MonotonicKeyedTtlStore",
    "AtomicMonotonicWatermark",
    "MonotonicReplayStore",
    "MonotonicWatermark",
];

const READONLY_WM_EXEMPT_METHODS: &[&str] = &[
    "watermark",
    "effective_now",
    "lookup",
    "active_lease",
    "translate_inbound",
    "leased_message",
];

const MQTT_ACK_HANDLERS: &[&str] = &["on_puback", "on_pubrec", "on_pubcomp"];

fn collect_monotonic_types_in_ty(ty: &Type, out: &mut HashSet<&'static str>) {
    match ty {
        Type::Path(tp) => {
            if tp
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "PhantomData")
            {
                return;
            }
            for seg in &tp.path.segments {
                let s = ident_to_owned_stripped(&seg.ident);
                if let Some(&mt) = MONOTONIC_TYPES.iter().find(|&&m| m == s) {
                    out.insert(mt);
                }
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            collect_monotonic_types_in_ty(inner, out);
                        }
                    }
                }
            }
        }
        Type::Reference(r) => collect_monotonic_types_in_ty(&r.elem, out),
        Type::Paren(p) => collect_monotonic_types_in_ty(&p.elem, out),
        Type::Group(g) => collect_monotonic_types_in_ty(&g.elem, out),
        Type::Slice(s) => collect_monotonic_types_in_ty(&s.elem, out),
        Type::Array(a) => collect_monotonic_types_in_ty(&a.elem, out),
        Type::Tuple(t) => {
            for e in &t.elems {
                collect_monotonic_types_in_ty(e, out);
            }
        }
        _ => {}
    }
}

fn has_shared_self_receiver(sig: &syn::Signature) -> bool {
    matches!(
        sig.inputs.first(),
        Some(FnArg::Receiver(r)) if r.reference.is_some() && r.mutability.is_none()
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_fn_item(
    sig: &syn::Signature,
    block: &syn::Block,
    skip_cfg_test: bool,
    has_non_atomic_wm: bool,
    wm_fields: &HashSet<String>,
    used_types: &mut HashSet<&'static str>,
    reported_non_atomic: &mut bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = ident_to_owned_stripped(&sig.ident);
    let line = line_of(sig.ident.span());

    for inp in &sig.inputs {
        if let FnArg::Typed(pt) = inp {
            collect_monotonic_types_in_ty(&pt.ty, used_types);
        }
    }
    if let syn::ReturnType::Type(_, ty) = &sig.output {
        collect_monotonic_types_in_ty(ty, used_types);
    }

    if fn_name == "observe_with_ttl" || fn_name == "expires_at_unix" {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "forbidden_saturating_clock_fn",
            line,
            item_name: fn_name.clone(),
            detail: String::new(),
        });
    }

    let bi = inspect_monotonic_body(block, wm_fields, skip_cfg_test);

    if bi.has_forbidden_observe_with_ttl {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "forbidden_observe_with_ttl_call",
            line,
            item_name: fn_name.clone(),
            detail: String::new(),
        });
    }
    if bi.has_saturating_deadline {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "saturating_deadline_arith",
            line,
            item_name: fn_name.clone(),
            detail: String::new(),
        });
    }

    if has_shared_self_receiver(sig) && !READONLY_WM_EXEMPT_METHODS.contains(&fn_name.as_str()) {
        let touches_readonly = bi.has_readonly_wm_call && !bi.has_observe && !bi.has_observe_time;
        if has_non_atomic_wm
            && !*reported_non_atomic
            && (fn_name.starts_with("verify") || touches_readonly)
        {
            *reported_non_atomic = true;
            findings.push(SecurityAuditFinding {
                audit: "monotonic_replay",
                kind: "non_atomic_self_verify",
                line,
                item_name: fn_name.clone(),
                detail: String::new(),
            });
        }
        if touches_readonly {
            findings.push(SecurityAuditFinding {
                audit: "monotonic_replay",
                kind: "readonly_self_verify",
                line,
                item_name: fn_name.clone(),
                detail: String::new(),
            });
        }
    }

    if fn_name.starts_with("prune_expired") && bi.has_observe {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "prune_expired_direct_observe",
            line,
            item_name: fn_name.clone(),
            detail: String::new(),
        });
    }
    if fn_name == "prune_expired_with_horizon" && bi.has_try_observe_horizon && !bi.has_observe {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "prune_expired_with_horizon_ok",
            line,
            item_name: fn_name.clone(),
            detail: String::new(),
        });
    }
    if fn_name == "prune_expired" {
        let kind =
            if !bi.has_observe && (bi.has_delegate_prune_horizon || bi.has_try_observe_horizon) {
                "prune_expired_ok"
            } else {
                "prune_expired_bad"
            };
        let mode = if bi.has_try_observe_horizon {
            "try_observe"
        } else {
            "delegate"
        };
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind,
            line,
            item_name: mode.to_owned(),
            detail: String::new(),
        });
    }
    if MQTT_ACK_HANDLERS.contains(&fn_name.as_str()) {
        let valid = matches!(
            (bi.pkt_zero_ord, bi.stage_ord, bi.live_ord, bi.deadline_ord, bi.commit_ord),
            (Some(p), Some(s), Some(l), Some(d), Some(c)) if p < l && l < d && d < c && s < d
        );
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: if valid {
                "mqtt_ack_handler_ok"
            } else {
                "mqtt_ack_handler_bad"
            },
            line,
            item_name: fn_name,
            detail: String::new(),
        });
    }
}

/// Audits monotonic watermark usage, self-verification guards, saturating deadlines,
/// horizon pruning, MQTT ACK ordering, and Level 5 revocation/session/cookie invariants.
#[must_use]
pub fn audit_monotonic_replay(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let file = ctx.parsed.file();
    let skip_cfg_test = ctx.skip_cfg_test();

    let mut wm_fields = HashSet::new();
    let mut has_non_atomic_wm = false;
    let mut used_types: HashSet<&'static str> = HashSet::new();
    let mut struct_embeds: Vec<(String, &'static str)> = Vec::new();
    let mut findings = Vec::new();
    let mut reported_non_atomic = false;

    for item in &file.items {
        if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            continue;
        }
        if let Item::Struct(st) = item {
            for f in &st.fields {
                let mut ftypes = HashSet::new();
                collect_monotonic_types_in_ty(&f.ty, &mut ftypes);
                if ftypes.contains("MonotonicWatermark") {
                    has_non_atomic_wm = true;
                }
                if (ftypes.contains("MonotonicWatermark")
                    || ftypes.contains("AtomicMonotonicWatermark"))
                    && let Some(fid) = &f.ident
                {
                    wm_fields.insert(ident_to_owned_stripped(fid));
                }
            }
        }
    }

    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::Item(Item::Use(_)) => return WalkAction::SkipChildren,
            AstEvent::ItemStruct(node) => {
                let sname = ident_to_owned_stripped(&node.ident);
                for f in &node.fields {
                    let mut ftypes = HashSet::new();
                    collect_monotonic_types_in_ty(&f.ty, &mut ftypes);
                    for mt in ftypes {
                        used_types.insert(mt);
                        struct_embeds.push((sname.clone(), mt));
                        if mt == "MonotonicWatermark" {
                            has_non_atomic_wm = true;
                        }
                        if (mt == "MonotonicWatermark" || mt == "AtomicMonotonicWatermark")
                            && let Some(fid) = &f.ident
                        {
                            wm_fields.insert(ident_to_owned_stripped(fid));
                        }
                    }
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemImpl(node) => {
                collect_monotonic_types_in_ty(&node.self_ty, &mut used_types);
                if let Some((_, tr, _)) = &node.trait_ {
                    for seg in &tr.segments {
                        let s = ident_to_owned_stripped(&seg.ident);
                        if let Some(&mt) = MONOTONIC_TYPES.iter().find(|&&m| m == s) {
                            used_types.insert(mt);
                        }
                    }
                }
            }
            AstEvent::ItemConst(node) => {
                collect_monotonic_types_in_ty(&node.ty, &mut used_types);
            }
            AstEvent::Expr(Expr::Path(node)) => {
                for seg in &node.path.segments {
                    let s = ident_to_owned_stripped(&seg.ident);
                    if let Some(&mt) = MONOTONIC_TYPES.iter().find(|&&m| m == s) {
                        used_types.insert(mt);
                    }
                }
            }
            AstEvent::ItemFn(node) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&node.attrs) {
                    return WalkAction::SkipChildren;
                }
                inspect_fn_item(
                    &node.sig,
                    &node.block,
                    skip_cfg_test,
                    has_non_atomic_wm,
                    &wm_fields,
                    &mut used_types,
                    &mut reported_non_atomic,
                    &mut findings,
                );
            }
            AstEvent::ImplItemFn(node) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&node.attrs) {
                    return WalkAction::SkipChildren;
                }
                inspect_fn_item(
                    &node.sig,
                    &node.block,
                    skip_cfg_test,
                    has_non_atomic_wm,
                    &wm_fields,
                    &mut used_types,
                    &mut reported_non_atomic,
                    &mut findings,
                );
            }
            _ => {}
        }
        WalkAction::Continue
    });

    for mt in used_types {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "uses_monotonic_type",
            line: 1,
            item_name: mt.to_owned(),
            detail: String::new(),
        });
    }
    for (sname, mt) in struct_embeds {
        findings.push(SecurityAuditFinding {
            audit: "monotonic_replay",
            kind: "struct_embeds_monotonic",
            line: 1,
            item_name: format!("{sname}::{mt}"),
            detail: String::new(),
        });
    }
    audit_monotonic_l5_invariants(file, skip_cfg_test, &mut findings);
    findings
}
