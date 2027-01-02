//! AST-backed monotonic watermark, saturating deadline, and horizon-pruning audit (`monotonic_replay`).

use std::collections::HashSet;

use ex_ast_core::ast::walker::AstEvent;
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_to_owned_stripped, item_attrs, line_of, with_stripped_ident,
};
use syn::{Expr, FnArg, GenericArgument, Item, PathArguments, Type};

use super::monotonic_body::inspect_monotonic_body;
use super::monotonic_l5::MonotonicL5State;
use crate::audit_context::{AstPassKind, AstPassRule, AstPassSession, AuditContext};
use crate::security_audit::{FindingSink, SecurityAuditFinding};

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
    sink: &mut FindingSink<'_>,
) {
    let line = line_of(sig.ident.span());

    for inp in &sig.inputs {
        if let FnArg::Typed(pt) = inp {
            collect_monotonic_types_in_ty(&pt.ty, used_types);
        }
    }
    if let syn::ReturnType::Type(_, ty) = &sig.output {
        collect_monotonic_types_in_ty(ty, used_types);
    }

    with_stripped_ident(&sig.ident, |fn_name| {
        if fn_name == "observe_with_ttl" || fn_name == "expires_at_unix" {
            sink.push("forbidden_saturating_clock_fn", line, fn_name, "");
        }

        let bi = inspect_monotonic_body(block, wm_fields, skip_cfg_test);

        if bi.has_forbidden_observe_with_ttl {
            sink.push("forbidden_observe_with_ttl_call", line, fn_name, "");
        }
        if bi.has_saturating_deadline {
            sink.push("saturating_deadline_arith", line, fn_name, "");
        }

        if has_shared_self_receiver(sig) && !READONLY_WM_EXEMPT_METHODS.contains(&fn_name) {
            let touches_readonly =
                bi.has_readonly_wm_call && !bi.has_observe && !bi.has_observe_time;
            if has_non_atomic_wm
                && !*reported_non_atomic
                && (fn_name.starts_with("verify") || touches_readonly)
            {
                *reported_non_atomic = true;
                sink.push("non_atomic_self_verify", line, fn_name, "");
            }
            if touches_readonly {
                sink.push("readonly_self_verify", line, fn_name, "");
            }
        }

        if fn_name.starts_with("prune_expired") && bi.has_observe {
            sink.push("prune_expired_direct_observe", line, fn_name, "");
        }
        if fn_name == "prune_expired_with_horizon" && bi.has_try_observe_horizon && !bi.has_observe
        {
            sink.push("prune_expired_with_horizon_ok", line, fn_name, "");
        }
        if fn_name == "prune_expired" {
            let kind = if !bi.has_observe
                && (bi.has_delegate_prune_horizon || bi.has_try_observe_horizon)
            {
                "prune_expired_ok"
            } else {
                "prune_expired_bad"
            };
            let mode = if bi.has_try_observe_horizon {
                "try_observe"
            } else {
                "delegate"
            };
            sink.push(kind, line, mode, "");
        }
        if MQTT_ACK_HANDLERS.contains(&fn_name) {
            let valid = matches!(
                (
                    bi.pkt_zero_ord,
                    bi.stage_ord,
                    bi.live_ord,
                    bi.deadline_ord,
                    bi.commit_ord
                ),
                (Some(p), Some(s), Some(l), Some(d), Some(c)) if p < l && l < d && d < c && s < d
            );
            sink.push(
                if valid {
                    "mqtt_ack_handler_ok"
                } else {
                    "mqtt_ack_handler_bad"
                },
                line,
                fn_name,
                "",
            );
        }
    });
}

struct MonotonicReplaySession {
    wm_fields: HashSet<String>,
    has_non_atomic_wm: bool,
    used_types: HashSet<&'static str>,
    struct_embeds: Vec<String>,
    reported_non_atomic: bool,
    l5: MonotonicL5State,
}

impl<'ast> AstPassSession<'ast> for MonotonicReplaySession {
    fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        ctx: &AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        let skip_cfg_test = ctx.skip_cfg_test();
        {
            let mut sink = FindingSink::new("monotonic_replay", findings);
            match ev {
                AstEvent::ItemStruct(node) => {
                    with_stripped_ident(&node.ident, |sname| {
                        for f in &node.fields {
                            let mut ftypes = HashSet::new();
                            collect_monotonic_types_in_ty(&f.ty, &mut ftypes);
                            for mt in ftypes {
                                self.used_types.insert(mt);
                                self.struct_embeds.push(format!("{sname}::{mt}"));
                                if mt == "MonotonicWatermark" {
                                    self.has_non_atomic_wm = true;
                                }
                                if (mt == "MonotonicWatermark" || mt == "AtomicMonotonicWatermark")
                                    && let Some(fid) = &f.ident
                                {
                                    self.wm_fields.insert(ident_to_owned_stripped(fid));
                                }
                            }
                        }
                    });
                }
                AstEvent::ItemImpl(node) => {
                    collect_monotonic_types_in_ty(&node.self_ty, &mut self.used_types);
                    if let Some((_, tr, _)) = &node.trait_ {
                        for seg in &tr.segments {
                            let s = ident_to_owned_stripped(&seg.ident);
                            if let Some(&mt) = MONOTONIC_TYPES.iter().find(|&&m| m == s) {
                                self.used_types.insert(mt);
                            }
                        }
                    }
                }
                AstEvent::ItemConst(node) => {
                    collect_monotonic_types_in_ty(&node.ty, &mut self.used_types);
                }
                AstEvent::Expr(Expr::Path(node)) => {
                    for seg in &node.path.segments {
                        let s = ident_to_owned_stripped(&seg.ident);
                        if let Some(&mt) = MONOTONIC_TYPES.iter().find(|&&m| m == s) {
                            self.used_types.insert(mt);
                        }
                    }
                }
                AstEvent::ItemFn(node) => {
                    inspect_fn_item(
                        &node.sig,
                        &node.block,
                        skip_cfg_test,
                        self.has_non_atomic_wm,
                        &self.wm_fields,
                        &mut self.used_types,
                        &mut self.reported_non_atomic,
                        &mut sink,
                    );
                }
                AstEvent::ImplItemFn(node) => {
                    inspect_fn_item(
                        &node.sig,
                        &node.block,
                        skip_cfg_test,
                        self.has_non_atomic_wm,
                        &self.wm_fields,
                        &mut self.used_types,
                        &mut self.reported_non_atomic,
                        &mut sink,
                    );
                }
                _ => {}
            }
        }
        self.l5.on_event(ev, skip_cfg_test, findings);
    }

    fn on_finish(&mut self, _ctx: &AuditContext<'ast>, findings: &mut Vec<SecurityAuditFinding>) {
        {
            let mut sink = FindingSink::new("monotonic_replay", findings);
            for mt in self.used_types.drain() {
                sink.push("uses_monotonic_type", 1, mt, "");
            }
            for embed in self.struct_embeds.drain(..) {
                sink.push("struct_embeds_monotonic", 1, embed, "");
            }
        }
        self.l5.finish(findings);
    }
}

/// قاعدة [`AstPassRule`] لتتبع العلامات المائية الرتيبة وثوابت المستوى 5.
pub struct MonotonicReplayRule;

impl AstPassRule for MonotonicReplayRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::FileEvents
    }

    fn new_session<'ast>(&self, ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        let file = ctx.parsed.file();
        let skip_cfg_test = ctx.skip_cfg_test();
        let mut wm_fields = HashSet::new();
        let mut has_non_atomic_wm = false;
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
        Box::new(MonotonicReplaySession {
            wm_fields,
            has_non_atomic_wm,
            used_types: HashSet::new(),
            struct_embeds: Vec::new(),
            reported_non_atomic: false,
            l5: MonotonicL5State::default(),
        })
    }
}

/// Audits monotonic watermark usage, self-verification guards, saturating deadlines,
/// horizon pruning, MQTT ACK ordering, and Level 5 revocation/session/cookie invariants.
#[must_use]
pub fn audit_monotonic_replay(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&MonotonicReplayRule])
}
