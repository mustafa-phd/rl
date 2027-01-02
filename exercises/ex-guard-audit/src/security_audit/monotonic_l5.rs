//! Targeted Level 5 AST invariants for `monotonic_replay` (API keys, revocation denylist,
//! blinded session registry, and RFC 6265bis cookie prefix guards).

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{ident_to_owned_stripped, line_of};
use syn::{Block, Expr, ExprLit, Lit};

use crate::security_audit::SecurityAuditFinding;

fn expr_field_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(id) => Some(ident_to_owned_stripped(id)),
            syn::Member::Unnamed(_) => None,
        },
        Expr::Path(ep) => ep.path.get_ident().map(ident_to_owned_stripped),
        _ => None,
    }
}

struct L5FnCalls {
    clock_observe_ord: Option<usize>,
    clock_effective_ord: Option<usize>,
    clock_stage_ord: Option<usize>,
    any_effective_ord: Option<usize>,
    checked_add_ord: Option<usize>,
    commit_ord: Option<usize>,
    insert_new_key_ord: Option<usize>,
    has_current: bool,
    has_watermark: bool,
    has_occupied_entry: bool,
    has_revoked_status: bool,
    has_update_expiry_none: bool,
    has_get_live: bool,
    has_now_unix: bool,
    get_ord: Option<usize>,
    observe_time_ord: Option<usize>,
    has_validate_cookie_call: bool,
}

fn scan_l5_fn_block(block: &Block, skip_cfg_test: bool) -> L5FnCalls {
    let mut c = L5FnCalls {
        clock_observe_ord: None,
        clock_effective_ord: None,
        clock_stage_ord: None,
        any_effective_ord: None,
        checked_add_ord: None,
        commit_ord: None,
        insert_new_key_ord: None,
        has_current: false,
        has_watermark: false,
        has_occupied_entry: false,
        has_revoked_status: false,
        has_update_expiry_none: false,
        has_get_live: false,
        has_now_unix: false,
        get_ord: None,
        observe_time_ord: None,
        has_validate_cookie_call: false,
    };
    let mut seq = 0usize;
    let mut next = || {
        seq += 1;
        seq
    };
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::MethodCall(node)) => {
                let m = ident_to_owned_stripped(&node.method);
                let recv_is_cw =
                    expr_field_name(&node.receiver).as_deref() == Some("clock_watermark");
                match m.as_str() {
                    "observe" if recv_is_cw && c.clock_observe_ord.is_none() => {
                        c.clock_observe_ord = Some(next());
                    }
                    "effective_now" => {
                        let o = next();
                        if c.any_effective_ord.is_none() {
                            c.any_effective_ord = Some(o);
                        }
                        if recv_is_cw && c.clock_effective_ord.is_none() {
                            c.clock_effective_ord = Some(o);
                        }
                    }
                    "stage" | "try_stage_with_horizon"
                        if recv_is_cw && c.clock_stage_ord.is_none() =>
                    {
                        c.clock_stage_ord = Some(next());
                    }
                    "checked_add" if c.checked_add_ord.is_none() => {
                        c.checked_add_ord = Some(next());
                    }
                    "commit" | "try_commit_with_horizon" => c.commit_ord = Some(next()),
                    "insert_new_key" => c.insert_new_key_ord = Some(next()),
                    "current" => c.has_current = true,
                    "watermark" => c.has_watermark = true,
                    "occupied_entry" => c.has_occupied_entry = true,
                    "update_expiry"
                        if node.args.len() == 1
                            && matches!(
                                node.args.first(),
                                Some(Expr::Path(ep)) if ep.path.segments.last().is_some_and(|s| s.ident == "None")
                            ) =>
                    {
                        c.has_update_expiry_none = true;
                    }
                    "get_live" => c.has_get_live = true,
                    "get" if c.get_ord.is_none() => c.get_ord = Some(next()),
                    "observe_time" if c.observe_time_ord.is_none() => {
                        c.observe_time_ord = Some(next());
                    }
                    _ => {}
                }
            }
            AstEvent::Expr(Expr::Call(node)) => {
                if let Expr::Path(ep) = node.func.as_ref()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "validate_cookie_name_and_prefix")
                {
                    c.has_validate_cookie_call = true;
                }
            }
            AstEvent::Expr(Expr::Path(node)) => {
                let segs = &node.path.segments;
                if segs.len() >= 2
                    && segs[segs.len() - 2].ident == "ApiKeyStatus"
                    && segs[segs.len() - 1].ident == "Revoked"
                {
                    c.has_revoked_status = true;
                }
                if segs.last().is_some_and(|s| s.ident == "now_unix") {
                    c.has_now_unix = true;
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    c
}

fn emit(out: &mut Vec<SecurityAuditFinding>, kind: &'static str, line: usize, item_name: &str) {
    out.push(SecurityAuditFinding {
        audit: "monotonic_replay",
        kind,
        line,
        item_name: item_name.to_owned(),
        detail: String::new(),
    });
}

fn inspect_l5_fn(
    name: &str,
    line: usize,
    block: &Block,
    skip_cfg_test: bool,
    rotate_calls: &mut Option<L5FnCalls>,
    insert_calls: &mut Option<L5FnCalls>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let c = scan_l5_fn_block(block, skip_cfg_test);
    match name {
        "verify" => {
            let ok = (c.clock_observe_ord.is_some()
                || (c.clock_stage_ord.is_some() && c.commit_ord.is_some()))
                && !c.has_current;
            emit(
                out,
                if ok { "l5_verify_ok" } else { "l5_verify_bad" },
                line,
                name,
            );
        }
        "rotate_with_grace" => *rotate_calls = Some(c),
        "insert_new_key" => *insert_calls = Some(c),
        "revoke" => {
            let ok = c.has_occupied_entry && c.has_revoked_status && c.has_update_expiry_none;
            emit(
                out,
                if ok { "l5_revoke_ok" } else { "l5_revoke_bad" },
                line,
                name,
            );
        }
        "is_revoked_at" => {
            let ok = c.has_get_live && c.has_now_unix;
            emit(
                out,
                if ok {
                    "l5_is_revoked_ok"
                } else {
                    "l5_is_revoked_bad"
                },
                line,
                name,
            );
        }
        "verify_status_blinded" => {
            let pre_lookup = match c.get_ord {
                Some(g) => {
                    c.observe_time_ord.is_some_and(|o| o < g)
                        || c.any_effective_ord.is_some_and(|e| e < g)
                }
                None => true,
            };
            let post_lookup = c.get_ord.is_some_and(|g| {
                c.any_effective_ord.is_some_and(|e| e > g)
                    || c.observe_time_ord.is_some_and(|o| o > g)
            }) && !c.has_current
                && !c.has_watermark;
            emit(
                out,
                if !pre_lookup && post_lookup {
                    "l5_verify_status_blinded_ok"
                } else {
                    "l5_verify_status_blinded_bad"
                },
                line,
                name,
            );
        }
        "validate_cookie_name_and_prefix" => emit(out, "l5_has_validate_cookie_fn", line, name),
        "format_set_cookie_header" => emit(
            out,
            if c.has_validate_cookie_call {
                "l5_format_cookie_ok"
            } else {
                "l5_format_cookie_bad"
            },
            line,
            name,
        ),
        "try_new" => emit(
            out,
            if c.has_validate_cookie_call {
                "l5_try_new_validates_cookie"
            } else {
                "l5_try_new_no_cookie_validate"
            },
            line,
            name,
        ),
        _ => {}
    }
}

#[derive(Default)]
pub(super) struct MonotonicL5State {
    has_revocation_clamping: bool,
    has_case_insensitive_cookie: bool,
    has_host_lit: bool,
    has_secure_lit: bool,
    has_case_sensitive_starts_with: bool,
    has_session_cookie_config: bool,
    rotate_calls: Option<L5FnCalls>,
    insert_calls: Option<L5FnCalls>,
}

impl MonotonicL5State {
    pub(super) fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        skip_cfg_test: bool,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        match ev {
            AstEvent::ItemStruct(st) if st.ident == "SessionCookieConfig" => {
                self.has_session_cookie_config = true;
            }
            AstEvent::ItemFn(f) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                inspect_l5_fn(
                    &name,
                    line_of(f.sig.ident.span()),
                    &f.block,
                    skip_cfg_test,
                    &mut self.rotate_calls,
                    &mut self.insert_calls,
                    out,
                );
            }
            AstEvent::ImplItemFn(f) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                inspect_l5_fn(
                    &name,
                    line_of(f.sig.ident.span()),
                    &f.block,
                    skip_cfg_test,
                    &mut self.rotate_calls,
                    &mut self.insert_calls,
                    out,
                );
            }
            AstEvent::Expr(Expr::MethodCall(node)) => {
                let m = ident_to_owned_stripped(&node.method);
                if m == "observe_now" || m == "effective_now" {
                    self.has_revocation_clamping = true;
                }
                if m == "eq_ignore_ascii_case" || m == "to_ascii_lowercase" {
                    self.has_case_insensitive_cookie = true;
                }
                if m == "starts_with"
                    && let Some(Expr::Lit(ExprLit {
                        lit: Lit::Str(ls), ..
                    })) = node.args.first()
                    && matches!(ls.value().as_str(), "__Host-" | "__Secure-")
                {
                    self.has_case_sensitive_starts_with = true;
                }
            }
            AstEvent::Expr(Expr::Lit(ExprLit {
                lit: Lit::Str(ls), ..
            })) => match ls.value().as_str() {
                "__Host-" => self.has_host_lit = true,
                "__Secure-" => self.has_secure_lit = true,
                _ => {}
            },
            AstEvent::Ident(id) => {
                if *id == "MonotonicWatermark" {
                    self.has_revocation_clamping = true;
                } else if *id == "SessionCookieConfig" {
                    self.has_session_cookie_config = true;
                }
            }
            _ => {}
        }
    }

    pub(super) fn finish(&self, out: &mut Vec<SecurityAuditFinding>) {
        if let Some(rot) = &self.rotate_calls {
            let mut ok = false;
            if !rot.has_current
                && let Some(chk) = rot.checked_add_ord
            {
                let direct_ok = rot.clock_effective_ord.is_some_and(|e| e < chk)
                    && rot.clock_observe_ord.is_some_and(|o| chk < o);
                let staged_ok = rot
                    .clock_stage_ord
                    .is_some_and(|s| rot.any_effective_ord.is_some_and(|e| s < e && e < chk))
                    && !rot.clock_observe_ord.is_some_and(|o| o < chk)
                    && (rot.commit_ord.is_some_and(|c| c > chk)
                        || (rot.insert_new_key_ord.is_some_and(|i| i > chk)
                            && self.insert_calls.as_ref().is_some_and(|ins| {
                                !ins.has_current
                                    && ins.clock_stage_ord.is_some()
                                    && ins.commit_ord.is_some()
                            })));
                ok = direct_ok || staged_ok;
            }
            emit(
                out,
                if ok { "l5_rotate_ok" } else { "l5_rotate_bad" },
                1,
                "rotate_with_grace",
            );
        }

        if self.has_revocation_clamping {
            emit(out, "l5_revocation_clamping", 1, "revocation");
        }
        if self.has_case_insensitive_cookie
            && self.has_host_lit
            && self.has_secure_lit
            && !self.has_case_sensitive_starts_with
        {
            emit(out, "l5_cookie_prefix_impl_ok", 1, "cookie");
        }
        if self.has_case_sensitive_starts_with {
            emit(out, "l5_cookie_case_sensitive_starts_with", 1, "cookie");
        }
        if self.has_session_cookie_config {
            emit(
                out,
                "l5_has_session_cookie_config",
                1,
                "SessionCookieConfig",
            );
        }
    }
}
