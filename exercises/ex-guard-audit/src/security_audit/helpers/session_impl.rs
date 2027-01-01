//! تدقيق تطبيقات `Session` و `Actor`/`ActorContext` في `security_audit`.

use std::collections::HashMap;

use ex_ast_core::ast::alias_resolves_to;
use ex_ast_core::shared::with_raw_ident;
use syn::{ImplItem, ItemImpl, Visibility};

use super::{
    fn_params_have_role, fn_params_have_verifier, impl_self_type_args_mention,
    trait_path_args_mention_any, trait_path_is_resolved,
};
use crate::security_audit::{ACTOR_PRIVILEGED_CTORS, SecurityAuditFinding, VERIFIER_PARAM_TYPES};

pub(in crate::security_audit) fn audit_session_and_actor_impl(
    imp: &ItemImpl,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let trait_kind = imp.trait_.as_ref().map(|(_, path, _)| {
        if trait_path_is_resolved(path, "From", aliases) {
            Some(("from", path))
        } else if trait_path_is_resolved(path, "TryFrom", aliases) {
            Some(("try_from", path))
        } else if trait_path_is_resolved(path, "Default", aliases) {
            Some(("default", path))
        } else {
            None
        }
    });
    // Skip unrelated trait impls (e.g. Debug, Display, FromRequestParts, internal helpers).
    if matches!(trait_kind, Some(None)) {
        return;
    }
    let Some(raw_self_name) =
        ex_ast_core::shared::last_type_ident(&imp.self_ty).map(ToString::to_string)
    else {
        return;
    };
    let is_session =
        raw_self_name == "Session" || alias_resolves_to(&raw_self_name, "Session", aliases);
    if is_session {
        audit_session_impl(imp, trait_kind, aliases, findings);
    }
    let resolved_actor =
        if raw_self_name == "Actor" || alias_resolves_to(&raw_self_name, "Actor", aliases) {
            Some("Actor")
        } else if raw_self_name == "ActorContext"
            || alias_resolves_to(&raw_self_name, "ActorContext", aliases)
        {
            Some("ActorContext")
        } else {
            None
        };
    if let Some(self_name) = resolved_actor {
        audit_actor_impl(imp, self_name, trait_kind, aliases, findings);
    }
}

fn audit_session_impl(
    imp: &ItemImpl,
    trait_kind: Option<Option<(&'static str, &syn::Path)>>,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let state_is_authenticated = impl_self_type_args_mention(&imp.self_ty, "Authenticated")
        && !impl_self_type_args_mention(&imp.self_ty, "Unauthenticated");
    if state_is_authenticated {
        return;
    }
    match trait_kind {
        None => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    with_raw_ident(&m.sig.ident, |cname| {
                        if matches!(cname, "new" | "new_unauthenticated" | "unauthenticated")
                            && fn_params_have_role(&m.sig.inputs, aliases)
                        {
                            findings.push(SecurityAuditFinding {
                                audit: "session_auth",
                                kind: "unauthenticated_session_role_ctor",
                                line: m.sig.ident.span().start().line,
                                item_name: format!("Session::{cname}"),
                                detail: format!(
                                    "security-drift lint: unauthenticated `Session::{cname}` must not accept caller-supplied `Role`; assign authoritative roles only after credential verification"
                                ),
                            });
                        }
                    });
                }
            }
        }
        Some(Some((tname @ ("from" | "try_from"), tpath))) => {
            let args_have_role =
                trait_path_args_mention_any(tpath, &["Role", "ActorRole"], aliases);
            let args_have_verifier =
                trait_path_args_mention_any(tpath, VERIFIER_PARAM_TYPES, aliases);
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    with_raw_ident(&m.sig.ident, |cname| {
                        if cname == tname
                            && !args_have_verifier
                            && !fn_params_have_verifier(&m.sig.inputs, aliases)
                            && (args_have_role || fn_params_have_role(&m.sig.inputs, aliases))
                        {
                            findings.push(SecurityAuditFinding {
                                audit: "session_auth",
                                kind: "unauthenticated_session_role_ctor",
                                line: m.sig.ident.span().start().line,
                                item_name: format!("Session::{cname}"),
                                detail: format!(
                                    "security-drift lint: unauthenticated `Session::{cname}` must not accept caller-supplied `Role`; assign authoritative roles only after credential verification"
                                ),
                            });
                        }
                    });
                }
            }
        }
        Some(_) => {}
    }
}

fn audit_actor_impl(
    imp: &ItemImpl,
    self_name: &str,
    trait_kind: Option<Option<(&'static str, &syn::Path)>>,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match trait_kind {
        None => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    if fn_params_have_verifier(&m.sig.inputs, aliases) {
                        continue;
                    }
                    with_raw_ident(&m.sig.ident, |fname| {
                        let is_flagged = match &m.vis {
                            Visibility::Public(_) => {
                                fn_params_have_role(&m.sig.inputs, aliases)
                                    || ACTOR_PRIVILEGED_CTORS.contains(&fname)
                            }
                            Visibility::Restricted(_) => {
                                ACTOR_PRIVILEGED_CTORS.contains(&fname)
                                    || (fname == "new"
                                        && fn_params_have_role(&m.sig.inputs, aliases))
                            }
                            Visibility::Inherited => false,
                        };
                        if is_flagged {
                            findings.push(SecurityAuditFinding {
                                audit: "session_auth",
                                kind: "unauthenticated_actor_role_mint",
                                line: m.sig.ident.span().start().line,
                                item_name: format!("{self_name}::{fname}"),
                                detail: format!(
                                    "security-drift lint: unauthenticated `{self_name}::{fname}` must not mint `Role`/`ActorRole` privileges publicly; mint authenticated actors only through a sealed `SessionVerifier` or `AuthIssuer` boundary"
                                ),
                            });
                        }
                    });
                }
            }
        }
        Some(Some((tname, tpath))) => {
            let args_have_verifier =
                trait_path_args_mention_any(tpath, VERIFIER_PARAM_TYPES, aliases);
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    with_raw_ident(&m.sig.ident, |fname| {
                        if fname == tname
                            && !args_have_verifier
                            && !fn_params_have_verifier(&m.sig.inputs, aliases)
                        {
                            findings.push(SecurityAuditFinding {
                                audit: "session_auth",
                                kind: "unauthenticated_actor_role_mint",
                                line: m.sig.ident.span().start().line,
                                item_name: format!("{self_name}::{fname}"),
                                detail: format!(
                                    "security-drift lint: unauthenticated `{self_name}::{fname}` must not mint `Role`/`ActorRole` privileges via `{tname}`; mint authenticated actors only through a sealed `SessionVerifier` or `AuthIssuer` boundary"
                                ),
                            });
                        }
                    });
                }
            }
        }
        Some(None) => {}
    }
}
