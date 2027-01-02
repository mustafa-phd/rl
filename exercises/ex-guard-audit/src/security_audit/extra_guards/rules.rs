//! وحدة فرعية مستخرجة من `extra_guards.rs` للحفاظ على حدّ 600 سطر.

use super::order_by::{
    audit_item_order_by_concat, collect_full_path_use_aliases,
    format_macro_has_order_by_interpolation, macro_is_format,
};
use super::policy_ttl::audit_policy_bool_and_issuer_expect;
use super::raw_secret::RawSecretTypeIndex;
use super::*;
use ex_ast_core::ast::{
    ItemWalkOptions, alias_resolves_to, collect_alias_candidates, walk_expanded_items,
};
use ex_ast_core::shared::{
    LocalTypeResolver, format_tokens_display, ident_to_owned_stripped, last_type_ident,
    path_is_ident_raw, with_stripped_ident,
};

/// 1) فحص `AppState` (حقول عامة + حقول سرّية عارية) وحقن `ORDER BY` عبر `format!`.
#[must_use]
pub fn audit_app_state_and_order_by(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let type_index = RawSecretTypeIndex::from_parsed(parsed);
    let mut file_consts: HashSet<String> = HashSet::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default()
            .with_skip_cfg_test(skip_cfg_test)
            .with_fn_blocks(false),
        &mut |item, _| match item {
            Item::Const(c) => {
                file_consts.insert(ident_to_owned_stripped(&c.ident));
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Const(c) = ii {
                        file_consts.insert(ident_to_owned_stripped(&c.ident));
                    }
                }
            }
            _ => {}
        },
    );

    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test),
        &mut |item, ctx| {
            if let Item::Struct(node) = item {
                with_stripped_ident(&node.ident, |name| {
                    if name == "AppState" || name.ends_with("AppState") {
                        let mut has_pub_field = false;
                        for f in &node.fields {
                            if !matches!(f.vis, syn::Visibility::Inherited) {
                                has_pub_field = true;
                            }
                            if let Some(ident) = &f.ident {
                                with_stripped_ident(ident, |fname| {
                                    let is_secret_name =
                                        crate::secret_taxonomy::is_secret_field_name(fname);
                                    if is_secret_name
                                        && type_index.type_contains_raw_secret(
                                            &f.ty,
                                            ctx.aliases,
                                            ctx.mod_path,
                                        )
                                    {
                                        let ty_str = format_tokens_display(&f.ty);
                                        findings.push(SecurityAuditFinding {
                                            line: line_of(f.span()),
                                            kind: "app_state_raw_secret_field",
                                            item_name: format!("{name}::{fname}"),
                                            detail: format!(
                                                "`{name}::{fname}` stores secret material in raw `{ty_str}`"
                                            ),
                                            audit: "app_state_and_order_by",
                                        });
                                    }
                                });
                            }
                        }
                        if has_pub_field {
                            findings.push(SecurityAuditFinding {
                                line: line_of(node.ident.span()),
                                kind: "app_state_pub_fields",
                                item_name: name.to_owned(),
                                detail: "AppState has public fields".to_owned(),
                                audit: "app_state_and_order_by",
                            });
                        }
                    }
                });
            }
            if !matches!(item, Item::Mod(_)) {
                let mut local_aliases: Option<std::collections::HashMap<String, Vec<String>>> =
                    None;
                let mut scan_block_uses = |block: &syn::Block| {
                    let _ = ex_ast_core::ast::walker::walk_block_prunable(block, true, |ev, _| {
                        if let ex_ast_core::ast::walker::AstEvent::Stmt(syn::Stmt::Item(
                            Item::Use(u),
                        )) = ev
                        {
                            collect_full_path_use_aliases(&u.tree, &mut local_aliases);
                        }
                        ex_ast_core::ast::walker::WalkAction::Continue
                    });
                };
                match item {
                    Item::Fn(f) => scan_block_uses(&f.block),
                    Item::Impl(imp) => {
                        for ii in &imp.items {
                            if let syn::ImplItem::Fn(m) = ii {
                                scan_block_uses(&m.block);
                            }
                        }
                    }
                    Item::Trait(tr) => {
                        for ti in &tr.items {
                            if let syn::TraitItem::Fn(m) = ti
                                && let Some(blk) = &m.default
                            {
                                scan_block_uses(blk);
                            }
                        }
                    }
                    _ => {}
                }
                walk_prod_nodes(std::slice::from_ref(item), &mut |node| {
                    if let WalkNode::Macro(mac) = node
                        && macro_is_format(mac, ctx.aliases, local_aliases.as_ref())
                        && format_macro_has_order_by_interpolation(mac)
                    {
                        findings.push(SecurityAuditFinding {
                            line: line_of(mac.path.span()),
                            kind: "order_by_format_interpolation",
                            item_name: "format!".to_owned(),
                            detail: "dynamic `ORDER BY` interpolation inside `format!`".to_owned(),
                            audit: "app_state_and_order_by",
                        });
                    }
                });
                audit_item_order_by_concat(item, skip_cfg_test, &file_consts, &mut findings);
            }
        },
    );

    findings
}

const POLICY_ENUMS: &[&str] = &[
    "VerificationPolicy",
    "TokenPolicy",
    "ReplayPolicy",
    "PasswordPolicy",
    "CookiePolicy",
    "RateLimitPolicy",
    "SessionPolicy",
];

fn audit_policy_enum_item(
    node: &syn::ItemEnum,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let Some(policy_name) = with_stripped_ident(&node.ident, |name| {
        POLICY_ENUMS.iter().copied().find(|&p| p == name)
    }) else {
        return;
    };
    let missing_ne = !node
        .attrs
        .iter()
        .any(|a| path_is_ident_raw(a.path(), "non_exhaustive"));
    let derives_de =
        ex_ast_core::ast::attrs_may_have_derive_with_aliases(&node.attrs, "Deserialize", aliases);
    let line = line_of(node.ident.span());
    if missing_ne && derives_de {
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_missing_non_exhaustive",
            item_name: policy_name.to_owned(),
            detail: format!("policy enum `{policy_name}` missing `#[non_exhaustive]`"),
            audit: "primitive_policy_enums",
        });
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_derives_deserialize",
            item_name: policy_name.to_owned(),
            detail: "policy enum derives `Deserialize`".to_owned(),
            audit: "primitive_policy_enums",
        });
    } else if missing_ne {
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_missing_non_exhaustive",
            detail: format!("policy enum `{policy_name}` missing `#[non_exhaustive]`"),
            item_name: policy_name.to_owned(),
            audit: "primitive_policy_enums",
        });
    } else if derives_de {
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_derives_deserialize",
            item_name: policy_name.to_owned(),
            detail: "policy enum derives `Deserialize`".to_owned(),
            audit: "primitive_policy_enums",
        });
    }
}

fn audit_issuer_struct_item(
    node: &syn::ItemStruct,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !with_stripped_ident(&node.ident, |name| name.ends_with("Issuer")) {
        return;
    }
    let name = ident_to_owned_stripped(&node.ident);
    let derives_debug =
        ex_ast_core::ast::attrs_may_have_derive_with_aliases(&node.attrs, "Debug", aliases);
    let derives_clone =
        ex_ast_core::ast::attrs_may_have_derive_with_aliases(&node.attrs, "Clone", aliases);
    let line = line_of(node.ident.span());
    if derives_debug && derives_clone {
        findings.push(SecurityAuditFinding {
            line,
            kind: "issuer_derives_debug",
            item_name: name.to_owned(),
            detail: "Issuer struct derives `Debug`".to_owned(),
            audit: "primitive_policy_enums",
        });
        findings.push(SecurityAuditFinding {
            line,
            kind: "issuer_derives_clone",
            item_name: name,
            detail: "Issuer struct derives `Clone`".to_owned(),
            audit: "primitive_policy_enums",
        });
    } else if derives_debug {
        findings.push(SecurityAuditFinding {
            line,
            kind: "issuer_derives_debug",
            item_name: name,
            detail: "Issuer struct derives `Debug`".to_owned(),
            audit: "primitive_policy_enums",
        });
    } else if derives_clone {
        findings.push(SecurityAuditFinding {
            line,
            kind: "issuer_derives_clone",
            item_name: name,
            detail: "Issuer struct derives `Clone`".to_owned(),
            audit: "primitive_policy_enums",
        });
    }
}

fn resolve_impl_target_names(
    ty: &syn::Type,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'static>,
    aliases: &std::collections::HashMap<String, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut visiting = HashSet::new();
    let _ = resolver.type_matches_resolved_in_scope(
        ty,
        mod_path,
        &mut visiting,
        &mut |resolved, _, _| {
            if let Some(id) = last_type_ident(resolved) {
                let clean = ident_to_owned_stripped(id);
                for cand in collect_alias_candidates(&clean, aliases) {
                    out.push(cand.to_owned());
                }
                out.push(clean);
            }
            false
        },
    );
    out
}

fn audit_policy_or_issuer_impl(
    imp: &syn::ItemImpl,
    mod_path: &[String],
    resolver: &LocalTypeResolver<'static>,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let Some((None, trait_path, _)) = &imp.trait_ else {
        return;
    };
    let Some(last) = trait_path.segments.last() else {
        return;
    };
    let is_single = trait_path.segments.len() == 1;
    let (is_deserialize, is_clone) = with_stripped_ident(&last.ident, |tr_name| {
        let is_de = tr_name == "Deserialize"
            || (is_single && alias_resolves_to(tr_name, "Deserialize", aliases));
        let is_cl =
            tr_name == "Clone" || (is_single && alias_resolves_to(tr_name, "Clone", aliases));
        (is_de, is_cl)
    });
    if !is_deserialize && !is_clone {
        return;
    }
    let mut targets = resolve_impl_target_names(&imp.self_ty, mod_path, resolver, aliases);
    let line = line_of(imp.impl_token.span);
    if is_deserialize
        && let Some(pos) = targets
            .iter()
            .position(|t| POLICY_ENUMS.contains(&t.as_str()))
    {
        let policy = targets.swap_remove(pos);
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_impls_deserialize",
            detail: format!("policy enum `{policy}` manually implements `Deserialize`"),
            item_name: policy,
            audit: "primitive_policy_enums",
        });
    }
    if is_clone && let Some(issuer) = targets.into_iter().find(|t| t.ends_with("Issuer")) {
        findings.push(SecurityAuditFinding {
            line,
            kind: "issuer_impls_clone",
            detail: format!("Issuer struct `{issuer}` manually implements `Clone`"),
            item_name: issuer,
            audit: "primitive_policy_enums",
        });
    }
}

/// قاعدة تمرير سياقيّة موحّدة لفحص `AppState` وحقن `ORDER BY`.
#[cfg(feature = "cli")]
pub const APP_STATE_AND_ORDER_BY_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_app_state_and_order_by,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };

/// قاعدة تمرير AST موحّدة لفحص تعدادات السياسة الأمنية المغلقة وأسرار `Issuer`.
#[cfg(feature = "cli")]
pub struct PrimitivePolicyEnumsRule;

#[cfg(feature = "cli")]
struct PrimitivePolicyEnumsSession;

#[cfg(feature = "cli")]
impl<'ast> crate::audit_context::AstPassSession<'ast> for PrimitivePolicyEnumsSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &crate::AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        let resolver = ctx.parsed.local_type_resolver();
        match item {
            Item::Enum(node) => audit_policy_enum_item(node, item_ctx.aliases, out),
            Item::Struct(node) => audit_issuer_struct_item(node, item_ctx.aliases, out),
            Item::Impl(imp) => {
                audit_policy_or_issuer_impl(
                    imp,
                    item_ctx.mod_path,
                    resolver,
                    item_ctx.aliases,
                    out,
                );
            }
            _ => {}
        }
    }

    fn on_finish(&mut self, ctx: &crate::AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        audit_policy_bool_and_issuer_expect(ctx.parsed, ctx.skip_cfg_test(), out);
    }
}

#[cfg(feature = "cli")]
impl crate::audit_context::AstPassRule for PrimitivePolicyEnumsRule {
    fn pass_kind(&self) -> crate::audit_context::AstPassKind {
        crate::audit_context::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::audit_context::AstPassSession<'ast> + 'ast> {
        Box::new(PrimitivePolicyEnumsSession)
    }
}

/// 2) فحص تعدادات السياسة الأمنية المغلقة (`#[non_exhaustive]`, `Serialize/Deserialize`) وتفادي أسرار `Issuer`.
#[must_use]
pub fn audit_primitive_policy_enums(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    #[cfg(feature = "cli")]
    {
        crate::audit_context::run_ast_pass_rules(ctx, &[&PrimitivePolicyEnumsRule])
    }
    #[cfg(not(feature = "cli"))]
    {
        let parsed = ctx.parsed;
        let skip_cfg_test = ctx.skip_cfg_test();
        let mut findings = Vec::new();
        let resolver = parsed.local_type_resolver();
        let opts = ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
        ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
            Item::Enum(node) => audit_policy_enum_item(node, ctx.aliases, &mut findings),
            Item::Struct(node) => audit_issuer_struct_item(node, ctx.aliases, &mut findings),
            Item::Impl(imp) => {
                audit_policy_or_issuer_impl(
                    imp,
                    ctx.mod_path,
                    resolver,
                    ctx.aliases,
                    &mut findings,
                );
            }
            _ => {}
        });

        audit_policy_bool_and_issuer_expect(parsed, skip_cfg_test, &mut findings);
        findings
    }
}
