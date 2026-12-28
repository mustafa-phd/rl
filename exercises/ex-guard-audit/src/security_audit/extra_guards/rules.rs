//! وحدة فرعية مستخرجة من `extra_guards.rs` للحفاظ على حدّ 600 سطر.

use super::policy_ttl::audit_policy_bool_and_issuer_expect;
use super::raw_secret::RawSecretTypeIndex;
use super::*;
use ex_ast_core::ast::{
    ItemWalkOptions, alias_resolves_to, collect_alias_candidates, walk_expanded_items,
};
use ex_ast_core::shared::{LocalTypeResolver, last_type_ident, strip_raw_ident};

fn macro_is_format(
    mac: &syn::Macro,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    local_aliases: Option<&std::collections::HashMap<String, Vec<String>>>,
) -> bool {
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    let name = strip_raw_ident(&last.ident);
    if name == "format" {
        return true;
    }
    if mac.path.segments.len() != 1 {
        return false;
    }
    if alias_resolves_to(&name, "format", aliases) {
        return true;
    }
    let Some(local) = local_aliases else {
        return false;
    };
    alias_resolves_to(&name, "format", local)
        || collect_alias_candidates(&name, local)
            .into_iter()
            .any(|cand| cand != name.as_str() && alias_resolves_to(cand, "format", aliases))
}

fn collect_local_use_aliases_from_tree(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    out: &mut Option<std::collections::HashMap<String, Vec<String>>>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(strip_raw_ident(&p.ident));
            collect_local_use_aliases_from_tree(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_local_use_aliases_from_tree(item, prefix, out);
            }
        }
        syn::UseTree::Rename(r) if r.rename != "_" => {
            prefix.push(strip_raw_ident(&r.ident));
            let full = prefix.join("::");
            prefix.pop();
            out.get_or_insert_with(std::collections::HashMap::new)
                .entry(strip_raw_ident(&r.rename))
                .or_default()
                .push(full);
        }
        _ => {}
    }
}

fn contains_order_by_ws(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, _) in s.char_indices() {
        if i + 5 > bytes.len() {
            break;
        }
        if bytes[i..i + 5].eq_ignore_ascii_case(b"ORDER") {
            let rest = &s[i + 5..];
            let trimmed = rest.trim_start();
            if trimmed.len() < rest.len()
                && trimmed.len() >= 2
                && trimmed.as_bytes()[..2].eq_ignore_ascii_case(b"BY")
            {
                return true;
            }
        }
    }
    false
}

fn format_macro_has_order_by_interpolation(tokens: &proc_macro2::TokenStream) -> bool {
    fn scan(stream: &proc_macro2::TokenStream, has_order_by: &mut bool, has_brace: &mut bool) {
        for tt in stream.clone() {
            match tt {
                proc_macro2::TokenTree::Literal(lit) => {
                    if let Ok(ls) =
                        syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                    {
                        let val = ls.value();
                        *has_brace |= val.contains('{');
                        *has_order_by |= contains_order_by_ws(&val);
                    }
                }
                proc_macro2::TokenTree::Group(g) => scan(&g.stream(), has_order_by, has_brace),
                _ => {}
            }
            if *has_order_by && *has_brace {
                return;
            }
        }
    }
    let (mut has_order_by, mut has_brace) = (false, false);
    scan(tokens, &mut has_order_by, &mut has_brace);
    if has_order_by && has_brace {
        return true;
    }
    let raw = tokens.to_string();
    contains_order_by_ws(&raw) && raw.contains('{')
}

/// 1) فحص `AppState` (حقول عامة + حقول سرّية عارية) وحقن `ORDER BY` عبر `format!`.
#[must_use]
pub fn audit_app_state_and_order_by(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_app_state_and_order_by_with_cfg(parsed, true)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_app_state_and_order_by`].
#[must_use]
pub fn audit_app_state_and_order_by_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let type_index = RawSecretTypeIndex::from_parsed(parsed);

    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test),
        &mut |item, ctx| {
            if let Item::Struct(node) = item {
                let name = strip_raw_ident(&node.ident);
                if name == "AppState" || name.ends_with("AppState") {
                    let mut has_pub_field = false;
                    for f in &node.fields {
                        if !matches!(f.vis, syn::Visibility::Inherited) {
                            has_pub_field = true;
                        }
                        if let Some(ident) = &f.ident {
                            let fname = strip_raw_ident(ident);
                            let is_secret_name =
                                ex_ast_core::secret_taxonomy::is_secret_field_name(&fname);
                            if is_secret_name
                                && type_index.type_contains_raw_secret(
                                    &f.ty,
                                    ctx.aliases,
                                    ctx.mod_path,
                                )
                            {
                                let ty_str = f.ty.to_token_stream().to_string();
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
                        }
                    }
                    if has_pub_field {
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "app_state_pub_fields",
                            item_name: name,
                            detail: "AppState has public fields".to_owned(),
                            audit: "app_state_and_order_by",
                        });
                    }
                }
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
                            collect_local_use_aliases_from_tree(
                                &u.tree,
                                &mut Vec::new(),
                                &mut local_aliases,
                            );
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
                        && format_macro_has_order_by_interpolation(&mac.tokens)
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
    let name = strip_raw_ident(&node.ident);
    let Some(&policy_name) = POLICY_ENUMS.iter().find(|&&p| p == name.as_str()) else {
        return;
    };
    let missing_ne = !node
        .attrs
        .iter()
        .any(|a| a.path().is_ident("non_exhaustive"));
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
            item_name: name,
            detail: "policy enum derives `Deserialize`".to_owned(),
            audit: "primitive_policy_enums",
        });
    } else if missing_ne {
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_missing_non_exhaustive",
            detail: format!("policy enum `{policy_name}` missing `#[non_exhaustive]`"),
            item_name: name,
            audit: "primitive_policy_enums",
        });
    } else if derives_de {
        findings.push(SecurityAuditFinding {
            line,
            kind: "policy_enum_derives_deserialize",
            item_name: name,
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
    let name = strip_raw_ident(&node.ident);
    if !name.ends_with("Issuer") {
        return;
    }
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
        &mut |resolved, _| {
            if let Some(id) = last_type_ident(resolved) {
                let clean = strip_raw_ident(id);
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
    let tr_name = strip_raw_ident(&last.ident);
    let is_single = trait_path.segments.len() == 1;
    let is_deserialize = tr_name == "Deserialize"
        || (is_single && alias_resolves_to(&tr_name, "Deserialize", aliases));
    let is_clone =
        tr_name == "Clone" || (is_single && alias_resolves_to(&tr_name, "Clone", aliases));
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

/// 2) فحص تعدادات السياسة الأمنية المغلقة (`#[non_exhaustive]`, `Serialize/Deserialize`) وتفادي أسرار `Issuer`.
#[must_use]
pub fn audit_primitive_policy_enums(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_primitive_policy_enums_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_primitive_policy_enums`].
#[must_use]
pub fn audit_primitive_policy_enums_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let resolver = parsed.local_type_resolver();
    let opts = ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Enum(node) => audit_policy_enum_item(node, ctx.aliases, &mut findings),
        Item::Struct(node) => audit_issuer_struct_item(node, ctx.aliases, &mut findings),
        Item::Impl(imp) => {
            audit_policy_or_issuer_impl(imp, ctx.mod_path, resolver, ctx.aliases, &mut findings);
        }
        _ => {}
    });

    audit_policy_bool_and_issuer_expect(parsed, skip_cfg_test, &mut findings);
    findings
}
