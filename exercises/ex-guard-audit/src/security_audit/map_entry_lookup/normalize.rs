//! تطبيع المستقبِل والمفتاح وتعرّف أنواع الخرائط لمدقّق `contains_key_before_insert`.

use std::collections::HashMap;

use ex_ast_core::ast::alias_resolves_to;
use ex_ast_core::shared::{strip_raw_ident, unwrap_expr};
use quote::ToTokens;
use syn::{Expr, Member};

const KEY_CONVERSION_METHODS: &[&str] = &[
    "to_string",
    "to_owned",
    "into",
    "clone",
    "as_str",
    "as_ref",
    "borrow",
];

const MAP_TYPE_NAMES: &[&str] = &["HashMap", "BTreeMap", "IndexMap", "FxHashMap", "AHashMap"];

pub(super) fn is_map_type_name(
    name: &str,
    single_seg: bool,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    MAP_TYPE_NAMES.contains(&name)
        || (single_seg
            && MAP_TYPE_NAMES
                .iter()
                .any(|&target| alias_resolves_to(name, target, aliases)))
}

fn compact_tokens(expr: &Expr) -> String {
    expr.to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn join_path_idents(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect::<Vec<_>>()
        .join("::")
}

fn format_member(member: &Member) -> String {
    match member {
        Member::Named(id) => strip_raw_ident(id),
        Member::Unnamed(idx) => idx.index.to_string(),
    }
}

pub(super) fn normalize_receiver(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => {
            (!ep.path.segments.is_empty()).then(|| join_path_idents(&ep.path))
        }
        Expr::Field(ef) => Some(format!(
            "{}.{}",
            normalize_receiver(&ef.base)?,
            format_member(&ef.member)
        )),
        Expr::Index(ei) => Some(format!(
            "{}[{}]",
            normalize_receiver(&ei.expr)?,
            compact_tokens(&ei.index)
        )),
        Expr::MethodCall(mc) => {
            let base = normalize_receiver(&mc.receiver)?;
            let method = strip_raw_ident(&mc.method);
            let args = mc
                .args
                .iter()
                .map(compact_tokens)
                .collect::<Vec<_>>()
                .join(",");
            Some(format!("{base}.{method}({args})"))
        }
        _ => None,
    }
}

pub(super) fn normalize_key(mut expr: &Expr) -> String {
    loop {
        let unwrapped = unwrap_expr(expr);
        if let Expr::MethodCall(mc) = unwrapped
            && mc.args.is_empty()
            && KEY_CONVERSION_METHODS.contains(&strip_raw_ident(&mc.method).as_str())
        {
            expr = &mc.receiver;
            continue;
        }
        return match unwrapped {
            Expr::Path(ep) if ep.qself.is_none() => join_path_idents(&ep.path),
            Expr::Field(ef) => format!("{}.{}", normalize_key(&ef.base), format_member(&ef.member)),
            other => compact_tokens(other),
        };
    }
}
