//! المصنّف القانوني لماكروهات التنسيق (`format!`, `format_args!`, `write!`, `writeln!`).

use std::collections::HashMap;

use ex_ast_core::ast::{alias_resolves_to, collect_alias_candidates};
use ex_ast_core::shared::{ident_in_raw, with_stripped_ident};

/// القائمة القانونية الموحّدة لماكروهات التنسيق النصي.
pub const CANONICAL_FORMAT_MACROS: &[&str] = &["format", "format_args", "write", "writeln"];

/// يتحقق مما إذا كان الماكرو يستدعي أحد ماكروهات التنسيق القانونية مباشرةً أو عبر اسم مستعار.
#[must_use]
pub fn macro_is_format(
    mac: &syn::Macro,
    aliases: &HashMap<String, Vec<String>>,
    local_aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    if ident_in_raw(&last.ident, CANONICAL_FORMAT_MACROS) {
        return true;
    }
    if mac.path.segments.len() != 1 || (aliases.is_empty() && local_aliases.is_none()) {
        return false;
    }
    with_stripped_ident(&last.ident, |name| {
        let resolves_any = |ident: &str, map: &HashMap<String, Vec<String>>| {
            CANONICAL_FORMAT_MACROS
                .iter()
                .any(|target| alias_resolves_to(ident, target, map))
        };
        if resolves_any(name, aliases) {
            return true;
        }
        let Some(local) = local_aliases else {
            return false;
        };
        resolves_any(name, local)
            || collect_alias_candidates(name, local)
                .into_iter()
                .any(|cand| cand != name && resolves_any(cand, aliases))
    })
}
