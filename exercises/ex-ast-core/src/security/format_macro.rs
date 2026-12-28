//! المصنّف القانوني لماكروهات التنسيق (`format!`, `format_args!`, `write!`, `writeln!`).

use std::collections::HashMap;

use crate::ast::{alias_resolves_to, collect_alias_candidates};
use crate::shared::strip_raw_ident;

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
    let name = strip_raw_ident(&last.ident);
    if CANONICAL_FORMAT_MACROS.contains(&name.as_str()) {
        return true;
    }
    if mac.path.segments.len() != 1 {
        return false;
    }
    let resolves_any = |ident: &str, map: &HashMap<String, Vec<String>>| {
        CANONICAL_FORMAT_MACROS
            .iter()
            .any(|target| alias_resolves_to(ident, target, map))
    };
    if resolves_any(&name, aliases) {
        return true;
    }
    let Some(local) = local_aliases else {
        return false;
    };
    resolves_any(&name, local)
        || collect_alias_candidates(&name, local)
            .into_iter()
            .any(|cand| cand != name.as_str() && resolves_any(cand, aliases))
}
