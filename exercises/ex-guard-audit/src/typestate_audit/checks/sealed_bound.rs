//! التحقق من قيود السمة المختومة (`has_sealed_trait_bound`) في `typestate_audit`.

use std::collections::{HashMap, HashSet};

use syn::{Path, TypeParamBound};

use super::{ScopeSealedIndex, bounds_ref_any, extend_imported_sealed_traits};
use crate::typestate_audit::CrateTypestateContext;

pub(in crate::typestate_audit) fn has_sealed_trait_bound(
    scope_id: usize,
    sealed_index: &ScopeSealedIndex<'_>,
    type_params: &[(String, Vec<&TypeParamBound>)],
    phantom_params: &[&str],
    aliases: &HashMap<String, Vec<String>>,
    crate_ctx: Option<&CrateTypestateContext>,
) -> bool {
    let scope_data = sealed_index.scopes.get(&scope_id);
    let mut filtered_pairs: HashMap<&'static str, HashSet<String>> = HashMap::new();
    if let Some(data) = scope_data {
        for (&mkey, traits) in &data.sealed_pairs {
            let kept: HashSet<String> = traits
                .iter()
                .filter(|tr| !data.leak_check.leaks_pair(mkey, tr))
                .cloned()
                .collect();
            if !kept.is_empty() {
                filtered_pairs.insert(mkey, kept);
            }
        }
    }
    let sealed_pairs = &filtered_pairs;
    let crate_pairs = crate_ctx.map(|c| &c.sealed_pairs);

    let has_crate_sealed_pairs = crate_pairs.is_some_and(|cp| cp.values().any(|s| !s.is_empty()));
    let has_crate_sealed_traits = crate_ctx.is_some_and(|c| !c.sealed_traits.is_empty());
    if sealed_pairs.values().all(HashSet::is_empty)
        && !has_crate_sealed_pairs
        && !has_crate_sealed_traits
    {
        return false;
    }

    let is_direct_sealed = |mod_key: &'static str, tr_seg: &str| -> bool {
        sealed_pairs
            .get(mod_key)
            .is_some_and(|set| set.contains(tr_seg))
            || crate_pairs
                .and_then(|cp| cp.get(mod_key))
                .is_some_and(|set| set.contains(tr_seg))
    };

    let mut sealed_traits: HashSet<&str> = HashSet::new();
    if let Some(data) = scope_data {
        extend_imported_sealed_traits(
            &data.sealed_uses,
            sealed_pairs,
            crate_pairs,
            &mut sealed_traits,
        );
    }
    if let Some(ctx) = crate_ctx {
        sealed_traits.extend(ctx.sealed_traits.iter().map(String::as_str));
    }

    if let Some(data) = scope_data {
        let mut changed = true;
        while changed {
            changed = false;
            for (tname, bounds) in &data.outer_traits {
                if !sealed_traits.contains(tname.as_str())
                    && bounds_ref_any(bounds, &is_direct_sealed, &sealed_traits, Some(aliases))
                {
                    sealed_traits.insert(tname.as_str());
                    changed = true;
                }
            }
        }
    }

    let bound_is_direct_sealed = |path: &Path| -> bool {
        let mut rev = path.segments.iter().rev();
        if let (Some(last_seg), Some(prev_seg)) = (rev.next(), rev.next()) {
            let mod_ident = &prev_seg.ident;
            let mod_key = if mod_ident == "sealed" {
                "sealed"
            } else if mod_ident == "private" {
                "private"
            } else {
                return false;
            };
            return ex_ast_core::shared::with_raw_ident(&last_seg.ident, |tr_seg| {
                is_direct_sealed(mod_key, tr_seg)
            });
        }
        false
    };

    for &p in phantom_params {
        let Some((_, bounds)) = type_params.iter().find(|(n, _)| n == p) else {
            continue;
        };
        for bound in bounds {
            if let TypeParamBound::Trait(tb) = bound {
                if bound_is_direct_sealed(&tb.path) {
                    return true;
                }
                if let Some(last) = tb.path.segments.last()
                    && ex_ast_core::shared::with_raw_ident(&last.ident, |lname| {
                        sealed_traits.contains(lname)
                            || sealed_traits
                                .iter()
                                .any(|&st| ex_ast_core::ast::alias_resolves_to(lname, st, aliases))
                    })
                {
                    return true;
                }
            }
        }
    }
    false
}
