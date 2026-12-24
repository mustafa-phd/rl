//! تحليل الأسماء المستعارة (`use ... as Alias`) واجتياز أشجار `syn::UseTree`.

use std::collections::{HashMap, HashSet};

use syn::{File, UseTree};

use super::walker::{AstEvent, any_in_file};

fn walk_use_aliases(
    tree: &UseTree,
    parent: Option<&str>,
    aliases: &mut HashMap<String, Vec<String>>,
) {
    match tree {
        UseTree::Path(p) => {
            let seg = p.ident.to_string();
            walk_use_aliases(&p.tree, Some(&seg), aliases);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_use_aliases(item, parent, aliases);
            }
        }
        UseTree::Rename(r) => {
            let target = if r.ident == "self" {
                parent.map(ToString::to_string)
            } else {
                Some(r.ident.to_string())
            };
            let alias = r.rename.to_string();
            if let Some(target_name) = target
                && alias != "_"
                && alias != target_name
            {
                let entry = aliases.entry(alias).or_default();
                if !entry.contains(&target_name) {
                    entry.push(target_name);
                }
            }
        }
        UseTree::Name(_) | UseTree::Glob(_) => {}
    }
}

/// يجمع جميع تعيينات `use ... as Alias` في الملف عبر `AstWalker`.
pub(super) fn collect_use_aliases(file: &File) -> HashMap<String, Vec<String>> {
    let mut aliases = HashMap::new();
    let _ = any_in_file(file, |ev| {
        if let AstEvent::ItemUse(node) = ev {
            walk_use_aliases(&node.tree, None, &mut aliases);
        }
        false
    });
    aliases
}

/// يتحقق مما إذا كان الاسم المستعار `start` يؤول إلى `target` مباشرةً أو عبر سلسلة `use ... as Alias`
/// باستعارة `&str` خالصة دون أي نسخ لـ `String` ومع حماية من الحلقات.
pub(crate) fn alias_resolves_to<'a>(
    start: &'a str,
    target: &str,
    aliases: &'a HashMap<String, Vec<String>>,
) -> bool {
    if start == target {
        return true;
    }
    if aliases.is_empty() {
        return false;
    }
    let mut visited: HashSet<&'a str> = HashSet::new();
    let mut stack: Vec<&'a str> = vec![start];
    let mut steps = 0usize;
    while let Some(cur) = stack.pop() {
        if steps >= 32 {
            break;
        }
        steps += 1;
        if !visited.insert(cur) {
            continue;
        }
        if let Some(targets) = aliases.get(cur) {
            for next in targets {
                let next_str = next.as_str();
                if next_str == target {
                    return true;
                }
                if !visited.contains(next_str) {
                    stack.push(next_str);
                }
            }
        }
    }
    false
}

/// يجمع جميع الأسماء المرشّحة التي يؤول إليها `start` عبر سلاسل `use ... as Alias`
/// باستعارة `&'a str` دون أي نسخ لـ `String` ومع حماية من الحلقات.
pub(crate) fn collect_alias_candidates<'a>(
    start: &'a str,
    aliases: &'a HashMap<String, Vec<String>>,
) -> Vec<&'a str> {
    let mut candidates: Vec<&'a str> = vec![start];
    if aliases.is_empty() {
        return candidates;
    }
    let mut visited: HashSet<&'a str> = HashSet::new();
    let mut stack: Vec<&'a str> = vec![start];
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) || visited.len() > 32 {
            continue;
        }
        if let Some(targets) = aliases.get(cur) {
            for next in targets {
                let next_str = next.as_str();
                if !candidates.contains(&next_str) {
                    candidates.push(next_str);
                }
                if !visited.contains(next_str) {
                    stack.push(next_str);
                }
            }
        }
    }
    candidates
}

/// يتحقق مما إذا كان المعرّف `ident` يطابق `target` مباشرةً أو عبر سلسلة `use ... as Alias`.
pub(super) fn ident_matches_with_aliases(
    ident: &proc_macro2::Ident,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    if ident == target {
        return true;
    }
    if aliases.is_empty() {
        return false;
    }
    let start = ident.to_string();
    alias_resolves_to(&start, target, aliases)
}

pub(super) fn walk_use_tree_prefix<'ast>(
    tree: &'ast UseTree,
    prefix: &[&str],
    current: &mut Vec<&'ast proc_macro2::Ident>,
) -> bool {
    let matches_prefix = |segs: &[&proc_macro2::Ident]| {
        segs.len() >= prefix.len()
            && segs
                .iter()
                .zip(prefix.iter())
                .all(|(ident, expected)| *ident == expected)
    };

    match tree {
        UseTree::Path(p) => {
            current.push(&p.ident);
            let found = matches_prefix(current) || walk_use_tree_prefix(&p.tree, prefix, current);
            current.pop();
            found
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| walk_use_tree_prefix(item, prefix, current)),
        UseTree::Name(n) => {
            if n.ident == "self" {
                matches_prefix(current)
            } else {
                current.push(&n.ident);
                let found = matches_prefix(current);
                current.pop();
                found
            }
        }
        UseTree::Rename(r) => {
            if r.rename == "_" {
                return false;
            }
            if r.ident == "self" {
                matches_prefix(current)
            } else {
                current.push(&r.ident);
                let found = matches_prefix(current);
                current.pop();
                found
            }
        }
        UseTree::Glob(_) => matches_prefix(current),
    }
}

pub(super) fn walk_use_tree_glob<'ast>(
    tree: &'ast UseTree,
    prefix: &[&str],
    current: &mut Vec<&'ast proc_macro2::Ident>,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            current.push(&p.ident);
            let found = walk_use_tree_glob(&p.tree, prefix, current);
            current.pop();
            found
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| walk_use_tree_glob(item, prefix, current)),
        UseTree::Glob(_) => {
            current.len() == prefix.len()
                && current
                    .iter()
                    .zip(prefix.iter())
                    .all(|(ident, expected)| *ident == expected)
        }
        UseTree::Name(_) | UseTree::Rename(_) => false,
    }
}

pub(super) fn collect_use_tree_aliases_for_path<'ast>(
    tree: &'ast UseTree,
    target_path: &[&str],
    current: &mut Vec<&'ast proc_macro2::Ident>,
    out: &mut Vec<String>,
) {
    let matches_exact = |segs: &[&proc_macro2::Ident]| {
        segs.len() == target_path.len()
            && segs
                .iter()
                .zip(target_path.iter())
                .all(|(ident, expected)| *ident == expected)
    };

    match tree {
        UseTree::Path(p) => {
            current.push(&p.ident);
            collect_use_tree_aliases_for_path(&p.tree, target_path, current, out);
            current.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_aliases_for_path(item, target_path, current, out);
            }
        }
        UseTree::Name(n) => {
            if n.ident == "self" {
                if matches_exact(current)
                    && let Some(last) = current.last()
                {
                    let name = last.to_string();
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
            } else {
                current.push(&n.ident);
                if matches_exact(current) {
                    let name = n.ident.to_string();
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
                current.pop();
            }
        }
        UseTree::Rename(r) => {
            if r.rename == "_" {
                return;
            }
            if r.ident == "self" {
                if matches_exact(current) {
                    let alias = r.rename.to_string();
                    if !out.contains(&alias) {
                        out.push(alias);
                    }
                }
            } else {
                current.push(&r.ident);
                if matches_exact(current) {
                    let alias = r.rename.to_string();
                    if !out.contains(&alias) {
                        out.push(alias);
                    }
                }
                current.pop();
            }
        }
        UseTree::Glob(_) => {}
    }
}
