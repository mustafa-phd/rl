//! تحليل الأسماء المستعارة (`use ... as Alias`) واجتياز أشجار `syn::UseTree`.

use std::collections::{HashMap, HashSet};

use syn::{File, UseTree};

use super::walker::{AstEvent, any_in_file};

pub(super) fn walk_use_aliases(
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

/// يجمع تعيينات `use ... as Alias` الإنتاجية فقط (مع تخطي العناصر الكاذبة في الإنتاج مثل `#[cfg(test)]`)
/// دون أي استنساخ لشجرة `syn::File`.
pub(super) fn collect_prod_use_aliases(file: &File) -> HashMap<String, Vec<String>> {
    fn visit_items(items: &[syn::Item], aliases: &mut HashMap<String, Vec<String>>) {
        for item in items {
            let attrs = match item {
                syn::Item::Use(u) => &u.attrs,
                syn::Item::Mod(m) => &m.attrs,
                syn::Item::Fn(f) => &f.attrs,
                syn::Item::Impl(i) => &i.attrs,
                syn::Item::Trait(t) => &t.attrs,
                _ => continue,
            };
            if super::cfg::attrs_is_false_in_prod(attrs) {
                continue;
            }
            match item {
                syn::Item::Use(u) => walk_use_aliases(&u.tree, None, aliases),
                syn::Item::Mod(m) => {
                    if let Some((_, sub)) = &m.content {
                        visit_items(sub, aliases);
                    }
                }
                syn::Item::Fn(f) => visit_block(&f.block, aliases),
                syn::Item::Impl(imp) => {
                    for ii in &imp.items {
                        if let syn::ImplItem::Fn(m) = ii
                            && !super::cfg::attrs_is_false_in_prod(&m.attrs)
                        {
                            visit_block(&m.block, aliases);
                        }
                    }
                }
                syn::Item::Trait(tr) => {
                    for ti in &tr.items {
                        if let syn::TraitItem::Fn(m) = ti
                            && !super::cfg::attrs_is_false_in_prod(&m.attrs)
                            && let Some(blk) = &m.default
                        {
                            visit_block(blk, aliases);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_block(block: &syn::Block, aliases: &mut HashMap<String, Vec<String>>) {
        for stmt in &block.stmts {
            if let syn::Stmt::Item(item) = stmt {
                visit_items(std::slice::from_ref(item), aliases);
            }
        }
    }

    let mut aliases = HashMap::new();
    visit_items(&file.items, &mut aliases);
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

/// يتحقق مما إذا كانت شجرة `use` تستورد أيًا من ماكروات تضمين الملفات المحظورة
/// (`include`, `include_str`, `include_bytes`) مباشرةً أو تحت اسم مستعار أو عبر `core::*` / `std::*`.
pub(super) fn use_tree_imports_forbidden_file_inclusion(
    tree: &UseTree,
    prefix: &mut Vec<String>,
) -> Option<&'static str> {
    const FORBIDDEN: &[(&str, &str)] = &[
        ("include", "include!"),
        ("include_str", "include_str!"),
        ("include_bytes", "include_bytes!"),
    ];
    let match_name = |name: &str| {
        FORBIDDEN
            .iter()
            .find_map(|&(id, label)| (name == id).then_some(label))
    };

    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            let found = use_tree_imports_forbidden_file_inclusion(&p.tree, prefix);
            prefix.pop();
            found
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .find_map(|item| use_tree_imports_forbidden_file_inclusion(item, prefix)),
        UseTree::Name(n) => {
            if n.ident == "self" {
                prefix.last().and_then(|last| match_name(last))
            } else {
                match_name(&n.ident.to_string())
            }
        }
        UseTree::Rename(r) => {
            if r.ident == "self" {
                prefix.last().and_then(|last| match_name(last))
            } else {
                match_name(&r.ident.to_string())
            }
        }
        UseTree::Glob(_) => {
            if prefix.len() == 1 && (prefix[0] == "core" || prefix[0] == "std") {
                Some("include! (via glob import)")
            } else {
                None
            }
        }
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
