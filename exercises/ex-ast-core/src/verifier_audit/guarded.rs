//! تدقيق البنى الحاملة للأسرار وتصدير السمات المختومة المستخرج من `verifier_audit.rs`.

use std::collections::HashMap;

use syn::{Attribute, Item, UseName, UseRename, UseTree, Visibility};

use super::drop_audit::DropScrubAudit;
use super::{
    BORROWED_SECRET_FORBIDDEN_DERIVES, FORBIDDEN_SECRET_DERIVES, VerifierAuditFinding,
    VerifierAuditKind,
};
use crate::ast::{
    FilteredAstView, attrs_is_false_in_prod, attrs_may_have_derive_with_aliases,
    ident_matches_with_aliases,
};

fn use_tree_leaks_sealed(
    tree: &UseTree,
    target_mods: &[String],
    trait_name: &str,
    matched_mod: bool,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            let matched = matched_mod || target_mods.iter().any(|m| p.ident == m.as_str());
            use_tree_leaks_sealed(&p.tree, target_mods, trait_name, matched)
        }
        UseTree::Name(UseName { ident }) | UseTree::Rename(UseRename { ident, .. }) => {
            ident == trait_name
                || target_mods.iter().any(|m| ident == m.as_str())
                || (matched_mod && ident == "self")
        }
        UseTree::Glob(_) => matched_mod,
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|sub| use_tree_leaks_sealed(sub, target_mods, trait_name, matched_mod)),
    }
}

pub(super) fn file_publicly_reexports_sealed(
    items: &[Item],
    target_mods: &[String],
    trait_name: &str,
) -> bool {
    items.iter().any(|item| match item {
        Item::Use(u)
            if !attrs_is_false_in_prod(&u.attrs) && !matches!(u.vis, Visibility::Inherited) =>
        {
            use_tree_leaks_sealed(&u.tree, target_mods, trait_name, false)
        }
        Item::Mod(m)
            if !attrs_is_false_in_prod(&m.attrs) && !matches!(m.vis, Visibility::Inherited) =>
        {
            m.content.as_ref().is_some_and(|(_, sub)| {
                file_publicly_reexports_sealed(sub, target_mods, trait_name)
            })
        }
        _ => false,
    })
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RawSecretKind {
    pub(super) has_owned: bool,
    pub(super) has_borrowed: bool,
}

impl RawSecretKind {
    pub(super) const fn is_guarded(self) -> bool {
        self.has_owned || self.has_borrowed
    }
    pub(super) const fn record(&mut self, under_ref: bool) {
        self.has_borrowed |= under_ref;
        self.has_owned |= !under_ref;
    }
}

pub(super) const FIELD_SECRET: u8 = 1 << 0;
pub(super) const FIELD_UNWRAPPED_OWNED: u8 = 1 << 1;
pub(super) const FIELD_OPTION: u8 = 1 << 2;

#[derive(Clone, Debug, Default)]
pub(super) struct GuardedStructInfo {
    pub(super) secret_kind: RawSecretKind,
    /// هل يحتوي النوع مباشرةً على حقل سري خام مملوك غير مغلَّف بنوع محجوب من `secret-primitives`.
    pub(super) has_unwrapped_owned_secret: bool,
    /// أسماء الحقول السرية الخام أو فهارسها النصية لبنى الصفوف (`"0"`, `"1"`) مع أعلامها.
    pub(super) secret_fields: HashMap<String, u8>,
}

impl GuardedStructInfo {
    pub(super) fn mark_field(&mut self, key: String, flags: u8) -> bool {
        let entry = self.secret_fields.entry(key).or_insert(0);
        let prev = *entry;
        *entry |= flags;
        *entry != prev
    }

    pub(super) fn unwrapped_owned_fields(&self) -> impl Iterator<Item = &str> {
        self.secret_fields
            .iter()
            .filter_map(|(k, &f)| (f & FIELD_UNWRAPPED_OWNED != 0).then_some(k.as_str()))
    }
}

pub(super) fn audit_guarded_item(
    view: &FilteredAstView<'_>,
    name: &str,
    line: usize,
    attrs: &[Attribute],
    guarded_structs: &HashMap<String, GuardedStructInfo>,
    drop_audit: &DropScrubAudit,
    findings: &mut Vec<VerifierAuditFinding>,
) {
    let Some(info) = guarded_structs.get(name) else {
        return;
    };
    let check_derives = if info.secret_kind.has_owned {
        FORBIDDEN_SECRET_DERIVES
    } else if info.secret_kind.has_borrowed {
        BORROWED_SECRET_FORBIDDEN_DERIVES
    } else {
        &[]
    };
    let mut forbidden: Vec<String> = check_derives
        .iter()
        .filter(|&&tr| attrs_may_have_derive_with_aliases(attrs, tr, view.use_aliases()))
        .map(|&tr| tr.to_owned())
        .collect();

    if !forbidden.is_empty() {
        forbidden.sort();
        forbidden.dedup();
        let detail = format!(
            "النوع الحامل للأسرار `{name}` يشتق سمات محظورة ({}) مع حقل سري خام غير مغلَّف بنوع محجوب من `secret-primitives`.",
            forbidden.join(", ")
        );
        findings.push(VerifierAuditFinding {
            kind: VerifierAuditKind::ForbiddenSecretDerive,
            line,
            item_name: name.to_owned(),
            detail,
            forbidden_derives: forbidden,
        });
    }

    if info.has_unwrapped_owned_secret
        && !drop_audit.scrubbed.contains(name)
        && !attrs_have_prod_derive(attrs, "ZeroizeOnDrop", view.use_aliases())
    {
        let detail = if let Some(missing) = drop_audit.unscrubbed_by_type.get(name) {
            format!(
                "النوع الحامل للأسرار `{name}` ينفّذ `Drop` دون تصفير مقاوم لـ DSE للحقل/الحقول ({})؛ استخدم `zeroize()` أو `zeroize_slice()` أو `volatile_zeroize()` أو `write_volatile` مع `compiler_fence` دون شروط.",
                missing.join(", ")
            )
        } else {
            format!(
                "النوع الحامل للأسرار `{name}` يخزّن حقل سرّ مملوكًا خامًا دون `Drop` أو `ZeroizeOnDrop`؛ غلّف الحقل بنوع من `secret-primitives` أو نفّذ تصفير الذاكرة عند الإسقاط."
            )
        };
        findings.push(VerifierAuditFinding {
            kind: VerifierAuditKind::MissingSecretDropScrubbing,
            line,
            item_name: name.to_owned(),
            forbidden_derives: Vec::new(),
            detail,
        });
    }
}

fn attrs_have_prod_derive(
    attrs: &[Attribute],
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs.iter().any(|attr| {
        let mut hit = false;
        if attr.path().is_ident("derive") {
            let _ = attr.parse_nested_meta(|n| {
                hit |= n
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, aliases));
                Ok(())
            });
        }
        hit
    })
}
