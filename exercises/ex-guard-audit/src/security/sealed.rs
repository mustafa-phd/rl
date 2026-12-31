//! حارس ختم السمات (`SealedTraitGuard`) وكشف إعادة التصدير العامة (`pub use`).

use syn::{Item, UseName, UseRename, UseTree, Visibility};

use ex_ast_core::ast::attrs_is_false_in_prod;
use ex_ast_core::shared::ident_eq_raw;

/// يتحقق مما إذا كانت شجرة `use` تسرب وحدة مختومة أو سمة مختومة (بما في ذلك globs والأسماء المستعارة).
#[must_use]
pub fn use_tree_leaks_sealed<S: AsRef<str>>(
    tree: &UseTree,
    target_mods: &[S],
    trait_name: &str,
    matched_mod: bool,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            let matched = matched_mod
                || target_mods
                    .iter()
                    .any(|m| ident_eq_raw(&p.ident, m.as_ref()));
            use_tree_leaks_sealed(&p.tree, target_mods, trait_name, matched)
        }
        UseTree::Name(UseName { ident }) | UseTree::Rename(UseRename { ident, .. }) => {
            ident_eq_raw(ident, trait_name)
                || target_mods.iter().any(|m| ident_eq_raw(ident, m.as_ref()))
                || (matched_mod && ident_eq_raw(ident, "self"))
        }
        UseTree::Glob(_) => matched_mod,
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|sub| use_tree_leaks_sealed(sub, target_mods, trait_name, matched_mod)),
    }
}

/// يتحقق عوديًا مما إذا كان الملف يعيد تصدير وحدة مختومة أو سمة مختومة عبر `pub use`.
#[must_use]
pub fn file_publicly_reexports_sealed(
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

/// واجهة موحّدة لفحص تسرّب السمات المختومة عبر إعادة التصدير العامة.
pub struct SealedTraitGuard;

impl SealedTraitGuard {
    /// يعيد `true` إذا كانت أي تعليمة `pub use` في `items` تسرّب `trait_name` أو إحدى `target_mods`.
    #[must_use]
    pub fn file_leaks_sealed(items: &[Item], target_mods: &[String], trait_name: &str) -> bool {
        file_publicly_reexports_sealed(items, target_mods, trait_name)
    }

    /// يعيد `true` إذا كانت شجرة `pub use` معطاة تسرّب `trait_name` أو إحدى `target_mods`.
    #[must_use]
    pub fn use_tree_leaks(tree: &UseTree, target_mods: &[String], trait_name: &str) -> bool {
        use_tree_leaks_sealed(tree, target_mods, trait_name, false)
    }
}

/// مدقّق تسريب نطاق محلي يحتفظ بمراجع أشجار `pub use` الإنتاجية داخل نطاق واحد دون نسخ.
#[derive(Clone, Default)]
pub struct ScopeSealedLeakCheck<'a> {
    pub_use_trees: Vec<&'a UseTree>,
}

impl<'a> ScopeSealedLeakCheck<'a> {
    /// يسجّل تعليمة `Item::Use` إذا كانت عامة (أو مقيدة برؤية غير موروثة) وفي الإنتاج.
    pub fn record_use(&mut self, item: &'a syn::ItemUse) {
        if !attrs_is_false_in_prod(&item.attrs) && !matches!(item.vis, Visibility::Inherited) {
            self.pub_use_trees.push(&item.tree);
        }
    }

    /// يعيد `true` إذا كان النطاق يسرّب الزوج `(mod_key, trait_name)` عبر `pub use`.
    #[must_use]
    pub fn leaks_pair(&self, mod_key: &str, trait_name: &str) -> bool {
        if self.pub_use_trees.is_empty() {
            return false;
        }
        let target_mods = [mod_key];
        self.pub_use_trees
            .iter()
            .any(|tree| use_tree_leaks_sealed(tree, &target_mods, trait_name, false))
    }
}
