//! استعلامات الاستدعاءات و`match` والـ Strict Provenance المستخرجة من `ast/source/queries.rs`.

use syn::Visibility;

use super::super::*;

impl ParsedSource {
    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي باسم `callee`.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يحسب عدد استدعاءات الدالة أو الأسلوب `callee` في شيفرة الإنتاج.
    pub fn count_calls(&self, callee: &str) -> usize {
        count_calls_in_file(self.file(), callee)
    }

    /// يتحقق من وجود تعبير `match` يحتوي ذراعًا شاملة (`_`) أو ربطًا عامًا.
    pub fn has_wildcard_match_arm(&self) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::ExprMatch(node) if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat))),
        )
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident`.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::ExprMatch(node) if expr_contains_ident(&node.expr, ident)),
        )
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_file(self.file(), |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(node, expected),
            _ => false,
        })
    }

    /// يتحقق من وجود عنصر `static` أو مدة صلاحية `'static`.
    pub fn has_static_or_static_lifetime(&self) -> bool {
        any_in_file(self.file(), |ev| match ev {
            AstEvent::ItemStatic(_) => true,
            AstEvent::Lifetime(lt) => lt.ident == "static",
            _ => false,
        })
    }

    /// يتحقق من التزام التطبيق الذاتي للنوع `type_name` بقواعد **Strict Provenance**:
    /// يرفض `as usize` / `as isize` / `as *const` / `as *mut` و`expose_provenance` / `with_exposed_provenance`
    /// ويُلزم باستخدام `addr` و(`with_addr` أو `map_addr`).
    pub fn assert_strict_provenance(&self, type_name: &str) {
        let impls = self.inherent_impls(type_name);
        assert!(
            !impls.is_empty(),
            "يجب أن يبقى التطبيق الذاتي `impl {type_name}` معرّفًا في الشيفرة الإنتاجية"
        );

        let forbidden = [
            (
                "as usize",
                impls
                    .iter()
                    .any(|i| i.has_as_cast_to_in_source(self, "usize")),
            ),
            (
                "as isize",
                impls
                    .iter()
                    .any(|i| i.has_as_cast_to_in_source(self, "isize")),
            ),
            (
                "as *const",
                impls
                    .iter()
                    .any(|i| i.has_as_cast_to_in_source(self, "*const")),
            ),
            (
                "as *mut",
                impls
                    .iter()
                    .any(|i| i.has_as_cast_to_in_source(self, "*mut")),
            ),
            (
                "expose_provenance",
                impls.iter().any(|i| i.contains_ident("expose_provenance")),
            ),
            (
                "with_exposed_provenance",
                impls
                    .iter()
                    .any(|i| i.contains_ident("with_exposed_provenance")),
            ),
        ];

        for (token, found) in forbidden {
            assert!(
                !found,
                "يُحظر استخدام `{token}` داخل `impl {type_name}`؛ التزم بواجهات Strict Provenance (`addr` و `with_addr` أو `map_addr`)"
            );
        }

        assert!(
            impls.iter().any(|i| i.contains_call("addr")),
            "يجب أن يستخدم `impl {type_name}` واجهة Strict Provenance `addr()` لاستخراج العنوان دون كشف Provenance"
        );
        assert!(
            impls
                .iter()
                .any(|i| i.contains_call("with_addr") || i.contains_call("map_addr")),
            "يجب أن يستخدم `impl {type_name}` واجهة Strict Provenance `with_addr` أو `map_addr` لتعديل العنوان مع حفظ Provenance"
        );
    }
}

pub(crate) fn item_use_reexports_sealed(
    item_use: &syn::ItemUse,
    mod_name: &str,
    trait_name: &str,
) -> bool {
    fn tree_reexports(
        tree: &syn::UseTree,
        mod_name: &str,
        trait_name: &str,
        under_mod: bool,
    ) -> bool {
        match tree {
            syn::UseTree::Path(p) => tree_reexports(
                &p.tree,
                mod_name,
                trait_name,
                under_mod || ident_eq(&p.ident, mod_name),
            ),
            syn::UseTree::Name(n) => {
                if under_mod {
                    ident_eq(&n.ident, trait_name) || n.ident == "self"
                } else {
                    ident_eq(&n.ident, mod_name)
                }
            }
            syn::UseTree::Rename(r) => {
                if under_mod {
                    ident_eq(&r.ident, trait_name) || r.ident == "self"
                } else {
                    ident_eq(&r.ident, mod_name)
                }
            }
            syn::UseTree::Glob(_) => under_mod,
            syn::UseTree::Group(g) => g
                .items
                .iter()
                .any(|sub| tree_reexports(sub, mod_name, trait_name, under_mod)),
        }
    }

    !matches!(item_use.vis, Visibility::Inherited)
        && tree_reexports(&item_use.tree, mod_name, trait_name, false)
}
