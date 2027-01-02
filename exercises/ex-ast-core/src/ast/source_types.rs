//! استعلامات الأنواع والبنى والتعدادات والسمات والتغليف على [`ParsedSource`].

mod queries;

use syn::{ImplItem, Item, Meta, Type, Visibility};

use super::aliases::{ident_eq, ident_matches_with_aliases, ident_name};
use super::attrs::{
    attrs_have_derive_with_aliases, attrs_have_non_exhaustive, attrs_have_repr,
    attrs_may_have_derive_with_aliases,
};
use super::macros::token_stream_contains_sequence;
use super::pat_expr::{path_args_have_type_root, type_root_ident, unwrap_transparent_type};
use super::source::ParsedSource;
use super::walker::{AstEvent, any_in_block, any_in_file, any_in_file_ctx, any_in_type};

impl ParsedSource {
    /// يتحقق من وجود `pub struct <name>(());` (وحدة مغلقة بحقل خاص `()`)
    /// وأن جميع تعريفات `struct <name>` الإنتاجية (بما في ذلك داخل الوحدات المتداخلة)
    /// تلتزم بهذه البنية المغلقة دون أي تعريف مكشوف أو مضلّل.
    pub fn has_pub_sealed_unit_struct(&self, name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, name) {
                return false;
            }
            found_any = true;
            let is_valid = matches!(node.vis, Visibility::Public(_))
                && matches!(
                    &node.fields,
                    syn::Fields::Unnamed(fields)
                        if fields.unnamed.len() == 1
                            && fields.unnamed.first().is_some_and(|field| {
                                matches!(field.vis, Visibility::Inherited)
                                    && matches!(&field.ty, Type::Tuple(t) if t.elems.is_empty())
                            })
                );
            !is_valid
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات البنية `struct <struct_name>` الإنتاجية
    /// (بما في ذلك الوحدات المتداخلة) تحمل `#[derive(...)]` (أو عبر `#[cfg_attr(..., derive(...))]`)
    /// يتضمّن السمة `trait_name` (مع تتبّع أسماء `use ... as Alias`)، ويرفض إضافة بنية تمويهية أو بنية تفتقد الاشتقاق.
    pub fn struct_has_derive(&self, struct_name: &str, trait_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            !attrs_have_derive_with_aliases(&node.attrs, trait_name, self.use_aliases())
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ وبنيوي من أن جميع تعريفات البنية `struct <struct_name>` الإنتاجية
    /// تحمل سمة `#[repr(...)]` (مباشرةً أو عبر `#[cfg_attr(..., repr(...))]`) تتضمّن
    /// التوجيه `expected_repr` (مثل `"C"` أو `"transparent"` أو `"packed"` أو `"align(64)"`).
    pub fn struct_has_repr(&self, struct_name: &str, expected_repr: &str) -> bool {
        let Ok(expected_meta) = syn::parse_str::<Meta>(expected_repr.trim()) else {
            return false;
        };
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            !attrs_have_repr(&node.attrs, &expected_meta)
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات النوع العام `enum <type_name>` أو `struct <type_name>`
    /// الإنتاجية (بما في ذلك داخل الوحدات المتداخلة) تحمل السمة غير المشروطة `#[non_exhaustive]`.
    pub fn type_has_non_exhaustive(&self, type_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| match ev {
            AstEvent::ItemEnum(node) if ident_eq(&node.ident, type_name) => {
                found_any = true;
                !attrs_have_non_exhaustive(&node.attrs)
            }
            AstEvent::ItemStruct(node) if ident_eq(&node.ident, type_name) => {
                found_any = true;
                !attrs_have_non_exhaustive(&node.attrs)
            }
            _ => false,
        });
        found_any && !failed
    }

    /// يتحقق من أن جميع أسماء الأنواع المحددة في `type_names` تحمل السمة `#[non_exhaustive]`
    /// ويعيد أول انتهاك برسالة عربية واضحة.
    pub fn assert_non_exhaustive(
        &self,
        file_label: &str,
        type_names: &[&str],
    ) -> Result<(), String> {
        for &type_name in type_names {
            if !self.type_has_non_exhaustive(type_name) {
                return Err(format!(
                    "انتهاك قابلية التطور (`SemVer`) في `{file_label}`: يجب أن تحمل جميع تعريفات النوع `{type_name}` السمة `#[non_exhaustive]`."
                ));
            }
        }
        Ok(())
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات `struct <struct_name>` الإنتاجية هي بنية صفّية
    /// أحادية الحقل (Newtype: `struct T(Inner);`) وأن حقلها الداخلي يحمل رؤية موروثة خاصة تمامًا
    /// (`Visibility::Inherited`).
    pub fn newtype_field_is_private(&self, struct_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            let is_private_newtype = matches!(
                &node.fields,
                syn::Fields::Unnamed(fields)
                    if fields.unnamed.len() == 1
                        && fields
                            .unnamed
                            .first()
                            .is_some_and(|field| matches!(field.vis, Visibility::Inherited))
            );
            !is_private_newtype
        });
        found_any && !failed
    }

    /// يتحقق من أن البنية `struct_name` تحافظ على تغليف Newtype بحقل داخلي خاص تمامًا
    /// ويعيد رسالة خطأ عربية واضحة عند الانتهاك.
    pub fn assert_newtype_private(
        &self,
        file_label: &str,
        struct_name: &str,
    ) -> Result<(), String> {
        if !self.newtype_field_is_private(struct_name) {
            return Err(format!(
                "انتهاك تغليف Newtype في `{file_label}`: يجب أن تبقى البنية `{struct_name}` صفّية أحادية الحقل بحقل داخلي خاص تمامًا (`Visibility::Inherited` دون `pub` أو `pub(crate)` أو `pub(super)`)."
            ));
        }
        Ok(())
    }

    /// يتحقق بشكل كليّ عبر `AstWalker` من أن جميع تعريفات البنية `struct <struct_name>` الإنتاجية
    /// معرّفة داخل وحدة متداخلة (`mod ... { ... }`) وليست في جذر الحزمة بجوار `main`.
    pub fn struct_is_encapsulated_in_mod(&self, struct_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file_ctx(self.file(), |ev, ctx| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            ctx.mod_depth == 0
        });
        found_any && !failed
    }

    /// يتحقق مما إذا كان أي تعريف للنوع `type_name` (`struct` أو `enum` أو `union`) يشتق السمة
    /// `trait_name` عبر `#[derive(...)]` أو `#[cfg_attr(..., derive(...))]` أو يطبّقها يدويًا
    /// عبر `impl <trait_name> for <type_name>` (بما في ذلك الأسماء المستعارة `use ... as Alias`).
    pub fn type_implements_or_derives(&self, type_name: &str, trait_name: &str) -> bool {
        if self.has_trait_impl_for(trait_name, type_name) {
            return true;
        }
        any_in_file(self.file(), |ev| match ev {
            AstEvent::ItemStruct(node) if ident_eq(&node.ident, type_name) => {
                attrs_may_have_derive_with_aliases(&node.attrs, trait_name, self.use_aliases())
            }
            AstEvent::ItemEnum(node) if ident_eq(&node.ident, type_name) => {
                attrs_may_have_derive_with_aliases(&node.attrs, trait_name, self.use_aliases())
            }
            AstEvent::ItemUnion(node) if ident_eq(&node.ident, type_name) => {
                attrs_may_have_derive_with_aliases(&node.attrs, trait_name, self.use_aliases())
            }
            _ => false,
        })
    }

    /// يتحقق بشكل كليّ من أن الحقل المسمّى أو الفهرسي (مثل `"0"`) داخل جميع تعريفات
    /// `struct <struct_name>` الإنتاجية خاص تمامًا (`Visibility::Inherited`).
    pub fn struct_field_is_private(&self, struct_name: &str, field_name_or_index: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            let is_private = match &node.fields {
                syn::Fields::Named(fields) => fields.named.iter().any(|f| {
                    f.ident
                        .as_ref()
                        .is_some_and(|id| ident_eq(id, field_name_or_index))
                        && matches!(f.vis, Visibility::Inherited)
                }),
                syn::Fields::Unnamed(fields) => field_name_or_index
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| fields.unnamed.get(idx))
                    .is_some_and(|f| matches!(f.vis, Visibility::Inherited)),
                syn::Fields::Unit => false,
            };
            !is_private
        });
        found_any && !failed
    }

    /// يتحقق من أن جميع حقول البنية `struct <struct_name>` تحمل رؤية موروثة خاصة تمامًا
    /// وتحتوي جميع أسماء الحقول (أو فهارس حقول الصف مثل `"0"`) المطلوبة في `required_fields`.
    pub fn struct_all_fields_private(&self, struct_name: &str, required_fields: &[&str]) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            match &node.fields {
                syn::Fields::Named(fields) => {
                    let all_inherited = fields
                        .named
                        .iter()
                        .all(|f| matches!(f.vis, Visibility::Inherited));
                    let has_required = required_fields.iter().all(|req| {
                        fields
                            .named
                            .iter()
                            .any(|f| f.ident.as_ref().is_some_and(|id| ident_eq(id, req)))
                    });
                    !(all_inherited && has_required)
                }
                syn::Fields::Unnamed(fields) => {
                    if fields.unnamed.is_empty() {
                        return true;
                    }
                    let all_inherited = fields
                        .unnamed
                        .iter()
                        .all(|f| matches!(f.vis, Visibility::Inherited));
                    let has_required = required_fields.iter().all(|req| {
                        req.parse::<usize>()
                            .ok()
                            .is_some_and(|idx| idx < fields.unnamed.len())
                    });
                    !(all_inherited && has_required)
                }
                syn::Fields::Unit => true,
            }
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن نوع الحقل `field_name` داخل جميع تعريفات `struct <struct_name>`
    /// الإنتاجية يحتوي أيًا من المعرّفات `idents`.
    pub fn struct_field_type_contains_any_ident(
        &self,
        struct_name: &str,
        field_name: &str,
        idents: &[&str],
    ) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            let target_field = match &node.fields {
                syn::Fields::Named(fields) => fields
                    .named
                    .iter()
                    .find(|f| f.ident.as_ref().is_some_and(|id| ident_eq(id, field_name))),
                syn::Fields::Unnamed(fields) => field_name
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| fields.unnamed.get(idx)),
                syn::Fields::Unit => None,
            };
            let Some(field) = target_field else {
                return true;
            };
            !any_in_type(
                &field.ty,
                |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if idents.iter().any(|&want| ident_eq(id, want))),
            )
        });
        found_any && !failed
    }
}
