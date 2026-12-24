//! استعلامات الأنواع والبنى والتعدادات والسمات والتغليف على [`ParsedSource`].

use syn::{ImplItem, Item, Meta, Type, Visibility};

use super::aliases::ident_matches_with_aliases;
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
            if node.ident != name {
                return false;
            }
            found_any = true;
            let is_valid = matches!(node.vis, Visibility::Public(_))
                && matches!(
                    &node.fields,
                    syn::Fields::Unnamed(fields)
                        if fields.unnamed.len() == 1
                            && matches!(fields.unnamed[0].vis, Visibility::Inherited)
                            && matches!(&fields.unnamed[0].ty, Type::Tuple(t) if t.elems.is_empty())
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
            if node.ident != struct_name {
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
            if node.ident != struct_name {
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
            AstEvent::ItemEnum(node) if node.ident == type_name => {
                found_any = true;
                !attrs_have_non_exhaustive(&node.attrs)
            }
            AstEvent::ItemStruct(node) if node.ident == type_name => {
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
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let is_private_newtype = matches!(
                &node.fields,
                syn::Fields::Unnamed(fields)
                    if fields.unnamed.len() == 1
                        && matches!(fields.unnamed[0].vis, Visibility::Inherited)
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
            if node.ident != struct_name {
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
            AstEvent::ItemStruct(node) if node.ident == type_name => {
                attrs_may_have_derive_with_aliases(&node.attrs, trait_name, self.use_aliases())
            }
            AstEvent::ItemEnum(node) if node.ident == type_name => {
                attrs_may_have_derive_with_aliases(&node.attrs, trait_name, self.use_aliases())
            }
            AstEvent::ItemUnion(node) if node.ident == type_name => {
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
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let is_private = match &node.fields {
                syn::Fields::Named(fields) => fields.named.iter().any(|f| {
                    f.ident.as_ref().is_some_and(|id| id == field_name_or_index)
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
            if node.ident != struct_name {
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
                            .any(|f| f.ident.as_ref().is_some_and(|id| id == req))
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
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let target_field = match &node.fields {
                syn::Fields::Named(fields) => fields
                    .named
                    .iter()
                    .find(|f| f.ident.as_ref().is_some_and(|id| id == field_name)),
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
                |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if idents.iter().any(|&want| id == want)),
            )
        });
        found_any && !failed
    }

    /// يتحقق مما إذا كان نوع الحقل `field_name` (مسمّى أو فهرسيًا مثل `"0"`) داخل أي تعريف
    /// إنتاجي للبنية `struct <struct_name>` يحتوي مؤشرًا خامًا قابلًا للتعديل (`*mut T`).
    pub fn struct_field_type_contains_mut_ptr(&self, struct_name: &str, field_name: &str) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            let target_field = match &node.fields {
                syn::Fields::Named(fields) => fields
                    .named
                    .iter()
                    .find(|f| f.ident.as_ref().is_some_and(|id| id == field_name)),
                syn::Fields::Unnamed(fields) => field_name
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| fields.unnamed.get(idx)),
                syn::Fields::Unit => None,
            };
            let Some(field) = target_field else {
                return false;
            };
            any_in_type(
                &field.ty,
                |ty_ev| matches!(ty_ev, AstEvent::TypePtr(ptr) if ptr.mutability.is_some()),
            )
        })
    }

    /// يتحقق من أن جميع تعريفات `struct <struct_name>` الإنتاجية تعلن معامل مدة صلاحية واحدًا
    /// على الأقل، وأن كل حقل في `required_fields` معرّف كمرجع مستعار للنوع `target_type`
    /// باستخدام مدة صلاحية مُعلنة غير `'static`.
    pub fn struct_has_borrowed_fields_with_lifetime(
        &self,
        struct_name: &str,
        required_fields: &[&str],
        target_type: &str,
    ) -> bool {
        if required_fields.is_empty() {
            return false;
        }
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;

            let declared_lifetimes: Vec<&proc_macro2::Ident> = node
                .generics
                .params
                .iter()
                .filter_map(|gp| match gp {
                    syn::GenericParam::Lifetime(lp) => Some(&lp.lifetime.ident),
                    _ => None,
                })
                .collect();
            if declared_lifetimes.is_empty() {
                return true;
            }

            let all_fields_ok = required_fields.iter().all(|req| {
                let target_field = match &node.fields {
                    syn::Fields::Named(fields) => fields
                        .named
                        .iter()
                        .find(|f| f.ident.as_ref().is_some_and(|id| id == req)),
                    syn::Fields::Unnamed(fields) => req
                        .parse::<usize>()
                        .ok()
                        .and_then(|idx| fields.unnamed.get(idx)),
                    syn::Fields::Unit => None,
                };
                let Some(field) = target_field else {
                    return false;
                };
                let Type::Reference(tr) = unwrap_transparent_type(&field.ty) else {
                    return false;
                };
                let lifetime_ok = tr.lifetime.as_ref().is_some_and(|lt| {
                    lt.ident != "static"
                        && lt.ident != "_"
                        && declared_lifetimes.contains(&&lt.ident)
                });
                let target_ok = matches!(
                    unwrap_transparent_type(&tr.elem),
                    Type::Path(tp) if tp.path.segments.last().is_some_and(|seg| seg.ident == target_type)
                );
                lifetime_ok && target_ok
            });

            !all_fields_ok
        });
        found_any && !failed
    }

    /// يتحقق من أن جميع تعريفات `struct <struct_name>` الإنتاجية تحتوي حقلًا واحدًا على الأقل
    /// يشير نوعه في الـ AST إلى المعرّف `ident` (مثل `Rc` أو `PhantomData` أو `BTreeSet`).
    pub fn struct_has_field_referencing_ident(&self, struct_name: &str, ident: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if node.ident != struct_name {
                return false;
            }
            found_any = true;
            let field_ty_matches = |ty: &Type| {
                any_in_type(
                    ty,
                    |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if id == ident),
                )
            };
            let has_field = match &node.fields {
                syn::Fields::Named(fields) => fields.named.iter().any(|f| field_ty_matches(&f.ty)),
                syn::Fields::Unnamed(fields) => {
                    fields.unnamed.iter().any(|f| field_ty_matches(&f.ty))
                }
                syn::Fields::Unit => false,
            };
            !has_field
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ من أن جميع تعريفات `trait <trait_name>` الإنتاجية ترث من
    /// `supertrait_snippet` (مثل `sealed::Sealed` أو `Sized` أو `'static`) بمطابقة بنيوية مباشرة.
    pub fn has_trait_with_supertrait(&self, trait_name: &str, supertrait_snippet: &str) -> bool {
        let trimmed = supertrait_snippet.trim();
        let expected_lifetime = trimmed.strip_prefix('\'').map(str::trim);
        let expected_segs: Vec<&str> = if expected_lifetime.is_some() {
            Vec::new()
        } else {
            trimmed
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        };
        let has_in_scope_import = expected_segs.len() >= 2
            && (self.has_use_path(&expected_segs)
                || self.has_use_path(&expected_segs[..expected_segs.len() - 1]));

        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemTrait(node) = ev else {
                return false;
            };
            if node.ident != trait_name {
                return false;
            }
            found_any = true;
            let has_bound = node.supertraits.iter().any(|bound| match bound {
                syn::TypeParamBound::Trait(tb) => {
                    let segs: Vec<String> = tb
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                    let normalized = seg_refs.strip_prefix(&["self"]).unwrap_or(&seg_refs);
                    if !expected_segs.is_empty() && normalized.ends_with(&expected_segs) {
                        return true;
                    }
                    if expected_segs.len() >= 2
                        && normalized.len() == 1
                        && let Some(&want_leaf) = expected_segs.last()
                    {
                        let leaf_matches = tb.path.segments.last().is_some_and(|seg| {
                            ident_matches_with_aliases(&seg.ident, want_leaf, self.use_aliases())
                        });
                        if leaf_matches && has_in_scope_import {
                            return true;
                        }
                    }
                    false
                }
                syn::TypeParamBound::Lifetime(lt) => {
                    expected_lifetime.is_some_and(|want| lt.ident == want)
                }
                _ => false,
            });
            !has_bound
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ عبر `AstWalker` من وجود وحدة ختم خاصة تمامًا `mod <mod_name> { pub trait <trait_name> ... }`
    /// برؤية موروثة (`Visibility::Inherited`) في جميع تعريفات `mod <mod_name>`.
    pub fn has_private_mod_with_pub_trait(&self, mod_name: &str, trait_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemMod(node) = ev else {
                return false;
            };
            if node.ident != mod_name {
                return false;
            }
            found_any = true;
            if !matches!(node.vis, Visibility::Inherited) {
                return true;
            }
            let has_pub_trait = node.content.as_ref().is_some_and(|(_, items)| {
                items.iter().any(|item| {
                    matches!(
                        item,
                        Item::Trait(tr)
                            if tr.ident == trait_name
                                && matches!(tr.vis, Visibility::Public(_))
                    )
                })
            });
            !has_pub_trait
        });
        found_any && !failed
    }

    /// يتحقق من وجود `impl <trait_name> for <type_name>` (بما في ذلك الأسماء المستعارة `use ... as Alias`).
    pub fn has_trait_impl_for(&self, trait_name: &str, type_name: &str) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path.segments.last().is_some_and(|seg| {
                    ident_matches_with_aliases(&seg.ident, trait_name, self.use_aliases())
                })
            }) && type_root_ident(&node.self_ty).as_deref() == Some(type_name)
        })
    }

    /// يتحقق من وجود تطبيق سمة معمّمة `impl <trait_name><...<type_arg>...> for <type_name>`.
    pub fn has_trait_impl_with_type_arg(
        &self,
        trait_name: &str,
        type_arg: &str,
        type_name: &str,
    ) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path.segments.last().is_some_and(|seg| {
                    ident_matches_with_aliases(&seg.ident, trait_name, self.use_aliases())
                        && path_args_have_type_root(&seg.arguments, type_arg)
                })
            }) && type_root_ident(&node.self_ty).as_deref() == Some(type_name)
        })
    }

    /// يتحقق من وجود تطبيق `impl <trait_name> for <LocalStruct>` يستهدف بنية محلية معرّفة
    /// في الملف، وأن جميع تعريفات `<LocalStruct>` تحتوي حقلًا يشير نوعه إلى `wrapped_type_ident`،
    /// وأن جسم الأسلوب `method_name` داخل التطبيق يصل إلى `self`.
    pub fn has_local_newtype_trait_impl(
        &self,
        trait_name: &str,
        wrapped_type_ident: &str,
        method_name: &str,
    ) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemImpl(node) = ev else {
                return false;
            };
            let trait_matches = node.trait_.as_ref().is_some_and(|(_, trait_path, _)| {
                trait_path.segments.last().is_some_and(|seg| {
                    ident_matches_with_aliases(&seg.ident, trait_name, self.use_aliases())
                })
            });
            if !trait_matches {
                return false;
            }
            let Some(self_type_name) = type_root_ident(&node.self_ty) else {
                return false;
            };
            if self_type_name == wrapped_type_ident
                || !self.struct_has_field_referencing_ident(&self_type_name, wrapped_type_ident)
            {
                return false;
            }
            node.items.iter().any(|item| {
                let ImplItem::Fn(m) = item else {
                    return false;
                };
                if m.sig.ident != method_name {
                    return false;
                }
                any_in_block(&m.block, |body_ev| match body_ev {
                    AstEvent::Ident(id) => id == "self",
                    AstEvent::Macro(mac) => token_stream_contains_sequence(&mac.tokens, &["self"]),
                    _ => false,
                })
            })
        })
    }

    /// يتحقق من وجود تعريف تعداد `enum <enum_name>` حقيقي في شجرة الـ AST
    /// يحتوي جميع المتغيرات المطلوبة في `required_variants`.
    pub fn enum_has_variants(&self, enum_name: &str, required_variants: &[&str]) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemEnum(node) = ev else {
                return false;
            };
            if node.ident != enum_name {
                return false;
            }
            required_variants
                .iter()
                .all(|want| node.variants.iter().any(|v| v.ident == want))
        })
    }
}
