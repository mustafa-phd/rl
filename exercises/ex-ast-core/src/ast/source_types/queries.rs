//! استعلامات إضافية على الأنواع والسمات في `ParsedSource`.

use super::*;

impl ParsedSource {
    /// يتحقق مما إذا كان نوع الحقل `field_name` (مسمّى أو فهرسيًا مثل `"0"`) داخل أي تعريف
    /// إنتاجي للبنية `struct <struct_name>` يحتوي مؤشرًا خامًا قابلًا للتعديل (`*mut T`).
    pub fn struct_field_type_contains_mut_ptr(&self, struct_name: &str, field_name: &str) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemStruct(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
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
            if !ident_eq(&node.ident, struct_name) {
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
                        .find(|f| f.ident.as_ref().is_some_and(|id| ident_eq(id, req))),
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
                    !ident_eq(&lt.ident, "static")
                        && !ident_eq(&lt.ident, "_")
                        && declared_lifetimes.contains(&&lt.ident)
                });
                let target_ok = matches!(
                    unwrap_transparent_type(&tr.elem),
                    Type::Path(tp) if tp.path.segments.last().is_some_and(|seg| ident_eq(&seg.ident, target_type))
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
            if !ident_eq(&node.ident, struct_name) {
                return false;
            }
            found_any = true;
            let field_ty_matches = |ty: &Type| {
                any_in_type(
                    ty,
                    |ty_ev| matches!(ty_ev, AstEvent::Ident(id) if ident_eq(id, ident)),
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
                .map(|s| {
                    let s = s.trim();
                    s.strip_prefix("r#").unwrap_or(s)
                })
                .filter(|s| !s.is_empty())
                .collect()
        };
        let has_in_scope_import = expected_segs.len() >= 2
            && (self.has_use_path(&expected_segs)
                || expected_segs
                    .get(..expected_segs.len() - 1)
                    .is_some_and(|parent| self.has_use_path(parent)));

        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemTrait(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, trait_name) {
                return false;
            }
            found_any = true;
            let has_bound = node.supertraits.iter().any(|bound| match bound {
                syn::TypeParamBound::Trait(tb) => {
                    let segs: Vec<String> = tb
                        .path
                        .segments
                        .iter()
                        .map(|s| ident_name(&s.ident))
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
                    expected_lifetime.is_some_and(|want| ident_eq(&lt.ident, want))
                }
                _ => false,
            });
            !has_bound
        });
        found_any && !failed
    }

    /// يتحقق بشكل كليّ عبر `AstWalker` من وجود وحدة ختم خاصة تمامًا `mod <mod_name> { pub trait <trait_name> ... }`
    /// برؤية موروثة (`Visibility::Inherited`) في جميع تعريفات `mod <mod_name>`،
    /// مع رفض أي إعادة تصدير عامة (`pub use`) لوحدة الختم أو للسمة المختومة.
    pub fn has_private_mod_with_pub_trait(&self, mod_name: &str, trait_name: &str) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| match ev {
            AstEvent::ItemUse(u) => {
                crate::ast::source::item_use_reexports_sealed(u, mod_name, trait_name)
            }
            AstEvent::ItemMod(node) => {
                if !ident_eq(&node.ident, mod_name) {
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
                                if ident_eq(&tr.ident, trait_name)
                                    && matches!(tr.vis, Visibility::Public(_))
                        )
                    })
                });
                !has_pub_trait
            }
            _ => false,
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
            }) && type_root_ident(&node.self_ty)
                .is_some_and(|id| crate::ast::ident_eq(id, type_name))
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
            }) && type_root_ident(&node.self_ty)
                .is_some_and(|id| crate::ast::ident_eq(id, type_name))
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
            let Some(self_type_ident) = type_root_ident(&node.self_ty) else {
                return false;
            };
            if crate::shared::with_stripped_ident(self_type_ident, |self_type_name| {
                self_type_name == wrapped_type_ident
                    || !self.struct_has_field_referencing_ident(self_type_name, wrapped_type_ident)
            }) {
                return false;
            }
            node.items.iter().any(|item| {
                let ImplItem::Fn(m) = item else {
                    return false;
                };
                if !ident_eq(&m.sig.ident, method_name) {
                    return false;
                }
                any_in_block(&m.block, |body_ev| match body_ev {
                    AstEvent::Ident(id) => ident_eq(id, "self"),
                    AstEvent::Macro(mac) => token_stream_contains_sequence(mac, &["self"]),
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
            if !ident_eq(&node.ident, enum_name) {
                return false;
            }
            required_variants
                .iter()
                .all(|want| node.variants.iter().any(|v| ident_eq(&v.ident, want)))
        })
    }

    /// يحقن متغيرًا جديدًا `variant_decl` بعد القوس المفتوح `{` لأول تعريف إنتاجي للتعداد
    /// `enum <enum_name>` باستخدام مواقع `proc-macro2` الحقيقية (مع تخطّي `#[cfg(test)]`
    /// والتعليقات والنصوص الحرفية والترويسات متعددة الأسطر ونهايات أسطر `CRLF`).
    pub fn inject_enum_variant(
        &self,
        raw_src: &str,
        enum_name: &str,
        variant_decl: &str,
    ) -> Result<String, String> {
        let trimmed = variant_decl.trim().trim_end_matches(',');
        if trimmed.is_empty() {
            return Err("لا يمكن حقن متغير تعداد فارغ.".to_string());
        }
        let mut open_end = None;
        let _ = any_in_file(self.file(), |ev| {
            let AstEvent::ItemEnum(node) = ev else {
                return false;
            };
            if !ident_eq(&node.ident, enum_name) {
                return false;
            }
            open_end = Some(node.brace_token.span.open().end());
            true
        });
        let Some(lc) = open_end else {
            return Err(format!(
                "تعذّر العثور على تعريف `enum {enum_name} {{ ... }}` لحقن المتغير `{trimmed}`."
            ));
        };
        let line_ranges = crate::shared::compute_line_ranges(raw_src);
        let Some(insert_at) =
            crate::shared::line_col_to_byte(raw_src, &line_ranges, lc.line, lc.column)
        else {
            return Err(format!(
                "تعذّر تحويل موقع القوس المفتوح لـ `enum {enum_name}` ({}:{}) إلى إزاحة بايت.",
                lc.line, lc.column
            ));
        };
        let mut mutated = String::with_capacity(raw_src.len() + trimmed.len() + 16);
        mutated.push_str(&raw_src[..insert_at]);
        mutated.push_str("\n    ");
        mutated.push_str(trimmed);
        mutated.push_str(",\n");
        mutated.push_str(&raw_src[insert_at..]);
        Ok(mutated)
    }
}
