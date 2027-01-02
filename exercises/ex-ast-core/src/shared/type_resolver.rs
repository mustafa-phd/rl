//! محلّل الأنواع المحلية الموحّد (`LocalTypeResolver`) لفك الأسماء المستعارة (`Item::Type`)
//! بما في ذلك الأسماء المستعارة العامة (`type Alias<T> = Vec<T>`) وحقول البنى والتعدادات المحلية
//! مع كشف الدورات، مع دعم التخبئة عبر `OnceLock`.

mod collect;
mod mod_table;
mod scope;
mod subst;
#[cfg(test)]
#[cfg(feature = "quote-display")]
mod tests;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::Type;

pub use self::mod_table::ModTable;
use self::scope::{AliasScope, ExpandCtx, LocalItemEntry, own_local_items};
pub use self::scope::{ModArena, ModId};
use super::{
    ident_eq_raw, path_is_ident_raw, strip_raw_ident_str, unwrap_type_parens_groups,
    with_stripped_ident,
};

/// معرّف العنصر المحلي ومسار وحدته وشريحة أنواع حقوله.
pub type LocalItemFields<'s, 'a> = (usize, &'s [String], &'s [Cow<'a, Type>]);

/// محلّل محلي موحّد للأسماء المستعارة (`Item::Type` بما فيها العامة) وحقول البنى والتعدادات المحلية مع كشف الدورات.
#[derive(Clone, Default)]
pub struct LocalTypeResolver<'a> {
    mods: ModArena,
    type_aliases: AliasScope<'a>,
    struct_fields: HashMap<ModId, HashMap<String, LocalItemEntry<'a>>>,
    enum_fields: HashMap<ModId, HashMap<String, LocalItemEntry<'a>>>,
}

impl std::fmt::Debug for LocalTypeResolver<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalTypeResolver")
            .field("type_aliases", &self.type_aliases.total_alias_count())
            .field("struct_fields", &self.struct_fields.len())
            .field("enum_fields", &self.enum_fields.len())
            .finish()
    }
}

impl<'a> LocalTypeResolver<'a> {
    /// يبني محلّلًا مستعارًا من شجرة `syn::File` مع تخطّي عناصر الاختبار والعناصر المستبعَدة في الإنتاج.
    #[must_use]
    pub fn from_file(file: &'a syn::File) -> Self {
        let mut resolver = Self::default();
        resolver.collect_file_items(file, false);
        resolver
    }

    /// يبني محلّلًا للأسماء المستعارة العامة (`pub type`) عبر عدة ملفات في الحزمة نفسها.
    #[must_use]
    pub fn from_pub_files(files: impl IntoIterator<Item = &'a syn::File>) -> Self {
        let mut resolver = Self::default();
        for file in files {
            resolver.collect_file_items(file, true);
        }
        resolver
    }

    /// يعيد النوع الهدف لاسم مستعار محلي (`type Alias = Target;`) في النطاق الجذري إن وُجد.
    #[must_use]
    pub fn resolve_alias(&self, name: &str) -> Option<&Type> {
        self.resolve_alias_in_scope(name, &[])
    }

    /// يعيد النوع الهدف لاسم مستعار محلي في النطاق المعجمي `mod_path` (أو أحد آبائه) إن وُجد.
    #[must_use]
    pub fn resolve_alias_in_scope(&self, name: &str, mod_path: &[String]) -> Option<&Type> {
        self.type_aliases
            .lookup_unqualified(mod_path, name)
            .map(|def| def.target.as_ref())
    }

    fn lookup_entry_in_mod(&self, mod_id: ModId, name: &str) -> Option<&LocalItemEntry<'a>> {
        self.struct_fields
            .get(&mod_id)
            .and_then(|m| m.get(name))
            .or_else(|| self.enum_fields.get(&mod_id).and_then(|m| m.get(name)))
    }

    fn lookup_entry_unqualified_fallback(&self, name: &str) -> Option<&LocalItemEntry<'a>> {
        let clean = strip_raw_ident_str(name);
        if let Some(root) = self.lookup_entry_in_mod(ModId::ROOT, clean) {
            return Some(root);
        }
        self.struct_fields
            .values()
            .chain(self.enum_fields.values())
            .filter_map(|m| m.get(clean))
            .min_by_key(|e| e.id)
    }

    /// يتحقق مما إذا كان النوع المحلي يشتق `#[derive(ZeroizeOnDrop)]`.
    #[must_use]
    pub fn has_derive_zeroize_on_drop(&self, name: &str) -> bool {
        self.lookup_entry_unqualified_fallback(name)
            .is_some_and(|e| e.derives_zeroize)
    }
}

/// يتحقق مما إذا كانت سمات عنصر تشتق `#[derive(ZeroizeOnDrop)]` مباشرةً أو عبر اسم مستعار في `use_table`.
#[must_use]
pub fn attrs_have_derive_zeroize_on_drop(
    attrs: &[syn::Attribute],
    use_table: &crate::index::UseAliasTable,
) -> bool {
    attrs.iter().any(|attr| {
        if !path_is_ident_raw(attr.path(), "derive") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.segments.last().is_some_and(|s| {
                ident_eq_raw(&s.ident, "ZeroizeOnDrop")
                    || use_table.ident_matches(&s.ident, "ZeroizeOnDrop")
            }) {
                found = true;
            }
            Ok(())
        });
        found
    })
}

impl<'a> LocalTypeResolver<'a> {
    /// يعيد حقول بنية أو تعداد محلي بالاسم إن وُجد (مع تفضيل النطاق الجذري أولًا).
    #[must_use]
    pub fn local_item_fields(&self, name: &str) -> Option<&[Cow<'a, Type>]> {
        self.local_item_fields_with_mod(name)
            .map(|(_, fields)| fields)
    }

    /// يعيد مسار الوحدة المُعرِّفة وحقول بنية أو تعداد محلي بالاسم إن وُجد.
    #[must_use]
    pub fn local_item_fields_with_mod(&self, name: &str) -> Option<(&[String], &[Cow<'a, Type>])> {
        self.local_item_fields_with_id_and_mod(name)
            .map(|(_, mod_path, fields)| (mod_path, fields))
    }

    /// يعيد المعرّف الفريد ومسار الوحدة المُعرِّفة وحقول بنية أو تعداد محلي بالاسم إن وُجد.
    #[must_use]
    pub fn local_item_fields_with_id_and_mod(&self, name: &str) -> Option<LocalItemFields<'_, 'a>> {
        self.lookup_entry_unqualified_fallback(name)
            .map(|e| (e.id, self.mods.path_of(e.mod_id), e.fields.as_slice()))
    }

    /// يبحث عن بنية أو تعداد محلي بوعي كامل بالنطاق المعجمي (`mod_path`) والمسار المؤهَّل
    /// (`crate::`, `super::`, `self::`, أو مسار نسبي مثل `inner::Foo`).
    #[must_use]
    pub fn lookup_local_item_in_scope(
        &self,
        path: &syn::Path,
        mod_path: &[String],
    ) -> Option<LocalItemFields<'_, 'a>> {
        let last = path.segments.last()?;
        with_stripped_ident(&last.ident, |name| {
            if path.segments.len() == 1 && path.leading_colon.is_none() {
                let mut cur = Some(self.mods.deepest_mod_for_path(mod_path));
                while let Some(mid) = cur {
                    if let Some(entry) = self.lookup_entry_in_mod(mid, name) {
                        return Some((
                            entry.id,
                            self.mods.path_of(entry.mod_id),
                            entry.fields.as_slice(),
                        ));
                    }
                    cur = self.mods.parent_of(mid);
                }
                return None;
            }
            let target_mod = self.mods.resolve_path_prefix(path, mod_path)?;
            let entry = self.lookup_entry_in_mod(target_mod, name)?;
            Some((
                entry.id,
                self.mods.path_of(entry.mod_id),
                entry.fields.as_slice(),
            ))
        })
    }

    /// يفكّ سلسلة أسماء مستعارة محلية غير معامَلة (`type A = B;`) بأمان مع كشف الدورات.
    pub fn resolve_alias_path<'s>(
        &'s self,
        ty: &Type,
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, &'s Type)> {
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_some() || tp.path.segments.len() != 1 {
            return None;
        }
        let seg = tp.path.segments.first()?;
        let def = with_stripped_ident(&seg.ident, |name| {
            self.type_aliases.lookup_unqualified(&[], name)
        })?;
        if !visiting.insert(def.id) {
            return None;
        }
        Some((def.id, def.target.as_ref()))
    }

    /// يفكّ اسمًا مستعارًا محليًا (بما في ذلك استبدال معاملات النوع العام مثل `type MyVec<T> = Vec<T>`).
    pub fn resolve_alias_type<'s>(
        &'s self,
        ty: &Type,
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, Cow<'s, Type>)> {
        self.resolve_alias_type_in_scope(ty, &[], visiting)
    }

    /// نسخة واعية بالنطاق المعجمي (`mod_path`) من [`Self::resolve_alias_type`].
    pub fn resolve_alias_type_in_scope<'s>(
        &'s self,
        ty: &Type,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, Cow<'s, Type>)> {
        self.resolve_alias_type_in_scope_with_mod(ty, mod_path, visiting)
            .map(|(k, _, t)| (k, t))
    }

    /// نسخة تعيد أيضًا مسار الوحدة المُعرِّفة (`def_mod_path`) لمواصلة التوسيع في نطاق التعريف.
    pub fn resolve_alias_type_in_scope_with_mod<'s>(
        &'s self,
        ty: &Type,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, &'s [String], Cow<'s, Type>)> {
        let ctx = ExpandCtx {
            mods: &self.mods,
            mod_path,
            allow_multi_segment: false,
        };
        self.type_aliases
            .expand_alias_type(ty, ctx, visiting, 0)
            .map(|(id, mod_id, expanded)| (id, self.mods.path_of(mod_id), expanded))
    }

    /// نسخة تسمح بمطابقة المقطع الأخير لمسار مؤهَّل (مثل `crate::aliases::TokenResult<String>`).
    pub fn resolve_alias_last_segment<'s>(
        &'s self,
        ty: &Type,
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, Cow<'s, Type>)> {
        self.resolve_alias_last_segment_in_scope(ty, &[], visiting)
    }

    /// نسخة واعية بالنطاق المعجمي (`mod_path`) من [`Self::resolve_alias_last_segment`].
    pub fn resolve_alias_last_segment_in_scope<'s>(
        &'s self,
        ty: &Type,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, Cow<'s, Type>)> {
        self.resolve_alias_last_segment_in_scope_with_mod(ty, mod_path, visiting)
            .map(|(k, _, t)| (k, t))
    }

    /// نسخة تسمح بمطابقة المقطع الأخير وتعيد مسار الوحدة المُعرِّفة (`def_mod_path`).
    pub fn resolve_alias_last_segment_in_scope_with_mod<'s>(
        &'s self,
        ty: &Type,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, &'s [String], Cow<'s, Type>)> {
        let ctx = ExpandCtx {
            mods: &self.mods,
            mod_path,
            allow_multi_segment: true,
        };
        self.type_aliases
            .expand_alias_type(ty, ctx, visiting, 0)
            .map(|(id, mod_id, expanded)| (id, self.mods.path_of(mod_id), expanded))
    }

    /// يفكّ أغلفة `Group` و`Paren` والأسماء المستعارة المحلية بأمان ثم يُطبّق `predicate`.
    pub fn type_matches_resolved(
        &self,
        ty: &Type,
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
    ) -> bool {
        self.type_matches_resolved_in_scope(ty, &[], visiting, &mut |inner, _, v| {
            predicate(inner, v)
        })
    }

    /// نسخة واعية بالنطاق المعجمي (`mod_path`) من [`Self::type_matches_resolved`] تمرّر `def_mod` للمحمول.
    pub fn type_matches_resolved_in_scope(
        &self,
        ty: &Type,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &[String], &mut HashSet<usize>) -> bool,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, def_mod, resolved)) =
            self.resolve_alias_type_in_scope_with_mod(inner, mod_path, visiting)
        {
            let ok = self.type_matches_resolved_in_scope(
                resolved.as_ref(),
                def_mod,
                visiting,
                predicate,
            );
            visiting.remove(&alias);
            return ok;
        }
        predicate(inner, mod_path, visiting)
    }

    /// يفحص نوع الذات المؤهَّلة (`<SelfTy as Trait>::Assoc`) عبر `type_matches_resolved`.
    pub fn qself_matches(
        &self,
        tp: &syn::TypePath,
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
    ) -> bool {
        self.qself_matches_in_scope(tp, &[], visiting, &mut |inner, _, v| predicate(inner, v))
    }

    /// نسخة واعية بالنطاق المعجمي (`mod_path`) من [`Self::qself_matches`] تمرّر `def_mod` للمحمول.
    pub fn qself_matches_in_scope(
        &self,
        tp: &syn::TypePath,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &[String], &mut HashSet<usize>) -> bool,
    ) -> bool {
        tp.qself.as_ref().is_some_and(|qs| {
            self.type_matches_resolved_in_scope(&qs.ty, mod_path, visiting, predicate)
        })
    }

    /// يتجوّل عبر معاملات الأنواع العامة (`generics.params`) وجمل `where` (`generics.where_clause`)،
    /// ويستدعي `on_type` على الأنواع الافتراضية والمقيَّدة و`on_bound` على كل قيد سمة (`TypeParamBound`).
    pub fn any_generic_type_or_bound_in(
        generics: &syn::Generics,
        mut on_type: impl FnMut(&Type) -> bool,
        mut on_bound: impl FnMut(&syn::TypeParamBound) -> bool,
    ) -> bool {
        for param in &generics.params {
            if let syn::GenericParam::Type(tp) = param {
                if tp.default.as_ref().is_some_and(&mut on_type) {
                    return true;
                }
                if tp.bounds.iter().any(&mut on_bound) {
                    return true;
                }
            }
        }
        if let Some(wc) = &generics.where_clause {
            for pred in &wc.predicates {
                if let syn::WherePredicate::Type(pt) = pred
                    && (on_type(&pt.bounded_ty) || pt.bounds.iter().any(&mut on_bound))
                {
                    return true;
                }
            }
        }
        false
    }

    /// يفحص جميع قيود السمة المرتبطة بمعامل نوع محدَّد (`param_ident`) سواء في `generics.params`
    /// أو في جملة `where` (`where S: ...`).
    pub fn any_bound_for_type_param(
        generics: &syn::Generics,
        param_ident: &str,
        mut pred: impl FnMut(&syn::TypeParamBound) -> bool,
    ) -> bool {
        let target = strip_raw_ident_str(param_ident);
        for param in &generics.params {
            if let syn::GenericParam::Type(tp) = param
                && ident_eq_raw(&tp.ident, target)
                && tp.bounds.iter().any(&mut pred)
            {
                return true;
            }
        }
        if let Some(wc) = &generics.where_clause {
            for wp in &wc.predicates {
                if let syn::WherePredicate::Type(pt) = wp
                    && let Type::Path(tp) = unwrap_type_parens_groups(&pt.bounded_ty)
                    && tp.qself.is_none()
                    && tp
                        .path
                        .get_ident()
                        .is_some_and(|id| ident_eq_raw(id, target))
                    && pt.bounds.iter().any(&mut pred)
                {
                    return true;
                }
            }
        }
        false
    }

    /// يفحص جميع حقول بنية أو تعداد محلي عبر `predicate` مع كشف الدورات (يفشل مغلقًا `false` عند الدورة).
    /// يعيد `None` إذا لم يكن `name` بنية أو تعدادًا محليًا.
    pub fn all_fields_satisfy(
        &self,
        name: &str,
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
    ) -> Option<bool> {
        let entry = self.lookup_entry_unqualified_fallback(name)?;
        if !visiting.insert(entry.id) {
            return Some(false);
        }
        let ok = entry.fields.iter().all(|ft| predicate(ft, visiting));
        visiting.remove(&entry.id);
        Some(ok)
    }

    /// يتحقق مما إذا كان النوع يطابق معرّفًا بسيطًا (مثل `u8`) بعد فك `Group`/`Paren` والأسماء المستعارة المحلية.
    pub fn type_is_ident_resolved(
        &self,
        ty: &Type,
        target: &str,
        visiting: &mut HashSet<usize>,
    ) -> bool {
        self.type_matches_resolved(ty, visiting, &mut |inner, _| {
            matches!(inner, Type::Path(tp) if tp.qself.is_none()
                && tp.path.get_ident().is_some_and(|id| ident_eq_raw(id, target)))
        })
    }

    /// يتحقق مما إذا كان النوع (أو مرجع له `&T`/`&mut T`) يؤول إلى `target` بعد فك
    /// أسماء `type` المستعارة المحلية وأسماء `use ... as Alias` ضمن النطاق `mod_path`.
    #[must_use]
    pub fn type_resolves_to_ident_with_aliases(
        &self,
        ty: &Type,
        target: &str,
        mod_path: &[String],
        use_aliases: &HashMap<String, Vec<String>>,
    ) -> bool {
        fn inner_check(
            resolver: &LocalTypeResolver<'_>,
            ty: &Type,
            target: &str,
            mod_path: &[String],
            use_aliases: &HashMap<String, Vec<String>>,
            visiting: &mut HashSet<usize>,
        ) -> bool {
            resolver.type_matches_resolved_in_scope(
                ty,
                mod_path,
                visiting,
                &mut |resolved, cur_mod, v| match resolved {
                    Type::Reference(tr) => {
                        inner_check(resolver, &tr.elem, target, cur_mod, use_aliases, v)
                    }
                    Type::Path(tp) if tp.qself.is_none() => {
                        tp.path.segments.last().is_some_and(|seg| {
                            ident_eq_raw(&seg.ident, target)
                                || (tp.path.segments.len() == 1
                                    && !use_aliases.is_empty()
                                    && with_stripped_ident(&seg.ident, |name| {
                                        crate::ast::alias_resolves_to(name, target, use_aliases)
                                    }))
                        })
                    }
                    _ => false,
                },
            )
        }
        inner_check(self, ty, target, mod_path, use_aliases, &mut HashSet::new())
    }

    /// يتحقق مما إذا كان النوع يطابق أحد أغلفة الحجب المعلَنة (مباشرةً أو داخل `&`/`Option`/`Box`/`Arc`/`Rc` أو اسم مستعار محلي).
    pub fn type_matches_any_wrapper(
        &self,
        ty: &Type,
        wrappers: &[&str],
        visiting: &mut HashSet<usize>,
    ) -> bool {
        self.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
            Type::Reference(tr) => self.type_matches_any_wrapper(&tr.elem, wrappers, v),
            Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
                with_stripped_ident(&last.ident, |id| {
                    wrappers.contains(&id)
                        || (matches!(id, "Option" | "Box" | "Arc" | "Rc")
                            && matches!(&last.arguments, syn::PathArguments::AngleBracketed(ab)
                                if ab.args.iter().any(|a| matches!(a, syn::GenericArgument::Type(i)
                                    if self.type_matches_any_wrapper(i, wrappers, v)))))
                })
            }
            _ => false,
        })
    }

    /// يبني نسخة مملوكة قابلة للتخبئة داخل `OnceLock` على [`crate::ast::ParsedSource`].
    #[must_use]
    pub fn into_owned(self) -> LocalTypeResolver<'static> {
        LocalTypeResolver {
            mods: self.mods,
            type_aliases: self.type_aliases.into_owned(),
            struct_fields: own_local_items(self.struct_fields),
            enum_fields: own_local_items(self.enum_fields),
        }
    }
}
