//! محلّل الأنواع المحلية الموحّد (`LocalTypeResolver`) لفك الأسماء المستعارة (`Item::Type`)
//! بما في ذلك الأسماء المستعارة العامة (`type Alias<T> = Vec<T>`) وحقول البنى والتعدادات المحلية
//! مع كشف الدورات، مع دعم التخبئة عبر `OnceLock`.

mod scope;
mod subst;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::{Item, Type, Visibility};

use self::scope::{
    AliasScope, IdentBuf, LocalItemEntry, TypeAliasDef, next_resolver_id, own_local_items,
};
use super::{
    attrs_have_derive_ident, item_is_skipped_in_prod, strip_raw_ident, strip_raw_ident_str,
    unwrap_type_parens_groups,
};

/// محلّل محلي موحّد للأسماء المستعارة (`Item::Type` بما فيها العامة) وحقول البنى والتعدادات المحلية مع كشف الدورات.
#[derive(Clone, Default)]
pub struct LocalTypeResolver<'a> {
    type_aliases: AliasScope<'a>,
    struct_fields: HashMap<String, LocalItemEntry<'a>>,
    enum_fields: HashMap<String, LocalItemEntry<'a>>,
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
        let mut mod_path = Vec::new();
        resolver.collect_items(&file.items, false, &mut mod_path);
        resolver
    }

    /// يبني محلّلًا للأسماء المستعارة العامة (`pub type`) عبر عدة ملفات في الحزمة نفسها.
    #[must_use]
    pub fn from_pub_files(files: impl IntoIterator<Item = &'a syn::File>) -> Self {
        let mut resolver = Self::default();
        let mut mod_path = Vec::new();
        for file in files {
            resolver.collect_items(&file.items, true, &mut mod_path);
        }
        resolver
    }

    fn collect_items(
        &mut self,
        items: &'a [Item],
        pub_aliases_only: bool,
        mod_path: &mut Vec<String>,
    ) {
        for item in items {
            if item_is_skipped_in_prod(item) {
                continue;
            }
            match item {
                Item::Type(ty_item)
                    if !pub_aliases_only || !matches!(ty_item.vis, Visibility::Inherited) =>
                {
                    let params = ty_item
                        .generics
                        .params
                        .iter()
                        .filter_map(|p| match p {
                            syn::GenericParam::Type(tp) => Some((
                                strip_raw_ident(&tp.ident),
                                tp.default.as_ref().map(Cow::Borrowed),
                            )),
                            _ => None,
                        })
                        .collect();
                    self.type_aliases.scope_at_mut(mod_path).aliases.insert(
                        strip_raw_ident(&ty_item.ident),
                        TypeAliasDef {
                            id: next_resolver_id(),
                            mod_path: mod_path.clone(),
                            params,
                            target: Cow::Borrowed(&ty_item.ty),
                        },
                    );
                }
                Item::Struct(st) if !pub_aliases_only => {
                    let name = strip_raw_ident(&st.ident);
                    let derives_zeroize = attrs_have_derive_ident(&st.attrs, "ZeroizeOnDrop")
                        || self
                            .struct_fields
                            .get(&name)
                            .is_some_and(|e| e.derives_zeroize);
                    let fields = st.fields.iter().map(|f| Cow::Borrowed(&f.ty)).collect();
                    self.struct_fields.insert(
                        name,
                        LocalItemEntry {
                            id: next_resolver_id(),
                            derives_zeroize,
                            fields,
                        },
                    );
                }
                Item::Enum(en) if !pub_aliases_only => {
                    let name = strip_raw_ident(&en.ident);
                    let derives_zeroize = attrs_have_derive_ident(&en.attrs, "ZeroizeOnDrop")
                        || self
                            .enum_fields
                            .get(&name)
                            .is_some_and(|e| e.derives_zeroize);
                    let fields = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter().map(|f| Cow::Borrowed(&f.ty)))
                        .collect();
                    self.enum_fields.insert(
                        name,
                        LocalItemEntry {
                            id: next_resolver_id(),
                            derives_zeroize,
                            fields,
                        },
                    );
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        mod_path.push(strip_raw_ident(&m.ident));
                        self.collect_items(inner, pub_aliases_only, mod_path);
                        mod_path.pop();
                    }
                }
                Item::Fn(f) if !pub_aliases_only && f.sig.ident == "__ex_guard_audit_snippet" => {
                    for stmt in &f.block.stmts {
                        if let syn::Stmt::Item(inner) = stmt {
                            self.collect_items(std::slice::from_ref(inner), false, mod_path);
                        }
                    }
                }
                _ => {}
            }
        }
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

    /// يتحقق مما إذا كان النوع المحلي يشتق `#[derive(ZeroizeOnDrop)]`.
    #[must_use]
    pub fn has_derive_zeroize_on_drop(&self, name: &str) -> bool {
        let key = strip_raw_ident_str(name);
        self.struct_fields
            .get(key)
            .is_some_and(|e| e.derives_zeroize)
            || self.enum_fields.get(key).is_some_and(|e| e.derives_zeroize)
    }

    /// يعيد حقول بنية أو تعداد محلي بالاسم إن وُجد.
    #[must_use]
    pub fn local_item_fields(&self, name: &str) -> Option<&[Cow<'a, Type>]> {
        let key = strip_raw_ident_str(name);
        self.struct_fields
            .get(key)
            .or_else(|| self.enum_fields.get(key))
            .map(|e| e.fields.as_slice())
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
        let name = IdentBuf::from_ident(&tp.path.segments[0].ident);
        let def = self
            .type_aliases
            .lookup_unqualified(&[], name.as_clean_str())?;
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
        self.type_aliases
            .expand_alias_type(ty, mod_path, false, visiting, 0)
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
        self.type_aliases
            .expand_alias_type(ty, mod_path, true, visiting, 0)
    }

    /// يفكّ أغلفة `Group` و`Paren` والأسماء المستعارة المحلية بأمان ثم يُطبّق `predicate`.
    pub fn type_matches_resolved(
        &self,
        ty: &Type,
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
    ) -> bool {
        self.type_matches_resolved_in_scope(ty, &[], visiting, predicate)
    }

    /// نسخة واعية بالنطاق المعجمي (`mod_path`) من [`Self::type_matches_resolved`].
    pub fn type_matches_resolved_in_scope(
        &self,
        ty: &Type,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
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
        predicate(inner, visiting)
    }

    /// يفحص نوع الذات المؤهَّلة (`<SelfTy as Trait>::Assoc`) عبر `type_matches_resolved`.
    pub fn qself_matches(
        &self,
        tp: &syn::TypePath,
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
    ) -> bool {
        self.qself_matches_in_scope(tp, &[], visiting, predicate)
    }

    /// نسخة واعية بالنطاق المعجمي (`mod_path`) من [`Self::qself_matches`].
    pub fn qself_matches_in_scope(
        &self,
        tp: &syn::TypePath,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<usize>) -> bool,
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
                && strip_raw_ident(&tp.ident) == target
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
                        .is_some_and(|id| strip_raw_ident(id) == target)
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
        let key = strip_raw_ident_str(name);
        let entry = self
            .struct_fields
            .get(key)
            .or_else(|| self.enum_fields.get(key))?;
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
                && tp.path.get_ident().is_some_and(|id| IdentBuf::from_ident(id).as_clean_str() == target))
        })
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
                let id_buf = IdentBuf::from_ident(&last.ident);
                let id = id_buf.as_clean_str();
                wrappers.contains(&id)
                    || (matches!(id, "Option" | "Box" | "Arc" | "Rc")
                        && matches!(&last.arguments, syn::PathArguments::AngleBracketed(ab)
                            if ab.args.iter().any(|a| matches!(a, syn::GenericArgument::Type(i)
                                if self.type_matches_any_wrapper(i, wrappers, v)))))
            }
            _ => false,
        })
    }

    /// يبني نسخة مملوكة قابلة للتخبئة داخل `OnceLock` على [`crate::ast::ParsedSource`].
    #[must_use]
    pub fn into_owned(self) -> LocalTypeResolver<'static> {
        LocalTypeResolver {
            type_aliases: self.type_aliases.into_owned(),
            struct_fields: own_local_items(self.struct_fields),
            enum_fields: own_local_items(self.enum_fields),
        }
    }
}
