//! محلّل الأنواع المحلية الموحّد (`LocalTypeResolver`) لفك الأسماء المستعارة (`Item::Type`)
//! وحقول البنى والتعدادات المحلية مع كشف الدورات، مع دعم التخبئة عبر `OnceLock`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::{Item, Type};

use super::{
    attrs_have_derive_ident, item_is_skipped_in_prod, strip_raw_ident, strip_raw_ident_str,
    unwrap_type_parens_groups,
};

/// محلّل محلي موحّد للأسماء المستعارة (`Item::Type`) وحقول البنى والتعدادات المحلية مع كشف الدورات.
#[derive(Default)]
pub struct LocalTypeResolver<'a> {
    type_aliases: HashMap<String, Cow<'a, Type>>,
    struct_fields: HashMap<String, (bool, Vec<Cow<'a, Type>>)>,
    enum_fields: HashMap<String, (bool, Vec<Cow<'a, Type>>)>,
}

impl<'a> LocalTypeResolver<'a> {
    /// يبني محلّلًا مستعارًا من شجرة `syn::File` مع تخطّي عناصر الاختبار والعناصر المستبعَدة في الإنتاج.
    #[must_use]
    pub fn from_file(file: &'a syn::File) -> Self {
        let mut resolver = Self::default();
        resolver.collect_items(&file.items);
        resolver
    }

    fn collect_items(&mut self, items: &'a [Item]) {
        for item in items {
            if item_is_skipped_in_prod(item) {
                continue;
            }
            match item {
                Item::Type(ty_item) => {
                    self.type_aliases
                        .insert(strip_raw_ident(&ty_item.ident), Cow::Borrowed(&ty_item.ty));
                }
                Item::Struct(st) => {
                    let name = strip_raw_ident(&st.ident);
                    let derives_zeroize = attrs_have_derive_ident(&st.attrs, "ZeroizeOnDrop")
                        || self.struct_fields.get(&name).is_some_and(|(z, _)| *z);
                    let fields = st.fields.iter().map(|f| Cow::Borrowed(&f.ty)).collect();
                    self.struct_fields.insert(name, (derives_zeroize, fields));
                }
                Item::Enum(en) => {
                    let name = strip_raw_ident(&en.ident);
                    let derives_zeroize = attrs_have_derive_ident(&en.attrs, "ZeroizeOnDrop")
                        || self.enum_fields.get(&name).is_some_and(|(z, _)| *z);
                    let fields = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter().map(|f| Cow::Borrowed(&f.ty)))
                        .collect();
                    self.enum_fields.insert(name, (derives_zeroize, fields));
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        self.collect_items(inner);
                    }
                }
                Item::Fn(f) if f.sig.ident == "__ex_guard_audit_snippet" => {
                    for stmt in &f.block.stmts {
                        if let syn::Stmt::Item(inner) = stmt {
                            self.collect_items(std::slice::from_ref(inner));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// يعيد النوع الهدف لاسم مستعار محلي (`type Alias = Target;`) إن وُجد.
    #[must_use]
    pub fn resolve_alias(&self, name: &str) -> Option<&Type> {
        self.type_aliases
            .get(strip_raw_ident_str(name))
            .map(Cow::as_ref)
    }

    /// يتحقق مما إذا كان النوع المحلي يشتق `#[derive(ZeroizeOnDrop)]`.
    #[must_use]
    pub fn has_derive_zeroize_on_drop(&self, name: &str) -> bool {
        let key = strip_raw_ident_str(name);
        self.struct_fields.get(key).is_some_and(|(z, _)| *z)
            || self.enum_fields.get(key).is_some_and(|(z, _)| *z)
    }

    /// يعيد حقول بنية أو تعداد محلي بالاسم إن وُجد.
    #[must_use]
    pub fn local_item_fields(&self, name: &str) -> Option<&[Cow<'a, Type>]> {
        let key = strip_raw_ident_str(name);
        self.struct_fields
            .get(key)
            .or_else(|| self.enum_fields.get(key))
            .map(|(_, fields)| fields.as_slice())
    }

    /// يفكّ سلسلة أسماء مستعارة محلية (`type A = B; type B = C;`) بأمان مع كشف الدورات،
    /// ويعيد `None` إذا لم يكن `ty` مسارًا أحادي المقطع لاسم مستعار أو عند اكتشاف دورة.
    pub fn resolve_alias_path<'s>(
        &'s self,
        ty: &Type,
        visiting: &mut HashSet<String>,
    ) -> Option<(String, &'s Type)> {
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_some() || tp.path.segments.len() != 1 {
            return None;
        }
        let name = strip_raw_ident(&tp.path.segments[0].ident);
        let (key, target) = self.type_aliases.get_key_value(&name)?;
        if !visiting.insert(name) {
            return None;
        }
        Some((key.to_owned(), target.as_ref()))
    }

    /// يفكّ أغلفة `Group` و`Paren` والأسماء المستعارة المحلية بأمان ثم يُطبّق `predicate` على النوع النهائي.
    pub fn type_matches_resolved(
        &self,
        ty: &Type,
        visiting: &mut HashSet<String>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<String>) -> bool,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, resolved)) = self.resolve_alias_path(inner, visiting) {
            let ok = self.type_matches_resolved(resolved, visiting, predicate);
            visiting.remove(&alias);
            return ok;
        }
        predicate(inner, visiting)
    }

    /// يفحص نوع الذات المؤهَّلة (`<SelfTy as Trait>::Assoc`) في `TypePath` عبر `type_matches_resolved`.
    pub fn qself_matches(
        &self,
        tp: &syn::TypePath,
        visiting: &mut HashSet<String>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<String>) -> bool,
    ) -> bool {
        tp.qself
            .as_ref()
            .is_some_and(|qs| self.type_matches_resolved(&qs.ty, visiting, predicate))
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
        visiting: &mut HashSet<String>,
        predicate: &mut impl FnMut(&Type, &mut HashSet<String>) -> bool,
    ) -> Option<bool> {
        let key = strip_raw_ident_str(name);
        let fields = self.local_item_fields(key)?;
        if !visiting.insert(key.to_owned()) {
            return Some(false);
        }
        let ok = fields.iter().all(|ft| predicate(ft, visiting));
        visiting.remove(key);
        Some(ok)
    }

    /// يتحقق مما إذا كان النوع يطابق معرّفًا بسيطًا (مثل `u8`) بعد فك `Group`/`Paren` والأسماء المستعارة المحلية.
    pub fn type_is_ident_resolved(
        &self,
        ty: &Type,
        target: &str,
        visiting: &mut HashSet<String>,
    ) -> bool {
        self.type_matches_resolved(ty, visiting, &mut |inner, _| {
            matches!(inner, Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident(target))
        })
    }

    /// يتحقق مما إذا كان النوع يطابق أحد أغلفة الحجب المعلَنة (مباشرةً أو داخل `&`/`Option`/`Box`/`Arc`/`Rc` أو اسم مستعار محلي).
    pub fn type_matches_any_wrapper(
        &self,
        ty: &Type,
        wrappers: &[&str],
        visiting: &mut HashSet<String>,
    ) -> bool {
        self.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
            Type::Reference(tr) => self.type_matches_any_wrapper(&tr.elem, wrappers, v),
            Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
                let id = strip_raw_ident(&last.ident);
                wrappers.contains(&id.as_str())
                    || (matches!(id.as_str(), "Option" | "Box" | "Arc" | "Rc")
                        && matches!(
                            &last.arguments,
                            syn::PathArguments::AngleBracketed(ab)
                                if ab.args.iter().any(|a| matches!(a, syn::GenericArgument::Type(i) if self.type_matches_any_wrapper(i, wrappers, v)))
                        ))
            }
            _ => false,
        })
    }

    /// يبني نسخة مملوكة قابلة للتخبئة داخل `OnceLock` على [`crate::ast::ParsedSource`].
    #[must_use]
    pub fn into_owned(self) -> LocalTypeResolver<'static> {
        LocalTypeResolver {
            type_aliases: self
                .type_aliases
                .into_iter()
                .map(|(k, v)| (k, Cow::Owned(v.into_owned())))
                .collect(),
            struct_fields: self
                .struct_fields
                .into_iter()
                .map(|(k, (z, fs))| {
                    (
                        k,
                        (
                            z,
                            fs.into_iter().map(|t| Cow::Owned(t.into_owned())).collect(),
                        ),
                    )
                })
                .collect(),
            enum_fields: self
                .enum_fields
                .into_iter()
                .map(|(k, (z, fs))| {
                    (
                        k,
                        (
                            z,
                            fs.into_iter().map(|t| Cow::Owned(t.into_owned())).collect(),
                        ),
                    )
                })
                .collect(),
        }
    }
}
