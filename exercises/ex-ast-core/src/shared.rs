//! دوال مساعدة مشتركة موحّدة تُستخدم عبر `ex-guard-kit` و`ex-guard-audit`
//! لمنع التكرار الحرفي بين وحدات التدقيق البنيوي.

use std::collections::{HashMap, HashSet};

use syn::{Attribute, Item, Type};

use crate::ast::{attrs_is_false_in_prod, attrs_is_test_only};

/// يعيد شريحة السمات (`#[...]`) المرفقة بعنصر `syn::Item`.
#[must_use]
pub fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

/// يتحقق مما إذا كانت السمات تحتوي سمة اختبار مثل `#[test]` أو `#[tokio::test]`.
#[must_use]
pub fn attrs_have_test_fn_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

/// يتحقق مما إذا كان العنصر مخصّصًا للاختبار فقط أو مستبعَدًا في الإنتاج.
#[must_use]
pub fn item_is_skipped_in_prod(item: &Item) -> bool {
    let attrs = item_attrs(item);
    attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)
}

/// يتجوّل عبر العناصر الإنتاجية على مستوى الوحدات (`Item::Mod`) دون الدخول داخل أجسام الدوال،
/// مع تخطّي العناصر الموسومة بـ `#[cfg(test)]` أو `#[test]` أو شروط `cfg` كاذبة في الإنتاج.
pub fn visit_prod_mod_items(items: &[Item], f: &mut impl FnMut(&Item)) {
    for item in items {
        if item_is_skipped_in_prod(item) {
            continue;
        }
        f(item);
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            visit_prod_mod_items(inner, f);
        }
    }
}

/// يستخرج المعرّف الأخير من نوع مساري بعد فك أغلفة `Group` و`Paren` فقط (دون فك المراجع `&T`).
#[must_use]
pub fn last_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => last_type_ident(&g.elem),
        Type::Paren(p) => last_type_ident(&p.elem),
        Type::Path(tp) => {
            let len = tp.path.segments.len();
            (len > 0).then(|| &tp.path.segments[len - 1].ident)
        }
        _ => None,
    }
}

/// يستخرج المعرّف الأخير من نوع مساري بعد فك أغلفة `Group` و`Paren` والمراجع `&T`/`&mut T`.
#[must_use]
pub fn extract_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => extract_type_ident(&g.elem),
        Type::Paren(p) => extract_type_ident(&p.elem),
        Type::Reference(r) => extract_type_ident(&r.elem),
        Type::Path(tp) => {
            let len = tp.path.segments.len();
            (len > 0).then(|| &tp.path.segments[len - 1].ident)
        }
        _ => None,
    }
}

/// يحسب حدود البايتات `(start, end)` لكل سطر (دون محرف نهاية السطر `\n`/`\r\n`).
#[must_use]
pub fn compute_line_ranges(src: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            ranges.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        let end = if bytes.len() > start && bytes[bytes.len() - 1] == b'\r' {
            bytes.len() - 1
        } else {
            bytes.len()
        };
        ranges.push((start, end));
    }
    ranges
}

/// يحوّل `(line_1based, col_0based_chars)` من `proc-macro2` إلى إزاحة بايت في `raw_src`.
#[must_use]
pub fn line_col_to_byte(
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    line_1based: usize,
    col_0based: usize,
) -> Option<usize> {
    if line_1based == 0 || line_1based > line_ranges.len() {
        return None;
    }
    let (line_start, line_end) = line_ranges[line_1based - 1];
    let line_str = &raw_src[line_start..line_end];
    let mut offset = line_start;
    for (idx, ch) in line_str.chars().enumerate() {
        if idx == col_0based {
            return Some(offset);
        }
        offset += ch.len_utf8();
    }
    Some(line_end)
}

/// يحسب إزاحة بايت بداية كل سطر في `src`.
#[must_use]
pub fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

/// يحوّل `proc_macro2::LineColumn` إلى إزاحة بايت محصورة ضمن `0..=src.len()`.
#[must_use]
pub fn line_col_to_byte_clamped(
    src: &str,
    line_starts: &[usize],
    lc: proc_macro2::LineColumn,
) -> usize {
    let line_idx = lc.line.saturating_sub(1);
    let Some(&base) = line_starts.get(line_idx) else {
        return src.len();
    };
    let rest = &src[base..];
    let mut offset = 0usize;
    for (ci, ch) in rest.chars().enumerate() {
        if ci >= lc.column {
            break;
        }
        offset += ch.len_utf8();
    }
    (base + offset).min(src.len())
}

/// يتحقق من احتواء `haystack` على `needle` بمقارنة ASCII غير حساسة لحالة الأحرف دون أي تخصيصات.
#[must_use]
pub fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nb = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

/// يزيل بادئة المعرّف الخام `r#` من سلسلة معرّف Rust إن وُجدت.
#[must_use]
pub fn strip_raw_ident_str(ident: &str) -> &str {
    ident.strip_prefix("r#").unwrap_or(ident)
}

/// يعيد اسم المعرّف بعد إزالة بادئة المعرّف الخام `r#` إن وُجدت.
#[must_use]
pub fn strip_raw_ident(ident: &syn::Ident) -> String {
    let raw = ident.to_string();
    strip_raw_ident_str(&raw).to_owned()
}

fn attrs_have_derive_ident(attrs: &[Attribute], target: &str) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|nested| {
            if nested
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == target)
            {
                found = true;
            }
            Ok(())
        });
        found
    })
}

/// محلّل محلي موحّد للأسماء المستعارة (`Item::Type`) وحقول البنى والتعدادات المحلية مع كشف الدورات.
#[derive(Default)]
pub struct LocalTypeResolver<'a> {
    type_aliases: HashMap<String, &'a Type>,
    struct_fields: HashMap<String, (bool, Vec<&'a Type>)>,
    enum_fields: HashMap<String, (bool, Vec<&'a Type>)>,
}

impl<'a> LocalTypeResolver<'a> {
    /// يبني محلّلًا من شجرة `syn::File` مع تخطّي عناصر الاختبار والعناصر المستبعَدة في الإنتاج.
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
                        .insert(strip_raw_ident(&ty_item.ident), &ty_item.ty);
                }
                Item::Struct(st) => {
                    let name = strip_raw_ident(&st.ident);
                    let derives_zeroize = attrs_have_derive_ident(&st.attrs, "ZeroizeOnDrop")
                        || self.struct_fields.get(&name).is_some_and(|(z, _)| *z);
                    let fields: Vec<&'a Type> = st.fields.iter().map(|f| &f.ty).collect();
                    self.struct_fields.insert(name, (derives_zeroize, fields));
                }
                Item::Enum(en) => {
                    let name = strip_raw_ident(&en.ident);
                    let derives_zeroize = attrs_have_derive_ident(&en.attrs, "ZeroizeOnDrop")
                        || self.enum_fields.get(&name).is_some_and(|(z, _)| *z);
                    let fields: Vec<&'a Type> = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter().map(|f| &f.ty))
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
    pub fn resolve_alias(&self, name: &str) -> Option<&'a Type> {
        self.type_aliases.get(strip_raw_ident_str(name)).copied()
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
    pub fn local_item_fields(&self, name: &str) -> Option<&[&'a Type]> {
        let key = strip_raw_ident_str(name);
        self.struct_fields
            .get(key)
            .or_else(|| self.enum_fields.get(key))
            .map(|(_, fields)| fields.as_slice())
    }

    /// يفكّ سلسلة أسماء مستعارة محلية (`type A = B; type B = C;`) بأمان مع كشف الدورات،
    /// ويعيد `None` إذا لم يكن `ty` مسارًا أحادي المقطع لاسم مستعار أو عند اكتشاف دورة.
    pub fn resolve_alias_path<'b>(
        &self,
        ty: &'b Type,
        visiting: &mut HashSet<String>,
    ) -> Option<(String, &'a Type)> {
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_some() || tp.path.segments.len() != 1 {
            return None;
        }
        let name = strip_raw_ident(&tp.path.segments[0].ident);
        let (key, &target) = self.type_aliases.get_key_value(&name)?;
        if !visiting.insert(name) {
            return None;
        }
        Some((key.to_owned(), target))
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
}

/// يفكّ أغلفة `Type::Group` و`Type::Paren` المتداخلة حول نوع `syn::Type`.
#[must_use]
pub fn unwrap_type_parens_groups(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

/// يفكّ أغلفة `Group` و`Paren` و`Reference` و`Unary(Deref)` المتداخلة حول تعبير `syn::Expr`.
#[must_use]
pub fn unwrap_expr(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

/// يستخرج المعرّف الوحيد البسيط من نمط `syn::Pat` (مع فك `Type`/`Paren`) وإشارة قابلية التعديل `mut`.
#[must_use]
pub fn pat_single_ident(mut pat: &syn::Pat) -> Option<(&syn::Ident, bool)> {
    loop {
        match pat {
            syn::Pat::Type(pt) => pat = &pt.pat,
            syn::Pat::Paren(pp) => pat = &pp.pat,
            syn::Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                return Some((&pi.ident, pi.mutability.is_some()));
            }
            _ => return None,
        }
    }
}

/// يتحقق مما إذا كان النوع يطابق معرّفًا بسيطًا (أو اسمًا مستعارًا عبر `use`) بعد فك `Group`/`Paren`.
#[must_use]
pub fn type_is_ident_with_aliases(
    ty: &Type,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    match unwrap_type_parens_groups(ty) {
        Type::Path(tp) if tp.qself.is_none() => tp.path.segments.last().is_some_and(|seg| {
            let name = strip_raw_ident(&seg.ident);
            name == target
                || (tp.path.segments.len() == 1
                    && crate::ast::alias_resolves_to(&name, target, aliases))
        }),
        _ => false,
    }
}

/// ينسّق تمثيل نوع `syn::Type` بصورة مدمجة خالية من المسافات الزائدة حول `<` و`>` و`::` و`(` و`)`.
pub fn compact_type_display(ty: &Type) -> String {
    use quote::ToTokens;
    let raw = ty.to_token_stream().to_string();
    raw.replace(" < ", "<")
        .replace(" >", ">")
        .replace(" , ", ", ")
        .replace(" :: ", "::")
        .replace("( ", "(")
        .replace(" )", ")")
}
