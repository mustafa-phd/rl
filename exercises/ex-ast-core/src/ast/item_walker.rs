//! المشّاء الموحّد لتوسيع العناصر (`Item::Macro`, `include!`, `#[path = "..."] mod`)
//! وتمرير خرائط الأسماء المستعارة النطاقية (`UseTree::Rename`) عبر جميع المدقّقات
//! عبر [`crate::index::ExpandedFileIndex`] دون أي استدعاء لعملية `rustc` خارجية.

use std::collections::HashMap;
use std::path::Path;

use syn::Item;

use super::source::ParsedSource;

/// الحد الأقصى لعمق التوسيع العودي لملفات `include!` و`#[path = "..."] mod`.
pub(crate) const MAX_FILE_EXPANSION_DEPTH: usize = 16;

/// خيارات التحكم في المشّاء الموحّد لتوسيع العناصر.
#[derive(Clone, Copy, Debug)]
pub struct ItemWalkOptions {
    /// تخطّي العناصر المعلّمة بـ `#[cfg(test)]`.
    pub skip_cfg_test: bool,
    /// النزول إلى العناصر المعلنة داخل كتل الدوال والأساليب (`Stmt::Item` و`Stmt::Macro`).
    pub descend_into_fn_blocks: bool,
}

impl Default for ItemWalkOptions {
    fn default() -> Self {
        Self {
            skip_cfg_test: false,
            descend_into_fn_blocks: true,
        }
    }
}

impl ItemWalkOptions {
    #[must_use]
    pub const fn with_skip_cfg_test(mut self, skip: bool) -> Self {
        self.skip_cfg_test = skip;
        self
    }

    #[must_use]
    pub const fn with_fn_blocks(mut self, descend: bool) -> Self {
        self.descend_into_fn_blocks = descend;
        self
    }
}

/// سياق النطاق الممرّر إلى كل دالة استدعاء عنصر في [`walk_expanded_items`].
pub struct ItemWalkContext<'a> {
    /// خريطة الأسماء المستعارة النطاقية (`UseTree::Rename`) النشطة عند هذا العنصر.
    pub aliases: &'a HashMap<String, Vec<String>>,
    /// جدول الاستيرادات والأسماء المستعارة والاستيراد الشمولي الكامل النشط عند هذا العنصر.
    pub use_table: &'a crate::index::UseAliasTable,
    /// معرّف النطاق الفريد (ملف / وحدة `mod` / كتلة دالة).
    /// تشترك عناصر `include!` و`Item::Macro` في `scope_id` النطاق الحاوي لها.
    pub scope_id: usize,
    /// معرّف النطاق الأب إن وُجد.
    pub parent_scope_id: Option<usize>,
    /// هل العنصر داخل وحدة `mod` غير `sealed`/`private`؟
    pub in_non_sealed_mod: bool,
    /// هل العنصر داخل وحدة `mod sealed` أو `mod private`؟
    pub in_sealed_mod: bool,
    /// اسم الوحدة المختومة المباشرة (`Some("sealed")` أو `Some("private")`) إن كان العنصر داخلها.
    pub sealed_mod_kind: Option<&'static str>,
    /// مسار الملف المصدري الحالي (إن وُجد).
    #[allow(dead_code)]
    pub current_file: Option<&'a Path>,
    /// مسار الوحدات المعجمي المتداخل الحالي (`mod a { mod b { ... } }` -> `["a", "b"]`).
    pub mod_path: &'a [String],
    /// هل العنصر مُعلَن داخل كتلة دالة (`Stmt::Item` / `Stmt::Macro`)؟
    pub in_fn_block: bool,
}

/// يجتاز جميع العناصر في [`ParsedSource`] عبر [`crate::index::ExpandedFileIndex`]
/// (توسيع `Item::Macro` و`include!` و`#[path = "..."] mod` وكتل التعابير مرة واحدة)
/// وتمرير خريطة الأسماء المستعارة النطاقية (`UseTree::Rename`) إلى `visitor` دون نسخ `syn::File`.
pub fn walk_expanded_items<'a, F>(
    parsed: &'a ParsedSource,
    options: ItemWalkOptions,
    visitor: &mut F,
) where
    F: FnMut(&'a Item, &ItemWalkContext<'a>),
{
    parsed.expanded_index(options.skip_cfg_test).visit(
        parsed,
        options.descend_into_fn_blocks,
        visitor,
    );
}

/// تمثيل موحّد صفري التخصيص لاستدعاء أسلوب (`recv.m(args...)`) أو استدعاء UFCS
/// (`Type::m(recv, args...)` / `<Type as Trait>::m(recv, args...)`) مع مقارنة معرّفات خام آمنة.
pub struct NormalizedCall<'a> {
    /// معرّف الأسلوب أو الدالة الأخيرة في المسار.
    pub method: &'a syn::Ident,
    /// تعبير المستقبِل (`recv`).
    pub receiver: &'a syn::Expr,
    /// هل الاستدعاء بصيغة UFCS (`Expr::Call`)؟
    pub is_ufcs: bool,
    /// المسار الكامل في حالة UFCS (أو `None` لاستدعاء أسلوب مباشر).
    pub path: Option<&'a syn::Path>,
    args: &'a syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>,
    arg_offset: usize,
}

impl<'a> NormalizedCall<'a> {
    /// عدد الوسائط بعد المستقبِل.
    #[must_use]
    #[inline]
    pub fn arg_len(&self) -> usize {
        self.args.len().saturating_sub(self.arg_offset)
    }

    /// يعيد الوسيط رقم `idx` بعد المستقبِل (إن وُجد).
    #[must_use]
    #[inline]
    pub fn arg(&self, idx: usize) -> Option<&'a syn::Expr> {
        self.args.get(self.arg_offset.checked_add(idx)?)
    }

    /// مكرّر فوق الوسائط بعد المستقبِل دون أي تخصيص.
    #[inline]
    pub fn args_iter(&self) -> impl Iterator<Item = &'a syn::Expr> + 'a {
        self.args.iter().skip(self.arg_offset)
    }

    /// يتحقق من مطابقة اسم الأسلوب عبر [`crate::shared::ident_eq_raw`].
    #[must_use]
    #[inline]
    pub fn method_eq(&self, name: &str) -> bool {
        crate::shared::ident_eq_raw(self.method, name)
    }

    /// يتحقق من انتماء اسم الأسلوب إلى قائمة أسماء عبر [`crate::shared::ident_in_raw`].
    #[must_use]
    #[inline]
    pub fn method_in(&self, names: &[&str]) -> bool {
        crate::shared::ident_in_raw(self.method, names)
    }
}

/// يطبّع تعبير [`syn::Expr`] إلى [`NormalizedCall`] سواء كان استدعاء أسلوب (`recv.m(args...)`)
/// أو استدعاء UFCS (`Type::m(recv, args...)` أو `<Type as Trait>::m(recv, args...)`).
#[must_use]
pub fn normalize_method_or_ufcs_call(expr: &syn::Expr) -> Option<NormalizedCall<'_>> {
    match crate::shared::unwrap_expr_parens_groups(expr) {
        syn::Expr::MethodCall(mc) => Some(NormalizedCall {
            method: &mc.method,
            receiver: &mc.receiver,
            is_ufcs: false,
            path: None,
            args: &mc.args,
            arg_offset: 0,
        }),
        syn::Expr::Call(ec) => {
            let syn::Expr::Path(ep) = crate::shared::unwrap_expr_parens_groups(&ec.func) else {
                return None;
            };
            if ep.path.segments.len() < 2 && ep.qself.is_none() {
                return None;
            }
            let receiver = ec.args.first()?;
            let method = &ep.path.segments.last()?.ident;
            Some(NormalizedCall {
                method,
                receiver,
                is_ufcs: true,
                path: Some(&ep.path),
                args: &ec.args,
                arg_offset: 1,
            })
        }
        _ => None,
    }
}
