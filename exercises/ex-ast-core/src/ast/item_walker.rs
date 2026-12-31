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
