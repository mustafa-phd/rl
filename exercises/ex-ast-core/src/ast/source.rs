//! المحلّل الرئيسي (`ParsedSource`) وكتلة التحليل المستقلة (`ParsedBlock`)
//! واستعلامات الدوال والسمات والـ `use` والماكرو والاستدعاءات وStrict Provenance.

mod cache;
mod callable_index;
mod queries;

use cache::{
    ExpandedIndexCache, PARSED_SOURCE_CACHE, ParsedAst, SourceCacheKey, hash_source,
    infer_crate_root_from_canonical,
};
pub use cache::{FilteredAstView, MAX_CACHED_SOURCES};
pub use callable_index::{CallableIndex, CallableKind, CallableRef};

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use syn::{Block, File, ForeignItem, ImplItem, Item, Meta};

use super::aliases::{
    collect_prod_use_aliases, collect_use_aliases, collect_use_tree_aliases_for_path, ident_eq,
    ident_matches_with_aliases, use_tree_imports_forbidden_file_inclusion, walk_use_tree_glob,
    walk_use_tree_prefix,
};
use super::attrs::{
    attr_matches_unsafe, attr_structurally_eq, foreign_verbatim_is_safe_fn, meta_allows_lint,
    meta_structurally_eq, parse_expected_inner_attr, parse_expected_outer_attr,
};
use super::cfg::{
    CfgPolarity, any_effective_meta_with_polarity, normalize_block_cfg, normalize_file_cfg,
    validate_file_cfg,
};
use super::fn_body::FnBody;
use super::impl_query::ImplQuery;
use super::macro_index::MacroIndex;
use super::macros::{
    macro_rules_tokens_arm_precedes_catchall, token_stream_contains_sequence,
    tokens_contain_lit_str,
};
use super::pat_expr::{pat_is_wildcard, path_ends_with, path_starts_with};
#[cfg(feature = "taint")]
use super::taint::has_short_circuit_on_tainted_bindings_with_source;
use super::walker::{
    AstEvent, any_in_file, collect_fns_in_file, collect_inherent_impls_in_file,
    count_calls_in_file, expr_contains_ident, find_drop_impl_in_file, has_other_drop_impl_in_file,
};

static PARSE_CALL_COUNT: AtomicU64 = AtomicU64::new(0);

/// تمثيل مصدري مُحلَّل عبر `syn` 2 مع تجريد عناصر `#[cfg(test)]` ومدعوم بـ `Rc` للاستنساخ الصفري.
#[derive(Clone)]
pub struct ParsedSource {
    ast: Rc<ParsedAst>,
    source_path: Option<PathBuf>,
    crate_root: Option<PathBuf>,
    expanded_index: Rc<ExpandedIndexCache>,
}

pub(crate) use queries::item_use_reexports_sealed;

/// غلاف مالك لمقطع جمل أو كتلة `{ ... }` مستقلة (مفيد للاختبارات الذاتية للعيّنات الجزئية).
pub struct ParsedBlock {
    block: Block,
}

impl ParsedBlock {
    /// يحلّل مقطع جمل أو كتلة `{ ... }` مباشرةً إلى `ParsedBlock`.
    pub fn parse(raw_stmts: &str) -> Result<Self, String> {
        let trimmed = raw_stmts.trim();
        let wrapped = if trimmed.starts_with('{') && trimmed.ends_with('}') {
            trimmed.to_string()
        } else {
            format!("{{{raw_stmts}}}")
        };
        let mut block = syn::parse_str::<Block>(&wrapped)
            .map_err(|err| format!("فشل تحليل كتلة Rust عبر syn: {err}"))?;
        normalize_block_cfg(&mut block, false)?;
        Ok(Self { block })
    }

    /// يعيد عرضًا مستعارًا `FnBody<'_>` فوق الكتلة المحلَّلة دون أي نسخ للـ AST.
    pub fn as_body(&self) -> FnBody<'_> {
        FnBody {
            vis: None,
            sig: None,
            attrs: &[],
            block: &self.block,
        }
    }
}

impl ParsedSource {
    /// يحلّل شيفرة Rust 2024 مرة واحدة ويرفض تقسيمات `#[cfg(not(test))]` وعناصر `#[cfg(test)]`
    /// التي تظلّل رموزًا إنتاجية، ثم يجرّد وحدات الاختبار المشروعة (مثل `#[cfg(test)] mod tests`).
    pub fn parse(raw_src: &str) -> Result<Self, String> {
        Self::parse_with_cfg_policy(raw_src, false)
    }

    /// يحلّل ملف تدريب يُترجَم داخل سائق اختبار بـ `--cfg test` حيث تُستبدل وحدات `#[cfg(not(test))]`
    /// بنسخة السائق، مع الاستمرار في تجريد `#[cfg(test)]` ومنع تظليل الرموز الإنتاجية.
    pub fn parse_for_test_harness_drill(raw_src: &str) -> Result<Self, String> {
        Self::parse_with_cfg_policy(raw_src, true)
    }

    /// الحد الأقصى لعدد المصادر المخبّأة محليًا للخيط داخل `PARSED_SOURCE_CACHE`.
    pub const MAX_CACHED_SOURCES: usize = MAX_CACHED_SOURCES;

    /// يحلّل شيفرة Rust 2024 ويعيد مقبضًا مشتركًا `Rc<ParsedSource>` من الذاكرة المخبّأة المحلية
    /// للخيط دون استنساخ `Option<PathBuf>` عند الإصابة.
    pub fn parse_cached_rc(raw_src: &str) -> Result<Rc<Self>, String> {
        let key = SourceCacheKey {
            content_hash: hash_source(raw_src),
            len: raw_src.len(),
        };

        if let Some(hit) = PARSED_SOURCE_CACHE.with(|cache| cache.borrow().get(key, raw_src)) {
            return Ok(hit);
        }

        let parsed = Rc::new(Self::parse_with_cfg_policy(raw_src, false)?);
        PARSED_SOURCE_CACHE.with(|cache| {
            cache.borrow_mut().insert(key, raw_src, Rc::clone(&parsed));
        });
        Ok(parsed)
    }

    /// يحلّل شيفرة Rust 2024 مع ذاكرة تخبئة محدودة محلية للخيط (`thread_local` + `Rc`)
    /// مفهرسة ببصمة المحتوى ومطابقة المصدر الحرفية وبسعة قصوى [`Self::MAX_CACHED_SOURCES`]
    /// مع إخلاء حتمي بزمن ثابت `O(1)` عبر `VecDeque` + `HashMap`.
    pub fn parse_cached(raw_src: &str) -> Result<Self, String> {
        let cached = Self::parse_cached_rc(raw_src)?;
        Ok(Self {
            ast: Rc::clone(&cached.ast),
            source_path: None,
            crate_root: None,
            expanded_index: Rc::clone(&cached.expanded_index),
        })
    }

    /// يحلّل شيفرة Rust 2024 عبر الذاكرة المخبّأة للخيط أو يذعر برسالة واضحة عند فشل التحليل.
    #[expect(
        clippy::panic,
        reason = "explicit parse_cached_or_panic API for test harnesses and drill assertions"
    )]
    pub fn parse_cached_or_panic(raw_src: &str) -> Self {
        Self::parse_cached(raw_src).unwrap_or_else(|err| panic!("{err}"))
    }

    /// يحلّل شيفرة Rust 2024 كاملة مع الإبقاء على جميع العناصر بما فيها `#[cfg(test)]`
    /// و`#[cfg(...)]` دون تجريد (مخصّص لتدقيق سلامة `unsafe` الشامل بغضّ النظر عن شروط الترجمة).
    pub fn parse_preserving_tests(raw_src: &str) -> Result<Self, String> {
        PARSE_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self {
            ast: Rc::new(ParsedAst::new(raw_src, file, use_aliases)),
            source_path: None,
            crate_root: None,
            expanded_index: Rc::new(ExpandedIndexCache::default()),
        })
    }

    /// يحلّل شيفرة Rust 2024 مع ربط مسار الملف المصدري وجذر الحزمة لتوسيع `include!` و`#[path = ...]`.
    pub fn parse_with_path(path: impl Into<PathBuf>, raw_src: &str) -> Result<Self, String> {
        let parsed = Self::parse(raw_src)?;
        Ok(parsed.with_source_path(path))
    }

    /// يحلّل شيفرة Rust 2024 مع الإبقاء على `#[cfg(test)]` وربط مسار الملف المصدري وجذر الحزمة.
    pub fn parse_preserving_tests_with_path(
        path: impl Into<PathBuf>,
        raw_src: &str,
    ) -> Result<Self, String> {
        let parsed = Self::parse_preserving_tests(raw_src)?;
        Ok(parsed.with_source_path(path))
    }

    /// يعيد نسخة من [`ParsedSource`] مربوطة بمسار ملف مصدري (يُستنتج جذر الحزمة تلقائيًا من أقرب `Cargo.toml`).
    #[must_use]
    pub fn with_source_path(mut self, path: impl Into<PathBuf>) -> Self {
        let path_buf = path.into();
        let canonical_source = path_buf.canonicalize().unwrap_or(path_buf);
        let crate_root = infer_crate_root_from_canonical(&canonical_source);
        self.source_path = Some(canonical_source);
        self.crate_root = crate_root;
        self.expanded_index = Rc::new(ExpandedIndexCache::default());
        self
    }

    /// يعيد نسخة من [`ParsedSource`] مربوطة بمسار ملف مصدري وجذر حزمة صريحين.
    #[must_use]
    pub fn with_source_and_crate_root(
        mut self,
        source_path: impl Into<PathBuf>,
        crate_root: Option<PathBuf>,
    ) -> Self {
        let path_buf = source_path.into();
        let canonical_source = path_buf.canonicalize().unwrap_or(path_buf);
        let canonical_root = crate_root.map(|r| r.canonicalize().unwrap_or(r));
        self.source_path = Some(canonical_source);
        self.crate_root = canonical_root;
        self.expanded_index = Rc::new(ExpandedIndexCache::default());
        self
    }

    /// يبني عرضًا قرائيًا صفري النسخ ([`FilteredAstView`]) فوق الشجرة المحلَّلة مسبقًا،
    /// يتحقق من سياسة رفض `#[cfg(not(test))]` ومنع تظليل الرموز الإنتاجية دون استنساخ `syn::File`.
    pub fn filtered_prod_view(&self) -> Result<FilteredAstView<'_>, String> {
        validate_file_cfg(&self.ast.file, false)?;
        let use_aliases = collect_prod_use_aliases(&self.ast.file);
        Ok(FilteredAstView {
            file: &self.ast.file,
            use_aliases: Cow::Owned(use_aliases),
            cached_resolver: Some(self.local_type_resolver()),
            parsed: Some(self),
        })
    }

    fn parse_with_cfg_policy(raw_src: &str, allow_cfg_not_test: bool) -> Result<Self, String> {
        PARSE_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        normalize_file_cfg(&mut file, allow_cfg_not_test)?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self {
            ast: Rc::new(ParsedAst::new(raw_src, file, use_aliases)),
            source_path: None,
            crate_root: None,
            expanded_index: Rc::new(ExpandedIndexCache::default()),
        })
    }

    /// يعيد عدد مرات استدعاء `syn::parse_file` التراكمي في هذه العملية (مخصص لاختبارات الانحدار).
    #[doc(hidden)]
    pub fn __parse_call_count() -> u64 {
        PARSE_CALL_COUNT.load(Ordering::Relaxed)
    }

    /// يعيد عدد الإدخالات الحالية في ذاكرة التخبئة المحلية للخيط (مخصص لاختبارات الانحدار).
    #[doc(hidden)]
    pub fn __cache_len() -> usize {
        PARSED_SOURCE_CACHE.with(|cache| cache.borrow().len())
    }

    /// يفرغ ذاكرة التخبئة المحلية للخيط (مخصص لاختبارات الانحدار الحتمية).
    #[doc(hidden)]
    pub fn __clear_cache() {
        PARSED_SOURCE_CACHE.with(|cache| cache.borrow_mut().clear());
    }

    /// يحلّل شيفرة Rust 2024 أو يذعر برسالة واضحة عند فشل التحليل.
    #[expect(
        clippy::panic,
        reason = "explicit parse_or_panic API for test harnesses and drill assertions"
    )]
    pub fn parse_or_panic(raw_src: &str) -> Self {
        Self::parse(raw_src).unwrap_or_else(|err| panic!("{err}"))
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` المجرّدة من `#[cfg(test)]`.
    pub fn file(&self) -> &File {
        &self.ast.file
    }

    pub fn use_aliases(&self) -> &HashMap<String, Vec<String>> {
        &self.ast.use_aliases
    }

    /// يعيد `true` إذا كان النص المصدري قد يحتوي رموز SLSA/إثبات مصدر/تجاوز توقيع (مرشّح معجمي سريع).
    #[must_use]
    pub fn may_have_slsa_tokens(&self) -> bool {
        self.ast.may_have_slsa_tokens
    }

    /// يعيد فهرس تعريفات `macro_rules!` المبني كسولًا والمشترك عبر `Rc<ParsedAst>`.
    pub fn macro_index(&self) -> &MacroIndex {
        self.ast
            .macro_index
            .get_or_init(|| MacroIndex::from_file(&self.ast.file))
    }

    /// يعيد محلّل الأنواع المحلية المبني كسولًا لمرة واحدة والمخبّأ عبر `OnceLock`.
    #[must_use]
    pub fn local_type_resolver(&self) -> &crate::shared::LocalTypeResolver<'static> {
        self.ast.local_type_resolver.get_or_init(|| {
            crate::shared::LocalTypeResolver::from_file(&self.ast.file).into_owned()
        })
    }

    /// يعيد فهرس الدوال والأساليب القابلة للاستدعاء المبني كسولًا لمرة واحدة والمخبّأ عبر `OnceLock`.
    #[must_use]
    pub fn callable_index(&self) -> &CallableIndex {
        self.ast
            .callable_index
            .get_or_init(|| CallableIndex::build(&self.ast.file))
    }

    /// يسترجع جميع العناصر الإنتاجية القابلة للاستدعاء التي تحمل الاسم `name` بزمن `O(1)`.
    pub fn callables_named(&self, name: &str) -> impl Iterator<Item = CallableRef<'_>> + '_ {
        self.callable_index().resolve_by_name(self.file(), name)
    }

    /// يعيد الفهرس الموسّع أحادي التمريرة المبني كسولًا لمرة واحدة لكل `(ParsedSource, skip_cfg_test)`.
    #[must_use]
    pub fn expanded_index(&self, skip_cfg_test: bool) -> &crate::index::ExpandedFileIndex {
        let slot = if skip_cfg_test {
            &self.expanded_index.skip_cfg_test
        } else {
            &self.expanded_index.all
        };
        slot.get_or_init(|| crate::index::ExpandedFileIndex::build(self, skip_cfg_test))
    }

    /// يخزّن أو يعيد نتيجة تدقيق خارجية مخبّأة كسولًا ومرتبطة بهذه الشجرة المحلَّلة.
    pub fn cached_ext<T: Send + Sync + 'static>(&self, init: impl FnOnce() -> T) -> Option<&T> {
        self.ast
            .ext_cache
            .get_or_init(|| Box::new(init()))
            .downcast_ref::<T>()
    }

    pub(crate) fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    pub(crate) fn crate_root(&self) -> Option<&Path> {
        self.crate_root.as_deref()
    }

    /// يستخرج جميع تعريفات `fn <name>` الإنتاجية (سواءً دوال حرة أو أساليب داخل `impl` أو `mod` أو `trait`).
    pub fn fn_bodies(&self, name: &str) -> Vec<FnBody<'_>> {
        collect_fns_in_file(self.file(), name)
    }

    /// يستخرج أول تعريف إنتاجي للدالة `fn <name>`.
    pub fn fn_body(&self, name: &str) -> Option<FnBody<'_>> {
        self.fn_bodies(name).into_iter().next()
    }

    fn select_unique_body<'a>(
        bodies: Vec<FnBody<'a>>,
        kind_nom: &str,
        kind_for: &str,
        symbol: &str,
        file_label: &str,
    ) -> Result<FnBody<'a>, String> {
        match bodies.as_slice() {
            [] => Err(format!(
                "تعذّر استخراج جسم {kind_nom} `{symbol}` من `{file_label}`."
            )),
            [only] => Ok(*only),
            _ => Err(format!(
                "انتهاك بنية `{file_label}`: وُجدت {} تعريفات إنتاجية {kind_for} `{symbol}`؛ يُمنع إضافة تعريفات وهمية مكرّرة للتحايل على فحص البنية.",
                bodies.len()
            )),
        }
    }

    /// يستخرج تعريفًا إنتاجيًا وحيدًا للدالة `fn <name>` ويرفض التعريفات الوهمية المكرّرة.
    pub fn unique_fn_body(&self, file_label: &str, fn_name: &str) -> Result<FnBody<'_>, String> {
        Self::select_unique_body(
            self.fn_bodies(fn_name),
            "الدالة",
            "للدالة",
            fn_name,
            file_label,
        )
    }

    /// يستخرج جميع تعريفات أسلوب محدّد داخل جميع كتل `impl <type_name>` الذاتية.
    pub fn method_bodies(&self, type_name: &str, method_name: &str) -> Vec<FnBody<'_>> {
        let mut out = Vec::new();
        for imp in self.inherent_impls(type_name) {
            for item in &imp.item.items {
                if let ImplItem::Fn(m) = item
                    && ident_eq(&m.sig.ident, method_name)
                {
                    out.push(FnBody {
                        vis: Some(&m.vis),
                        sig: Some(&m.sig),
                        attrs: &m.attrs,
                        block: &m.block,
                    });
                }
            }
        }
        out
    }

    /// يستخرج جسم أسلوب محدّد داخل `impl <type_name>`.
    pub fn method_body(&self, type_name: &str, method_name: &str) -> Option<FnBody<'_>> {
        self.method_bodies(type_name, method_name)
            .into_iter()
            .next()
    }

    /// يستخرج تعريفًا إنتاجيًا وحيدًا للأسلوب `<type_name>::<method_name>` ويرفض التعريفات المكرّرة.
    pub fn unique_method_body(
        &self,
        file_label: &str,
        type_name: &str,
        method_name: &str,
    ) -> Result<FnBody<'_>, String> {
        let symbol = format!("{type_name}::{method_name}");
        Self::select_unique_body(
            self.method_bodies(type_name, method_name),
            "الأسلوب",
            "للأسلوب",
            &symbol,
            file_label,
        )
    }
}
