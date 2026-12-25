//! المحلّل الرئيسي (`ParsedSource`) وكتلة التحليل المستقلة (`ParsedBlock`)
//! واستعلامات الدوال والسمات والـ `use` والماكرو والاستدعاءات وStrict Provenance.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use syn::{Block, File, ForeignItem, ImplItem, Item, Meta, Visibility};

use super::aliases::{
    collect_prod_use_aliases, collect_use_aliases, collect_use_tree_aliases_for_path,
    walk_use_tree_glob, walk_use_tree_prefix,
};
use super::attrs::{
    attr_matches_unsafe, attr_structurally_eq, foreign_verbatim_is_safe_fn, meta_allows_lint,
    meta_structurally_eq, parse_expected_inner_attr, parse_expected_outer_attr,
};
use super::cfg::{
    CfgPolarity, any_effective_meta_with_polarity, attrs_is_false_in_prod, normalize_block_cfg,
    normalize_file_cfg, validate_file_cfg,
};
use super::fn_body::FnBody;
use super::impl_query::ImplQuery;
use super::macros::{
    macro_rules_tokens_arm_precedes_catchall, token_stream_contains_sequence,
    tokens_contain_lit_str,
};
use super::pat_expr::{pat_is_wildcard, path_ends_with, path_starts_with};
use super::taint::has_short_circuit_on_tainted_bindings_with_source;
use super::walker::{
    AstEvent, any_in_file, collect_fns_in_file, collect_inherent_impls_in_file,
    count_calls_in_file, expr_contains_ident, find_drop_impl_in_file, has_other_drop_impl_in_file,
};

static PARSE_CALL_COUNT: AtomicU64 = AtomicU64::new(0);
static FILE_CLONE_COUNT: AtomicU64 = AtomicU64::new(0);

/// الحد الأقصى لعدد المصادر المخبّأة محليًا للخيط داخل `PARSED_SOURCE_CACHE`.
pub const MAX_CACHED_SOURCES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct SourceCacheKey {
    content_hash: u64,
    len: usize,
}

struct SourceCacheEntry {
    raw_src: Rc<str>,
    parsed: ParsedSource,
}

#[derive(Default)]
struct BoundedSourceCache {
    order: VecDeque<SourceCacheKey>,
    entries: HashMap<SourceCacheKey, VecDeque<SourceCacheEntry>>,
    len: usize,
}

impl BoundedSourceCache {
    fn get(&self, key: SourceCacheKey, raw_src: &str) -> Option<ParsedSource> {
        self.entries
            .get(&key)
            .and_then(|bucket| {
                bucket
                    .iter()
                    .find(|entry| entry.raw_src.as_ref() == raw_src)
            })
            .map(|entry| entry.parsed.clone())
    }

    fn insert(&mut self, key: SourceCacheKey, raw_src: &str, parsed: ParsedSource) {
        while self.len >= MAX_CACHED_SOURCES {
            let Some(oldest_key) = self.order.pop_front() else {
                break;
            };
            if let Some(bucket) = self.entries.get_mut(&oldest_key) {
                if bucket.pop_front().is_some() {
                    self.len -= 1;
                }
                if bucket.is_empty() {
                    self.entries.remove(&oldest_key);
                }
            }
        }
        self.order.push_back(key);
        self.entries
            .entry(key)
            .or_default()
            .push_back(SourceCacheEntry {
                raw_src: Rc::from(raw_src),
                parsed,
            });
        self.len += 1;
    }

    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.order.clear();
        self.entries.clear();
        self.len = 0;
    }
}

thread_local! {
    static PARSED_SOURCE_CACHE: RefCell<BoundedSourceCache> =
        RefCell::new(BoundedSourceCache::default());
}

fn hash_source(raw_src: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    raw_src.hash(&mut hasher);
    hasher.finish()
}

struct ParsedSourceInner {
    file: File,
    use_aliases: HashMap<String, Vec<String>>,
}

/// تمثيل مصدري مُحلَّل عبر `syn` 2 مع تجريد عناصر `#[cfg(test)]` ومدعوم بـ `Rc` للاستنساخ الصفري.
#[derive(Clone)]
pub struct ParsedSource {
    inner: Rc<ParsedSourceInner>,
}

/// عرض قرائي صفري النسخ لشجرة `syn::File` يتخطى عناصر `#[cfg(test)]` ويرفض `#[cfg(not(test))]`
/// دون استنساخ شجرة `syn::File`.
pub struct FilteredAstView<'a> {
    file: &'a File,
    use_aliases: Cow<'a, HashMap<String, Vec<String>>>,
}

impl<'a> FilteredAstView<'a> {
    /// ينشئ عرضًا صفري النسخ من مصدر مُطبَّع مسبقًا عبر [`ParsedSource::parse`].
    #[must_use]
    pub fn from_normalized(parsed: &'a ParsedSource) -> Self {
        Self {
            file: parsed.file(),
            use_aliases: Cow::Borrowed(parsed.use_aliases()),
        }
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` الأصلية دون نسخ.
    #[must_use]
    pub fn file(&self) -> &'a File {
        self.file
    }

    /// يعيد خريطة الأسماء المستعارة (`use ... as Alias`) الإنتاجية فقط.
    pub(crate) fn use_aliases(&self) -> &HashMap<String, Vec<String>> {
        &self.use_aliases
    }

    /// يعيد `true` إذا كانت سمات العنصر تجعله نشطًا في الإنتاج (وليس `#[cfg(test)]` أو كاذبًا دائمًا).
    #[must_use]
    pub fn is_prod_item(&self, attrs: &[syn::Attribute]) -> bool {
        !attrs_is_false_in_prod(attrs)
    }

    /// يتحقق مما إذا كانت هناك وحدة خاصة `mod <mod_name>` إنتاجية تحتوي سمة عامة `pub trait <trait_name>`.
    #[must_use]
    pub fn has_private_mod_with_pub_trait(&self, mod_name: &str, trait_name: &str) -> bool {
        fn search_items(items: &[Item], mod_name: &str, trait_name: &str) -> bool {
            for item in items {
                if let Item::Mod(m) = item {
                    if attrs_is_false_in_prod(&m.attrs) {
                        continue;
                    }
                    if let Some((_, sub)) = &m.content {
                        if m.ident == mod_name
                            && matches!(m.vis, Visibility::Inherited)
                            && sub.iter().any(|i| {
                                matches!(
                                    i,
                                    Item::Trait(tr)
                                        if !attrs_is_false_in_prod(&tr.attrs)
                                            && tr.ident == trait_name
                                            && matches!(tr.vis, Visibility::Public(_))
                                )
                            })
                        {
                            return true;
                        }
                        if search_items(sub, mod_name, trait_name) {
                            return true;
                        }
                    }
                }
            }
            false
        }
        search_items(&self.file.items, mod_name, trait_name)
    }
}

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

    /// يحلّل شيفرة Rust 2024 مع ذاكرة تخبئة محدودة محلية للخيط (`thread_local` + `Rc`)
    /// مفهرسة ببصمة المحتوى ومطابقة المصدر الحرفية وبسعة قصوى [`Self::MAX_CACHED_SOURCES`]
    /// مع إخلاء حتمي بزمن ثابت `O(1)` عبر `VecDeque` + `HashMap`.
    pub fn parse_cached(raw_src: &str) -> Result<Self, String> {
        let key = SourceCacheKey {
            content_hash: hash_source(raw_src),
            len: raw_src.len(),
        };

        if let Some(hit) = PARSED_SOURCE_CACHE.with(|cache| cache.borrow().get(key, raw_src)) {
            return Ok(hit);
        }

        let parsed = Self::parse_with_cfg_policy(raw_src, false)?;
        PARSED_SOURCE_CACHE.with(|cache| {
            cache.borrow_mut().insert(key, raw_src, parsed.clone());
        });
        Ok(parsed)
    }

    /// يحلّل شيفرة Rust 2024 عبر الذاكرة المخبّأة للخيط أو يذعر برسالة واضحة عند فشل التحليل.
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
            inner: Rc::new(ParsedSourceInner { file, use_aliases }),
        })
    }

    /// يشتق نسخة مجرّدة من عناصر `#[cfg(test)]` من مصدر مُحلَّل مسبقًا دون إعادة استدعاء
    /// `syn::parse_file`، مع تطبيق سياسة رفض `#[cfg(not(test))]` ومنع تظليل الرموز الإنتاجية.
    pub fn strip_cfg_tests(&self) -> Result<Self, String> {
        FILE_CLONE_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut file = self.inner.file.clone();
        normalize_file_cfg(&mut file, false)?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self {
            inner: Rc::new(ParsedSourceInner { file, use_aliases }),
        })
    }

    /// يبني عرضًا قرائيًا صفري النسخ ([`FilteredAstView`]) فوق الشجرة المحلَّلة مسبقًا،
    /// يتحقق من سياسة رفض `#[cfg(not(test))]` ومنع تظليل الرموز الإنتاجية دون استنساخ `syn::File`.
    pub fn filtered_prod_view(&self) -> Result<FilteredAstView<'_>, String> {
        validate_file_cfg(&self.inner.file, false)?;
        let use_aliases = collect_prod_use_aliases(&self.inner.file);
        Ok(FilteredAstView {
            file: &self.inner.file,
            use_aliases: Cow::Owned(use_aliases),
        })
    }

    fn parse_with_cfg_policy(raw_src: &str, allow_cfg_not_test: bool) -> Result<Self, String> {
        PARSE_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        normalize_file_cfg(&mut file, allow_cfg_not_test)?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self {
            inner: Rc::new(ParsedSourceInner { file, use_aliases }),
        })
    }

    /// يعيد عدد مرات استدعاء `syn::parse_file` التراكمي في هذه العملية (مخصص لاختبارات الانحدار).
    #[doc(hidden)]
    pub fn __parse_call_count() -> u64 {
        PARSE_CALL_COUNT.load(Ordering::Relaxed)
    }

    /// يعيد عدد مرات استنساخ `syn::File` التراكمي عبر `strip_cfg_tests` (مخصص لاختبارات الانحدار).
    #[doc(hidden)]
    pub fn __file_clone_count() -> u64 {
        FILE_CLONE_COUNT.load(Ordering::Relaxed)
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
    pub fn parse_or_panic(raw_src: &str) -> Self {
        Self::parse(raw_src).unwrap_or_else(|err| panic!("{err}"))
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` المجرّدة من `#[cfg(test)]`.
    pub fn file(&self) -> &File {
        &self.inner.file
    }

    pub(crate) fn use_aliases(&self) -> &HashMap<String, Vec<String>> {
        &self.inner.use_aliases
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
                    && m.sig.ident == method_name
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

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة داخل `body` أو داخل الدوال
    /// المساعدة المعرَّفة في الملف نفسه التي تستقبل قيمًا ملوَّثة (مع حماية من الدورات وعمق محدود).
    pub fn fn_has_short_circuit_with_helpers(
        &self,
        body: &FnBody<'_>,
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_tainted_bindings_with_source(
            body.block,
            Some(self),
            seed_idents,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة على معاملات الدالة (بما في ذلك `self`)
    /// سواءً مباشرةً داخل `body` أو عبر دوال مساعدة في الملف نفسه.
    pub fn fn_params_have_short_circuit_with_helpers(
        &self,
        body: &FnBody<'_>,
        safe_ct_calls: &[&str],
    ) -> bool {
        let mut params = body.param_names();
        if body.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.fn_has_short_circuit_with_helpers(body, &param_refs, &[], &[], safe_ct_calls)
    }

    /// يستخرج جميع كتل التطبيق الذاتي `impl<...> TypeName<...> { ... }` دون تطبيقات السمات.
    pub fn inherent_impls(&self, type_name: &str) -> Vec<ImplQuery<'_>> {
        collect_inherent_impls_in_file(self.file(), type_name)
    }

    /// يستخرج جسم `Drop::drop` للنوع المحدد `type_name`.
    pub fn drop_impl_body(&self, type_name: &str) -> Option<FnBody<'_>> {
        find_drop_impl_in_file(self.file(), type_name)
    }

    /// يتحقق من وجود تطبيق `impl Drop for <OtherType>` لأي نوع آخر غير `excluded_type`.
    pub fn has_custom_drop_excluding(&self, excluded_type: &str) -> bool {
        has_other_drop_impl_in_file(self.file(), excluded_type)
    }

    /// يتحقق بنيويًا من وجود سمة داخلية على مستوى الحزمة (مثل `#![no_std]` أو `#![cfg_attr(not(test), no_std)]`).
    ///
    /// عند البحث عن سمة مباشرة مثل `#![no_std]` أو `#![forbid(unsafe_code)]`، تُفكّ طبقات
    /// `#![cfg_attr(...)]` بقطبية `MustHold` فقط (أي يجب أن يتحقق الشرط في الإنتاج والاختبار معًا).
    pub fn has_inner_attr(&self, expected_attr: &str) -> bool {
        let Some(expected) = parse_expected_inner_attr(expected_attr) else {
            return false;
        };
        let expected_is_cfg_attr = expected.path().is_ident("cfg_attr");
        self.file().attrs.iter().any(|attr| {
            if attr_structurally_eq(attr, &expected) {
                return true;
            }
            if !expected_is_cfg_attr {
                return any_effective_meta_with_polarity(
                    &attr.meta,
                    CfgPolarity::MustHold,
                    &mut |meta| meta_structurally_eq(meta, &expected.meta),
                );
            }
            false
        })
    }

    /// يتحقق بنيويًا من وجود سمة محددة (مثل `#[forbid(unsafe_code)]`) مباشرةً فوق `pub mod <mod_name>;`.
    pub fn mod_has_attr(&self, mod_name: &str, expected_attr: &str) -> bool {
        let Some(expected) = parse_expected_outer_attr(expected_attr) else {
            return false;
        };
        self.file().items.iter().any(|item| {
            if let Item::Mod(m) = item
                && m.ident == mod_name
            {
                m.attrs
                    .iter()
                    .any(|attr| attr_structurally_eq(attr, &expected))
            } else {
                false
            }
        })
    }

    /// يتحقق من وجود تسلسل الرموز `expected_tokens` داخل تعريف `macro_rules! <macro_name> { ... }`
    /// على مستوى `proc_macro2::TokenTree` (فلا ينخدع بالتعليقات أو السلاسل النصية).
    pub fn macro_rules_contains_tokens(&self, macro_name: &str, expected_tokens: &[&str]) -> bool {
        if expected_tokens.is_empty() {
            return false;
        }
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemMacro(node) = ev else {
                return false;
            };
            node.mac.path.is_ident("macro_rules")
                && node.ident.as_ref().is_some_and(|id| id == macro_name)
                && token_stream_contains_sequence(&node.mac.tokens, expected_tokens)
        })
    }

    /// يتحقق من أن جميع تعريفات `macro_rules! <macro_name>` الإنتاجية تضع كل ذراع يطابق
    /// نمطها التسلسل `required_matcher_tokens` (مثل `&["@", "munch"]`) قبل أول ذراع شاملة
    /// (`$($t:tt)*` أو `$($t:tt)+`)، وتحتوي `required_transcriber_tokens` (مثل `&["stringify", "!"]`)
    /// داخل جسم التحويل لإحدى تلك الأذرع.
    pub fn macro_rules_arm_precedes_catchall(
        &self,
        macro_name: &str,
        required_matcher_tokens: &[&str],
        required_transcriber_tokens: &[&str],
    ) -> bool {
        let mut found_any = false;
        let failed = any_in_file(self.file(), |ev| {
            let AstEvent::ItemMacro(node) = ev else {
                return false;
            };
            if !node.mac.path.is_ident("macro_rules")
                || !node.ident.as_ref().is_some_and(|id| id == macro_name)
            {
                return false;
            }
            found_any = true;
            !macro_rules_tokens_arm_precedes_catchall(
                &node.mac.tokens,
                required_matcher_tokens,
                required_transcriber_tokens,
            )
        });
        found_any && !failed
    }

    /// يتحقق من وجود سمة Rust 2024 `#[unsafe(<name>)]` أو `#[unsafe(<name> = "<value>")]`.
    pub fn has_unsafe_attr(&self, attr_name: &str, expected_value: Option<&str>) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::Attribute(attr) if attr_matches_unsafe(attr, attr_name, expected_value)),
        )
    }

    /// يتحقق من وجود `extern "<abi>" fn <fn_name>` (مع خيار اشتراط `pub`).
    pub fn has_extern_fn(&self, abi: &str, fn_name: &str, require_pub: bool) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemFn(node) = ev else {
                return false;
            };
            let vis_ok = !require_pub || matches!(node.vis, Visibility::Public(_));
            let abi_ok = node
                .sig
                .abi
                .as_ref()
                .and_then(|a| a.name.as_ref())
                .is_some_and(|lit| lit.value() == abi);
            vis_ok && abi_ok && node.sig.ident == fn_name
        })
    }

    /// يتحقق من وجود كتلة خارجية `unsafe extern "<abi>" { ... }` (Rust 2024) تُعلن
    /// `safe fn <fn_name>(...);` (غير موسومة بـ `#[cfg(test)]`)، ويرفض `fn` العادية و`unsafe fn`
    /// وكتل `extern` غير الموسومة بـ `unsafe`.
    pub fn has_unsafe_extern_safe_fn(&self, abi: &str, fn_name: &str) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemForeignMod(node) = ev else {
                return false;
            };
            if node.unsafety.is_none() {
                return false;
            }
            let abi_ok = node.abi.name.as_ref().is_some_and(|lit| lit.value() == abi);
            if !abi_ok {
                return false;
            }
            node.items.iter().any(|item| match item {
                ForeignItem::Verbatim(ts) => foreign_verbatim_is_safe_fn(ts, fn_name),
                _ => false,
            })
        })
    }

    /// يتحقق من وجود `#[allow(<lint_name>)]` أو `#![allow(<lint_name>)]`
    /// أو سمة Rust 2024 `#[expect(<lint_name>)]` أو `#![expect(<lint_name>)]`،
    /// بما في ذلك الصور المتداخلة داخل `#[cfg_attr(..., allow/expect(...))]` أو داخل `macro_rules!`.
    pub fn has_allow_lint(&self, lint_name: &str) -> bool {
        any_in_file(self.file(), |ev| {
            let AstEvent::Attribute(attr) = ev else {
                return false;
            };
            meta_allows_lint(&attr.meta, lint_name)
        })
    }

    /// يتحقق من وجود توجيهات تضمين ملفات خارجية محظورة في ملفات التدريبات
    /// (`include!`, `include_str!`, `include_bytes!`, أو سمة `#[path = ...]`).
    pub fn forbidden_file_inclusion_directive(&self) -> Option<&'static str> {
        let mut found: Option<&'static str> = None;
        let _ = any_in_file(self.file(), |ev| match ev {
            AstEvent::Macro(mac) => {
                const FORBIDDEN: &[(&str, &str)] = &[
                    ("include", "include!"),
                    ("include_str", "include_str!"),
                    ("include_bytes", "include_bytes!"),
                ];
                found = mac.path.segments.last().and_then(|last| {
                    FORBIDDEN
                        .iter()
                        .find_map(|&(id, label)| (last.ident == id).then_some(label))
                });
                found.is_some()
            }
            AstEvent::Attribute(attr) => {
                let has_path = any_effective_meta_with_polarity(
                    &attr.meta,
                    CfgPolarity::MayHold,
                    &mut |meta| matches!(meta, Meta::NameValue(nv) if nv.path.is_ident("path")),
                );
                if has_path {
                    found = Some("#[path = ...]");
                    return true;
                }
                false
            }
            _ => false,
        });
        found
    }

    /// يتحقق من وجود معرّف مستقل في شجرة الـ AST (دون التطابق مع التعليقات أو السلاسل النصية).
    pub fn contains_ident(&self, ident: &str) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::Ident(id) if id == ident),
        )
    }

    /// يتحقق من وجود مسار يطابق المقاطع المعطاة متتاليةً (مثل `&["core", "fmt"]` أو `&["Box", "leak"]`).
    pub fn contains_path(&self, segments: &[&str]) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::Path(path) if path_ends_with(path, segments)),
        )
    }

    /// يتحقق من وجود جملة `use` تبدأ أو تطابق المقاطع المعطاة (مثل `&["crate", "render_metric"]`).
    pub fn has_use_path(&self, segments: &[&str]) -> bool {
        if segments.is_empty() {
            return false;
        }
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemUse(node) = ev else {
                return false;
            };
            let mut current = Vec::new();
            walk_use_tree_prefix(&node.tree, segments, &mut current)
        })
    }

    /// يتحقق من وجود بادئة مسار متتالية (مثل `&["core", "fmt"]`) داخل شجرة `use`
    /// (`Path`, `Group`, `Name`, `Rename`, `Glob`) أو في بداية أي مسار `syn::Path`.
    pub fn contains_use_or_path_prefix(&self, prefix: &[&str]) -> bool {
        if prefix.is_empty() {
            return false;
        }
        any_in_file(self.file(), |ev| match ev {
            AstEvent::Path(node) => path_starts_with(node, prefix),
            AstEvent::ItemUse(node) => {
                let mut current = Vec::new();
                walk_use_tree_prefix(&node.tree, prefix, &mut current)
            }
            _ => false,
        })
    }

    /// يتحقق من وجود تصريح `extern crate <crate_name>` (بما في ذلك `extern crate <crate_name> as ...;`)
    /// في شيفرة الإنتاج.
    pub fn has_extern_crate(&self, crate_name: &str) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::ItemExternCrate(node) if node.ident == crate_name),
        )
    }

    /// يتحقق من وجود استيراد شامل `use <prefix>::*;` (بما في ذلك داخل مجموعات `use` المتداخلة).
    pub fn has_use_glob(&self, prefix: &[&str]) -> bool {
        if prefix.is_empty() {
            return false;
        }
        any_in_file(self.file(), |ev| {
            let AstEvent::ItemUse(node) = ev else {
                return false;
            };
            let mut current = Vec::new();
            walk_use_tree_glob(&node.tree, prefix, &mut current)
        })
    }

    /// يعيد جميع الأسماء المحلية المرتبطة بالمسار `target_path` عبر جمل `use`
    /// (مثل `"ptr"` عند `use core::ptr;` أو `"p"` عند `use core::ptr as p;` أو `use core::ptr::{self as p};`)
    /// مع تجاهل إعادة التسمية المهملة `as _`.
    pub fn use_aliases_for_path(&self, target_path: &[&str]) -> Vec<String> {
        if target_path.is_empty() {
            return Vec::new();
        }
        let mut aliases = Vec::new();
        let _ = any_in_file(self.file(), |ev| {
            if let AstEvent::ItemUse(node) = ev {
                let mut current = Vec::new();
                collect_use_tree_aliases_for_path(
                    &node.tree,
                    target_path,
                    &mut current,
                    &mut aliases,
                );
            }
            false
        });
        aliases
    }

    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي باسم `callee`.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يحسب عدد استدعاءات الدالة أو الأسلوب `callee` في شيفرة الإنتاج.
    pub fn count_calls(&self, callee: &str) -> usize {
        count_calls_in_file(self.file(), callee)
    }

    /// يتحقق من وجود تعبير `match` يحتوي ذراعًا شاملة (`_`) أو ربطًا عامًا.
    pub fn has_wildcard_match_arm(&self) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::ExprMatch(node) if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat))),
        )
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident`.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        any_in_file(
            self.file(),
            |ev| matches!(ev, AstEvent::ExprMatch(node) if expr_contains_ident(&node.expr, ident)),
        )
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_file(self.file(), |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(&node.tokens, expected),
            _ => false,
        })
    }

    /// يتحقق من وجود عنصر `static` أو مدة صلاحية `'static`.
    pub fn has_static_or_static_lifetime(&self) -> bool {
        any_in_file(self.file(), |ev| match ev {
            AstEvent::ItemStatic(_) => true,
            AstEvent::Lifetime(lt) => lt.ident == "static",
            _ => false,
        })
    }

    /// يتحقق من التزام التطبيق الذاتي للنوع `type_name` بقواعد **Strict Provenance**:
    /// يرفض `as usize` / `as isize` / `as *const` / `as *mut` و`expose_provenance` / `with_exposed_provenance`
    /// ويُلزم باستخدام `addr` و(`with_addr` أو `map_addr`).
    pub fn assert_strict_provenance(&self, type_name: &str) {
        let impls = self.inherent_impls(type_name);
        assert!(
            !impls.is_empty(),
            "يجب أن يبقى التطبيق الذاتي `impl {type_name}` معرّفًا في الشيفرة الإنتاجية"
        );

        let forbidden = [
            ("as usize", impls.iter().any(|i| i.has_as_cast_to("usize"))),
            ("as isize", impls.iter().any(|i| i.has_as_cast_to("isize"))),
            (
                "as *const",
                impls.iter().any(|i| i.has_as_cast_to("*const")),
            ),
            ("as *mut", impls.iter().any(|i| i.has_as_cast_to("*mut"))),
            (
                "expose_provenance",
                impls.iter().any(|i| i.contains_ident("expose_provenance")),
            ),
            (
                "with_exposed_provenance",
                impls
                    .iter()
                    .any(|i| i.contains_ident("with_exposed_provenance")),
            ),
        ];

        for (token, found) in forbidden {
            assert!(
                !found,
                "يُحظر استخدام `{token}` داخل `impl {type_name}`؛ التزم بواجهات Strict Provenance (`addr` و `with_addr` أو `map_addr`)"
            );
        }

        assert!(
            impls.iter().any(|i| i.contains_call("addr")),
            "يجب أن يستخدم `impl {type_name}` واجهة Strict Provenance `addr()` لاستخراج العنوان دون كشف Provenance"
        );
        assert!(
            impls
                .iter()
                .any(|i| i.contains_call("with_addr") || i.contains_call("map_addr")),
            "يجب أن يستخدم `impl {type_name}` واجهة Strict Provenance `with_addr` أو `map_addr` لتعديل العنوان مع حفظ Provenance"
        );
    }
}
