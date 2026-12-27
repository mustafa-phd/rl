//! المحلّل الرئيسي (`ParsedSource`) وكتلة التحليل المستقلة (`ParsedBlock`)
//! واستعلامات الدوال والسمات والـ `use` والماكرو والاستدعاءات وStrict Provenance.

mod queries;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use syn::{Block, File, ForeignItem, ImplItem, Item, Meta, Visibility};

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
    CfgPolarity, any_effective_meta_with_polarity, attrs_is_false_in_prod, normalize_block_cfg,
    normalize_file_cfg, validate_file_cfg,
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

/// الحد الأقصى لعدد المصادر المخبّأة محليًا للخيط داخل `PARSED_SOURCE_CACHE`.
pub const MAX_CACHED_SOURCES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct SourceCacheKey {
    content_hash: u64,
    len: usize,
}

struct SourceCacheEntry {
    raw_src: Rc<str>,
    parsed: Rc<ParsedSource>,
}

#[derive(Default)]
struct BoundedSourceCache {
    order: VecDeque<SourceCacheKey>,
    entries: HashMap<SourceCacheKey, VecDeque<SourceCacheEntry>>,
    len: usize,
}

impl BoundedSourceCache {
    fn get(&self, key: SourceCacheKey, raw_src: &str) -> Option<Rc<ParsedSource>> {
        self.entries
            .get(&key)
            .and_then(|bucket| {
                bucket
                    .iter()
                    .find(|entry| entry.raw_src.as_ref() == raw_src)
            })
            .map(|entry| Rc::clone(&entry.parsed))
    }

    fn insert(&mut self, key: SourceCacheKey, raw_src: &str, parsed: Rc<ParsedSource>) {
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

struct ParsedAst {
    file: File,
    use_aliases: HashMap<String, Vec<String>>,
    macro_index: OnceLock<MacroIndex>,
    local_type_resolver: OnceLock<crate::shared::LocalTypeResolver<'static>>,
    #[cfg(feature = "verifier-audit")]
    verifier_findings: OnceLock<Vec<crate::verifier_audit::VerifierAuditFinding>>,
}

impl ParsedAst {
    fn new(file: File, use_aliases: HashMap<String, Vec<String>>) -> Self {
        Self {
            file,
            use_aliases,
            macro_index: OnceLock::new(),
            local_type_resolver: OnceLock::new(),
            #[cfg(feature = "verifier-audit")]
            verifier_findings: OnceLock::new(),
        }
    }
}

fn infer_crate_root_from_canonical(canonical: &Path) -> Option<PathBuf> {
    let start_dir = if canonical.is_dir() {
        canonical
    } else {
        canonical.parent()?
    };
    for ancestor in start_dir.ancestors() {
        if ancestor.join("Cargo.toml").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    Some(start_dir.to_path_buf())
}

/// تمثيل مصدري مُحلَّل عبر `syn` 2 مع تجريد عناصر `#[cfg(test)]` ومدعوم بـ `Rc` للاستنساخ الصفري.
#[derive(Clone)]
pub struct ParsedSource {
    ast: Rc<ParsedAst>,
    source_path: Option<PathBuf>,
    crate_root: Option<PathBuf>,
}

/// عرض قرائي صفري النسخ لشجرة `syn::File` يتخطى عناصر `#[cfg(test)]` ويرفض `#[cfg(not(test))]`
/// دون استنساخ شجرة `syn::File`.
pub struct FilteredAstView<'a> {
    file: &'a File,
    #[cfg_attr(not(feature = "verifier-audit"), allow(dead_code))]
    use_aliases: Cow<'a, HashMap<String, Vec<String>>>,
    #[cfg_attr(not(feature = "verifier-audit"), allow(dead_code))]
    cached_resolver: Option<&'a crate::shared::LocalTypeResolver<'static>>,
}

impl<'a> FilteredAstView<'a> {
    /// ينشئ عرضًا صفري النسخ من مصدر مُطبَّع مسبقًا عبر [`ParsedSource::parse`].
    #[must_use]
    pub fn from_normalized(parsed: &'a ParsedSource) -> Self {
        Self {
            file: parsed.file(),
            use_aliases: Cow::Borrowed(parsed.use_aliases()),
            cached_resolver: Some(parsed.local_type_resolver()),
        }
    }

    #[cfg(feature = "verifier-audit")]
    pub(crate) fn local_type_resolver(&self) -> Option<&crate::shared::LocalTypeResolver<'static>> {
        self.cached_resolver
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` الأصلية دون نسخ.
    #[must_use]
    pub fn file(&self) -> &'a File {
        self.file
    }

    /// يعيد خريطة الأسماء المستعارة (`use ... as Alias`) الإنتاجية فقط.
    #[cfg_attr(not(feature = "verifier-audit"), allow(dead_code))]
    pub(crate) fn use_aliases(&self) -> &HashMap<String, Vec<String>> {
        &self.use_aliases
    }

    /// يعيد `true` إذا كانت سمات العنصر تجعله نشطًا في الإنتاج (وليس `#[cfg(test)]` أو كاذبًا دائمًا).
    #[must_use]
    pub fn is_prod_item(&self, attrs: &[syn::Attribute]) -> bool {
        !attrs_is_false_in_prod(attrs)
    }

    /// يتحقق مما إذا كانت هناك وحدة خاصة `mod <mod_name>` إنتاجية تحتوي سمة عامة `pub trait <trait_name>`،
    /// مع رفض أي إعادة تصدير عامة (`pub use`) لوحدة الختم أو للسمة المختومة.
    #[must_use]
    pub fn has_private_mod_with_pub_trait(&self, mod_name: &str, trait_name: &str) -> bool {
        fn search_items(items: &[Item], mod_name: &str, trait_name: &str) -> (bool, bool) {
            let mut found = false;
            for item in items {
                match item {
                    Item::Use(u)
                        if !attrs_is_false_in_prod(&u.attrs)
                            && item_use_reexports_sealed(u, mod_name, trait_name) =>
                    {
                        return (false, true);
                    }
                    Item::Mod(m) if !attrs_is_false_in_prod(&m.attrs) => {
                        if let Some((_, sub)) = &m.content {
                            if ident_eq(&m.ident, mod_name) {
                                if !matches!(m.vis, Visibility::Inherited) {
                                    return (false, true);
                                }
                                let has_pub_trait = sub.iter().any(|i| {
                                    matches!(
                                        i,
                                        Item::Trait(tr)
                                            if !attrs_is_false_in_prod(&tr.attrs)
                                                && ident_eq(&tr.ident, trait_name)
                                                && matches!(tr.vis, Visibility::Public(_))
                                    )
                                });
                                if has_pub_trait {
                                    found = true;
                                } else {
                                    return (false, true);
                                }
                            }
                            let (sub_found, sub_violated) = search_items(sub, mod_name, trait_name);
                            if sub_violated {
                                return (false, true);
                            }
                            found |= sub_found;
                        }
                    }
                    _ => {}
                }
            }
            (found, false)
        }
        let (found, violated) = search_items(&self.file.items, mod_name, trait_name);
        found && !violated
    }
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
        })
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
            ast: Rc::new(ParsedAst::new(file, use_aliases)),
            source_path: None,
            crate_root: None,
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
        })
    }

    fn parse_with_cfg_policy(raw_src: &str, allow_cfg_not_test: bool) -> Result<Self, String> {
        PARSE_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut file = syn::parse_file(raw_src)
            .map_err(|err| format!("فشل تحليل شيفرة Rust عبر syn: {err}"))?;
        normalize_file_cfg(&mut file, allow_cfg_not_test)?;
        let use_aliases = collect_use_aliases(&file);
        Ok(Self {
            ast: Rc::new(ParsedAst::new(file, use_aliases)),
            source_path: None,
            crate_root: None,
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

    #[cfg(feature = "verifier-audit")]
    pub(crate) fn cached_verifier_findings(
        &self,
        init: impl FnOnce() -> Vec<crate::verifier_audit::VerifierAuditFinding>,
    ) -> &[crate::verifier_audit::VerifierAuditFinding] {
        self.ast.verifier_findings.get_or_init(init)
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
