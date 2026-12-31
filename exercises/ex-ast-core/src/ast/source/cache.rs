//! مخبأ `ParsedSource` المحدود وعرض `FilteredAstView` الصفري النسخ.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;

use syn::{File, Item, Visibility};

use super::super::aliases::ident_eq;
use super::super::cfg::attrs_is_false_in_prod;
use super::super::macro_index::MacroIndex;
use super::ParsedSource;
use super::callable_index::CallableIndex;
use super::queries::item_use_reexports_sealed;

/// الحد الأقصى لعدد المصادر المخبّأة محليًا للخيط داخل `PARSED_SOURCE_CACHE`.
pub const MAX_CACHED_SOURCES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct SourceCacheKey {
    pub(super) content_hash: u64,
    pub(super) len: usize,
}

struct SourceCacheEntry {
    raw_src: Rc<str>,
    parsed: Rc<ParsedSource>,
}

#[derive(Default)]
pub(super) struct BoundedSourceCache {
    order: VecDeque<SourceCacheKey>,
    entries: HashMap<SourceCacheKey, VecDeque<SourceCacheEntry>>,
    len: usize,
}

impl BoundedSourceCache {
    pub(super) fn get(&self, key: SourceCacheKey, raw_src: &str) -> Option<Rc<ParsedSource>> {
        self.entries
            .get(&key)
            .and_then(|bucket| {
                bucket
                    .iter()
                    .find(|entry| entry.raw_src.as_ref() == raw_src)
            })
            .map(|entry| Rc::clone(&entry.parsed))
    }

    pub(super) fn insert(&mut self, key: SourceCacheKey, raw_src: &str, parsed: Rc<ParsedSource>) {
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

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn clear(&mut self) {
        self.order.clear();
        self.entries.clear();
        self.len = 0;
    }
}

thread_local! {
    pub(super) static PARSED_SOURCE_CACHE: RefCell<BoundedSourceCache> =
        RefCell::new(BoundedSourceCache::default());
}

pub(super) fn hash_source(raw_src: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    raw_src.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default)]
pub(super) struct ExpandedIndexCache {
    pub(super) all: OnceLock<crate::index::ExpandedFileIndex>,
    pub(super) skip_cfg_test: OnceLock<crate::index::ExpandedFileIndex>,
}

pub(super) struct ParsedAst {
    pub(super) file: File,
    pub(super) use_aliases: HashMap<String, Vec<String>>,
    pub(super) may_have_slsa_tokens: bool,
    pub(super) macro_index: OnceLock<MacroIndex>,
    pub(super) local_type_resolver: OnceLock<crate::shared::LocalTypeResolver<'static>>,
    pub(super) callable_index: OnceLock<CallableIndex>,
    pub(super) ext_cache: OnceLock<Box<dyn std::any::Any + Send + Sync>>,
}

impl ParsedAst {
    pub(super) fn new(
        raw_src: &str,
        file: File,
        use_aliases: HashMap<String, Vec<String>>,
    ) -> Self {
        Self {
            file,
            use_aliases,
            may_have_slsa_tokens: crate::shared::source_may_contain_slsa_tokens(raw_src),
            macro_index: OnceLock::new(),
            local_type_resolver: OnceLock::new(),
            callable_index: OnceLock::new(),
            ext_cache: OnceLock::new(),
        }
    }
}

pub(super) fn infer_crate_root_from_canonical(canonical: &Path) -> Option<PathBuf> {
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

/// عرض قرائي صفري النسخ لشجرة `syn::File` يتخطى عناصر `#[cfg(test)]` ويرفض `#[cfg(not(test))]`
/// دون استنساخ شجرة `syn::File`.
pub struct FilteredAstView<'a> {
    pub(super) file: &'a File,
    pub(super) use_aliases: Cow<'a, HashMap<String, Vec<String>>>,
    pub(super) cached_resolver: Option<&'a crate::shared::LocalTypeResolver<'static>>,
    pub(super) parsed: Option<&'a ParsedSource>,
}

impl<'a> FilteredAstView<'a> {
    /// ينشئ عرضًا صفري النسخ من مصدر مُطبَّع مسبقًا عبر [`ParsedSource::parse`].
    #[must_use]
    pub fn from_normalized(parsed: &'a ParsedSource) -> Self {
        Self {
            file: parsed.file(),
            use_aliases: Cow::Borrowed(parsed.use_aliases()),
            cached_resolver: Some(parsed.local_type_resolver()),
            parsed: Some(parsed),
        }
    }

    /// يعيد مرجعًا إلى [`ParsedSource`] المالك إن كان العرض مشتقًا منه.
    #[must_use]
    pub fn parsed(&self) -> Option<&'a ParsedSource> {
        self.parsed
    }

    /// يعيد محلّل الأنواع المحلي المخبّأ إن كان العرض مشتقًا من [`ParsedSource`].
    #[must_use]
    pub fn local_type_resolver(&self) -> Option<&crate::shared::LocalTypeResolver<'static>> {
        self.cached_resolver
    }

    /// يعيد مرجعًا إلى عقدة `syn::File` الأصلية دون نسخ.
    #[must_use]
    pub fn file(&self) -> &'a File {
        self.file
    }

    /// يعيد خريطة الأسماء المستعارة (`use ... as Alias`) الإنتاجية فقط.
    #[must_use]
    pub fn use_aliases(&self) -> &HashMap<String, Vec<String>> {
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
