//! عقدة نطاق داخلي مرتبطة بمرجع أب غير قابل للتعديل لـ [`super::UseAliasTable`].

use std::cell::OnceCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

pub(super) static EMPTY_ALIAS_MAP: LazyLock<HashMap<String, Vec<String>>> =
    LazyLock::new(HashMap::new);

pub(super) fn insert_unique_sorted(map: &mut HashMap<String, Vec<String>>, key: &str, value: &str) {
    if let Some(entry) = map.get_mut(key) {
        if let Err(idx) = entry.binary_search_by(|s| s.as_str().cmp(value)) {
            entry.insert(idx, value.to_owned());
        }
    } else {
        map.insert(key.to_owned(), vec![value.to_owned()]);
    }
}

pub(super) fn insert_unique_sorted_owned(
    map: &mut HashMap<String, Vec<String>>,
    key: &str,
    value: String,
) {
    if let Some(entry) = map.get_mut(key) {
        if let Err(idx) = entry.binary_search(&value) {
            entry.insert(idx, value);
        }
    } else {
        map.insert(key.to_owned(), vec![value]);
    }
}

#[derive(Debug, Default)]
pub(super) struct UseAliasNode {
    pub(super) parent: Option<Rc<UseAliasNode>>,
    pub(super) renames: HashMap<String, Vec<String>>,
    pub(super) full_paths: HashMap<String, Vec<String>>,
    pub(super) imports: HashMap<String, Vec<String>>,
    pub(super) globs: Vec<Vec<String>>,
    pub(super) merged_renames: OnceCell<HashMap<String, Vec<String>>>,
    pub(super) merged_full_paths: OnceCell<HashMap<String, Vec<String>>>,
    pub(super) merged_imports: OnceCell<HashMap<String, Vec<String>>>,
    pub(super) merged_globs: OnceCell<Vec<Vec<String>>>,
}

impl Clone for UseAliasNode {
    fn clone(&self) -> Self {
        Self {
            parent: self.parent.as_ref().map(Rc::clone),
            renames: self.renames.clone(),
            full_paths: self.full_paths.clone(),
            imports: self.imports.clone(),
            globs: self.globs.clone(),
            merged_renames: OnceCell::new(),
            merged_full_paths: OnceCell::new(),
            merged_imports: OnceCell::new(),
            merged_globs: OnceCell::new(),
        }
    }
}

impl UseAliasNode {
    pub(super) fn with_parent(parent: Option<Rc<Self>>) -> Self {
        Self {
            parent,
            ..Self::default()
        }
    }

    pub(super) fn is_empty_local(&self) -> bool {
        self.renames.is_empty()
            && self.full_paths.is_empty()
            && self.imports.is_empty()
            && self.globs.is_empty()
    }

    pub(super) fn record_import(&mut self, path: &[String], local: &str) {
        if path.is_empty() {
            return;
        }
        insert_unique_sorted_owned(&mut self.imports, local, path.join("::"));
    }

    pub(super) fn record_rename(&mut self, path: &[String], local: &str) {
        let Some(target_leaf) = path.last() else {
            return;
        };
        if local != target_leaf {
            insert_unique_sorted(&mut self.renames, local, target_leaf);
        }
        let full = path.join("::");
        insert_unique_sorted(&mut self.full_paths, local, &full);
        insert_unique_sorted_owned(&mut self.imports, local, full);
    }

    pub(super) fn record_glob(&mut self, path: &[String]) {
        if !path.is_empty()
            && let Err(idx) = self.globs.binary_search_by(|g| g.as_slice().cmp(path))
        {
            self.globs.insert(idx, path.to_vec());
        }
    }

    pub(super) fn clear_merged_caches(&mut self) {
        self.merged_renames.take();
        self.merged_full_paths.take();
        self.merged_imports.take();
        self.merged_globs.take();
    }

    fn collect_chain(&self) -> Vec<&Self> {
        let mut chain = Vec::new();
        let mut cur = Some(self);
        while let Some(node) = cur {
            chain.push(node);
            cur = node.parent.as_deref();
        }
        chain
    }

    pub(super) fn merged_map<'a>(
        &'a self,
        cell: &'a OnceCell<HashMap<String, Vec<String>>>,
        select: fn(&Self) -> &HashMap<String, Vec<String>>,
    ) -> &'a HashMap<String, Vec<String>> {
        let mut single_non_empty: Option<&HashMap<String, Vec<String>>> = None;
        let mut cur = Some(self);
        while let Some(node) = cur {
            let map = select(node);
            if !map.is_empty() {
                if single_non_empty.is_some() {
                    return cell.get_or_init(|| {
                        let mut merged: HashMap<String, Vec<String>> = HashMap::new();
                        for ancestor in self.collect_chain().into_iter().rev() {
                            for (key, vals) in select(ancestor) {
                                for val in vals {
                                    insert_unique_sorted(&mut merged, key, val);
                                }
                            }
                        }
                        merged
                    });
                }
                single_non_empty = Some(map);
            }
            cur = node.parent.as_deref();
        }
        single_non_empty.unwrap_or(&EMPTY_ALIAS_MAP)
    }

    pub(super) fn merged_globs(&self) -> &[Vec<String>] {
        let mut single_non_empty: Option<&[Vec<String>]> = None;
        let mut cur = Some(self);
        while let Some(node) = cur {
            if !node.globs.is_empty() {
                if single_non_empty.is_some() {
                    return self.merged_globs.get_or_init(|| {
                        let mut merged: Vec<Vec<String>> = Vec::new();
                        for ancestor in self.collect_chain().into_iter().rev() {
                            for glob in &ancestor.globs {
                                if let Err(idx) = merged.binary_search(glob) {
                                    merged.insert(idx, glob.clone());
                                }
                            }
                        }
                        merged
                    });
                }
                single_non_empty = Some(node.globs.as_slice());
            }
            cur = node.parent.as_deref();
        }
        single_non_empty.unwrap_or(&[])
    }
}
