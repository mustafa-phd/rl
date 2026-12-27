//! توسيع الملفات الخارجية (`mod foo;` / `#[path = "..."]` / `include!`) داخل حدود جذر الحزمة.

use super::*;

impl ItemWalkerState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn expand_external_file<F>(
        &mut self,
        rel_path: &str,
        is_path_mod: bool,
        scope: ScopeMeta,
        current_file: Option<&Path>,
        macro_depth: usize,
        file_depth: usize,
        visitor: &mut F,
    ) where
        F: FnMut(&Item, &ItemWalkContext<'_>),
    {
        if file_depth >= MAX_FILE_EXPANSION_DEPTH
            || self.expanded_file_count >= MAX_TOTAL_EXPANDED_FILES
        {
            return;
        }
        let (Some(cur_file), Some(crate_root)) = (current_file, self.crate_root.as_deref()) else {
            return;
        };
        let Some(canonical_target) = resolve_contained_external_file(
            rel_path,
            is_path_mod,
            cur_file,
            crate_root,
            &self.mod_dir_stack,
        ) else {
            return;
        };
        let canonical_target: Rc<Path> = Rc::from(canonical_target);
        if !self.active_files.insert(Rc::clone(&canonical_target)) {
            return;
        }

        self.expanded_file_count += 1;
        if let Ok(raw_src) = fs::read_to_string(&*canonical_target)
            && let Ok(parsed_file) = syn::parse_file(&raw_src)
        {
            let saved_stack = if is_path_mod {
                std::mem::take(&mut self.mod_dir_stack)
            } else {
                Vec::new()
            };
            self.walk_items_slice(
                &parsed_file.items,
                scope,
                Some(&canonical_target),
                macro_depth,
                file_depth + 1,
                visitor,
            );
            if is_path_mod {
                self.mod_dir_stack = saved_stack;
            }
        }

        self.active_files.remove(&canonical_target);
    }
}
