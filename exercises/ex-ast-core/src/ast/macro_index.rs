//! فهرس تعريفات `macro_rules!` مع توسيع معاملات الماكرو البسيطة لمنع تمرير التسريبات أو الكتابات
//! غير المتطايرة أو التظليل عبر استدعاءات ماكرو محلية في ملف المصدر.

mod matcher;
use matcher::{
    MatcherElem, collect_nested_macro_calls_from_trees, macro_tokens_to_vec, parse_matcher_elems,
    substitute_indexed_arm_trees,
};

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use proc_macro2::{TokenStream, TokenTree};
use syn::Item;
use syn::visit::{self, Visit};

use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroRuleArm, MacroTokenItem, MacroWalkOptions,
    is_non_executing_builtin_macro, parse_macro_rules_arms_from_stream, walk_macro_tokens,
    walk_macro_tokens_owned,
};

struct IndexedMacroArm {
    matcher_elems: Option<Vec<MatcherElem>>,
    transcriber: Vec<TokenTree>,
}

/// فهرس حتمي لجميع تعريفات `macro_rules!` داخل ملف مصدر `syn::File`.
#[derive(Default)]
pub struct MacroIndex {
    defs: HashMap<String, Vec<IndexedMacroArm>>,
}

impl MacroIndex {
    /// يبني فهرسًا لجميع تعريفات `macro_rules!` في ملف Rust كامل (بما في ذلك الوحدات والكتل والتعبيرات).
    #[must_use]
    pub fn from_file(file: &syn::File) -> Self {
        let mut index = Self::default();
        index.visit_file(file);
        index
    }

    /// يبني فهرسًا لتعريفات `macro_rules!` انطلاقًا من شريحة عناصر.
    #[must_use]
    pub fn from_items(items: &[Item]) -> Self {
        let mut index = Self::default();
        for item in items {
            index.visit_item(item);
        }
        index
    }

    /// يعيد `true` إذا لم يحتوِ الملف على أي تعريف `macro_rules!`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.defs.is_empty()
    }

    /// يتحقق من وجود تعريف `macro_rules!` بالاسم المعطى.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.defs.contains_key(name)
    }

    /// يوسّع استدعاء ماكرو إلى تيارات رموز مُستبدَلة المعاملات (بحد عمق عودي آمن).
    #[must_use]
    pub fn expand_invocation_streams(&self, mac: &syn::Macro) -> Vec<TokenStream> {
        let Some(last) = mac.path.segments.last() else {
            return Vec::new();
        };
        let Some(arms) = crate::shared::with_raw_ident(&last.ident, |name| self.defs.get(name))
        else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(arms.len());
        let call_vec = macro_tokens_to_vec(mac);
        for arm in arms {
            if let Some(expanded) = substitute_indexed_arm_trees(
                arm.matcher_elems.as_deref(),
                &arm.transcriber,
                &call_vec,
            ) {
                let stream: TokenStream = match expanded {
                    Cow::Owned(v) => v.into_iter().collect(),
                    Cow::Borrowed(s) => s.iter().cloned().collect(),
                };
                out.push(stream);
            }
        }
        out
    }

    /// يجتاز رموز استدعاء الماكرو وجسم تعريف `macro_rules!` المطابق (إن وُجد في الفهرس)
    /// مع استبدال معاملات الماكرو البسيطة ومنع الدوران اللانهائي.
    pub fn walk_invoked_macro<F>(&self, mac: &syn::Macro, f: &mut F) -> ControlFlow<()>
    where
        F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
    {
        if is_non_executing_builtin_macro(&mac.path) {
            return ControlFlow::Continue(());
        }
        if let ControlFlow::Break(()) = walk_macro_tokens(mac, MacroWalkOptions::FULL, f) {
            return ControlFlow::Break(());
        }
        let Some(last) = mac.path.segments.last() else {
            return ControlFlow::Continue(());
        };
        let mut active = HashSet::new();
        let call_vec = macro_tokens_to_vec(mac);
        crate::shared::with_raw_ident(&last.ident, |name| {
            self.walk_named_invocation(name, &call_vec, 0, &mut active, f)
        })
    }

    /// يوسّع استدعاء ماكرو في موضع تعبير أو جملة (`Expr::Macro` / `Stmt::Macro`) ويستدعي `visitor`
    /// على وسائط الاستدعاء وعلى التعابير والجمل والكتل والعناصر الناتجة عن توسيع `macro_rules!`.
    pub fn walk_expanded_expr_or_stmt_macro<F>(
        &self,
        mac: &syn::Macro,
        visitor: &mut F,
    ) -> ControlFlow<()>
    where
        F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
    {
        if mac.path.is_ident("macro_rules") || is_non_executing_builtin_macro(&mac.path) {
            return ControlFlow::Continue(());
        }
        self.walk_invoked_macro(mac, visitor)
    }

    fn walk_named_invocation<F>(
        &self,
        name: &str,
        call_vec: &[proc_macro2::TokenTree],
        depth: usize,
        active: &mut HashSet<String>,
        f: &mut F,
    ) -> ControlFlow<()>
    where
        F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
    {
        if depth >= MAX_MACRO_RECURSION_DEPTH || !active.insert(name.to_owned()) {
            return ControlFlow::Continue(());
        }
        let result = if let Some(arms) = self.defs.get(name) {
            let mut flow = ControlFlow::Continue(());
            for arm in arms {
                let Some(expanded_trees) = substitute_indexed_arm_trees(
                    arm.matcher_elems.as_deref(),
                    &arm.transcriber,
                    call_vec,
                ) else {
                    continue;
                };
                let nested_calls = collect_nested_macro_calls_from_trees(&expanded_trees);
                let expanded: TokenStream = match expanded_trees {
                    Cow::Owned(v) => v.into_iter().collect(),
                    Cow::Borrowed(s) => s.iter().cloned().collect(),
                };
                flow = walk_macro_tokens_owned(expanded, MacroWalkOptions::FULL, depth + 1, f);
                if flow.is_break() {
                    break;
                }
                for (nested_name, nested_args) in nested_calls {
                    if self.defs.contains_key(&nested_name) {
                        let nested_vec: Vec<proc_macro2::TokenTree> =
                            nested_args.into_iter().collect();
                        flow = self.walk_named_invocation(
                            &nested_name,
                            &nested_vec,
                            depth + 1,
                            active,
                            f,
                        );
                        if flow.is_break() {
                            break;
                        }
                    }
                }
                if flow.is_break() {
                    break;
                }
            }
            flow
        } else {
            ControlFlow::Continue(())
        };
        active.remove(name);
        result
    }

    fn maybe_insert_macro_rules(&mut self, im: &syn::ItemMacro) {
        if !im.mac.path.is_ident("macro_rules") {
            return;
        }
        let Some(ident) = &im.ident else {
            return;
        };
        let Ok(arms) = im.mac.parse_body_with(parse_macro_rules_arms_from_stream) else {
            return;
        };
        let indexed = arms.into_iter().map(|arm: MacroRuleArm| IndexedMacroArm {
            matcher_elems: parse_matcher_elems(arm.matcher),
            transcriber: arm.transcriber.into_iter().collect(),
        });
        self.defs
            .entry(ident.to_string())
            .or_default()
            .extend(indexed);
    }
}

impl<'ast> Visit<'ast> for MacroIndex {
    fn visit_item_macro(&mut self, im: &'ast syn::ItemMacro) {
        self.maybe_insert_macro_rules(im);
        visit::visit_item_macro(self, im);
    }
}

#[cfg(all(test, feature = "taint"))]
mod tests {
    use crate::ast::ParsedSource;

    #[test]
    fn dead_macro_arm_is_skipped_in_expansion_and_reachability() {
        let src = r#"
            macro_rules! sneaky {
                (dead_branch) => {
                    unsafe { core::ptr::write_volatile(0x1000 as *mut u32, 1); }
                };
                () => {};
            }
            fn f() {
                sneaky!();
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let f = parsed.fn_body("f").expect("fn f");
        assert!(
            !f.contains_reachable_call_in_source(&parsed, "write_volatile"),
            "non-matching dead macro arm must not satisfy reachability"
        );

        let src_no_match = r#"
            macro_rules! only_dead {
                (dead_branch) => {
                    unsafe { core::ptr::write_volatile(0x1000 as *mut u32, 1); }
                };
            }
            fn g() {
                only_dead!();
            }
        "#;
        let parsed2 = ParsedSource::parse(src_no_match).expect("parse2");
        let syn::Stmt::Macro(sm) = &parsed2.fn_body("g").expect("fn g").block().stmts[0] else {
            panic!("expected Stmt::Macro");
        };
        assert!(
            parsed2
                .macro_index()
                .expand_invocation_streams(&sm.mac)
                .is_empty(),
            "non-matching macro arm must expand to zero streams"
        );
    }
}
