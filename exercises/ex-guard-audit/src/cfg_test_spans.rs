//! استخراج نطاقات `#[cfg(test)]` الدقيقة بإزاحات المحارف وعدد الأسطر المغطّاة
//! من شجرة `syn::File` المحلّلة لخدمة `exercise_inspect` في `ex-guard-audit`.

use std::collections::BTreeSet;

use ex_guard_kit::ast::attrs_is_test_only;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ImplItem, Item};

fn compute_char_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, ch) in src.chars().enumerate() {
        if ch == '\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_col_to_char_offset(
    line_1based: usize,
    col_0based: usize,
    char_line_starts: &[usize],
    total_chars: usize,
) -> usize {
    if line_1based == 0 || char_line_starts.is_empty() {
        return 0;
    }
    let idx = line_1based - 1;
    let base = char_line_starts.get(idx).copied().unwrap_or(total_chars);
    base.saturating_add(col_0based).min(total_chars)
}

fn item_attrs_slice(item: &Item) -> &[syn::Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn attrs_is_cfg_kani(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut has_kani = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("kani") {
                has_kani = true;
            }
            Ok(())
        });
        has_kani
    })
}

pub(crate) fn collect_cfg_test_spans_and_lines(
    raw_src: &str,
    items: &[Item],
) -> (Vec<(usize, usize)>, usize) {
    struct CfgTestSpanCollector<'a> {
        char_line_starts: &'a [usize],
        total_chars: usize,
        spans: Vec<(usize, usize)>,
        lines: BTreeSet<usize>,
    }

    impl CfgTestSpanCollector<'_> {
        fn record_span(&mut self, sp: proc_macro2::Span, record_lines: bool) {
            let start = sp.start();
            let end = sp.end();
            let s_off = line_col_to_char_offset(
                start.line,
                start.column,
                self.char_line_starts,
                self.total_chars,
            );
            let e_off = line_col_to_char_offset(
                end.line,
                end.column,
                self.char_line_starts,
                self.total_chars,
            );
            if e_off > s_off {
                self.spans.push((s_off, e_off));
            }
            if record_lines {
                for ln in start.line..=end.line {
                    self.lines.insert(ln);
                }
            }
        }
    }

    impl<'ast> Visit<'ast> for CfgTestSpanCollector<'_> {
        fn visit_item(&mut self, item: &'ast Item) {
            let attrs = item_attrs_slice(item);
            let is_test = attrs_is_test_only(attrs);
            if is_test || attrs_is_cfg_kani(attrs) {
                self.record_span(item.span(), is_test);
                return;
            }
            match item {
                Item::Mod(m) => visit::visit_item_mod(self, m),
                Item::Impl(imp) => visit::visit_item_impl(self, imp),
                _ => {}
            }
        }

        fn visit_impl_item(&mut self, ii: &'ast ImplItem) {
            let ii_attrs: &[syn::Attribute] = match ii {
                ImplItem::Const(c) => &c.attrs,
                ImplItem::Fn(f) => &f.attrs,
                ImplItem::Type(t) => &t.attrs,
                ImplItem::Macro(m) => &m.attrs,
                _ => &[],
            };
            if attrs_is_test_only(ii_attrs) {
                self.record_span(ii.span(), true);
            }
        }
    }

    let char_line_starts = compute_char_line_starts(raw_src);
    let total_chars = raw_src.chars().count();
    let mut collector = CfgTestSpanCollector {
        char_line_starts: &char_line_starts,
        total_chars,
        spans: Vec::new(),
        lines: BTreeSet::new(),
    };
    for item in items {
        collector.visit_item(item);
    }
    let mut raw_spans = collector.spans;
    let covered_lines = collector.lines;
    raw_spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(raw_spans.len());
    for (s, e) in raw_spans {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
        } else {
            merged.push((s, e));
        }
    }
    (merged, covered_lines.len())
}
