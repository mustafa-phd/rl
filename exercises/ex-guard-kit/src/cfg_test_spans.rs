//! استخراج نطاقات `#[cfg(test)]` الدقيقة بإزاحات المحارف وعدد الأسطر المغطّاة
//! من شجرة `syn::File` المحلّلة لخدمة `exercise_inspect` في `ex-guard-audit`.

use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::{ImplItem, Item};

use crate::ast::attrs_is_test_only;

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
    let char_line_starts = compute_char_line_starts(raw_src);
    let total_chars = raw_src.chars().count();

    fn walk_items(
        items: &[Item],
        char_line_starts: &[usize],
        total_chars: usize,
        spans: &mut Vec<(usize, usize)>,
        lines: &mut BTreeSet<usize>,
    ) {
        for item in items {
            let attrs = item_attrs_slice(item);
            let is_test = attrs_is_test_only(attrs);
            if is_test || attrs_is_cfg_kani(attrs) {
                let sp = item.span();
                let start = sp.start();
                let end = sp.end();
                let s_off = line_col_to_char_offset(
                    start.line,
                    start.column,
                    char_line_starts,
                    total_chars,
                );
                let e_off =
                    line_col_to_char_offset(end.line, end.column, char_line_starts, total_chars);
                if e_off > s_off {
                    spans.push((s_off, e_off));
                }
                if is_test {
                    for ln in start.line..=end.line {
                        lines.insert(ln);
                    }
                }
                continue;
            }
            match item {
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        walk_items(inner, char_line_starts, total_chars, spans, lines);
                    }
                }
                Item::Impl(imp) => {
                    for ii in &imp.items {
                        let ii_attrs: &[syn::Attribute] = match ii {
                            ImplItem::Const(c) => &c.attrs,
                            ImplItem::Fn(f) => &f.attrs,
                            ImplItem::Type(t) => &t.attrs,
                            ImplItem::Macro(m) => &m.attrs,
                            _ => &[],
                        };
                        if attrs_is_test_only(ii_attrs) {
                            let sp = ii.span();
                            let start = sp.start();
                            let end = sp.end();
                            let s_off = line_col_to_char_offset(
                                start.line,
                                start.column,
                                char_line_starts,
                                total_chars,
                            );
                            let e_off = line_col_to_char_offset(
                                end.line,
                                end.column,
                                char_line_starts,
                                total_chars,
                            );
                            if e_off > s_off {
                                spans.push((s_off, e_off));
                            }
                            for ln in start.line..=end.line {
                                lines.insert(ln);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut raw_spans = Vec::new();
    let mut covered_lines = BTreeSet::new();
    walk_items(
        items,
        &char_line_starts,
        total_chars,
        &mut raw_spans,
        &mut covered_lines,
    );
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
