//! استخراج نطاقات `#[cfg(test)]` الدقيقة بإزاحات المحارف وعدد الأسطر المغطّاة
//! من شجرة `syn::File` المحلّلة لخدمة `exercise_inspect` في `ex-guard-audit`.

use std::collections::BTreeSet;

use ex_ast_core::ast::{attrs_has_cfg_ident, attrs_is_test_only};
use ex_ast_core::shared::{attrs_have_test_fn_attr, item_attrs as item_attrs_slice};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, File, ImplItem, Item, Meta, Token, TraitItem};

fn parse_cfg_attr_args(attr: &Attribute) -> Option<(Meta, Vec<Meta>)> {
    if !attr.path().is_ident("cfg_attr") {
        return None;
    }
    attr.parse_args_with(|input: syn::parse::ParseStream<'_>| {
        let pred = input.parse::<Meta>()?;
        let mut metas = Vec::new();
        while input.peek(Token![,]) {
            let _ = input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            metas.push(input.parse::<Meta>()?);
        }
        Ok((pred, metas))
    })
    .ok()
}

fn cfg_pred_mentions_test(pred: &Meta) -> bool {
    match pred {
        Meta::Path(p) => p.is_ident("test"),
        Meta::List(ml)
            if ml.path.is_ident("all") || ml.path.is_ident("any") || ml.path.is_ident("not") =>
        {
            let Ok(nested) = ml.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            nested.iter().any(cfg_pred_mentions_test)
        }
        _ => false,
    }
}

fn cfg_pred_is_unconditionally_true(pred: &Meta) -> bool {
    let Meta::List(ml) = pred else {
        return false;
    };
    let Ok(nested) = ml.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return false;
    };
    if ml.path.is_ident("all") {
        nested.iter().all(cfg_pred_is_unconditionally_true)
    } else if ml.path.is_ident("any") {
        nested.iter().any(cfg_pred_is_unconditionally_true)
    } else if ml.path.is_ident("not") {
        nested.len() == 1
            && matches!(&nested[0], Meta::List(inner) if inner.path.is_ident("any") && inner.tokens.is_empty())
    } else {
        false
    }
}

fn meta_is_test_attr(meta: &Meta) -> bool {
    if meta
        .path()
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "test")
    {
        return true;
    }
    if meta.path().is_ident("cfg")
        && let Meta::List(ml) = meta
        && let Ok(pred) = ml.parse_args::<Meta>()
    {
        return cfg_pred_mentions_test(&pred);
    }
    if meta.path().is_ident("cfg_attr")
        && let Meta::List(ml) = meta
        && let Ok(nested) = ml.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    {
        let mut iter = nested.iter();
        if let Some(pred) = iter.next() {
            return cfg_pred_mentions_test(pred) || iter.any(meta_is_test_attr);
        }
    }
    false
}

fn meta_is_unconditional_test_attr(meta: &Meta) -> bool {
    if meta
        .path()
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "test")
    {
        return true;
    }
    if meta.path().is_ident("cfg_attr")
        && let Meta::List(ml) = meta
        && let Ok(nested) = ml.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    {
        let mut iter = nested.iter();
        if let Some(pred) = iter.next() {
            return cfg_pred_is_unconditionally_true(pred)
                && iter.any(meta_is_unconditional_test_attr);
        }
    }
    false
}

fn attrs_is_unconditional_cfg_attr_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        parse_cfg_attr_args(attr).is_some_and(|(pred, metas)| {
            cfg_pred_is_unconditionally_true(&pred)
                && metas.iter().any(meta_is_unconditional_test_attr)
        })
    })
}

fn attrs_have_any_test_or_cfg_test(attrs: &[Attribute]) -> bool {
    attrs_is_test_only(attrs)
        || attrs_have_test_fn_attr(attrs)
        || attrs.iter().any(|attr| {
            parse_cfg_attr_args(attr).is_some_and(|(pred, metas)| {
                cfg_pred_mentions_test(&pred) || metas.iter().any(meta_is_test_attr)
            })
        })
}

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

pub(crate) fn collect_cfg_test_spans_and_lines(
    raw_src: &str,
    file: &File,
) -> (Vec<(usize, usize)>, usize, bool) {
    struct CfgTestSpanCollector<'a> {
        char_line_starts: &'a [usize],
        total_chars: usize,
        spans: Vec<(usize, usize)>,
        lines: BTreeSet<usize>,
        has_test_attr: bool,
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
            let is_test = attrs_is_test_only(attrs) || attrs_is_unconditional_cfg_attr_test(attrs);
            if attrs_have_any_test_or_cfg_test(attrs) {
                self.has_test_attr = true;
            }
            if is_test || attrs_has_cfg_ident(attrs, "kani") {
                self.record_span(item.span(), is_test);
                return;
            }
            match item {
                Item::Mod(m) => visit::visit_item_mod(self, m),
                Item::Impl(imp) => visit::visit_item_impl(self, imp),
                Item::Trait(tr) => visit::visit_item_trait(self, tr),
                Item::Fn(f) => visit::visit_block(self, &f.block),
                Item::Const(c) => visit::visit_expr(self, &c.expr),
                Item::Static(s) => visit::visit_expr(self, &s.expr),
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
            let is_test =
                attrs_is_test_only(ii_attrs) || attrs_is_unconditional_cfg_attr_test(ii_attrs);
            if attrs_have_any_test_or_cfg_test(ii_attrs) {
                self.has_test_attr = true;
            }
            if is_test || attrs_has_cfg_ident(ii_attrs, "kani") {
                self.record_span(ii.span(), is_test);
                return;
            }
            visit::visit_impl_item(self, ii);
        }

        fn visit_trait_item(&mut self, ti: &'ast TraitItem) {
            let ti_attrs: &[syn::Attribute] = match ti {
                TraitItem::Const(c) => &c.attrs,
                TraitItem::Fn(f) => &f.attrs,
                TraitItem::Type(t) => &t.attrs,
                TraitItem::Macro(m) => &m.attrs,
                _ => &[],
            };
            let is_test =
                attrs_is_test_only(ti_attrs) || attrs_is_unconditional_cfg_attr_test(ti_attrs);
            if attrs_have_any_test_or_cfg_test(ti_attrs) {
                self.has_test_attr = true;
            }
            if is_test || attrs_has_cfg_ident(ti_attrs, "kani") {
                self.record_span(ti.span(), is_test);
                return;
            }
            visit::visit_trait_item(self, ti);
        }
    }

    let char_line_starts = compute_char_line_starts(raw_src);
    let total_chars = raw_src.chars().count();
    let file_is_test =
        attrs_is_test_only(&file.attrs) || attrs_is_unconditional_cfg_attr_test(&file.attrs);
    let file_has_test_attr = attrs_have_any_test_or_cfg_test(&file.attrs);
    if file_is_test || attrs_has_cfg_ident(&file.attrs, "kani") {
        let spans = if total_chars > 0 {
            vec![(0, total_chars)]
        } else {
            Vec::new()
        };
        let line_count = if file_is_test {
            raw_src.lines().count()
        } else {
            0
        };
        return (spans, line_count, file_has_test_attr);
    }

    let mut collector = CfgTestSpanCollector {
        char_line_starts: &char_line_starts,
        total_chars,
        spans: Vec::new(),
        lines: BTreeSet::new(),
        has_test_attr: file_has_test_attr,
    };
    for item in &file.items {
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
    (merged, covered_lines.len(), collector.has_test_attr)
}
