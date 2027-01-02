//! دوال تنسيق مخرجات JSON الدُفعية لأداة `ex-guard-audit` مع إعادة استخدام المخزن المؤقت للمخرجات.

mod symbol_index;

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::rc::Rc;

use crate::json_mini::{JsonValue, push_json_str};
use crate::{ExerciseInspection, RustLexExport, SymbolIndex};

/// نتيجة تدقيق موحّدة جاهزة للتسلسل في مخرجات JSON الدُفعية.
#[derive(Debug, PartialEq, Eq)]
pub struct JsonFinding<'a> {
    pub file: &'a str,
    pub line: usize,
    pub kind: &'static str,
    pub item_name: Cow<'static, str>,
    pub forbidden_derives: Vec<String>,
    pub detail: Rc<str>,
    pub audit: &'static str,
}

/// خيارات إسقاط الحقول لكل عنصر استجابة دُفعية لتقليص حجم حمولة JSON عبر IPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchItemProjection {
    pub omit_lex_masked_code: bool,
    pub omit_lex_ident_tokens: bool,
    pub omit_symbol_index: bool,
    pub compact_symbol_index: bool,
}

/// مخرجات عنصر واحد ضمن استجابة دُفعية (`--batch-stdin` أو `--serve-ndjson`).
pub struct BatchItemOutput<'a> {
    pub id: &'a str,
    pub findings: Vec<JsonFinding<'a>>,
    pub exercise_inspect: Option<ExerciseInspection>,
    pub lex: Option<&'a RustLexExport>,
    pub symbol_index: Option<SymbolIndex>,
}

pub fn push_json_finding(out: &mut String, f: &JsonFinding<'_>) {
    out.push_str("{\"file\":");
    push_json_str(out, f.file);
    let _ = write!(out, ",\"line\":{}", f.line);
    out.push_str(",\"kind\":");
    push_json_str(out, f.kind);
    out.push_str(",\"item_name\":");
    push_json_str(out, &f.item_name);
    out.push_str(",\"forbidden_derives\":[");
    for (d_idx, derive) in f.forbidden_derives.iter().enumerate() {
        if d_idx > 0 {
            out.push(',');
        }
        push_json_str(out, derive);
    }
    out.push_str("],\"detail\":");
    push_json_str(out, &f.detail);
    out.push_str(",\"audit\":");
    push_json_str(out, f.audit);
    out.push('}');
}

pub(crate) fn push_str_array<S: AsRef<str>>(out: &mut String, items: &[S]) {
    out.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, s.as_ref());
    }
    out.push(']');
}

fn push_pair_array(out: &mut String, items: &[(String, String)]) {
    out.push('[');
    for (i, (a, b)) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        push_json_str(out, a);
        out.push(',');
        push_json_str(out, b);
        out.push(']');
    }
    out.push(']');
}

/// ينسّق عنصر مخرجات دُفعية واحد ككائن JSON داخل المخزن المؤقت `out` بالإعدادات الافتراضية.
pub fn push_batch_item_json(out: &mut String, item: &BatchItemOutput<'_>) {
    push_batch_item_json_projected(out, item, BatchItemProjection::default());
}

/// ينسّق عنصر مخرجات دُفعية واحد ككائن JSON مع تطبيق خيارات إسقاط الحقول `proj`.
pub fn push_batch_item_json_projected(
    out: &mut String,
    item: &BatchItemOutput<'_>,
    proj: BatchItemProjection,
) {
    out.push_str("{\"id\":");
    push_json_str(out, item.id);
    out.push_str(",\"findings\":[");
    for (f_idx, f) in item.findings.iter().enumerate() {
        if f_idx > 0 {
            out.push(',');
        }
        push_json_finding(out, f);
    }
    out.push(']');
    if let Some(insp) = &item.exercise_inspect {
        out.push_str(",\"exercise_inspect\":{\"todo_free_fns\":");
        push_str_array(out, &insp.todo_free_fns);
        out.push_str(",\"free_fns\":");
        push_str_array(out, &insp.free_fns);
        out.push_str(",\"todo_impl_methods\":");
        push_pair_array(out, &insp.todo_impl_methods);
        out.push_str(",\"impl_methods\":");
        push_pair_array(out, &insp.impl_methods);
        out.push_str(",\"todo_trait_methods\":");
        push_pair_array(out, &insp.todo_trait_methods);
        out.push_str(",\"trait_methods\":");
        push_pair_array(out, &insp.trait_methods);
        out.push_str(",\"top_level_symbols\":");
        push_str_array(out, &insp.top_level_symbols);
        out.push_str(",\"ct_eq_defs\":[");
        for (ci, (name, line)) in insp.ct_eq_defs.iter().enumerate() {
            if ci > 0 {
                out.push(',');
            }
            out.push('[');
            push_json_str(out, name);
            let _ = write!(out, ",{line}]");
        }
        out.push_str("],\"string_candidates\":[");
        for (si, cand) in insp.string_candidates.iter().enumerate() {
            if si > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"line\":{},\"kind\":", cand.line);
            push_json_str(out, cand.kind);
            out.push_str(",\"value\":");
            push_json_str(out, &cand.value);
            out.push_str(",\"binding\":");
            match &cand.binding {
                Some(b) => push_json_str(out, b),
                None => out.push_str("null"),
            }
            out.push('}');
        }
        out.push_str("],\"cfg_test_spans\":[");
        for (ci, (s, e)) in insp.cfg_test_spans.iter().enumerate() {
            if ci > 0 {
                out.push(',');
            }
            let _ = write!(out, "[{s},{e}]");
        }
        let _ = write!(
            out,
            "],\"inline_cfg_test_lines\":{},\"has_test_attr\":{}}}",
            insp.inline_cfg_test_lines, insp.has_test_attr
        );
    }
    if let Some(lex) = &item.lex {
        out.push_str(",\"lex\":{");
        if !proj.omit_lex_masked_code {
            out.push_str("\"masked_code\":");
            push_json_str(out, &lex.masked_code);
            out.push_str(",\"comment_spans\":[");
        } else {
            out.push_str("\"comment_spans\":[");
        }
        for (ci, c) in lex.comment_spans.iter().enumerate() {
            if ci > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "[{},{},{},{},{},{},{},{}]",
                c.start,
                c.end,
                c.line_no,
                c.col_start,
                c.end_line_no,
                c.col_end,
                if c.is_block { "true" } else { "false" },
                if c.in_attr { "true" } else { "false" }
            );
        }
        out.push_str("],\"literal_spans\":[");
        for (li, (s, e)) in lex.literal_spans.iter().enumerate() {
            if li > 0 {
                out.push(',');
            }
            let _ = write!(out, "[{s},{e}]");
        }
        out.push_str("],\"attr_spans\":[");
        for (ai, (s, e)) in lex.attr_spans.iter().enumerate() {
            if ai > 0 {
                out.push(',');
            }
            let _ = write!(out, "[{s},{e}]");
        }
        out.push(']');
        if item.symbol_index.is_some() && !proj.omit_lex_ident_tokens {
            let tokens = collect_ident_tokens(&lex.masked_code);
            out.push_str(",\"ident_tokens\":");
            push_str_array(out, &tokens);
        }
        out.push('}');
    }
    if !proj.omit_symbol_index
        && let Some(sym) = &item.symbol_index
    {
        symbol_index::push_symbol_index_json(out, sym, proj.compact_symbol_index);
    }
    out.push('}');
}

fn push_batch_header(out: &mut String, parse_calls: u64, request_id: Option<&JsonValue<'_>>) {
    out.clear();
    let _ = write!(out, "{{\"schema_version\":1,\"parse_calls\":{parse_calls}");
    match request_id {
        Some(JsonValue::Number(n)) => {
            let _ = write!(out, ",\"request_id\":{n}");
        }
        Some(JsonValue::Str(s)) => {
            out.push_str(",\"request_id\":");
            push_json_str(out, s);
        }
        _ => {}
    }
    out.push_str(",\"results\":[");
}

/// ينسّق استجابة الحزمة الدُفعية (`schema_version: 1`) في سطر JSON واحد داخل المخزن المؤقت `out`
/// بعد مسحه، ما يسمح بإعادة استخدام السعة المحجوزة دون إعادة تخصيص عبر طلبات NDJSON المتتابعة.
pub fn render_batch_json(
    outputs: &[BatchItemOutput<'_>],
    parse_calls: u64,
    request_id: Option<&JsonValue<'_>>,
    out: &mut String,
) {
    render_batch_json_projected(outputs, &[], parse_calls, request_id, out);
}

/// ينسّق استجابة الحزمة الدُفعية مع إسقاط حقول مخصّص لكل عنصر عبر شريحة `projections`.
pub fn render_batch_json_projected(
    outputs: &[BatchItemOutput<'_>],
    projections: &[BatchItemProjection],
    parse_calls: u64,
    request_id: Option<&JsonValue<'_>>,
    out: &mut String,
) {
    push_batch_header(out, parse_calls, request_id);
    for (idx, item) in outputs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let proj = projections.get(idx).copied().unwrap_or_default();
        push_batch_item_json_projected(out, item, proj);
    }
    out.push_str("]}");
}

/// ينسّق استجابة الحزمة الدُفعية من شرائح JSON جاهزة منتَجة عبر التنفيذ المتوازي الداخلي.
pub fn render_batch_json_raw_items(
    raw_items: &[String],
    parse_calls: u64,
    request_id: Option<&JsonValue<'_>>,
    out: &mut String,
) {
    push_batch_header(out, parse_calls, request_id);
    for (idx, item_json) in raw_items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(item_json);
    }
    out.push_str("]}");
}

fn collect_ident_tokens(masked: &str) -> Vec<&str> {
    let bytes = masked.as_bytes();
    let mut set: BTreeSet<&str> = BTreeSet::new();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
            {
                i += 1;
            }
            if let Some(tok) = masked.get(start..i) {
                set.insert(tok);
            }
        } else {
            i += 1;
        }
    }
    set.into_iter().collect()
}
