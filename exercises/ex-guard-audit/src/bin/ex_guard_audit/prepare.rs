//! تحضير طلبات الدُفعات وتحليل الملفات المصدرية لمرة واحدة في `ex_guard_audit`.

use std::collections::HashSet;
use std::fs;
use std::sync::Arc;

use ex_guard_audit::batch_render::BatchItemProjection;
use ex_guard_audit::json_mini::JsonValue;
use ex_guard_audit::{ParsedSource, RustLexExport, lex_rust2024_for_export};

use super::registry::is_ast_check;

pub(super) type ParsedEntry = (Arc<str>, usize, ParsedSource);

pub(super) struct PreparedRequest<'a> {
    pub(super) id: &'a str,
    pub(super) crate_id: Option<&'a str>,
    pub(super) checks: Vec<&'a str>,
    pub(super) require_inline_mod: bool,
    pub(super) check_sealed_unit_markers: bool,
    pub(super) skip_cfg_test: bool,
    pub(super) skip_cfg_test_explicit: bool,
    pub(super) check_skip_cfg_test: Vec<(&'a str, bool)>,
    pub(super) prewarm_drill_literals: bool,
    pub(super) projection: BatchItemProjection,
    pub(super) io_error: Option<String>,
    pub(super) lex_out: Option<RustLexExport>,
    pub(super) parsed: Option<Result<ParsedEntry, String>>,
}

fn parse_item_projection(opts: Option<&JsonValue<'_>>) -> BatchItemProjection {
    let bool_opt = |key: &str| {
        opts.and_then(|o| o.get(key))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
    };
    BatchItemProjection {
        omit_lex_masked_code: bool_opt("omit_lex_masked_code"),
        omit_lex_ident_tokens: bool_opt("omit_lex_ident_tokens"),
        omit_symbol_index: bool_opt("omit_symbol_index"),
        compact_symbol_index: bool_opt("compact_symbol_index"),
    }
}

pub(super) fn parse_lenient_for_ast(
    raw_src: Arc<str>,
    source_path: Option<&str>,
) -> Result<(Arc<str>, usize, ParsedSource), String> {
    let attach = |parsed: ParsedSource| match source_path {
        Some(p) => parsed.with_source_path(p),
        None => parsed,
    };
    match ParsedSource::parse_preserving_tests(&raw_src) {
        Ok(p) => Ok((raw_src, 0, attach(p))),
        Err(orig_err) => {
            let wrapped: Arc<str> =
                Arc::from(format!("fn __ex_guard_audit_snippet() {{\n{raw_src}\n}}\n"));
            match ParsedSource::parse_preserving_tests(&wrapped) {
                Ok(p) => Ok((wrapped, 1, attach(p))),
                Err(_) => Err(orig_err),
            }
        }
    }
}

pub(super) fn prepare_batch_requests<'a>(
    requests: &[&'a JsonValue<'a>],
    crates_needing_ctx: &HashSet<&str>,
) -> Result<Vec<PreparedRequest<'a>>, String> {
    let mut prepared = Vec::with_capacity(requests.len());
    for &req in requests {
        let id = req
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "batch request missing string `id`".to_owned())?;
        let checks: Vec<&str> = req
            .get("checks")
            .and_then(JsonValue::as_array)
            .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();
        let opts = req.get("options");
        let crate_id = req
            .get("crate_id")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                opts.and_then(|o| o.get("crate_id"))
                    .and_then(JsonValue::as_str)
            })
            .filter(|s| !s.is_empty());
        let require_inline_mod = opts
            .and_then(|o| o.get("require_inline_mod"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let check_sealed_unit_markers = opts
            .and_then(|o| o.get("check_sealed_unit_markers"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let skip_cfg_test_opt = opts
            .and_then(|o| o.get("skip_cfg_test"))
            .and_then(JsonValue::as_bool);
        let skip_cfg_test = skip_cfg_test_opt.unwrap_or(false);
        let skip_cfg_test_explicit = skip_cfg_test_opt.is_some();
        let check_skip_cfg_test: Vec<(&'a str, bool)> = opts
            .and_then(|o| o.get("check_skip_cfg_test"))
            .and_then(|v| match v {
                JsonValue::Object(entries) => Some(entries),
                _ => None,
            })
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|(k, v)| v.as_bool().map(|b| (k.as_ref(), b)))
                    .collect()
            })
            .unwrap_or_default();
        let prewarm_drill_literals = opts
            .and_then(|o| o.get("prewarm_drill_literals"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let projection = parse_item_projection(opts);

        let source_path = req.get("path").and_then(JsonValue::as_str);
        let raw_src: Arc<str> = if let Some(src) = req.get("source").and_then(JsonValue::as_str) {
            Arc::from(src)
        } else if let Some(path_str) = source_path {
            match fs::read_to_string(path_str) {
                Ok(s) => Arc::from(s),
                Err(err) => {
                    prepared.push(PreparedRequest {
                        id,
                        crate_id,
                        checks,
                        require_inline_mod,
                        check_sealed_unit_markers,
                        skip_cfg_test,
                        skip_cfg_test_explicit,
                        check_skip_cfg_test,
                        prewarm_drill_literals,
                        projection,
                        io_error: Some(format!("failed to read file: {err}")),
                        lex_out: None,
                        parsed: None,
                    });
                    continue;
                }
            }
        } else {
            return Err(format!(
                "batch request `{id}` must provide `source` or `path`"
            ));
        };

        let lex_out = if checks.contains(&"lex") {
            Some(lex_rust2024_for_export(&raw_src))
        } else {
            None
        };
        let needs_ast = checks.iter().any(|c| is_ast_check(c))
            || crate_id.is_some_and(|cid| crates_needing_ctx.contains(cid));
        let parsed = if needs_ast {
            Some(parse_lenient_for_ast(raw_src, source_path))
        } else {
            None
        };

        prepared.push(PreparedRequest {
            id,
            crate_id,
            checks,
            require_inline_mod,
            check_sealed_unit_markers,
            skip_cfg_test,
            skip_cfg_test_explicit,
            check_skip_cfg_test,
            prewarm_drill_literals,
            projection,
            io_error: None,
            lex_out,
            parsed,
        });
    }
    Ok(prepared)
}
