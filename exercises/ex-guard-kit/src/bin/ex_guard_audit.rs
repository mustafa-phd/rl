//! أداة سطر الأوامر `ex-guard-audit` لتدقيق تعليقات `// SAFETY:` وختم سمات `*Verifier`
//! واشتقاقات البنى الحاملة للأسرار وحواجز الأمان وبنية التمارين عبر `syn` 2 AST
//! بوضع دُفعي موحّد (`--batch-stdin`) مع تحليل مصدري وحيد لكل ملف وإخراج JSON حتمي
//! دون تبعيات تسلسل خارجية.

#![forbid(unsafe_code)]

#[path = "ex_guard_audit/ndjson.rs"]
mod ndjson;
#[path = "ex_guard_audit/render.rs"]
mod render;
use render::*;

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use ex_guard_kit::json_mini::{JsonValue, parse_json, push_json_str};
use ex_guard_kit::{
    CrateTypestateContext, ExerciseInspection, ParsedSource, RustLexExport, SecurityAuditFinding,
    VerifierAuditKind, audit_app_state_and_order_by, audit_auth_extractor_encapsulation,
    audit_blocking_in_async, audit_constant_time_helpers, audit_filtered_verifiers,
    audit_from_request_parts_raw_headers, audit_invariant_zeroize_guard, audit_jwt_claims,
    audit_primitive_policy_enums, audit_prod_panics, audit_provenance_structs,
    audit_safety_comments_for_parsed, audit_session_auth_drift, audit_stack_buf_zeroize,
    audit_token_issuer_secret, audit_ttl_store_hygiene, audit_typestate_builder_option,
    audit_typestate_with_context, inspect_exercise_ast, lex_rust2024_for_export,
};

#[derive(Debug, PartialEq, Eq)]
struct JsonFinding<'a> {
    file: &'a str,
    line: usize,
    kind: &'static str,
    item_name: String,
    forbidden_derives: Vec<String>,
    detail: String,
    audit: &'static str,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ex-guard-audit error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let (mut batch_stdin, mut serve_ndjson) = (false, false);
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--batch-stdin" => batch_stdin = true,
            "--serve-ndjson" => serve_ndjson = true,
            "--help" | "-h" => {
                println!("Usage: ex-guard-audit [--batch-stdin | --serve-ndjson]");
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` (expected `--batch-stdin` or `--serve-ndjson`)"
                ));
            }
        }
    }
    match (batch_stdin, serve_ndjson) {
        (true, true) => Err("cannot pass both `--batch-stdin` and `--serve-ndjson`".to_owned()),
        (false, false) => {
            Err("missing required `--batch-stdin` or `--serve-ndjson` flag".to_owned())
        }
        (false, true) => ndjson::serve_ndjson(),
        (true, false) => {
            let mut raw_manifest = String::new();
            io::stdin()
                .read_to_string(&mut raw_manifest)
                .map_err(|e| format!("failed reading batch manifest from stdin: {e}"))?;
            println!("{}", run_batch_manifest(&raw_manifest)?);
            Ok(())
        }
    }
}

fn sort_findings(findings: &mut [JsonFinding<'_>]) {
    findings.sort_by(|a, b| {
        a.file
            .cmp(b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.item_name.cmp(&b.item_name))
            .then_with(|| a.audit.cmp(b.audit))
    });
}

fn push_security_findings<'a>(
    out: &mut Vec<JsonFinding<'a>>,
    id: &'a str,
    line_offset: usize,
    items: Vec<SecurityAuditFinding>,
) {
    for f in items {
        out.push(JsonFinding {
            file: id,
            line: f.line.saturating_sub(line_offset).max(1),
            kind: f.kind,
            item_name: f.item_name,
            forbidden_derives: Vec::new(),
            detail: f.detail,
            audit: f.audit,
        });
    }
}

// ---------------------------------------------------------------------------
// Batch manifest mode (`--batch-stdin`)
// ---------------------------------------------------------------------------

struct BatchItemOutput<'a> {
    id: &'a str,
    findings: Vec<JsonFinding<'a>>,
    exercise_inspect: Option<ExerciseInspection>,
    lex: Option<RustLexExport>,
}

fn parse_lenient_for_ast(raw_src: &str) -> Result<(String, usize, ParsedSource), String> {
    match ParsedSource::parse_preserving_tests(raw_src) {
        Ok(p) => Ok((raw_src.to_owned(), 0, p)),
        Err(orig_err) => {
            let wrapped = format!("fn __ex_guard_audit_snippet() {{\n{raw_src}\n}}\n");
            match ParsedSource::parse_preserving_tests(&wrapped) {
                Ok(p) => Ok((wrapped, 1, p)),
                Err(_) => Err(orig_err),
            }
        }
    }
}

struct PreparedRequest<'a> {
    id: &'a str,
    crate_id: Option<&'a str>,
    checks: Vec<&'a str>,
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    skip_cfg_test: bool,
    io_error: Option<String>,
    lex_out: Option<RustLexExport>,
    parsed: Option<Result<(String, usize, ParsedSource), String>>,
}

fn run_batch_manifest(raw_manifest: &str) -> Result<String, String> {
    let parse_calls_before = ParsedSource::__parse_call_count();
    let root_val = parse_json(raw_manifest)?;
    let requests = root_val
        .get("requests")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "batch manifest missing `requests` array".to_owned())?;

    // Phase 1: determine which crate_ids have at least one request running `typestate`.
    let mut crates_needing_typestate: HashSet<&str> = HashSet::new();
    for req in requests {
        let opts = req.get("options");
        let crate_id = req
            .get("crate_id")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                opts.and_then(|o| o.get("crate_id"))
                    .and_then(JsonValue::as_str)
            })
            .filter(|s| !s.is_empty());
        if let Some(cid) = crate_id {
            let has_typestate = req
                .get("checks")
                .and_then(JsonValue::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("typestate")));
            if has_typestate {
                crates_needing_typestate.insert(cid);
            }
        }
    }

    // Phase 2: read source, run lex if requested, and parse AST at most once per request.
    let mut prepared = Vec::with_capacity(requests.len());
    for req in requests {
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
        let skip_cfg_test = opts
            .and_then(|o| o.get("skip_cfg_test"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let raw_src = if let Some(src) = req.get("source").and_then(JsonValue::as_str) {
            src.to_owned()
        } else if let Some(path_str) = req.get("path").and_then(JsonValue::as_str) {
            match fs::read_to_string(path_str) {
                Ok(s) => s,
                Err(err) => {
                    prepared.push(PreparedRequest {
                        id,
                        crate_id,
                        checks,
                        require_inline_mod,
                        check_sealed_unit_markers,
                        skip_cfg_test,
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

        let want = |name: &str| checks.contains(&name);
        let lex_out = if want("lex") {
            Some(lex_rust2024_for_export(&raw_src))
        } else {
            None
        };

        let needs_ast = want("typestate")
            || want("typestate_context")
            || want("jwt")
            || want("ct_helpers")
            || want("auth_extractor")
            || want("session_auth")
            || want("provenance")
            || want("from_request_parts")
            || want("blocking_in_async")
            || want("typestate_builder_option")
            || want("token_issuer_secret")
            || want("invariant_zeroize_guard")
            || want("app_state_and_order_by")
            || want("primitive_policy_enums")
            || want("ttl_store_hygiene")
            || want("prod_panics")
            || want("stack_buf_zeroize")
            || want("exercise_inspect")
            || want("safety")
            || want("verifier")
            || crate_id.is_some_and(|cid| crates_needing_typestate.contains(cid));

        let parsed = if needs_ast {
            Some(parse_lenient_for_ast(&raw_src))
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
            io_error: None,
            lex_out,
            parsed,
        });
    }

    // Phase 3: build per-crate typestate context from sibling parsed ASTs.
    let mut crate_files: HashMap<&str, Vec<&ParsedSource>> = HashMap::new();
    for item in &prepared {
        if let (Some(cid), Some(Ok((_, _, parsed)))) = (item.crate_id, &item.parsed)
            && crates_needing_typestate.contains(cid)
        {
            crate_files.entry(cid).or_default().push(parsed);
        }
    }
    let crate_contexts: HashMap<&str, CrateTypestateContext> = crate_files
        .into_iter()
        .map(|(cid, files)| (cid, CrateTypestateContext::from_parsed_files(files)))
        .collect();

    // Phase 4: run requested audits.
    let mut outputs = Vec::with_capacity(prepared.len());
    for item in prepared {
        let id = item.id;
        if let Some(err_detail) = item.io_error {
            outputs.push(BatchItemOutput {
                id,
                findings: vec![JsonFinding {
                    file: id,
                    line: 1,
                    kind: "io_error",
                    item_name: String::new(),
                    forbidden_derives: Vec::new(),
                    detail: err_detail,
                    audit: "io",
                }],
                exercise_inspect: None,
                lex: None,
            });
            continue;
        }

        let want = |name: &str| item.checks.contains(&name);
        let mut findings = Vec::new();
        let mut exercise_out = None;

        if let Some(parse_res) = item.parsed {
            match parse_res {
                Ok((effective_src, line_offset, parsed)) => {
                    if want("safety") {
                        for f in audit_safety_comments_for_parsed(&effective_src, &parsed) {
                            findings.push(JsonFinding {
                                file: id,
                                line: f.line.saturating_sub(line_offset).max(1),
                                kind: "missing_safety_comment",
                                item_name: String::new(),
                                forbidden_derives: Vec::new(),
                                detail: f.detail,
                                audit: "safety",
                            });
                        }
                    }
                    if want("verifier") {
                        match parsed.filtered_prod_view() {
                            Ok(view) => {
                                for f in audit_filtered_verifiers(&view) {
                                    let kind = match f.kind {
                                        VerifierAuditKind::UnsealedVerifierTrait => {
                                            "unsealed_verifier_trait"
                                        }
                                        VerifierAuditKind::ForbiddenSecretDerive => {
                                            "forbidden_secret_derive"
                                        }
                                        VerifierAuditKind::ForbiddenSecretTraitImpl => {
                                            "forbidden_secret_trait_impl"
                                        }
                                    };
                                    findings.push(JsonFinding {
                                        file: id,
                                        line: f.line.saturating_sub(line_offset).max(1),
                                        kind,
                                        item_name: f.item_name,
                                        forbidden_derives: f.forbidden_derives,
                                        detail: f.detail,
                                        audit: "verifier",
                                    });
                                }
                            }
                            Err(err) => {
                                findings.push(JsonFinding {
                                    file: id,
                                    line: 1,
                                    kind: "parse_error",
                                    item_name: String::new(),
                                    forbidden_derives: Vec::new(),
                                    detail: err,
                                    audit: "verifier",
                                });
                            }
                        }
                    }
                    if want("typestate") {
                        let crate_ctx = item.crate_id.and_then(|cid| crate_contexts.get(cid));
                        for f in audit_typestate_with_context(
                            &parsed,
                            item.require_inline_mod,
                            item.check_sealed_unit_markers,
                            crate_ctx,
                        ) {
                            findings.push(JsonFinding {
                                file: id,
                                line: f.line.saturating_sub(line_offset).max(1),
                                kind: f.kind.as_str(),
                                item_name: f.item_name,
                                forbidden_derives: Vec::new(),
                                detail: f.detail,
                                audit: "typestate",
                            });
                        }
                    }
                    if want("jwt") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_jwt_claims(&parsed),
                        );
                    }
                    if want("ct_helpers") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_constant_time_helpers(&parsed),
                        );
                    }
                    if want("auth_extractor") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_auth_extractor_encapsulation(&parsed),
                        );
                    }
                    if want("session_auth") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_session_auth_drift(&parsed),
                        );
                    }
                    if want("provenance") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_provenance_structs(&parsed),
                        );
                    }
                    if want("from_request_parts") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_from_request_parts_raw_headers(&parsed),
                        );
                    }
                    if want("blocking_in_async") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_blocking_in_async(&parsed, item.skip_cfg_test),
                        );
                    }
                    if want("typestate_builder_option") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_typestate_builder_option(&parsed),
                        );
                    }
                    if want("token_issuer_secret") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_token_issuer_secret(&parsed),
                        );
                    }
                    if want("invariant_zeroize_guard") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_invariant_zeroize_guard(&parsed, item.skip_cfg_test),
                        );
                    }
                    if want("app_state_and_order_by") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_app_state_and_order_by(&parsed),
                        );
                    }
                    if want("primitive_policy_enums") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_primitive_policy_enums(&parsed),
                        );
                    }
                    if want("ttl_store_hygiene") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_ttl_store_hygiene(&parsed),
                        );
                    }
                    if want("prod_panics") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_prod_panics(&parsed),
                        );
                    }
                    if want("stack_buf_zeroize") {
                        push_security_findings(
                            &mut findings,
                            id,
                            line_offset,
                            audit_stack_buf_zeroize(&parsed),
                        );
                    }
                    if want("exercise_inspect") {
                        let mut insp = inspect_exercise_ast(&effective_src, &parsed);
                        if line_offset > 0 {
                            const WRAP_PREFIX_CHARS: usize = 32;
                            insp.free_fns.retain(|n| n != "__ex_guard_audit_snippet");
                            insp.top_level_symbols
                                .retain(|n| n != "__ex_guard_audit_snippet");
                            for (_, line) in &mut insp.ct_eq_defs {
                                *line = line.saturating_sub(line_offset).max(1);
                            }
                            for cand in &mut insp.string_candidates {
                                cand.line = cand.line.saturating_sub(line_offset).max(1);
                            }
                            for (s, e) in &mut insp.cfg_test_spans {
                                *s = s.saturating_sub(WRAP_PREFIX_CHARS);
                                *e = e.saturating_sub(WRAP_PREFIX_CHARS);
                            }
                        }
                        exercise_out = Some(insp);
                    }
                }
                Err(err) => {
                    if want("safety") {
                        findings.push(JsonFinding {
                            file: id,
                            line: 1,
                            kind: "parse_error",
                            item_name: String::new(),
                            forbidden_derives: Vec::new(),
                            detail: err.clone(),
                            audit: "safety",
                        });
                    }
                    if want("verifier") {
                        findings.push(JsonFinding {
                            file: id,
                            line: 1,
                            kind: "parse_error",
                            item_name: String::new(),
                            forbidden_derives: Vec::new(),
                            detail: err,
                            audit: "verifier",
                        });
                    }
                    if want("exercise_inspect") {
                        exercise_out = Some(ExerciseInspection::default());
                    }
                }
            }
        }

        sort_findings(&mut findings);
        outputs.push(BatchItemOutput {
            id,
            findings,
            exercise_inspect: exercise_out,
            lex: item.lex_out,
        });
    }

    let parse_calls = ParsedSource::__parse_call_count().saturating_sub(parse_calls_before);
    Ok(render_batch_json(&outputs, parse_calls))
}
