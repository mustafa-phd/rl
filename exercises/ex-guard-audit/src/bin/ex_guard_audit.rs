//! أداة سطر الأوامر `ex-guard-audit` لتدقيق تعليقات `// SAFETY:` وختم سمات `*Verifier`
//! واشتقاقات البنى الحاملة للأسرار وحواجز الأمان وبنية التمارين عبر `syn` 2 AST
//! بوضع دُفعي موحّد (`--batch-stdin`) مع تحليل مصدري وحيد لكل ملف وإخراج JSON حتمي
//! دون تبعيات تسلسل خارجية.

#![forbid(unsafe_code)]

#[path = "ex_guard_audit/ndjson.rs"]
mod ndjson;
#[path = "ex_guard_audit/prepare.rs"]
mod prepare;
#[path = "ex_guard_audit/render.rs"]
mod render;
#[path = "ex_guard_audit/render_symbol_index.rs"]
mod render_symbol_index;
use prepare::{PreparedRequest, prepare_batch_requests};
use render::*;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;
use std::rc::Rc;

use ex_guard_audit::json_mini::{JsonValue, parse_json, push_json_str};
use ex_guard_audit::{
    CrateStringAliasContext, CrateTypestateContext, ExerciseInspection, ParsedSource,
    RustLexExport, SecurityAuditFinding, SymbolIndex, VerifierAuditKind, audit_anti_golfing,
    audit_api_guard_calls, audit_app_state_and_order_by, audit_auth_extractor_encapsulation,
    audit_blocking_in_async, audit_canonical_ed25519_key, audit_constant_time_helpers,
    audit_contains_key_before_insert, audit_discarded_audit_log, audit_filtered_verifiers,
    audit_foreign_mod_ffi, audit_from_request_parts_raw_headers,
    audit_invariant_zeroize_guard_with_context, audit_jwt_claims, audit_level11_empty_signer,
    audit_level11_slsa_gate, audit_level11_traceparent, audit_level11_vault_xor,
    audit_mac_verifier_ct, audit_newtype_privacy, audit_primitive_policy_enums, audit_prod_panics,
    audit_provenance_structs, audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline,
    audit_safety_comments_for_parsed, audit_session_auth_drift, audit_stack_buf_zeroize,
    audit_token_issuer_secret_with_context, audit_ttl_store_hygiene,
    audit_typestate_builder_option, audit_typestate_with_context, extract_symbol_index,
    inspect_exercise_ast,
};

#[derive(Debug, PartialEq, Eq)]
struct JsonFinding<'a> {
    file: &'a str,
    line: usize,
    kind: &'static str,
    item_name: Cow<'static, str>,
    forbidden_derives: Vec<String>,
    detail: Rc<str>,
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
            item_name: Cow::Owned(f.item_name),
            forbidden_derives: Vec::new(),
            detail: f.detail.into(),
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
    lex: Option<&'a RustLexExport>,
    symbol_index: Option<SymbolIndex>,
}

type SimpleAuditFn = fn(&ParsedSource) -> Vec<SecurityAuditFinding>;
type CfgAuditFn = fn(&ParsedSource, bool) -> Vec<SecurityAuditFinding>;

const CFG_AWARE_SECURITY_AUDITS: &[(&str, CfgAuditFn)] = &[
    ("blocking_in_async", audit_blocking_in_async),
    ("level11_traceparent", audit_level11_traceparent),
    ("level11_empty_signer", audit_level11_empty_signer),
    ("level11_vault_xor", audit_level11_vault_xor),
    ("level11_slsa_gate", audit_level11_slsa_gate),
    ("safe_raw_ptr_write", audit_safe_raw_ptr_write),
    ("discarded_audit_log", audit_discarded_audit_log),
];

const SIMPLE_SECURITY_AUDITS: &[(&str, SimpleAuditFn)] = &[
    ("jwt", audit_jwt_claims),
    ("ct_helpers", audit_constant_time_helpers),
    ("mac_verifier_ct", audit_mac_verifier_ct),
    ("ffi_audit", audit_foreign_mod_ffi),
    ("auth_extractor", audit_auth_extractor_encapsulation),
    ("session_auth", audit_session_auth_drift),
    ("provenance", audit_provenance_structs),
    ("from_request_parts", audit_from_request_parts_raw_headers),
    ("typestate_builder_option", audit_typestate_builder_option),
    ("app_state_and_order_by", audit_app_state_and_order_by),
    ("primitive_policy_enums", audit_primitive_policy_enums),
    ("ttl_store_hygiene", audit_ttl_store_hygiene),
    ("prod_panics", audit_prod_panics),
    ("stack_buf_zeroize", audit_stack_buf_zeroize),
    ("newtype_privacy", audit_newtype_privacy),
    ("canonical_ed25519_key", audit_canonical_ed25519_key),
    ("safe_unsafe_fn_trampoline", audit_safe_unsafe_fn_trampoline),
    (
        "contains_key_before_insert",
        audit_contains_key_before_insert,
    ),
    ("api_guard_calls", audit_api_guard_calls),
    ("anti_golfing", audit_anti_golfing),
];

const AST_CHECKS: &[&str] = &[
    "typestate",
    "typestate_context",
    "jwt",
    "ct_helpers",
    "mac_verifier_ct",
    "ffi_audit",
    "auth_extractor",
    "session_auth",
    "provenance",
    "from_request_parts",
    "blocking_in_async",
    "typestate_builder_option",
    "token_issuer_secret",
    "invariant_zeroize_guard",
    "app_state_and_order_by",
    "primitive_policy_enums",
    "ttl_store_hygiene",
    "prod_panics",
    "stack_buf_zeroize",
    "newtype_privacy",
    "canonical_ed25519_key",
    "level11_traceparent",
    "level11_empty_signer",
    "level11_vault_xor",
    "level11_slsa_gate",
    "safe_raw_ptr_write",
    "discarded_audit_log",
    "safe_unsafe_fn_trampoline",
    "contains_key_before_insert",
    "api_guard_calls",
    "anti_golfing",
    "exercise_inspect",
    "symbol_index",
    "safety",
    "verifier",
];

struct CrateAuditContexts<'a> {
    typestate: HashMap<&'a str, CrateTypestateContext>,
    string_aliases: HashMap<&'a str, CrateStringAliasContext<'a>>,
}

#[allow(clippy::too_many_arguments)]
fn run_parsed_batch_checks<'a>(
    item: &PreparedRequest<'a>,
    effective_src: &str,
    line_offset: usize,
    parsed: &ParsedSource,
    crate_contexts: &CrateAuditContexts<'_>,
    findings: &mut Vec<JsonFinding<'a>>,
    exercise_out: &mut Option<ExerciseInspection>,
    symbol_index_out: &mut Option<SymbolIndex>,
) {
    let id = item.id;
    let want = |name: &str| item.checks.contains(&name);
    if want("safety") {
        for f in audit_safety_comments_for_parsed(effective_src, parsed) {
            findings.push(JsonFinding {
                file: id,
                line: f.line.saturating_sub(line_offset).max(1),
                kind: "missing_safety_comment",
                item_name: Cow::Borrowed(""),
                forbidden_derives: Vec::new(),
                detail: f.detail.into(),
                audit: "safety",
            });
        }
    }
    if want("verifier") {
        match parsed.filtered_prod_view() {
            Ok(view) => {
                for f in audit_filtered_verifiers(&view) {
                    let kind = match f.kind {
                        VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                        VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
                        VerifierAuditKind::ForbiddenSecretTraitImpl => {
                            "forbidden_secret_trait_impl"
                        }
                        VerifierAuditKind::MissingSecretDropScrubbing => {
                            "missing_secret_drop_scrubbing"
                        }
                    };
                    findings.push(JsonFinding {
                        file: id,
                        line: f.line.saturating_sub(line_offset).max(1),
                        kind,
                        item_name: Cow::Owned(f.item_name),
                        forbidden_derives: f.forbidden_derives,
                        detail: f.detail.into(),
                        audit: "verifier",
                    });
                }
            }
            Err(err) => findings.push(JsonFinding {
                file: id,
                line: 1,
                kind: "parse_error",
                item_name: Cow::Borrowed(""),
                forbidden_derives: Vec::new(),
                detail: err.into(),
                audit: "verifier",
            }),
        }
    }
    if want("typestate") {
        let crate_ctx = item
            .crate_id
            .and_then(|cid| crate_contexts.typestate.get(cid));
        for f in audit_typestate_with_context(
            parsed,
            item.require_inline_mod,
            item.check_sealed_unit_markers,
            crate_ctx,
        ) {
            findings.push(JsonFinding {
                file: id,
                line: f.line.saturating_sub(line_offset).max(1),
                kind: f.kind.as_str(),
                item_name: Cow::Owned(f.item_name),
                forbidden_derives: Vec::new(),
                detail: f.detail.into(),
                audit: "typestate",
            });
        }
    }
    if want("token_issuer_secret") {
        let alias_ctx = item
            .crate_id
            .and_then(|cid| crate_contexts.string_aliases.get(cid));
        push_security_findings(
            findings,
            id,
            line_offset,
            audit_token_issuer_secret_with_context(parsed, alias_ctx),
        );
    }
    if want("invariant_zeroize_guard") {
        let alias_ctx = item
            .crate_id
            .and_then(|cid| crate_contexts.string_aliases.get(cid));
        push_security_findings(
            findings,
            id,
            line_offset,
            audit_invariant_zeroize_guard_with_context(parsed, item.skip_cfg_test, alias_ctx),
        );
    }
    for &(check_name, audit_fn) in SIMPLE_SECURITY_AUDITS {
        if want(check_name) {
            push_security_findings(findings, id, line_offset, audit_fn(parsed));
        }
    }
    for &(check_name, audit_fn) in CFG_AWARE_SECURITY_AUDITS {
        if want(check_name) {
            push_security_findings(
                findings,
                id,
                line_offset,
                audit_fn(parsed, item.skip_cfg_test),
            );
        }
    }
    if want("exercise_inspect") {
        let mut insp = inspect_exercise_ast(effective_src, parsed);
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
        *exercise_out = Some(insp);
    }
    if want("symbol_index") {
        *symbol_index_out = Some(extract_symbol_index(parsed, line_offset));
    }
}

fn push_batch_parse_errors<'a>(
    id: &'a str,
    checks: &[&str],
    err: &str,
    findings: &mut Vec<JsonFinding<'a>>,
    exercise_out: &mut Option<ExerciseInspection>,
    symbol_index_out: &mut Option<SymbolIndex>,
) {
    let err: Rc<str> = err.into();
    let want = |name: &str| checks.contains(&name);
    let mut push_parse_err = |audit: &'static str| {
        findings.push(JsonFinding {
            file: id,
            line: 1,
            kind: "parse_error",
            item_name: Cow::Borrowed(""),
            forbidden_derives: Vec::new(),
            detail: Rc::clone(&err),
            audit,
        });
    };
    for name in [
        "safety",
        "verifier",
        "typestate",
        "token_issuer_secret",
        "blocking_in_async",
        "invariant_zeroize_guard",
        "level11_traceparent",
        "level11_empty_signer",
        "level11_vault_xor",
        "level11_slsa_gate",
        "safe_raw_ptr_write",
        "discarded_audit_log",
    ] {
        if want(name) {
            push_parse_err(name);
        }
    }
    for &(check_name, _) in SIMPLE_SECURITY_AUDITS {
        if want(check_name) {
            push_parse_err(check_name);
        }
    }
    if want("exercise_inspect") {
        *exercise_out = Some(ExerciseInspection::default());
    }
    if want("symbol_index") {
        *symbol_index_out = Some(SymbolIndex::default());
    }
}

fn run_batch_manifest(raw_manifest: &str) -> Result<String, String> {
    let parse_calls_before = ParsedSource::__parse_call_count();
    let root_val = parse_json(raw_manifest)?;
    let requests = root_val
        .get("requests")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "batch manifest missing `requests` array".to_owned())?;

    // Phase 1: determine which crate_ids need cross-file context (`typestate` / `token_issuer_secret`).
    let mut crates_needing_ctx: HashSet<&str> = HashSet::new();
    let mut crates_needing_typestate: HashSet<&str> = HashSet::new();
    let mut crates_needing_aliases: HashSet<&str> = HashSet::new();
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
        if let Some(cid) = crate_id
            && let Some(arr) = req.get("checks").and_then(JsonValue::as_array)
        {
            if arr.iter().any(|v| v.as_str() == Some("typestate")) {
                crates_needing_typestate.insert(cid);
                crates_needing_ctx.insert(cid);
            }
            if arr.iter().any(|v| {
                matches!(
                    v.as_str(),
                    Some("token_issuer_secret" | "invariant_zeroize_guard")
                )
            }) {
                crates_needing_aliases.insert(cid);
                crates_needing_ctx.insert(cid);
            }
        }
    }

    // Phase 2: read source, run lex if requested, and parse AST at most once per request.
    let prepared = prepare_batch_requests(requests, &crates_needing_ctx)?;

    // Phase 3: build per-crate contexts from sibling parsed ASTs.
    let mut crate_files: HashMap<&str, Vec<&ParsedSource>> = HashMap::new();
    for item in &prepared {
        if let (Some(cid), Some(Ok((_, _, parsed)))) = (item.crate_id, &item.parsed)
            && crates_needing_ctx.contains(cid)
        {
            crate_files.entry(cid).or_default().push(parsed);
        }
    }
    let crate_contexts = CrateAuditContexts {
        typestate: crate_files
            .iter()
            .filter(|(cid, _)| crates_needing_typestate.contains(*cid))
            .map(|(&cid, files)| {
                (
                    cid,
                    CrateTypestateContext::from_parsed_files(files.iter().copied()),
                )
            })
            .collect(),
        string_aliases: crate_files
            .iter()
            .filter(|(cid, _)| crates_needing_aliases.contains(*cid))
            .map(|(&cid, files)| {
                (
                    cid,
                    CrateStringAliasContext::from_parsed_files(files.iter().copied()),
                )
            })
            .collect(),
    };

    // Phase 4: run requested audits.
    let mut outputs = Vec::with_capacity(prepared.len());
    for item in &prepared {
        let id = item.id;
        if let Some(err_detail) = &item.io_error {
            outputs.push(BatchItemOutput {
                id,
                findings: vec![JsonFinding {
                    file: id,
                    line: 1,
                    kind: "io_error",
                    item_name: Cow::Borrowed(""),
                    forbidden_derives: Vec::new(),
                    detail: Rc::from(err_detail.as_str()),
                    audit: "io",
                }],
                exercise_inspect: None,
                lex: None,
                symbol_index: None,
            });
            continue;
        }

        let mut findings = Vec::new();
        let mut exercise_out = None;
        let mut symbol_index_out = None;

        if let Some(parse_res) = &item.parsed {
            match parse_res {
                Ok((effective_src, line_offset, parsed)) => run_parsed_batch_checks(
                    item,
                    effective_src,
                    *line_offset,
                    parsed,
                    &crate_contexts,
                    &mut findings,
                    &mut exercise_out,
                    &mut symbol_index_out,
                ),
                Err(err) => push_batch_parse_errors(
                    id,
                    &item.checks,
                    err,
                    &mut findings,
                    &mut exercise_out,
                    &mut symbol_index_out,
                ),
            }
        }

        sort_findings(&mut findings);
        outputs.push(BatchItemOutput {
            id,
            findings,
            exercise_inspect: exercise_out,
            lex: item.lex_out.as_ref(),
            symbol_index: symbol_index_out,
        });
    }

    let parse_calls = ParsedSource::__parse_call_count().saturating_sub(parse_calls_before);
    Ok(render_batch_json(&outputs, parse_calls))
}
