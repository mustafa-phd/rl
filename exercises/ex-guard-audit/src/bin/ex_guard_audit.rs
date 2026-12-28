//! أداة سطر الأوامر `ex-guard-audit` لتدقيق تعليقات `// SAFETY:` وختم سمات `*Verifier`
//! واشتقاقات البنى الحاملة للأسرار وحواجز الأمان وبنية التمارين عبر `syn` 2 AST
//! بوضع دُفعي موحّد (`--batch-stdin`) مع تحليل مصدري وحيد لكل ملف وإخراج JSON حتمي
//! دون تبعيات تسلسل خارجية.

#![forbid(unsafe_code)]

#[path = "ex_guard_audit/batch.rs"]
mod batch;
#[path = "ex_guard_audit/ndjson.rs"]
mod ndjson;
#[path = "ex_guard_audit/prepare.rs"]
mod prepare;
#[path = "ex_guard_audit/render.rs"]
mod render;
#[path = "ex_guard_audit/render_symbol_index.rs"]
mod render_symbol_index;
use batch::{push_batch_parse_errors, run_parsed_batch_checks};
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
    RustLexExport, SecurityAuditFinding, SymbolIndex, audit_anti_golfing_with_cfg,
    audit_api_guard_calls_with_cfg, audit_app_state_and_order_by_with_cfg,
    audit_auth_extractor_encapsulation_with_cfg, audit_blocking_in_async,
    audit_canonical_ed25519_key_with_cfg, audit_constant_time_helpers_with_cfg,
    audit_contains_key_before_insert_with_cfg, audit_discarded_audit_log,
    audit_foreign_mod_ffi_with_cfg, audit_from_request_parts_raw_headers_with_cfg,
    audit_jwt_claims_with_cfg, audit_level11_empty_signer, audit_level11_slsa_gate,
    audit_level11_traceparent, audit_level11_vault_xor, audit_mac_verifier_ct_with_cfg,
    audit_newtype_privacy_with_cfg, audit_primitive_policy_enums_with_cfg,
    audit_prod_panics_with_cfg, audit_provenance_structs_with_cfg, audit_safe_raw_ptr_write,
    audit_safe_unsafe_fn_trampoline_with_cfg, audit_session_auth_drift_with_cfg,
    audit_stack_buf_zeroize_with_cfg, audit_ttl_store_hygiene_with_cfg,
    audit_typestate_builder_option_with_cfg,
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

const SIMPLE_SECURITY_AUDITS: &[(&str, CfgAuditFn)] = &[
    ("jwt", audit_jwt_claims_with_cfg),
    ("ct_helpers", audit_constant_time_helpers_with_cfg),
    ("mac_verifier_ct", audit_mac_verifier_ct_with_cfg),
    ("ffi_audit", audit_foreign_mod_ffi_with_cfg),
    (
        "auth_extractor",
        audit_auth_extractor_encapsulation_with_cfg,
    ),
    ("session_auth", audit_session_auth_drift_with_cfg),
    ("provenance", audit_provenance_structs_with_cfg),
    (
        "from_request_parts",
        audit_from_request_parts_raw_headers_with_cfg,
    ),
    (
        "typestate_builder_option",
        audit_typestate_builder_option_with_cfg,
    ),
    (
        "app_state_and_order_by",
        audit_app_state_and_order_by_with_cfg,
    ),
    (
        "primitive_policy_enums",
        audit_primitive_policy_enums_with_cfg,
    ),
    ("ttl_store_hygiene", audit_ttl_store_hygiene_with_cfg),
    ("prod_panics", audit_prod_panics_with_cfg),
    ("stack_buf_zeroize", audit_stack_buf_zeroize_with_cfg),
    ("newtype_privacy", audit_newtype_privacy_with_cfg),
    (
        "canonical_ed25519_key",
        audit_canonical_ed25519_key_with_cfg,
    ),
    (
        "safe_unsafe_fn_trampoline",
        audit_safe_unsafe_fn_trampoline_with_cfg,
    ),
    (
        "contains_key_before_insert",
        audit_contains_key_before_insert_with_cfg,
    ),
    ("api_guard_calls", audit_api_guard_calls_with_cfg),
    ("anti_golfing", audit_anti_golfing_with_cfg),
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

fn run_batch_manifest(raw_manifest: &str) -> Result<String, String> {
    let parse_calls_before = ParsedSource::__parse_call_count();
    let root_val = parse_json(raw_manifest)?;
    let request_id = root_val
        .get("request_id")
        .filter(|v| matches!(v, JsonValue::Number(_) | JsonValue::Str(_)));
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
    Ok(render_batch_json(&outputs, parse_calls, request_id))
}
