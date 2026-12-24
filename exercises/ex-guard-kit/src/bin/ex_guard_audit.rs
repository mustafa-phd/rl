//! أداة سطر الأوامر `ex-guard-audit` لتدقيق تعليقات `// SAFETY:` وختم سمات `*Verifier`
//! واشتقاقات البنى الحاملة للأسرار وحواجز الأمان وبنية التمارين عبر `syn` 2 AST
//! وإخراج نتائج JSON حتمية دون تبعيات تسلسل خارجية.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ex_guard_kit::json_mini::{JsonValue, parse_json, push_json_str};
use ex_guard_kit::{
    ExerciseInspection, ParsedSource, RustLexExport, VerifierAuditKind,
    audit_auth_extractor_encapsulation, audit_constant_time_helpers,
    audit_from_request_parts_raw_headers, audit_jwt_claims, audit_parsed_verifiers,
    audit_provenance_structs, audit_safety_comments_for_parsed, audit_session_auth_drift,
    audit_typestate, inspect_exercise_ast, lex_rust2024_for_export,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuditMode {
    All,
    Safety,
    Verifier,
}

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
        Ok(has_findings) => {
            if has_findings {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("ex-guard-audit error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, String> {
    let mut mode = AuditMode::All;
    let mut root: Option<PathBuf> = None;
    let mut files_from_stdin = false;
    let mut stdin_safety = false;
    let mut stdin_verifier = false;
    let mut batch_stdin = false;
    let mut files: Vec<PathBuf> = Vec::new();

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mode" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value after --mode".to_owned())?;
                mode = match val.as_str() {
                    "all" => AuditMode::All,
                    "safety" => AuditMode::Safety,
                    "verifier" => AuditMode::Verifier,
                    other => {
                        return Err(format!(
                            "unknown --mode `{other}` (expected: all, safety, verifier)"
                        ));
                    }
                };
            }
            "--root" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value after --root".to_owned())?;
                root = Some(PathBuf::from(val));
            }
            "--files-from-stdin" => {
                files_from_stdin = true;
            }
            "--stdin-safety" => {
                stdin_safety = true;
            }
            "--stdin-verifier" => {
                stdin_verifier = true;
            }
            "--batch-stdin" => {
                batch_stdin = true;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: ex-guard-audit [--mode all|safety|verifier] [--root <dir>] [--files-from-stdin | --stdin-safety | --stdin-verifier | --batch-stdin] [FILE...]"
                );
                return Ok(false);
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option `{other}`"));
            }
            path_arg => {
                files.push(PathBuf::from(path_arg));
            }
        }
    }

    if batch_stdin {
        let mut raw_manifest = String::new();
        io::stdin()
            .read_to_string(&mut raw_manifest)
            .map_err(|e| format!("failed reading batch manifest from stdin: {e}"))?;
        let json = run_batch_manifest(&raw_manifest)?;
        println!("{json}");
        return Ok(false);
    }

    if stdin_safety {
        let mut raw_src = String::new();
        io::stdin()
            .read_to_string(&mut raw_src)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        let findings = audit_snippet_safety(&raw_src);
        let json = render_json(1, &findings);
        println!("{json}");
        return Ok(!findings.is_empty());
    }

    if stdin_verifier {
        let mut raw_src = String::new();
        io::stdin()
            .read_to_string(&mut raw_src)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        let findings = audit_snippet_verifier(&raw_src);
        let json = render_json(1, &findings);
        println!("{json}");
        return Ok(!findings.is_empty());
    }

    if files_from_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading file list from stdin: {e}"))?;
        for line in buf.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                files.push(PathBuf::from(trimmed));
            }
        }
    }

    files.sort();
    files.dedup();

    let display_paths: Vec<String> = files
        .iter()
        .map(|path| format_display_path(path, root.as_deref()))
        .collect();
    let mut findings: Vec<JsonFinding<'_>> = Vec::new();
    for (path, display_path) in files.iter().zip(&display_paths) {
        let display_path = display_path.as_str();
        let raw_src = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) => {
                findings.push(JsonFinding {
                    file: display_path,
                    line: 1,
                    kind: "io_error",
                    item_name: String::new(),
                    forbidden_derives: Vec::new(),
                    detail: format!("failed to read file: {err}"),
                    audit: "io",
                });
                continue;
            }
        };

        if matches!(mode, AuditMode::All | AuditMode::Safety) {
            match ParsedSource::parse_preserving_tests(&raw_src) {
                Ok(safety_parsed) => {
                    for f in audit_safety_comments_for_parsed(&raw_src, &safety_parsed) {
                        findings.push(JsonFinding {
                            file: display_path,
                            line: f.line,
                            kind: "missing_safety_comment",
                            item_name: String::new(),
                            forbidden_derives: Vec::new(),
                            detail: f.detail,
                            audit: "safety",
                        });
                    }
                }
                Err(err) => {
                    findings.push(JsonFinding {
                        file: display_path,
                        line: 1,
                        kind: "parse_error",
                        item_name: String::new(),
                        forbidden_derives: Vec::new(),
                        detail: err,
                        audit: "safety",
                    });
                }
            }
        }

        if matches!(mode, AuditMode::All | AuditMode::Verifier) {
            match ParsedSource::parse(&raw_src) {
                Ok(verifier_parsed) => {
                    for f in audit_parsed_verifiers(&verifier_parsed) {
                        let kind = match f.kind {
                            VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                            VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
                            VerifierAuditKind::ForbiddenSecretTraitImpl => {
                                "forbidden_secret_trait_impl"
                            }
                        };
                        findings.push(JsonFinding {
                            file: display_path,
                            line: f.line,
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
                        file: display_path,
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
    }

    sort_findings(&mut findings);

    let json = render_json(files.len(), &findings);
    println!("{json}");
    Ok(!findings.is_empty())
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

fn audit_snippet_safety(raw_src: &str) -> Vec<JsonFinding<'static>> {
    let (src_to_audit, line_offset, parsed) = match ParsedSource::parse_preserving_tests(raw_src) {
        Ok(p) => (raw_src.to_owned(), 0usize, p),
        Err(_) => {
            let wrapped = format!("fn __ex_guard_audit_snippet() {{\n{raw_src}\n}}\n");
            match ParsedSource::parse_preserving_tests(&wrapped) {
                Ok(p) => (wrapped, 1usize, p),
                Err(err) => {
                    return vec![JsonFinding {
                        file: "<stdin>",
                        line: 1,
                        kind: "parse_error",
                        item_name: String::new(),
                        forbidden_derives: Vec::new(),
                        detail: err,
                        audit: "safety",
                    }];
                }
            }
        }
    };

    audit_safety_comments_for_parsed(&src_to_audit, &parsed)
        .into_iter()
        .map(|f| JsonFinding {
            file: "<stdin>",
            line: f.line.saturating_sub(line_offset).max(1),
            kind: "missing_safety_comment",
            item_name: String::new(),
            forbidden_derives: Vec::new(),
            detail: f.detail,
            audit: "safety",
        })
        .collect()
}

fn parse_lenient_for_verifier(raw_src: &str) -> Result<(usize, ParsedSource), String> {
    match ParsedSource::parse(raw_src) {
        Ok(p) => Ok((0usize, p)),
        Err(orig_err) => {
            let wrapped = format!("fn __ex_guard_audit_snippet() {{\n{raw_src}\n}}\n");
            match ParsedSource::parse(&wrapped) {
                Ok(p) => Ok((1usize, p)),
                Err(_) => Err(orig_err),
            }
        }
    }
}

fn audit_snippet_verifier(raw_src: &str) -> Vec<JsonFinding<'static>> {
    let (line_offset, parsed) = match parse_lenient_for_verifier(raw_src) {
        Ok(pair) => pair,
        Err(orig_err) => {
            return vec![JsonFinding {
                file: "<stdin>",
                line: 1,
                kind: "parse_error",
                item_name: String::new(),
                forbidden_derives: Vec::new(),
                detail: orig_err,
                audit: "verifier",
            }];
        }
    };

    let mut findings: Vec<JsonFinding<'static>> = audit_parsed_verifiers(&parsed)
        .into_iter()
        .map(|f| {
            let kind = match f.kind {
                VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
                VerifierAuditKind::ForbiddenSecretTraitImpl => "forbidden_secret_trait_impl",
            };
            JsonFinding {
                file: "<stdin>",
                line: f.line.saturating_sub(line_offset).max(1),
                kind,
                item_name: f.item_name,
                forbidden_derives: f.forbidden_derives,
                detail: f.detail,
                audit: "verifier",
            }
        })
        .collect();
    sort_findings(&mut findings);
    findings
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

fn parse_lenient_for_ast(raw_src: &str) -> Option<(String, usize, ParsedSource)> {
    if let Ok(p) = ParsedSource::parse_preserving_tests(raw_src) {
        return Some((raw_src.to_owned(), 0, p));
    }
    let wrapped = format!("fn __ex_guard_audit_snippet() {{\n{raw_src}\n}}\n");
    if let Ok(p) = ParsedSource::parse_preserving_tests(&wrapped) {
        return Some((wrapped, 1, p));
    }
    None
}

fn run_batch_manifest(raw_manifest: &str) -> Result<String, String> {
    let root_val = parse_json(raw_manifest)?;
    let requests = root_val
        .get("requests")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "batch manifest missing `requests` array".to_owned())?;

    let mut outputs = Vec::with_capacity(requests.len());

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
        let require_inline_mod = opts
            .and_then(|o| o.get("require_inline_mod"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let check_sealed_unit_markers = opts
            .and_then(|o| o.get("check_sealed_unit_markers"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);

        let raw_src = if let Some(src) = req.get("source").and_then(JsonValue::as_str) {
            src.to_owned()
        } else if let Some(path_str) = req.get("path").and_then(JsonValue::as_str) {
            match fs::read_to_string(path_str) {
                Ok(s) => s,
                Err(err) => {
                    outputs.push(BatchItemOutput {
                        id,
                        findings: vec![JsonFinding {
                            file: id,
                            line: 1,
                            kind: "io_error",
                            item_name: String::new(),
                            forbidden_derives: Vec::new(),
                            detail: format!("failed to read file: {err}"),
                            audit: "io",
                        }],
                        exercise_inspect: None,
                        lex: None,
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
            || want("jwt")
            || want("ct_helpers")
            || want("auth_extractor")
            || want("session_auth")
            || want("provenance")
            || want("from_request_parts")
            || want("exercise_inspect")
            || want("safety");

        let mut findings = Vec::new();
        let mut exercise_out = None;

        if needs_ast
            && let Some((effective_src, line_offset, parsed)) = parse_lenient_for_ast(&raw_src)
        {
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
            if want("typestate") {
                for f in audit_typestate(&parsed, require_inline_mod, check_sealed_unit_markers) {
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
                for f in audit_jwt_claims(&parsed) {
                    findings.push(JsonFinding {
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
            if want("ct_helpers") {
                for f in audit_constant_time_helpers(&parsed) {
                    findings.push(JsonFinding {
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
            if want("auth_extractor") {
                for f in audit_auth_extractor_encapsulation(&parsed) {
                    findings.push(JsonFinding {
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
            if want("session_auth") {
                for f in audit_session_auth_drift(&parsed) {
                    findings.push(JsonFinding {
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
            if want("provenance") {
                for f in audit_provenance_structs(&parsed) {
                    findings.push(JsonFinding {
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
            if want("from_request_parts") {
                for f in audit_from_request_parts_raw_headers(&parsed) {
                    findings.push(JsonFinding {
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
            if want("exercise_inspect") {
                let mut insp = inspect_exercise_ast(&effective_src, &parsed);
                if line_offset > 0 {
                    insp.free_fns.retain(|n| n != "__ex_guard_audit_snippet");
                    insp.top_level_symbols
                        .retain(|n| n != "__ex_guard_audit_snippet");
                    for (_, line) in &mut insp.ct_eq_defs {
                        *line = line.saturating_sub(line_offset).max(1);
                    }
                    for cand in &mut insp.string_candidates {
                        cand.line = cand.line.saturating_sub(line_offset).max(1);
                    }
                }
                exercise_out = Some(insp);
            }
        } else if want("exercise_inspect") {
            exercise_out = Some(ExerciseInspection::default());
        }

        if want("verifier") {
            match parse_lenient_for_verifier(&raw_src) {
                Ok((line_offset, vp)) => {
                    for f in audit_parsed_verifiers(&vp) {
                        let kind = match f.kind {
                            VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                            VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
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

        sort_findings(&mut findings);
        outputs.push(BatchItemOutput {
            id,
            findings,
            exercise_inspect: exercise_out,
            lex: lex_out,
        });
    }

    Ok(render_batch_json(&outputs))
}

fn format_display_path(path: &Path, root: Option<&Path>) -> String {
    let rel = if let Some(root_dir) = root {
        path.strip_prefix(root_dir).unwrap_or(path)
    } else {
        path
    };
    rel.to_string_lossy().replace('\\', "/")
}

fn push_json_finding(out: &mut String, f: &JsonFinding<'_>) {
    out.push_str("{\"file\":");
    push_json_str(out, f.file);
    out.push_str(",\"line\":");
    out.push_str(&f.line.to_string());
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

fn render_json(files_audited: usize, findings: &[JsonFinding<'_>]) -> String {
    let mut out = String::new();
    out.push_str("{\"schema_version\":1,\"files_audited\":");
    out.push_str(&files_audited.to_string());
    out.push_str(",\"findings\":[");
    for (idx, f) in findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_finding(&mut out, f);
    }
    out.push_str("]}");
    out
}

fn push_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, s);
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

fn render_batch_json(outputs: &[BatchItemOutput<'_>]) -> String {
    let mut out = String::new();
    out.push_str("{\"schema_version\":1,\"results\":[");
    for (idx, item) in outputs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(&mut out, item.id);
        out.push_str(",\"findings\":[");
        for (f_idx, f) in item.findings.iter().enumerate() {
            if f_idx > 0 {
                out.push(',');
            }
            push_json_finding(&mut out, f);
        }
        out.push(']');
        if let Some(insp) = &item.exercise_inspect {
            out.push_str(",\"exercise_inspect\":{\"todo_free_fns\":");
            push_str_array(&mut out, &insp.todo_free_fns);
            out.push_str(",\"free_fns\":");
            push_str_array(&mut out, &insp.free_fns);
            out.push_str(",\"todo_impl_methods\":");
            push_pair_array(&mut out, &insp.todo_impl_methods);
            out.push_str(",\"impl_methods\":");
            push_pair_array(&mut out, &insp.impl_methods);
            out.push_str(",\"todo_trait_methods\":");
            push_pair_array(&mut out, &insp.todo_trait_methods);
            out.push_str(",\"trait_methods\":");
            push_pair_array(&mut out, &insp.trait_methods);
            out.push_str(",\"top_level_symbols\":");
            push_str_array(&mut out, &insp.top_level_symbols);
            out.push_str(",\"ct_eq_defs\":[");
            for (ci, (name, line)) in insp.ct_eq_defs.iter().enumerate() {
                if ci > 0 {
                    out.push(',');
                }
                out.push('[');
                push_json_str(&mut out, name);
                out.push(',');
                out.push_str(&line.to_string());
                out.push(']');
            }
            out.push_str("],\"string_candidates\":[");
            for (si, cand) in insp.string_candidates.iter().enumerate() {
                if si > 0 {
                    out.push(',');
                }
                out.push_str("{\"line\":");
                out.push_str(&cand.line.to_string());
                out.push_str(",\"kind\":");
                push_json_str(&mut out, cand.kind);
                out.push_str(",\"value\":");
                push_json_str(&mut out, &cand.value);
                out.push_str(",\"binding\":");
                match &cand.binding {
                    Some(b) => push_json_str(&mut out, b),
                    None => out.push_str("null"),
                }
                out.push('}');
            }
            out.push_str("]}");
        }
        if let Some(lex) = &item.lex {
            out.push_str(",\"lex\":{\"masked_code\":");
            push_json_str(&mut out, &lex.masked_code);
            out.push_str(",\"comment_spans\":[");
            for (ci, c) in lex.comment_spans.iter().enumerate() {
                if ci > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    "[{},{},{},{},{},{},{},{}]",
                    c.start,
                    c.end,
                    c.line_no,
                    c.col_start,
                    c.end_line_no,
                    c.col_end,
                    if c.is_block { "true" } else { "false" },
                    if c.in_attr { "true" } else { "false" }
                ));
            }
            out.push_str("],\"literal_spans\":[");
            for (li, (s, e)) in lex.literal_spans.iter().enumerate() {
                if li > 0 {
                    out.push(',');
                }
                out.push_str(&format!("[{s},{e}]"));
            }
            out.push_str("],\"attr_spans\":[");
            for (ai, (s, e)) in lex.attr_spans.iter().enumerate() {
                if ai > 0 {
                    out.push(',');
                }
                out.push_str(&format!("[{s},{e}]"));
            }
            out.push_str("]}");
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}
