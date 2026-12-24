//! أداة سطر الأوامر `ex-guard-audit` لتدقيق تعليقات `// SAFETY:` وختم سمات `*Verifier`
//! واشتقاقات البنى الحاملة للأسرار عبر `syn` 2 AST وإخراج نتائج JSON حتمية دون تبعيات تسلسل خارجية.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ex_guard_kit::{
    ParsedSource, VerifierAuditKind, audit_parsed_verifiers, audit_safety_comments_for_parsed,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuditMode {
    All,
    Safety,
    Verifier,
}

#[derive(Debug, PartialEq, Eq)]
struct JsonFinding {
    file: String,
    line: usize,
    kind: &'static str,
    item_name: String,
    forbidden_derives: Vec<String>,
    detail: String,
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
            "--help" | "-h" => {
                println!(
                    "Usage: ex-guard-audit [--mode all|safety|verifier] [--root <dir>] [--files-from-stdin | --stdin-safety] [FILE...]"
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

    let mut findings: Vec<JsonFinding> = Vec::new();
    for path in &files {
        let display_path = format_display_path(path, root.as_deref());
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
                });
                continue;
            }
        };

        if matches!(mode, AuditMode::All | AuditMode::Safety) {
            let safety_parsed = match ParsedSource::parse_preserving_tests(&raw_src) {
                Ok(p) => p,
                Err(err) => {
                    findings.push(JsonFinding {
                        file: display_path,
                        line: 1,
                        kind: "parse_error",
                        item_name: String::new(),
                        forbidden_derives: Vec::new(),
                        detail: err,
                    });
                    continue;
                }
            };
            for f in audit_safety_comments_for_parsed(&raw_src, &safety_parsed) {
                findings.push(JsonFinding {
                    file: display_path.clone(),
                    line: f.line,
                    kind: "missing_safety_comment",
                    item_name: String::new(),
                    forbidden_derives: Vec::new(),
                    detail: f.detail,
                });
            }
        }

        if matches!(mode, AuditMode::All | AuditMode::Verifier) {
            let verifier_parsed = match ParsedSource::parse(&raw_src) {
                Ok(p) => p,
                Err(err) => {
                    findings.push(JsonFinding {
                        file: display_path,
                        line: 1,
                        kind: "parse_error",
                        item_name: String::new(),
                        forbidden_derives: Vec::new(),
                        detail: err,
                    });
                    continue;
                }
            };
            for f in audit_parsed_verifiers(&verifier_parsed) {
                let kind = match f.kind {
                    VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                    VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
                };
                findings.push(JsonFinding {
                    file: display_path.clone(),
                    line: f.line,
                    kind,
                    item_name: f.item_name,
                    forbidden_derives: f.forbidden_derives,
                    detail: f.detail,
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.item_name.cmp(&b.item_name))
    });

    let json = render_json(files.len(), &findings);
    println!("{json}");
    Ok(!findings.is_empty())
}

fn audit_snippet_safety(raw_src: &str) -> Vec<JsonFinding> {
    let (src_to_audit, line_offset, parsed) = match ParsedSource::parse_preserving_tests(raw_src) {
        Ok(p) => (raw_src.to_owned(), 0usize, p),
        Err(_) => {
            let wrapped = format!("fn __ex_guard_audit_snippet() {{\n{raw_src}\n}}\n");
            match ParsedSource::parse_preserving_tests(&wrapped) {
                Ok(p) => (wrapped, 1usize, p),
                Err(err) => {
                    return vec![JsonFinding {
                        file: "<stdin>".to_owned(),
                        line: 1,
                        kind: "parse_error",
                        item_name: String::new(),
                        forbidden_derives: Vec::new(),
                        detail: err,
                    }];
                }
            }
        }
    };

    audit_safety_comments_for_parsed(&src_to_audit, &parsed)
        .into_iter()
        .map(|f| JsonFinding {
            file: "<stdin>".to_owned(),
            line: f.line.saturating_sub(line_offset).max(1),
            kind: "missing_safety_comment",
            item_name: String::new(),
            forbidden_derives: Vec::new(),
            detail: f.detail,
        })
        .collect()
}

fn format_display_path(path: &Path, root: Option<&Path>) -> String {
    let rel = if let Some(root_dir) = root {
        path.strip_prefix(root_dir).unwrap_or(path)
    } else {
        path
    };
    rel.to_string_lossy().replace('\\', "/")
}

fn render_json(files_audited: usize, findings: &[JsonFinding]) -> String {
    let mut out = String::new();
    out.push_str("{\"schema_version\":1,\"files_audited\":");
    out.push_str(&files_audited.to_string());
    out.push_str(",\"findings\":[");
    for (idx, f) in findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"file\":");
        push_json_string(&mut out, &f.file);
        out.push_str(",\"line\":");
        out.push_str(&f.line.to_string());
        out.push_str(",\"kind\":");
        push_json_string(&mut out, f.kind);
        out.push_str(",\"item_name\":");
        push_json_string(&mut out, &f.item_name);
        out.push_str(",\"forbidden_derives\":[");
        for (d_idx, derive) in f.forbidden_derives.iter().enumerate() {
            if d_idx > 0 {
                out.push(',');
            }
            push_json_string(&mut out, derive);
        }
        out.push_str("],\"detail\":");
        push_json_string(&mut out, &f.detail);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
