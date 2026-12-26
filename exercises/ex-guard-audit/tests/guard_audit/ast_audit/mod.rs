mod batch_and_security;
mod core_rules;
mod crate_aware_and_bypasses;
mod walker_and_worker;

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    ParsedSource, TypestateAuditKind, audit_auth_extractor_encapsulation,
    audit_constant_time_helpers, audit_from_request_parts_raw_headers, audit_jwt_claims,
    audit_provenance_structs, audit_session_auth_drift, audit_typestate, inspect_exercise_ast,
    lex_rust2024_for_export,
};

pub(super) fn ex_guard_audit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ex-guard-audit")
}

pub(super) fn run_cli(args: &[&str], stdin_data: Option<&str>) -> (i32, String, String) {
    let mut cmd = Command::new(ex_guard_audit_bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn ex-guard-audit");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8(out.stderr).expect("utf-8 stderr");
    (code, stdout, stderr)
}

pub fn run() {
    core_rules::run();
    batch_and_security::run();
    crate_aware_and_bypasses::run();
    walker_and_worker::run();
}
