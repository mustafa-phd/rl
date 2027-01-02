#![cfg(test)]
#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};

use ex_ast_core::ast::ParsedSource;
use ex_guard_audit::{
    audit_anti_golfing, audit_auth_extractor_encapsulation, audit_session_auth_drift,
};

fn run_cli_stdin(args: &[&str], stdin_payload: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(stdin_payload.as_bytes())
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait output");
    assert!(
        out.status.success(),
        "ex-guard-audit failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[test]
fn cli_ndjson_and_batch_echo_request_id_and_honor_skip_cfg_test() {
    let src = r#"#[cfg(test)] mod tests { pub fn t() -> Result<(), &'static str> { Err("e") } }"#;
    let src_escaped = src.replace('"', "\\\"");

    let req_int = format!(
        r#"{{"request_id":42,"requests":[{{"id":"r1","source":"{src_escaped}","checks":["anti_golfing","typestate","token_issuer_secret"],"options":{{"skip_cfg_test":true}}}}]}}"#
    );
    let req_str = format!(
        r#"{{"request_id":"req-abc","requests":[{{"id":"r2","source":"{src_escaped}","checks":["anti_golfing"],"options":{{"skip_cfg_test":false}}}}]}}"#
    );
    let req_none = format!(
        r#"{{"requests":[{{"id":"r3","source":"{src_escaped}","checks":["anti_golfing"],"options":{{"skip_cfg_test":true}}}}]}}"#
    );

    let ndjson_out = run_cli_stdin(
        &["--serve-ndjson"],
        &format!("{req_int}\n{req_str}\n{req_none}\n"),
    );
    let lines: Vec<&str> = ndjson_out.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected 3 single-line NDJSON responses: {ndjson_out}"
    );
    assert!(
        lines[0].contains(r#""request_id":42"#),
        "expected integer request_id echoed: {}",
        lines[0]
    );
    assert!(
        !lines[0].contains("anti_golfing_single_char_error"),
        "expected #[cfg(test)] skipped when skip_cfg_test=true: {}",
        lines[0]
    );
    assert!(
        lines[1].contains(r#""request_id":"req-abc""#),
        "expected string request_id echoed: {}",
        lines[1]
    );
    assert!(
        lines[1].contains("anti_golfing_single_char_error"),
        "expected finding when skip_cfg_test=false: {}",
        lines[1]
    );
    assert!(
        !lines[2].contains("request_id"),
        "expected request_id omitted when absent: {}",
        lines[2]
    );

    let batch_out = run_cli_stdin(&["--batch-stdin"], &req_int);
    assert_eq!(
        batch_out.lines().count(),
        1,
        "batch output must be single-line"
    );
    assert!(batch_out.contains(r#""request_id":42"#));
}

#[test]
fn security_struct_names_include_dispatch_receipt_and_bounded_frame_only() {
    let src = r#"
pub struct DispatchReceipt {
    pub id: u64,
}

pub struct BoundedFrame {
    pub len: usize,
}

pub struct FrameHeader {
    pub version: u8,
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_auth_extractor_encapsulation(&ex_guard_audit::AuditContext::new(&parsed));
    let flagged: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(
        flagged.contains(&"DispatchReceipt"),
        "expected DispatchReceipt flagged, got: {findings:?}"
    );
    assert!(
        flagged.contains(&"BoundedFrame"),
        "expected BoundedFrame flagged, got: {findings:?}"
    );
    assert!(
        !flagged.contains(&"FrameHeader"),
        "FrameHeader must NOT be flagged, got: {findings:?}"
    );
}

#[test]
fn session_auth_structural_check_catches_custom_named_auth_helper() {
    let src = r#"
pub struct Session {
    user_id: u64,
}

pub fn gatekeeper_check(session: &Session, expected_token: &str) -> Result<bool, &'static str> {
    let _ = (session, expected_token);
    Ok(true)
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_session_auth_drift(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false),
    );
    assert!(
        findings.iter().any(|f| f.item_name == "gatekeeper_check"),
        "expected structural auth check to catch custom-named helper taking Session + expected_token, got: {findings:?}"
    );
}

#[test]
fn anti_golfing_catches_fn_scoped_mod_raw_then_some_single_char_err_inline_attr_and_then_stmt() {
    let src = r#"
#[inline] pub fn inline_attr_fn() {}

/// doc comment on its own line
#[allow(dead_code)]
pub fn ok_attrs(cond: bool, opt: Option<u8>) -> Result<u8, &'static str> {
    let _val = cond.then(|| 1u8);
    if !cond {
        return Err("descriptive error");
    }
    opt.ok_or("missing value")
}

pub fn violations(cond: bool, opt: Option<u8>) -> Result<u8, &'static str> {
    mod inner {
        pub fn inside() -> Result<(), &'static str> {
            Err("e")
        }
    }
    let _ = inner::inside();
    cond.then(|| { let _ = 1; });
    let _ = cond.r#then_some(());
    let _ = opt.ok_or("h");
    let _ = opt.ok_or_else(|| "x");
    let _ = Err::<u8, _>("z").map_err(|_| "i");
    Ok(0)
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    assert!(
        kinds.contains(&"anti_golfing_inline_attr"),
        "expected anti_golfing_inline_attr, got: {findings:?}"
    );
    assert!(
        kinds.contains(&"anti_golfing_then_stmt"),
        "expected anti_golfing_then_stmt, got: {findings:?}"
    );
    assert!(
        kinds.contains(&"anti_golfing_then_some_guard"),
        "expected r#then_some caught as anti_golfing_then_some_guard, got: {findings:?}"
    );
    let single_char_count = kinds
        .iter()
        .filter(|&&k| k == "anti_golfing_single_char_error")
        .count();
    assert!(
        single_char_count >= 4,
        "expected at least 4 single-char error findings (fn-scoped mod Err, ok_or, ok_or_else, map_err), got {single_char_count}: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.item_name == "ok_attrs"),
        "ok_attrs must have zero anti-golfing findings, got: {findings:?}"
    );
}

#[test]
fn anti_golfing_catches_jump_if_else_and_bool_then_unit_and_discard_local() {
    let src = r#"
pub fn idiomatic_ok(cond: bool) -> Option<u8> {
    let v = if cond { 1 } else { 2 };
    let kept = cond.then(|| v);
    kept
}

pub fn golfed_jumps(cond: bool) -> i32 {
    if cond { return 1 } else { return 2 }
}

pub fn golfed_loop_jumps(cond: bool) {
    loop {
        if cond { break } else { continue }
    }
}

pub fn golfed_then_unit(cond: bool) -> Option<()> {
    cond.then(|| ())
}

pub fn golfed_ufcs_then_unit(cond: bool) -> Option<()> {
    bool::then(cond, || ())
}

pub fn golfed_discard_then(cond: bool) {
    let _ = cond.then(|| 1u8);
}

pub fn golfed_discard_ufcs_then(cond: bool) {
    let _ = bool::then(cond, || 1u8);
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        !findings.iter().any(|f| f.item_name == "idiomatic_ok"),
        "idiomatic single-line value if/else and non-unit then must pass, got: {findings:?}"
    );
    let expected = [
        ("golfed_jumps", "anti_golfing_compressed_if_else"),
        ("golfed_loop_jumps", "anti_golfing_compressed_if_else"),
        ("golfed_then_unit", "anti_golfing_then_some_guard"),
        ("golfed_ufcs_then_unit", "anti_golfing_then_some_guard"),
        ("golfed_discard_then", "anti_golfing_then_stmt"),
        ("golfed_discard_ufcs_then", "anti_golfing_then_stmt"),
    ];
    for (item, kind) in expected {
        assert!(
            findings
                .iter()
                .any(|f| f.item_name == item && f.kind == kind),
            "expected `{item}` to trigger `{kind}`, got: {findings:?}"
        );
    }
}

#[test]
fn batch_stdin_supports_per_check_skip_cfg_test_drill_prewarm_and_ident_tokens() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let src = r#"
fn prod_ok() -> usize { 1 }

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};
    fn t() -> u64 {
        let drill = "pub fn answer() -> usize { 42 }";
        let _ = drill.len();
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }
}
"#;
    let escaped = src
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    let manifest = format!(
        r#"{{"requests":[{{"id":"rs:0","source":"{escaped}","checks":["lex","exercise_inspect","symbol_index","prod_panics","security_drift"],"options":{{"skip_cfg_test":true,"check_skip_cfg_test":{{"prod_panics":false}},"prewarm_drill_literals":true}}}}]}}"#
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_ex-guard-audit"))
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(manifest.as_bytes())
        .expect("write manifest");
    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "batch-stdin failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = ex_guard_audit::json_mini::parse_json(&stdout).expect("valid json");
    let results = parsed
        .get("results")
        .and_then(|v| v.as_array())
        .expect("results array");
    let rs_item = results
        .iter()
        .find(|v| v.get("id").and_then(|i| i.as_str()) == Some("rs:0"))
        .expect("rs:0 result");
    let findings = rs_item
        .get("findings")
        .and_then(|v| v.as_array())
        .expect("findings array");
    assert!(
        findings
            .iter()
            .any(|f| f.get("audit").and_then(|a| a.as_str()) == Some("prod_panics")),
        "prod_panics with check_skip_cfg_test=false must inspect #[cfg(test)]"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.get("audit").and_then(|a| a.as_str()) == Some("security_drift")),
        "security_drift with default skip_cfg_test=true must skip #[cfg(test)]"
    );
    let ident_tokens = rs_item
        .get("lex")
        .and_then(|l| l.get("ident_tokens"))
        .and_then(|v| v.as_array())
        .expect("lex.ident_tokens array");
    assert!(
        ident_tokens.iter().any(|t| t.as_str() == Some("prod_ok")),
        "ident_tokens must include prod_ok"
    );
    let drill_item = results
        .iter()
        .find(|v| {
            v.get("id")
                .and_then(|i| i.as_str())
                .is_some_and(|s| s.starts_with("drill:rs:0:"))
        })
        .expect("inline drill prewarm result");
    assert!(drill_item.get("lex").is_some());
    assert!(drill_item.get("symbol_index").is_some());
}
