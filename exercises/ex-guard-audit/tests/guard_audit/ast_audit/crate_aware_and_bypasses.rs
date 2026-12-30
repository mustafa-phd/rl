use super::*;

fn assert_blocking_and_issuer_and_provenance_bypasses() {
    // 2. blocking_in_async: all 5 bypasses caught + safe tokio::fs / spawn_blocking controls pass
    let blocking_bypasses = r#"
use std::thread::sleep;
use std::fs::{read_to_string, File};
use std::net::TcpStream;
use std::fs as sfs;
use tokio::fs;

async fn bypass_direct_sleep() {
    sleep(std::time::Duration::from_millis(1));
}
async fn bypass_direct_fs_and_file() {
    let _ = read_to_string("a");
    let _ = File::open("b");
}
async fn bypass_direct_tcp() {
    let _ = TcpStream::connect("127.0.0.1:80");
}
async fn bypass_coexisting_alias() {
    let _ = sfs::read_to_string("c");
}
fn bypass_async_block_in_sync_fn() -> impl std::future::Future<Output = ()> {
    async {
        let _ = std::fs::read_to_string("d");
    }
}
async fn safe_tokio_and_offload() {
    let _ = fs::read_to_string("ok").await;
    let _ = tokio::task::spawn_blocking(|| std::fs::read_to_string("ok")).await;
}
"#;
    let b_findings = ex_guard_audit::audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(blocking_bypasses).unwrap(),
        )
        .with_skip_cfg_test(true),
    );
    for expected in [
        "bypass_direct_sleep",
        "bypass_direct_fs_and_file",
        "bypass_direct_tcp",
        "bypass_coexisting_alias",
        "bypass_async_block_in_sync_fn",
    ] {
        assert!(
            b_findings.iter().any(|f| f.item_name == expected),
            "expected blocking_in_async finding for {expected}, got: {b_findings:?}"
        );
    }
    assert!(
        !b_findings
            .iter()
            .any(|f| f.item_name == "safe_tokio_and_offload"),
        "unexpected false positive on safe_tokio_and_offload: {b_findings:?}"
    );

    let glob_src = r#"
mod bad_glob {
    use std::thread::*;
    async fn bad() { sleep(std::time::Duration::from_secs(1)); }
}
mod safe_isolated {
    async fn ok() { sleep(std::time::Duration::from_secs(1)); }
}
"#;
    let glob_findings = ex_guard_audit::audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(glob_src).unwrap(),
        )
        .with_skip_cfg_test(true),
    );
    assert_eq!(glob_findings.len(), 1, "{glob_findings:?}");
    assert_eq!(glob_findings[0].item_name, "bad");

    assert_issuer_and_provenance_bypasses();
}

fn assert_issuer_and_provenance_bypasses() {
    let issuer_bypasses = r#"
type InnerRaw = String;
type OuterRaw = InnerRaw;
type WrappedResult = Result<OuterRaw, ()>;

pub trait TokenIssuer {
    fn issue(&self) -> OuterRaw;
}

pub struct MyService;
impl TokenIssuer for MyService {
    fn issue(&self) -> OuterRaw { String::new() }
}

pub fn mint_jwt_via_alias() -> WrappedResult {
    Ok(String::new())
}

pub fn mint_jwt_safe() -> Result<SecretString, String> {
    Err(String::new())
}
"#;
    let ti_findings = ex_guard_audit::audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(issuer_bypasses).unwrap(),
        )
        .with_skip_cfg_test(true),
    );
    assert!(
        ti_findings
            .iter()
            .any(|f| f.item_name == "TokenIssuer::issue"),
        "expected trait declaration finding: {ti_findings:?}"
    );
    assert!(
        ti_findings
            .iter()
            .any(|f| f.item_name == "MyService::issue"),
        "expected trait impl finding: {ti_findings:?}"
    );
    assert!(
        ti_findings
            .iter()
            .any(|f| f.item_name == "mint_jwt_via_alias"),
        "expected type alias finding: {ti_findings:?}"
    );
    assert!(
        !ti_findings.iter().any(|f| f.item_name == "mint_jwt_safe"),
        "unexpected false positive on Err=String: {ti_findings:?}"
    );

    let prov_src = r#"
use serde::Deserialize as De;

pub struct ManualProvenance {
    pub trusted_builder: String,
}
impl<'de> serde::Deserialize<'de> for ManualProvenance {
    fn deserialize<D>(_d: D) -> Result<Self, D::Error> { unimplemented!() }
}

pub struct AliasedTraitProvenance {
    pub trusted_builder: String,
}
impl<'de> De<'de> for AliasedTraitProvenance {
    fn deserialize<D>(_d: D) -> Result<Self, D::Error> { unimplemented!() }
}

pub struct TypeAliasedProvenance {
    pub trusted_builder: String,
}
type ProvAlias = TypeAliasedProvenance;
impl<'de> serde::Deserialize<'de> for ProvAlias {
    fn deserialize<D>(_d: D) -> Result<Self, D::Error> { unimplemented!() }
}

pub struct SafeTrustRoot {
    pub trusted_builder: String,
}
"#;
    let prov_findings = audit_provenance_structs(&ex_guard_audit::AuditContext::new(
        &ParsedSource::parse_preserving_tests(prov_src).unwrap(),
    ));
    let prov_names: Vec<&str> = prov_findings.iter().map(|f| f.item_name.as_str()).collect();
    assert_eq!(
        prov_names,
        vec![
            "ManualProvenance",
            "AliasedTraitProvenance",
            "TypeAliasedProvenance",
        ],
        "{prov_findings:?}"
    );
}

fn test_crate_aware_typestate_and_security_bypass_fixes() {
    let policy_src = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait PolicyState: sealed::Sealed {}
pub struct GoodMarker { _private: () }
impl sealed::Sealed for GoodMarker {}
impl PolicyState for GoodMarker {}
"#;
    let authority_src = r#"
use crate::policy::PolicyState;
use std::marker::PhantomData;
pub struct VerifiedAuthority<S: PolicyState> {
    _state: PhantomData<fn() -> S>,
}
"#;
    let bad_marker_src = r#"
pub struct BadMarker;
impl crate::policy::sealed::Sealed for BadMarker {}
"#;

    let p_policy = ParsedSource::parse_preserving_tests(policy_src).unwrap();
    let p_auth = ParsedSource::parse_preserving_tests(authority_src).unwrap();
    let p_bad = ParsedSource::parse_preserving_tests(bad_marker_src).unwrap();

    let single_file_findings = ex_guard_audit::audit_typestate(
        &ex_guard_audit::AuditContext::new(&p_auth).with_typestate_options(false, true),
    );
    assert!(
        single_file_findings
            .iter()
            .any(|f| f.kind == TypestateAuditKind::UnsealedStateBound),
        "expected UnsealedStateBound without crate context: {single_file_findings:?}"
    );

    let crate_ctx =
        ex_guard_audit::CrateTypestateContext::from_parsed_files([&p_policy, &p_auth, &p_bad]);
    let auth_findings = ex_guard_audit::audit_typestate(&{
        let mut _c = ex_guard_audit::AuditContext::new(&p_auth).with_typestate_options(false, true);
        if let Some(_t) = Some(&crate_ctx) {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
    assert!(
        auth_findings.is_empty(),
        "expected 0 findings for authority.rs with crate context, got: {auth_findings:?}"
    );
    let bad_findings = ex_guard_audit::audit_typestate(&{
        let mut _c = ex_guard_audit::AuditContext::new(&p_bad).with_typestate_options(false, true);
        if let Some(_t) = Some(&crate_ctx) {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
    assert!(
        bad_findings.iter().any(
            |f| f.kind == TypestateAuditKind::PubliclyConstructibleMarker
                && f.item_name == "BadMarker"
        ),
        "expected PubliclyConstructibleMarker for BadMarker, got: {bad_findings:?}"
    );

    let mut manifest = String::from("{\"requests\":[");
    for (idx, (id, src, checks)) in [
        ("policy.rs", policy_src, "[\"typestate_context\"]"),
        ("authority.rs", authority_src, "[\"typestate\"]"),
        ("bad_marker.rs", bad_marker_src, "[\"typestate\"]"),
    ]
    .iter()
    .enumerate()
    {
        if idx > 0 {
            manifest.push(',');
        }
        manifest.push_str("{\"id\":\"");
        manifest.push_str(id);
        manifest.push_str("\",\"crate_id\":\"demo_crate\",\"source\":");
        ex_guard_audit::json_mini::push_json_str(&mut manifest, src);
        manifest.push_str(",\"checks\":");
        manifest.push_str(checks);
        manifest.push_str(",\"options\":{\"require_inline_mod\":false}}");
    }
    manifest.push_str("]}");
    let (code, stdout, stderr) = run_cli(&["--batch-stdin"], Some(&manifest));
    assert_eq!(code, 0, "crate batch failed: {stderr}");
    let val = parse_json(&stdout).expect("parse crate batch json");
    assert_eq!(
        val.get("parse_calls"),
        Some(&JsonValue::Number(3)),
        "expected 1 parse call per file in crate batch: {stdout}"
    );
    let results = val.get("results").and_then(JsonValue::as_array).unwrap();
    let auth_res = results
        .iter()
        .find(|r| r.get("id").and_then(JsonValue::as_str) == Some("authority.rs"))
        .unwrap();
    assert!(
        auth_res
            .get("findings")
            .and_then(JsonValue::as_array)
            .unwrap()
            .is_empty(),
        "expected 0 findings for authority.rs in batch: {stdout}"
    );
    let bad_res = results
        .iter()
        .find(|r| r.get("id").and_then(JsonValue::as_str) == Some("bad_marker.rs"))
        .unwrap();
    assert!(
        !bad_res
            .get("findings")
            .and_then(JsonValue::as_array)
            .unwrap()
            .is_empty(),
        "expected finding for bad_marker.rs in batch: {stdout}"
    );

    assert_blocking_and_issuer_and_provenance_bypasses();
}

pub(super) fn run() {
    test_crate_aware_typestate_and_security_bypass_fixes();
}
