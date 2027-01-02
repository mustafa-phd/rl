#![cfg(test)]
#![cfg(feature = "cli")]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use ex_guard_audit::security_audit::audit_provenance_hygiene;
use ex_guard_audit::{AuditContext, ParsedSource, audit_provenance_structs};

fn collect_exercise_src_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("failed to read {dir:?}: {err}"));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | "tests" | "drills") {
                continue;
            }
            collect_exercise_src_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && path.components().any(|comp| comp.as_os_str() == "src")
            && !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("_tests.rs") || n == "tests.rs")
        {
            out.push(path);
        }
    }
}

#[test]
fn rejects_symmetric_hmac_key_misnamed_as_verifying_key() {
    let src = r#"
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey([u8; 32]);

pub fn sign(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    *secret_primitives::hmac_framing::compute_hs256_mac_framed(key, b"dom", &[msg]).as_bytes()
}
"#;
    let parsed = ParsedSource::parse_or_panic(src);
    let ctx = AuditContext::new(&parsed).with_skip_cfg_test(true);
    let findings = audit_provenance_hygiene(&ctx);
    assert_eq!(findings.len(), 1, "expected 1 finding, got: {findings:?}");
    assert_eq!(findings[0].kind, "symmetric_verifying_key_misnamed");
    assert_eq!(findings[0].item_name, "VerifyingKey");

    let combined = audit_provenance_structs(&ctx);
    assert!(
        combined
            .iter()
            .any(|f| f.kind == "symmetric_verifying_key_misnamed"),
        "audit_provenance_structs must propagate provenance_hygiene findings"
    );
}

#[test]
fn rejects_leaky_derives_on_secret_bearing_structs_including_cfg_attr() {
    let src = r#"
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HmacSecretKey([u8; 32]);

#[cfg_attr(feature = "extra", derive(Debug))]
pub struct SigningBundle {
    hmac_key: [u8; 32],
}
"#;
    let parsed = ParsedSource::parse_or_panic(src);
    let ctx = AuditContext::new(&parsed).with_skip_cfg_test(true);
    let findings = audit_provenance_hygiene(&ctx);
    assert_eq!(findings.len(), 2, "expected 2 findings, got: {findings:?}");
    assert_eq!(findings[0].kind, "secret_struct_leaky_derive");
    assert_eq!(findings[0].item_name, "HmacSecretKey");
    assert!(findings[0].detail.contains("Debug"));
    assert!(findings[0].detail.contains("Copy"));
    assert!(findings[0].detail.contains("PartialEq"));
    assert_eq!(findings[1].kind, "secret_struct_leaky_derive");
    assert_eq!(findings[1].item_name, "SigningBundle");
}

#[test]
fn accepts_asymmetric_ed25519_trusted_root_policy_and_zeroized_secret() {
    let src = r#"
use ed25519_dalek::VerifyingKey;
use zeroize::ZeroizeOnDrop;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRootPolicy {
    trusted_builder: String,
    verifying_key: VerifyingKey,
}

#[derive(ZeroizeOnDrop)]
pub struct HmacSecretKey([u8; 32]);
"#;
    let parsed = ParsedSource::parse_or_panic(src);
    let ctx = AuditContext::new(&parsed).with_skip_cfg_test(true);
    let findings = audit_provenance_hygiene(&ctx);
    assert!(
        findings.is_empty(),
        "clean Ed25519 policy and ZeroizeOnDrop secret must pass, got: {findings:?}"
    );
}

#[test]
fn full_exercises_tree_passes_provenance_hygiene_audit() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exercises_dir = manifest_dir
        .parent()
        .expect("ex-guard-audit resides under exercises/");
    let mut files = Vec::new();
    collect_exercise_src_files(exercises_dir, &mut files);
    assert!(!files.is_empty(), "expected exercise source files");

    let mut violations = Vec::new();
    for path in files {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed reading {}: {err}", path.display()));
        let parsed = ParsedSource::parse_preserving_tests(&raw)
            .unwrap_or_else(|err| panic!("failed parsing {}: {err}", path.display()));
        let ctx = AuditContext::new(&parsed).with_skip_cfg_test(true);
        for finding in audit_provenance_hygiene(&ctx) {
            violations.push(format!(
                "{}:{}: [{}] {}",
                path.display(),
                finding.line,
                finding.kind,
                finding.detail
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "provenance_hygiene violations across exercises/:\n{}",
        violations.join("\n")
    );
}
