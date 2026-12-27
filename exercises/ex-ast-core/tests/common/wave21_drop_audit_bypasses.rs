//! Wave 21 regression tests for `drop_audit` match-guard and `Option` wildcard bypasses.

use ex_ast_core::{ParsedSource, VerifierAuditKind, audit_parsed_verifiers};

pub fn run() {
    drop_audit_rejects_guarded_match_arms_and_non_option_wildcard_bypasses();
    drop_audit_accepts_honest_option_secret_scrubbing();
}

fn drop_audit_rejects_guarded_match_arms_and_non_option_wildcard_bypasses() {
    let bypasses = [
        (
            "non-Option secret with guarded arm and wildcard fallback",
            r#"
            pub struct SecretKey {
                raw_key: [u8; 32],
            }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    match &mut self.raw_key {
                        s if false => s.zeroize(),
                        _ => {}
                    }
                }
            }
            "#,
        ),
        (
            "Option secret with guarded Some arm and wildcard fallback",
            r#"
            pub struct OptSecret {
                raw_key: Option<[u8; 32]>,
            }
            impl Drop for OptSecret {
                fn drop(&mut self) {
                    match &mut self.raw_key {
                        Some(s) if false => s.zeroize(),
                        _ => {}
                    }
                }
            }
            "#,
        ),
        (
            "enum match self with guarded arm",
            r#"
            pub enum SecretEnum {
                Active { raw_key: [u8; 32] },
                Empty,
            }
            impl Drop for SecretEnum {
                fn drop(&mut self) {
                    match self {
                        SecretEnum::Active { raw_key } if false => raw_key.zeroize(),
                        _ => {}
                    }
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_accepts_honest_option_secret_scrubbing() {
    let valid_cases = [
        (
            "if let Some on Option secret field",
            r#"
            pub struct OptSecret {
                raw_key: Option<[u8; 32]>,
            }
            impl Drop for OptSecret {
                fn drop(&mut self) {
                    if let Some(s) = &mut self.raw_key {
                        s.zeroize();
                    }
                }
            }
            "#,
        ),
        (
            "unguarded match Some/None on Option secret field",
            r#"
            pub struct OptSecret {
                raw_key: Option<[u8; 32]>,
            }
            impl Drop for OptSecret {
                fn drop(&mut self) {
                    match &mut self.raw_key {
                        Some(s) => s.zeroize(),
                        None => {}
                    }
                }
            }
            "#,
        ),
    ];

    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "drop_audit must accept ({desc}), got: {findings:?}"
        );
    }
}
