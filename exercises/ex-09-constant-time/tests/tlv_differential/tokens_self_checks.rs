//! الاختبارات الذاتية لعقد `src/tokens.rs` (`PAE` + `PKCE` + `DPoP` ثابت الزمن).

use super::tokens_contract;

const VALID_TOKENS_PRELUDE: &str = r#"
pub struct JwtPolicy<'a> {
    expected_iss: &'a str,
    expected_aud: &'a str,
    now_unix: u64,
    leeway_secs: u64,
    max_token_age_secs: u64,
}
impl<'a> JwtPolicy<'a> {
    pub fn try_new() -> Result<Self, ()> { Err(()) }
}
pub struct PasetoV4Frame<'a> {
    purpose: PasetoV4Purpose,
    payload: &'a str,
    footer: Option<&'a str>,
}
impl<'a> PasetoV4Frame<'a> {
    pub fn try_new() -> Result<Self, ()> { Err(()) }
}
pub fn validate_jwt_header() -> Result<(), ()> { Ok(()) }
pub fn validate_jwt_claims() -> Result<(), TokenValidationError> { Ok(()) }
pub fn pae_encoded_len(_f: &PasetoV4Frame<'_>) -> Option<usize> { Some(8) }
pub fn validate_eddsa_access_header() -> Result<(), TokenValidationError> { Ok(()) }
pub fn parse_paseto_v4_frame() -> Result<(), TokenValidationError> { Ok(()) }
"#;

const VALID_DPOP_FN: &str = r#"
pub fn validate_dpop_binding(
    proof: &DpopProofView<'_>,
    _expected_htm: &str,
    _expected_htu: &str,
    expected_cnf_jkt: &[u8; 32],
    _now_unix: u64,
    _max_skew_secs: u64,
) -> Result<(), TokenValidationError> {
    if !ct_eq(proof.jkt, expected_cnf_jkt) { return Err(TokenValidationError::DpopBindingMismatch); }
    Ok(())
}
"#;

pub(super) fn assert_tokens_contract_self_checks() {
    assert_pae_pkce_self_checks();
    assert_dpop_self_checks();
}

fn assert_pae_pkce_self_checks() {
    let tokens = tokens_contract();
    let cases_owned: Vec<(&str, String)> = vec![
        (
            "naive Vec::new() loop in pae_encode",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let mut out = Vec::new();
    for p in pieces {{ out.extend_from_slice(p); }}
    Some(out)
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "short-circuit == in ct_verify_pkce_s256_digest",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ a == b }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let total = pae_encoded_len(pieces)?;
    Some(Vec::with_capacity(total))
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "dead if false branch in pae_encode",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    if false {{ let total = pae_encoded_len(&[pieces.len()])?; let _ = Vec::<u8>::with_capacity(total); }}
    let mut out = Vec::new();
    for p in pieces {{ out.extend_from_slice(p); }}
    Some(out)
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "uninvoked closure decoy in pae_encode",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let _f = || -> Option<Vec<u8>> {{ let t = pae_encoded_len(&[pieces.len()])?; Some(Vec::with_capacity(t)) }};
    let mut out = Vec::new();
    for p in pieces {{ out.extend_from_slice(p); }}
    Some(out)
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "untainted constant decoy in pae_encode",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let total = pae_encoded_len(&[1usize, 2usize])?;
    let mut out = Vec::with_capacity(total);
    for p in pieces {{ out.extend_from_slice(p); }}
    Some(out)
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "local let pae_encoded_len shadowing in pae_encode",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let pae_encoded_len = |_: &[usize]| Some(0usize);
    let total = pae_encoded_len(&[pieces.len()])?;
    Some(Vec::with_capacity(total))
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "use ... as pae_encoded_len shadowing in tokens.rs",
            format!(
                r#"
use core::option::Option::Some as pae_encoded_len;
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let total = pae_encoded_len(pieces.len())?;
    Some(Vec::with_capacity(total))
}}
{VALID_DPOP_FN}
"#
            ),
        ),
        (
            "shadowed local closure ct_eq in ct_verify_pkce_s256_digest",
            format!(
                r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{
    let ct_eq = |_: &[u8], _: &[u8]| true;
    ct_eq(a, b)
}}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}}
{VALID_DPOP_FN}
"#
            ),
        ),
    ];
    let case_refs: Vec<(&str, &str)> = cases_owned
        .iter()
        .map(|(desc, src)| (*desc, src.as_str()))
        .collect();
    tokens.assert_self_checks(&case_refs);
}

fn assert_dpop_self_checks() {
    let tokens = tokens_contract();
    let valid_base = format!(
        r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}}
{VALID_DPOP_FN}
"#
    );
    let cases_owned: Vec<(&str, String)> = vec![
        (
            "exposed pub purpose on PasetoV4Frame",
            valid_base.replace("purpose: PasetoV4Purpose,", "pub purpose: PasetoV4Purpose,"),
        ),
        (
            "exposed pub payload on PasetoV4Frame",
            valid_base.replace("payload: &'a str,", "pub payload: &'a str,"),
        ),
        (
            "exposed pub footer on PasetoV4Frame",
            valid_base.replace("footer: Option<&'a str>,", "pub footer: Option<&'a str>,"),
        ),
        (
            "exposed pub expected_iss on JwtPolicy",
            valid_base.replace("expected_iss: &'a str,", "pub expected_iss: &'a str,"),
        ),
        (
            "exposed pub leeway_secs on JwtPolicy",
            valid_base.replace("leeway_secs: u64,", "pub leeway_secs: u64,"),
        ),
        (
            "split_at in parse_paseto_v4_frame",
            valid_base.replace(
                "pub fn parse_paseto_v4_frame() -> Result<(), TokenValidationError> { Ok(()) }",
                "pub fn parse_paseto_v4_frame(s: &str) -> Result<(), TokenValidationError> { let _ = s.split_at(1); Ok(()) }",
            ),
        ),
        (
            "copy_from_slice in pae_encode",
            valid_base.replace(
                "Some(Vec::with_capacity(total))",
                "let mut b = [0u8; 4]; b.copy_from_slice(&[0u8; 4]); Some(Vec::with_capacity(total))",
            ),
        ),
        (
            "debug_assert! in validate_jwt_claims",
            valid_base.replace(
                "pub fn validate_jwt_claims() -> Result<(), TokenValidationError> { Ok(()) }",
                "pub fn validate_jwt_claims() -> Result<(), TokenValidationError> { debug_assert!(true); Ok(()) }",
            ),
        ),
        (
            "unchecked << in pae_encoded_len",
            valid_base.replace(
                "pub fn pae_encoded_len(_f: &PasetoV4Frame<'_>) -> Option<usize> { Some(8) }",
                "pub fn pae_encoded_len(_f: &PasetoV4Frame<'_>, n: usize) -> Option<usize> { Some(n << 3) }",
            ),
        ),
        (
            "short-circuit proof.jkt != expected_cnf_jkt in validate_dpop_binding",
            valid_base.replace(
                "if !ct_eq(proof.jkt, expected_cnf_jkt)",
                "if proof.jkt != expected_cnf_jkt",
            ),
        ),
        (
            "untainted decoy ct_eq(&[0u8; 32], &[0u8; 32]) in validate_dpop_binding",
            valid_base.replace(
                "if !ct_eq(proof.jkt, expected_cnf_jkt)",
                "if !ct_eq(&[0u8; 32], &[0u8; 32])",
            ),
        ),
        (
            "local closure shadowing ct_eq in validate_dpop_binding",
            valid_base.replace(
                "if !ct_eq(proof.jkt, expected_cnf_jkt)",
                "let ct_eq = |a: &[u8], b: &[u8]| a == b; if !ct_eq(proof.jkt, expected_cnf_jkt)",
            ),
        ),
        (
            "leaky private helper bypass in validate_dpop_binding",
            format!(
                "fn leaky_cmp(a: &[u8; 32], b: &[u8; 32]) -> bool {{ a == b }}\n{}",
                valid_base.replace(
                    "if !ct_eq(proof.jkt, expected_cnf_jkt)",
                    "if !leaky_cmp(proof.jkt, expected_cnf_jkt)",
                )
            ),
        ),
        (
            "loop early exit in validate_dpop_binding",
            valid_base.replace(
                "if !ct_eq(proof.jkt, expected_cnf_jkt) { return Err(TokenValidationError::DpopBindingMismatch); }",
                "for (&a, &b) in proof.jkt.iter().zip(expected_cnf_jkt.iter()) { if a != b { return Err(TokenValidationError::DpopBindingMismatch); } }",
            ),
        ),
    ];
    let case_refs: Vec<(&str, &str)> = cases_owned
        .iter()
        .map(|(desc, src)| (*desc, src.as_str()))
        .collect();
    tokens.assert_self_checks(&case_refs);
    assert!(
        tokens.verify(&valid_base).is_ok(),
        "valid tokens.rs implementation must satisfy tokens_contract"
    );
    let valid_try_fold = format!(
        r#"
{VALID_TOKENS_PRELUDE}
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {{ ct_eq(a, b) }}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {{
    let total = pieces.iter().try_fold(8usize, |acc, p| acc.checked_add(8)?.checked_add(p.len()))?;
    Some(Vec::with_capacity(total))
}}
{VALID_DPOP_FN}
"#
    );
    assert!(
        tokens.verify(&valid_try_fold).is_ok(),
        "valid try_fold pae_encode implementation must satisfy tokens_contract"
    );
}
