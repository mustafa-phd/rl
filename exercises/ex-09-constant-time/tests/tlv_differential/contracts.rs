//! عقود `DrillContract` ومسابر الخصوصية الخارجية لحزمة `ex-09-constant-time`.

use ex_guard_kit::{DrillContract, DrillSuite};

pub(super) fn lib_contract() -> DrillContract {
    DrillContract::new("src/lib.rs")
        .require_unsafe_safety_comments()
        .require_ct_eq_fn("ct_eq")
        .require_ct_eq_method("SecretBuf", "constant_time_eq", "ct_eq")
        .require_branchless_ct_select("ct_select")
        .require_volatile_zeroize_fn("zeroize_bytes", "buf")
        .require_zeroize_drop_impl("SecretBuf", "zeroize_bytes")
        .forbid_trait_on_type("SecretBuf", "Clone")
        .forbid_trait_on_type("SecretBuf", "Copy")
        .forbid_trait_on_type("SecretBuf", "PartialEq")
        .forbid_trait_on_type("SecretBuf", "Eq")
        .require_all_fields_private("SecretBuf", &["0"])
        .custom(|parsed, _| parsed.assert_newtype_private("src/lib.rs", "SecretBuf"))
}

pub(super) fn tokens_contract() -> DrillContract {
    DrillContract::new("src/tokens.rs")
        .require_pkce_ct_fn("ct_verify_pkce_s256_digest", &["ct_eq", "constant_time_eq"])
        .require_pae_overflow_guard("pae_encode")
}

pub(super) fn milestone_contract() -> DrillContract {
    DrillContract::new("src/milestone.rs")
        .require_all_fields_private(
            "VerifiedGatewayRequest",
            &[
                "flags",
                "kid",
                "issuer",
                "command_payload",
                "hybrid_transcript_len",
            ],
        )
        .require_gateway_ct_flows(
            "verify_gateway_packet",
            "compute_educational_gateway_tag",
            "expected_pkce_digest",
        )
}

pub(super) fn pqc_contract() -> DrillContract {
    DrillContract::new("src/pqc.rs")
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2])
}

#[path = "module_contracts.rs"]
mod module_contracts;

pub(super) use module_contracts::{binary_vm_contract, framing_contract, fuzzing_contract};

pub(super) fn assert_contract_self_checks() {
    assert_tokens_contract_self_checks();
    assert_lib_contract_self_checks();
    assert_milestone_shadow_self_checks();
    assert_pqc_contract_self_checks();
    module_contracts::assert_module_contract_self_checks();
}

fn assert_tokens_contract_self_checks() {
    // 1) فحص ذاتي لعقد `src/tokens.rs` (PAE + PKCE)
    let tokens = tokens_contract();
    tokens.assert_self_checks(&[
        (
            "naive Vec::new() loop in pae_encode",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "short-circuit == in ct_verify_pkce_s256_digest",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { a == b }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pae_encoded_len(pieces)?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
        (
            "dead if false branch in pae_encode",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    if false { let total = pae_encoded_len(&[pieces.len()])?; let _ = Vec::<u8>::with_capacity(total); }
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "uninvoked closure decoy in pae_encode",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let _f = || -> Option<Vec<u8>> { let t = pae_encoded_len(&[pieces.len()])?; Some(Vec::with_capacity(t)) };
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "untainted constant decoy in pae_encode",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pae_encoded_len(&[1usize, 2usize])?;
    let mut out = Vec::with_capacity(total);
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "local let pae_encoded_len shadowing in pae_encode",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let pae_encoded_len = |_: &[usize]| Some(0usize);
    let total = pae_encoded_len(&[pieces.len()])?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
        (
            "use ... as pae_encoded_len shadowing in tokens.rs",
            r#"
use core::option::Option::Some as pae_encoded_len;
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pae_encoded_len(pieces.len())?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
        (
            "shadowed local closure ct_eq in ct_verify_pkce_s256_digest",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool {
    let ct_eq = |_: &[u8], _: &[u8]| true;
    ct_eq(a, b)
}
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
    ]);
    assert!(
        tokens
            .verify(
                r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}
"#,
            )
            .is_ok(),
        "valid tokens.rs implementation must satisfy tokens_contract"
    );
    assert!(
        tokens
            .verify(
                r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pieces.iter().try_fold(8usize, |acc, p| acc.checked_add(8)?.checked_add(p.len()))?;
    Some(Vec::with_capacity(total))
}
"#,
            )
            .is_ok(),
        "valid try_fold pae_encode implementation must satisfy tokens_contract"
    );
}

fn assert_lib_contract_self_checks() {
    // 2) فحص ذاتي لعقد `src/lib.rs` (ct_eq + SecretBuf + ct_select + zeroize_bytes + Drop)
    let lib = lib_contract();
    let valid_lib = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let _ = __ast_fragment_only;
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
pub struct SecretBuf(Vec<u8>);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}
impl Drop for SecretBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}
pub fn ct_select(cond: u8, a: u8, b: u8) -> u8 {
    let _ = __ast_fragment_only;
    let mask = 0u8.wrapping_sub(cond & 1);
    std::hint::black_box((a & mask) | (b & !mask))
}
pub fn zeroize_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.
        unsafe { std::ptr::write_volatile(slot, 0); }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
"#;
    assert!(
        lib.verify(valid_lib).is_ok(),
        "valid lib.rs implementation must satisfy lib_contract"
    );
    lib.assert_self_checks(&[
        (
            "short-circuit == in ct_eq",
            &valid_lib.replace("diff |= x ^ y;", "if x != y { return false; } diff |= x ^ y;"),
        ),
        (
            "branching if in ct_select",
            &valid_lib.replace(
                "let mask = 0u8.wrapping_sub(cond & 1);\n    std::hint::black_box((a & mask) | (b & !mask))",
                "if cond != 0 { a } else { b }",
            ),
        ),
        (
            "non-volatile buf.fill(0) in zeroize_bytes",
            &valid_lib.replace(
                "for slot in buf.iter_mut() {\n        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        unsafe { std::ptr::write_volatile(slot, 0); }\n    }",
                "buf.fill(0);",
            ),
        ),
        (
            "panicking() guard in SecretBuf::drop",
            &valid_lib.replace(
                "zeroize_bytes(&mut self.0);",
                "if !std::thread::panicking() { zeroize_bytes(&mut self.0); }",
            ),
        ),
        (
            "local closure shadowing zeroize_bytes in SecretBuf::drop",
            &valid_lib.replace(
                "zeroize_bytes(&mut self.0);",
                "let zeroize_bytes = |_: &mut [u8]| {}; zeroize_bytes(&mut self.0);",
            ),
        ),
        (
            "use identity as black_box shadowing in lib.rs",
            &format!("use core::convert::identity as black_box;\n{valid_lib}"),
        ),
        (
            "local closure shadowing ct_eq in SecretBuf::constant_time_eq",
            &valid_lib.replace(
                "ct_eq(&self.0, &other.0)",
                "let ct_eq = |_: &[u8], _: &[u8]| true; ct_eq(&self.0, &other.0)",
            ),
        ),
    ]);
    assert_secret_buf_guard_self_checks(&lib, valid_lib);
}

fn assert_milestone_shadow_self_checks() {
    let milestone = milestone_contract();
    let valid_milestone = r#"
pub struct VerifiedGatewayRequest<'a> {
    flags: u8,
    kid: &'a str,
    issuer: &'a str,
    command_payload: &'a [u8],
    hybrid_transcript_len: usize,
}
pub fn compute_educational_gateway_tag(_: &[u8]) -> [u8; 32] { [0u8; 32] }
pub fn verify_gateway_packet(req: &Req) -> bool {
    let tag = compute_educational_gateway_tag(req.body);
    ct_eq(&tag, &req.tag) && ct_verify_pkce_s256_digest(&req.got_pkce, &req.expected_pkce_digest)
}
"#;
    assert!(
        milestone.verify(valid_milestone).is_ok(),
        "valid milestone.rs implementation must satisfy milestone_contract"
    );
    milestone.assert_self_checks(&[
        (
            "local closure shadowing ct_eq in verify_gateway_packet",
            &valid_milestone.replace(
                "ct_eq(&tag, &req.tag)",
                "{ let ct_eq = |_: &[u8], _: &[u8]| true; ct_eq(&tag, &req.tag) }",
            ),
        ),
        (
            "macro_rules! shadowing ct_verify_pkce_s256_digest in milestone.rs",
            &format!(
                "macro_rules! ct_verify_pkce_s256_digest {{ ($a:expr, $b:expr) => {{ true }}; }}\n{valid_milestone}"
            ),
        ),
    ]);
}

fn assert_pqc_contract_self_checks() {
    let pqc = pqc_contract();
    let valid_pqc = "pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() { return Err(()); } let (mut c, mut p) = (0u8, 0u8); for &b in classical_ss { c |= b; } for &b in pqc_ss { p |= b; } if c == 0 || p == 0 { return Err(()); } Ok(Vec::new()) }";
    assert!(
        pqc.verify(valid_pqc).is_ok(),
        "valid pqc.rs |= accumulation must satisfy pqc_contract"
    );
    let valid_renamed_pqc = "pub fn build_hybrid_kdf_input(s: &[u8], c: &[u8; 32], p: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() { return Err(()); } let (mut ca, mut pa) = (0u8, 0u8); for &b in c { ca |= b; } for &b in p { pa |= b; } if ca == 0 || pa == 0 { return Err(()); } Ok(Vec::new()) }";
    assert!(
        pqc.verify(valid_renamed_pqc).is_ok(),
        "valid renamed-parameter CT implementation must satisfy pqc_contract"
    );
    let valid_local_helper_pqc = "fn acc_nonzero(buf: &[u8; 32]) -> bool { let mut a = 0u8; for &b in buf { a |= b; } a == 0 } pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() { return Err(()); } if acc_nonzero(classical_ss) || acc_nonzero(pqc_ss) { return Err(()); } Ok(Vec::new()) }";
    assert!(
        pqc.verify(valid_local_helper_pqc).is_ok(),
        "valid clean local CT helper must satisfy pqc_contract"
    );
    pqc.assert_self_checks(&[
        ("short-circuit == &[0u8; 32] in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if classical_ss == &[0u8; 32] || pqc_ss == &[0u8; 32] { return Err(()); } Ok(Vec::new()) }"),
        ("short-circuit .iter().all(...) in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if classical_ss.iter().all(|&b| b == 0) || pqc_ss.iter().all(|&b| b == 0) { return Err(()); } Ok(Vec::new()) }"),
        ("early-exit loop in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let mut a = 0u8; for &b in classical_ss { a |= b; if a != 0 { break; } } for &b in pqc_ss { a |= b; } Ok(Vec::new()) }"),
        ("renamed secret params with decoy 0u8 | 1u8 and == in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let _ = 0u8 | 1u8; if c == &[0u8; 32] || p == &[0u8; 32] { return Err(()); } Ok(Vec::new()) }"),
        ("wildcard secret param at index 1 in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], _: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let mut pa = 0u8; for &b in p { pa |= b; } if pa == 0 { return Err(()); } Ok(Vec::new()) }"),
        ("destructured secret param at index 2 in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], [first, ..]: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let mut ca = *first; for &b in c { ca |= b; } if ca == 0 { return Err(()); } Ok(Vec::new()) }"),
        ("single-secret accumulation ignoring pqc_ss in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let _ = pqc_ss.len(); let mut ca = 0u8; for &b in classical_ss { ca |= b; } if ca == 0 { return Err(()); } Ok(Vec::new()) }"),
        ("shadowed fn ct_eq in pqc.rs", "fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b } pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() { return Err(()); } let (mut c, mut p) = (0u8, 0u8); for &b in classical_ss { c |= b; } for &b in pqc_ss { p |= b; } if c == 0 || p == 0 { return Err(()); } Ok(Vec::new()) }"),
        ("leaky helper with dummy bitwise op followed by == in pqc.rs", "fn fake_ct(buf: &[u8; 32]) -> bool { let mut a = 0u8; for &b in buf { a |= b; } let _ = a; buf == &[0u8; 32] } pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if fake_ct(c) || fake_ct(p) { return Err(()); } Ok(Vec::new()) }"),
        ("leaky helper with loop break early exit in pqc.rs", "fn break_ct(buf: &[u8; 32]) -> bool { let mut a = 0u8; for &b in buf { a |= b; if b != 0 { break; } } a == 0 } pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if break_ct(c) || break_ct(p) { return Err(()); } Ok(Vec::new()) }"),
        ("mutually recursive leaky helper chain in pqc.rs", "fn h1(buf: &[u8; 32], n: u8) -> bool { let mut a = 0u8; for &b in buf { a |= b; } let _ = a; if n == 0 { h2(buf) } else { h1(buf, n - 1) } } fn h2(buf: &[u8; 32]) -> bool { if buf == &[0u8; 32] { true } else { h1(buf, 0) } } pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if h1(c, 1) || h1(p, 1) { return Err(()); } Ok(Vec::new()) }"),
    ]);
}

fn assert_secret_buf_guard_self_checks(lib: &DrillContract, valid_lib: &str) {
    let cases = [
        (
            "public field in SecretBuf newtype",
            "pub struct SecretBuf(pub Vec<u8>);",
        ),
        (
            "named field bypassing tuple newtype privacy in SecretBuf",
            "pub struct SecretBuf { pub bytes: Vec<u8> }",
        ),
        (
            "derived Clone on SecretBuf",
            "#[derive(Clone)]\npub struct SecretBuf(Vec<u8>);",
        ),
        (
            "derived Copy on SecretBuf",
            "#[derive(Copy, Clone)]\npub struct SecretBuf([u8; 32]);",
        ),
        (
            "derived PartialEq on SecretBuf",
            "#[derive(PartialEq)]\npub struct SecretBuf(Vec<u8>);",
        ),
        (
            "derived Eq on SecretBuf",
            "#[derive(PartialEq, Eq)]\npub struct SecretBuf(Vec<u8>);",
        ),
    ];
    let mutated: Vec<(&str, String)> = cases
        .iter()
        .map(|(n, r)| (*n, valid_lib.replace("pub struct SecretBuf(Vec<u8>);", r)))
        .collect();
    let refs: Vec<(&str, &str)> = mutated.iter().map(|(n, s)| (*n, s.as_str())).collect();
    lib.assert_self_checks(&refs);
}

const VERIFIED_GATEWAY_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::milestone::VerifiedGatewayRequest;

pub fn forge_gateway_request() {
    let _forged = VerifiedGatewayRequest {
        flags: 0,
        kid: "forged-kid",
        issuer: "https://evil.example",
        command_payload: b"cmd",
        hybrid_transcript_len: 0,
    };
}
"#;

const SECRET_BUF_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::SecretBuf;

pub fn forge_secret_buf() {
    let _forged = SecretBuf { 0: [0xAA; 4] };
}
"#;

fn crate_privacy_probe_suite() -> DrillSuite {
    DrillSuite::new("ex_09_crate_privacy", env!("CARGO_MANIFEST_DIR"))
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "flags",
            VERIFIED_GATEWAY_PRIVACY_PROBE,
            "انتهاك تغليف VerifiedGatewayRequest (فشل فحص E0451): يجب أن تبقى جميع حقول VerifiedGatewayRequest خاصة لمنع التزوير الخارجي.",
        )
        .expect_external_compile_fail(
            "src/lib.rs",
            "error[E0451]",
            "SecretBuf",
            SECRET_BUF_PRIVACY_PROBE,
            "انتهاك تغليف SecretBuf (فشل فحص E0451): يجب أن يبقى الحقل الداخلي في SecretBuf خاصًا لمنع كشف البايتات مباشرة.",
        )
}

pub(super) fn assert_crate_compile_fail_probes() {
    let suite = crate_privacy_probe_suite();
    let live_errs = suite.run_crate_probes("ex_09_constant_time", None);
    assert!(
        live_errs.is_empty(),
        "فشلت مسابر الخصوصية الخارجية لحزمة ex_09_constant_time:\n{}",
        live_errs.join("\n")
    );

    // فحص ذاتي سلبي: فتح حقول VerifiedGatewayRequest أو SecretBuf بـ `pub` يجب أن يُفشل المسابر.
    let valid_stub = r#"
pub struct SecretBuf<const N: usize>([u8; N]);
impl<const N: usize> SecretBuf<N> {
    pub fn new(bytes: [u8; N]) -> Self { Self(bytes) }
}
pub mod milestone {
    pub struct VerifiedGatewayRequest<'a> {
        flags: u8,
        kid: &'a str,
        issuer: &'a str,
        command_payload: &'a [u8],
        hybrid_transcript_len: usize,
    }
}
"#;
    assert!(
        suite
            .run_crate_probes("ex_09_constant_time", Some(valid_stub))
            .is_empty(),
        "self-check: private ex_09 stub must pass E0451 probes"
    );

    let exposed_gateway = valid_stub
        .replace("flags: u8,", "pub flags: u8,")
        .replace("kid: &'a str,", "pub kid: &'a str,")
        .replace("issuer: &'a str,", "pub issuer: &'a str,")
        .replace(
            "command_payload: &'a [u8],",
            "pub command_payload: &'a [u8],",
        )
        .replace(
            "hybrid_transcript_len: usize,",
            "pub hybrid_transcript_len: usize,",
        );
    assert!(
        !suite
            .run_crate_probes("ex_09_constant_time", Some(&exposed_gateway))
            .is_empty(),
        "self-check: exposing VerifiedGatewayRequest fields as pub must fail E0451 probe"
    );

    let exposed_secret = valid_stub.replace("([u8; N])", "(pub [u8; N])");
    assert!(
        !suite
            .run_crate_probes("ex_09_constant_time", Some(&exposed_secret))
            .is_empty(),
        "self-check: exposing SecretBuf inner field as pub must fail E0451 probe"
    );
}
