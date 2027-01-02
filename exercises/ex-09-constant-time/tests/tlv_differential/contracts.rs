//! عقود `DrillContract` ومسابر الخصوصية الخارجية لحزمة `ex-09-constant-time`.

use ex_guard_kit::{DrillContract, TaintedCtRuleInput};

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
        .require_all_fields_private("PasetoV4Frame", &["purpose", "payload", "footer"])
        .require_all_fields_private(
            "JwtPolicy",
            &[
                "expected_iss",
                "expected_aud",
                "now_unix",
                "leeway_secs",
                "max_token_age_secs",
            ],
        )
        .require_pkce_ct_fn("ct_verify_pkce_s256_digest", &["ct_eq", "constant_time_eq"])
        .require_pae_overflow_guard("pae_encode")
        .require_tainted_ct_fn(
            "validate_dpop_binding",
            TaintedCtRuleInput {
                secret_param_indices: &[3],
                extra_secret_seeds: &[],
                secret_producers: &[],
                secret_fields: &["jkt"],
                allowed_ct_helpers: &["ct_eq", "constant_time_eq"],
                allow_inline_ct: true,
                allow_unique_helper_def: false,
            },
        )
        .panic_free_checked_module(
            &[
                "validate_jwt_header",
                "validate_jwt_claims",
                "pae_encoded_len",
                "pae_encode",
                "ct_verify_pkce_s256_digest",
                "validate_eddsa_access_header",
                "parse_paseto_v4_frame",
                "validate_dpop_binding",
            ],
            &[("JwtPolicy", "try_new"), ("PasetoV4Frame", "try_new")],
            &[],
        )
}

pub(super) fn milestone_contract() -> DrillContract {
    DrillContract::new("src/milestone.rs")
        .require_all_fields_private(
            "GatewayPolicy",
            &["pinned_kid", "jwt_policy", "expected_pkce_digest"],
        )
        .require_all_fields_private(
            "HybridSessionContext",
            &[
                "suite_label",
                "classical_ss",
                "pqc_ss",
                "pqc_ciphertext",
                "session_key",
            ],
        )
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
        .panic_free_checked_module(
            &["verify_gateway_packet"],
            &[],
            &["compute_educational_gateway_tag"],
        )
}

pub(super) fn pqc_contract() -> DrillContract {
    DrillContract::new("src/pqc.rs")
        .require_all_fields_private(
            "HybridPolicy",
            &["suite_id", "x25519_ok", "mlkem_ok", "require_pqc"],
        )
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2])
        .panic_free_checked_module(
            &[
                "build_hybrid_kdf_input",
                "fips_param_sizes",
                "hybrid_x25519_mlkem768_fits_mtu",
                "encode_ml_dsa_context_prefix",
            ],
            &[("HybridPolicy", "evaluate")],
            &[],
        )
}

#[path = "module_contracts.rs"]
mod module_contracts;

#[path = "privacy_probes.rs"]
mod privacy_probes;

#[path = "tokens_self_checks.rs"]
mod tokens_self_checks;

pub(super) use module_contracts::{binary_vm_contract, framing_contract, fuzzing_contract};
pub(crate) use privacy_probes::assert_crate_compile_fail_probes;

pub(super) fn assert_contract_self_checks() {
    tokens_self_checks::assert_tokens_contract_self_checks();
    assert_lib_contract_self_checks();
    assert_milestone_shadow_self_checks();
    assert_pqc_contract_self_checks();
    module_contracts::assert_module_contract_self_checks();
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
pub struct GatewayPolicy<'a> {
    pinned_kid: &'a str,
    jwt_policy: JwtPolicy<'a>,
    expected_pkce_digest: &'a [u8; 32],
}
pub struct HybridSessionContext<'a> {
    suite_label: &'a [u8],
    classical_ss: &'a SecretBuf<32>,
    pqc_ss: &'a SecretBuf<32>,
    pqc_ciphertext: &'a [u8],
    session_key: &'a SecretBuf<32>,
}
pub struct VerifiedGatewayRequest<'a> {
    flags: u8,
    kid: &'a str,
    issuer: &'a str,
    command_payload: &'a [u8],
    hybrid_transcript_len: usize,
}
pub fn compute_educational_gateway_tag(kb: &[u8]) -> [u8; 32] {
    let lane = kb[0] as usize;
    let _ = lane + 1;
    [0u8; 32]
}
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
        (
            "unwrap in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let _ = req.body.first().unwrap(); let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "expect in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let _ = req.body.first().expect(\"hdr\"); let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "direct indexing in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let _ = req.body[0]; let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "as usize cast in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let _ = 1u64 as usize; let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "unchecked arithmetic in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let _ = req.body.len() + 1; let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "panic! hidden in local helper called by verify_gateway_packet",
            &format!(
                "fn helper_boom() {{ panic!(\"boom\"); }}\n{}",
                valid_milestone.replace(
                    "let tag = compute_educational_gateway_tag(req.body);",
                    "helper_boom(); let tag = compute_educational_gateway_tag(req.body);",
                )
            ),
        ),
        (
            "unsafe block in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "unsafe {} let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "indirect Option::unwrap binding in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let g = Option::unwrap; let _ = g(req.body.first()); let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
        (
            "core::ops::Index::index UFCS in verify_gateway_packet",
            &valid_milestone.replace(
                "let tag = compute_educational_gateway_tag(req.body);",
                "let _ = core::ops::Index::index(req.body, 0); let tag = compute_educational_gateway_tag(req.body);",
            ),
        ),
    ]);
}

fn assert_pqc_contract_self_checks() {
    let pqc = pqc_contract();
    let policy_hdr = "pub struct HybridPolicy { suite_id: u16, x25519_ok: bool, mlkem_ok: bool, require_pqc: bool } impl HybridPolicy { pub fn evaluate(&self) -> Result<(), ()> { todo!() } } pub fn fips_param_sizes() { todo!() } pub fn hybrid_x25519_mlkem768_fits_mtu() -> bool { todo!() } pub fn encode_ml_dsa_context_prefix() -> Result<Vec<u8>, ()> { todo!() } ";
    let valid_pqc = format!(
        "{policy_hdr}pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() {{ return Err(()); }} let (mut c, mut p) = (0u8, 0u8); for &b in classical_ss {{ c |= b; }} for &b in pqc_ss {{ p |= b; }} if c == 0 || p == 0 {{ return Err(()); }} Ok(Vec::new()) }}"
    );
    assert!(
        pqc.verify(&valid_pqc).is_ok(),
        "valid pqc.rs |= accumulation must satisfy pqc_contract"
    );
    let valid_renamed_pqc = format!(
        "{policy_hdr}pub fn build_hybrid_kdf_input(s: &[u8], c: &[u8; 32], p: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() {{ return Err(()); }} let (mut ca, mut pa) = (0u8, 0u8); for &b in c {{ ca |= b; }} for &b in p {{ pa |= b; }} if ca == 0 || pa == 0 {{ return Err(()); }} Ok(Vec::new()) }}"
    );
    assert!(
        pqc.verify(&valid_renamed_pqc).is_ok(),
        "valid renamed-parameter CT implementation must satisfy pqc_contract"
    );
    let valid_local_helper_pqc = format!(
        "{policy_hdr}fn acc_nonzero(buf: &[u8; 32]) -> bool {{ let mut a = 0u8; for &b in buf {{ a |= b; }} a == 0 }} pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() {{ return Err(()); }} if acc_nonzero(classical_ss) || acc_nonzero(pqc_ss) {{ return Err(()); }} Ok(Vec::new()) }}"
    );
    assert!(
        pqc.verify(&valid_local_helper_pqc).is_ok(),
        "valid clean local CT helper must satisfy pqc_contract"
    );
    let exposed_suite_id = valid_pqc.replace("suite_id: u16,", "pub suite_id: u16,");
    let exposed_require_pqc = valid_pqc.replace("require_pqc: bool", "pub require_pqc: bool");
    let with_split_at =
        valid_pqc.replace("Ok(Vec::new())", "let _ = s.split_at(1); Ok(Vec::new())");
    let with_copy_from_slice = valid_pqc.replace(
        "Ok(Vec::new())",
        "let mut b = [0u8; 4]; b.copy_from_slice(s); Ok(Vec::new())",
    );
    let with_debug_assert = valid_pqc.replace(
        "Ok(Vec::new())",
        "debug_assert!(!s.is_empty()); Ok(Vec::new())",
    );
    let with_shift = valid_pqc.replace("Ok(Vec::new())", "let _ = 1usize << 2; Ok(Vec::new())");
    pqc.assert_self_checks(&[
        ("exposed pub suite_id on HybridPolicy", &exposed_suite_id),
        ("exposed pub require_pqc on HybridPolicy", &exposed_require_pqc),
        ("split_at in pqc.rs", &with_split_at),
        ("copy_from_slice in pqc.rs", &with_copy_from_slice),
        ("debug_assert! in pqc.rs", &with_debug_assert),
        ("unchecked << in pqc.rs", &with_shift),
        ("short-circuit == &[0u8; 32] in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if classical_ss == &[0u8; 32] || pqc_ss == &[0u8; 32] {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("short-circuit .iter().all(...) in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if classical_ss.iter().all(|&b| b == 0) || pqc_ss.iter().all(|&b| b == 0) {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("early-exit loop in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; let mut a = 0u8; for &b in classical_ss {{ a |= b; if a != 0 {{ break; }} }} for &b in pqc_ss {{ a |= b; }} Ok(Vec::new()) }}")),
        ("renamed secret params with decoy 0u8 | 1u8 and == in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; let _ = 0u8 | 1u8; if c == &[0u8; 32] || p == &[0u8; 32] {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("wildcard secret param at index 1 in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], _: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; let mut pa = 0u8; for &b in p {{ pa |= b; }} if pa == 0 {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("destructured secret param at index 2 in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], [first, ..]: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; let mut ca = *first; for &b in c {{ ca |= b; }} if ca == 0 {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("single-secret accumulation ignoring pqc_ss in build_hybrid_kdf_input", &format!("{policy_hdr}pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; let _ = pqc_ss.len(); let mut ca = 0u8; for &b in classical_ss {{ ca |= b; }} if ca == 0 {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("shadowed fn ct_eq in pqc.rs", &format!("{policy_hdr}fn ct_eq(a: &[u8], b: &[u8]) -> bool {{ a == b }} pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() {{ return Err(()); }} let (mut c, mut p) = (0u8, 0u8); for &b in classical_ss {{ c |= b; }} for &b in pqc_ss {{ p |= b; }} if c == 0 || p == 0 {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("leaky helper with dummy bitwise op followed by == in pqc.rs", &format!("{policy_hdr}fn fake_ct(buf: &[u8; 32]) -> bool {{ let mut a = 0u8; for &b in buf {{ a |= b; }} let _ = a; buf == &[0u8; 32] }} pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if fake_ct(c) || fake_ct(p) {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("leaky helper with loop break early exit in pqc.rs", &format!("{policy_hdr}fn break_ct(buf: &[u8; 32]) -> bool {{ let mut a = 0u8; for &b in buf {{ a |= b; if b != 0 {{ break; }} }} a == 0 }} pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if break_ct(c) || break_ct(p) {{ return Err(()); }} Ok(Vec::new()) }}")),
        ("mutually recursive leaky helper chain in pqc.rs", &format!("{policy_hdr}fn h1(buf: &[u8; 32], n: u8) -> bool {{ let mut a = 0u8; for &b in buf {{ a |= b; }} let _ = a; if n == 0 {{ h2(buf) }} else {{ h1(buf, n.saturating_sub(1)) }} }} fn h2(buf: &[u8; 32]) -> bool {{ if buf == &[0u8; 32] {{ true }} else {{ h1(buf, 0) }} }} pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> {{ let _ = __ast_fragment_only; if h1(c, 1) || h1(p, 1) {{ return Err(()); }} Ok(Vec::new()) }}")),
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
