"""Unit tests for generalized toolchain (UBSan / deny.toml) and Level 9 semantic guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.level09_and_toolchain_guards import (  # noqa: E402
    verify_cross_block_signature_arity,
    verify_deny_toml_blocks,
    verify_level09_quic_varint_and_vm_guards,
    verify_level09_security_helper_and_vm_invariants,
    verify_no_rustc_ubsan_recommendation,
)


class TestLevel09AndToolchainGuards(unittest.TestCase):
    def _run_check(self, rel_path: str, content: str, fn) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            errors: list[str] = []
            fn(target, content, root, errors)
            return errors

    def test_ubsan_guard_rejects_rustc_recommendation_and_flag(self) -> None:
        bad_prose = "- ويكشف `UBSan` السلوك غير المعرّف في Rust.\n"
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
            bad_prose,
            verify_no_rustc_ubsan_recommendation,
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("rustc-ubsan-ban lint", errors[0])

        bad_fence = "```bash\nRUSTFLAGS='-Z sanitizer=undefined' cargo test\n```\n"
        errors_fence = self._run_check(
            "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md",
            bad_fence,
            verify_no_rustc_ubsan_recommendation,
        )
        self.assertEqual(len(errors_fence), 1)
        self.assertIn("rustc-ubsan-ban lint", errors_fence[0])

    def test_ubsan_guard_allows_accurate_negation_and_c_ffi_clarification(self) -> None:
        good_prose = (
            "- لا يوفّر `rustc` الخيار `-Z sanitizer=undefined`؛ لذا يقتصر `UBSan` على "
            "تدقيق شيفرة C/C++ المربوطة عبر `FFI` بواسطة Clang/GCC.\n"
        )
        errors = self._run_check(
            "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md",
            good_prose,
            verify_no_rustc_ubsan_recommendation,
        )
        self.assertEqual(errors, [])

    def test_deny_toml_guard_rejects_version_2_and_invalid_toml(self) -> None:
        deprecated = (
            "```toml\n"
            "# deny.toml\n"
            "version = 2\n"
            "[advisories]\n"
            "yanked = \"deny\"\n"
            "[licenses]\n"
            "allow = [\"MIT\"]\n"
            "```\n"
        )
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
            deprecated,
            verify_deny_toml_blocks,
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("version = 2", errors[0])

        broken = "```toml\n# deny.toml\n[advisories\nyanked = \"deny\"\n```\n"
        errors_broken = self._run_check(
            "level-03-std-crates-cli/01-cargo.md",
            broken,
            verify_deny_toml_blocks,
        )
        self.assertEqual(len(errors_broken), 1)
        self.assertIn("invalid TOML syntax", errors_broken[0])

    def test_deny_toml_guard_accepts_modern_deny_toml_and_ignores_cargo_toml(self) -> None:
        valid = (
            "```toml\n"
            "# deny.toml\n"
            "[advisories]\n"
            "yanked = \"deny\"\n"
            "[licenses]\n"
            "allow = [\"MIT\", \"Apache-2.0\"]\n"
            "```\n"
            "```toml\n"
            "[package]\n"
            "name = \"demo\"\n"
            "version = \"0.1.0\"\n"
            "```\n"
        )
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
            valid,
            verify_deny_toml_blocks,
        )
        self.assertEqual(errors, [])

    def test_level09_quic_varint_guard_catches_non_minimal_rejection(self) -> None:
        bad = (
            "القيمة `0x4025`.\n"
            "```rust\n"
            "fn decode_quic_varint(input: &[u8]) -> Option<(u64, &[u8])> {\n"
            "    let val = 0u64;\n"
            "    let min_val = 0x40u64;\n"
            "    if val < min_val { return None; }\n"
            "    Some((val, input))\n"
            "}\n"
            "```\n"
        )
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            bad,
            verify_level09_quic_varint_and_vm_guards,
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("level09-quic-varint lint", errors[0])

        good = (
            "القيمة `0x4025` مقبولة.\n"
            "```rust\n"
            "fn decode_quic_varint(input: &[u8]) -> Option<(u64, &[u8])> {\n"
            "    Some((37, input))\n"
            "}\n"
            "fn decode_quic_frame_type(input: &[u8]) -> Option<(u64, &[u8])> {\n"
            "    let (val, rest) = decode_quic_varint(input)?;\n"
            "    if val < 0x40 { return None; }\n"
            "    Some((val, rest))\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
                good,
                verify_level09_quic_varint_and_vm_guards,
            ),
            [],
        )

    def test_level09_vm_guard_requires_verified_program_in_run_sandbox(self) -> None:
        bad = (
            "```rust\n"
            "fn run_sandbox(code: &[u8], fuel: u32) -> Result<i64, ()> { Ok(0) }\n"
            "```\n"
        )
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad,
            verify_level09_quic_varint_and_vm_guards,
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("level09-vm-typestate lint", errors[0])

        good = (
            "```rust\n"
            "fn run_sandbox(prog: &VerifiedProgram<'_>, fuel: u32) -> Result<i64, ()> { Ok(0) }\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
                good,
                verify_level09_quic_varint_and_vm_guards,
            ),
            [],
        )

    def test_security_helper_guard_rejects_uncalled_validate_eddsa_header(self) -> None:
        bad = (
            "```rust\n"
            "fn validate_eddsa_header(hdr: &Header) -> Result<(), Error> { Ok(()) }\n"
            "fn verify_eddsa_jwt(tok: &str) -> Result<Claims, Error> {\n"
            "    let data = decode::<Claims>(tok)?;\n"
            "    Ok(data.claims)\n"
            "}\n"
            "```\n"
        )
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            bad,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("validate_eddsa_header" in e for e in errors))

        good = (
            "```rust\n"
            "fn validate_eddsa_header(hdr: &Header) -> Result<(), Error> { Ok(()) }\n"
            "fn verify_eddsa_jwt(tok: &str) -> Result<Claims, Error> {\n"
            "    let data = decode::<Claims>(tok)?;\n"
            "    validate_eddsa_header(&data.header)?;\n"
            "    Ok(data.claims)\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                good,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_security_helper_guard_rejects_uncalled_or_late_validate_envelope_pre_kms(self) -> None:
        missing = (
            "```rust\n"
            "pub fn validate_envelope_pre_kms() -> Result<(), E> { Ok(()) }\n"
            "pub fn open_record(kms: &Kms) -> Result<(), E> {\n"
            "    let _dek = kms.unwrap_dek()?;\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errors = self._run_check(
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            missing,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(any("validate_envelope_pre_kms" in e for e in errors))

        late = (
            "```rust\n"
            "pub fn validate_envelope_pre_kms() -> Result<(), E> { Ok(()) }\n"
            "pub fn open_record(kms: &Kms) -> Result<(), E> {\n"
            "    let _dek = kms.unwrap_dek()?;\n"
            "    validate_envelope_pre_kms()?;\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errors_late = self._run_check(
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            late,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertEqual(len(errors_late), 1)
        self.assertIn("before `unwrap_dek`", errors_late[0])

        good = (
            "```rust\n"
            "pub fn validate_envelope_pre_kms() -> Result<(), E> { Ok(()) }\n"
            "pub fn open_record(kms: &Kms) -> Result<(), E> {\n"
            "    validate_envelope_pre_kms()?;\n"
            "    let _dek = kms.unwrap_dek()?;\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
                good,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_vm_guards_reject_unguarded_length_loop_and_direct_verified_program_bypass(self) -> None:
        bad_loop = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn verify_program(code: &[u8]) -> Result<VerifiedProgram<'_>, ()> {\n"
            "    let mut ip = 0;\n"
            "    while ip < code.len() && ip < 128 { ip += 1; }\n"
            "    Ok(VerifiedProgram(code))\n"
            "}\n"
            "```\n"
        )
        errors_loop = self._run_check(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad_loop,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertEqual(len(errors_loop), 1)
        self.assertIn("level09-vm-length-guard lint", errors_loop[0])

        bad_bypass = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn run_sandbox(prog: &VerifiedProgram<'_>) -> Result<(), ()> { Ok(()) }\n"
            "let _ = run_sandbox(&VerifiedProgram(&[1, 42, 0]));\n"
            "```\n"
        )
        errors_bypass = self._run_check(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad_bypass,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertEqual(len(errors_bypass), 1)
        self.assertIn("level09-vm-typestate lint", errors_bypass[0])

        good = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn verify_program(code: &[u8]) -> Result<VerifiedProgram<'_>, ()> {\n"
            "    if code.len() > 128 { return Err(()); }\n"
            "    let mut ip = 0;\n"
            "    while ip < code.len() { ip += 1; }\n"
            "    Ok(VerifiedProgram(code))\n"
            "}\n"
            "fn run_sandbox(prog: &VerifiedProgram<'_>) -> Result<(), ()> { Ok(()) }\n"
            "if let Ok(prog) = verify_program(&[1, 42, 0]) {\n"
            "    let _ = run_sandbox(&prog);\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
                good,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_cross_block_signature_arity_rejects_mismatched_fn_ptr_and_direct_call(self) -> None:
        bad_fn_ptr = (
            "### 1. التحقق من EdDSA\n\n"
            "```rust\n"
            "pub fn validate_eddsa_header(hdr: &Header, is_safe_kid: fn(&str) -> bool) -> Result<(), Error> {\n"
            "    let _ = (hdr, is_safe_kid);\n"
            "    Ok(())\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "pub fn verify_eddsa_jwt(tok: &str, validate_eddsa_header: fn(&Header) -> Result<(), Error>) -> Result<(), Error> {\n"
            "    let _ = (tok, validate_eddsa_header);\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errors_fp = self._run_check(
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            bad_fn_ptr,
            verify_cross_block_signature_arity,
        )
        self.assertEqual(len(errors_fp), 1, errors_fp)
        self.assertIn("cross-block-signature-arity lint", errors_fp[0])
        self.assertIn("validate_eddsa_header", errors_fp[0])

        bad_direct = (
            "### 2. فحص الإطار\n\n"
            "```rust\n"
            "pub fn check_frame(buf: &[u8], max_len: usize) -> bool { buf.len() <= max_len }\n"
            "```\n\n"
            "```rust\n"
            "pub fn run(buf: &[u8]) -> bool { check_frame(buf) }\n"
            "```\n"
        )
        errors_call = self._run_check(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            bad_direct,
            verify_cross_block_signature_arity,
        )
        self.assertEqual(len(errors_call), 1, errors_call)
        self.assertIn("cross-block-signature-arity lint", errors_call[0])
        self.assertIn("check_frame", errors_call[0])

        good = (
            "### 1. التحقق من EdDSA\n\n"
            "```rust\n"
            "pub fn validate_eddsa_header(hdr: &Header) -> Result<(), Error> {\n"
            "    let _ = hdr;\n"
            "    Ok(())\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "pub fn verify_eddsa_jwt(tok: &str, validate_eddsa_header: fn(&Header) -> Result<(), Error>) -> Result<(), Error> {\n"
            "    let _ = (tok, validate_eddsa_header);\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                good,
                verify_cross_block_signature_arity,
            ),
            [],
        )

    def test_cross_block_signature_arity_zero_arg_and_self_receivers(self) -> None:
        # 1. 0-arg function called with 1 arg must fail
        bad_zero_call = (
            "### 1. فحص الاتصال\n\n"
            "```rust\n"
            "pub fn ping_peer() -> bool { true }\n"
            "```\n\n"
            "```rust\n"
            "pub fn run() -> bool { ping_peer(42) }\n"
            "```\n"
        )
        errs_zero = self._run_check(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            bad_zero_call,
            verify_cross_block_signature_arity,
        )
        self.assertEqual(len(errs_zero), 1, errs_zero)
        self.assertIn("ping_peer", errs_zero[0])

        # 2. 0-arg function used as 1-arg fn pointer must fail
        bad_zero_fp = (
            "### 2. فحص المؤشر\n\n"
            "```rust\n"
            "pub fn ping_peer() -> bool { true }\n"
            "```\n\n"
            "```rust\n"
            "pub fn run(ping_peer: fn(u32) -> bool) -> bool { let _ = ping_peer; true }\n"
            "```\n"
        )
        errs_fp = self._run_check(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            bad_zero_fp,
            verify_cross_block_signature_arity,
        )
        self.assertEqual(len(errs_fp), 1, errs_fp)
        self.assertIn("ping_peer", errs_fp[0])

        # 3. Valid 0-arg call must pass
        good_zero = (
            "### 3. استدعاء سليم\n\n"
            "```rust\n"
            "pub fn ping_peer() -> bool { true }\n"
            "```\n\n"
            "```rust\n"
            "pub fn run() -> bool { ping_peer() }\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
                good_zero,
                verify_cross_block_signature_arity,
            ),
            [],
        )

        # 4. Methods with &self, &mut self, and self must be excluded from free-function arity map
        self_methods = (
            "### 4. توابع self\n\n"
            "```rust\n"
            "struct Conn;\n"
            "impl Conn {\n"
            "    pub fn reset_state(&self) {}\n"
            "    pub fn flush_buf(&mut self) {}\n"
            "    pub fn close_conn(self) {}\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "pub fn helper() { reset_state(1, 2); flush_buf(1, 2); close_conn(1, 2); }\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
                self_methods,
                verify_cross_block_signature_arity,
            ),
            [],
        )

    def test_walkthrough_intro_u8_array_whitespace_tolerance(self) -> None:
        from verifier.markdown_checks import verify_walkthrough_identifier_parity

        md_with_spaced_array = (
            "# 9.1\n\n"
            "## 1. توقيع المفتاح\n\n"
            "نمرّر مصفوفة بطول `[u8; 64]` للتحقق.\n\n"
            "```rust\n"
            "pub fn check_sig(sig: &[u8;  64]) -> bool { sig.len() == 64 }\n"
            "```\n"
        )
        errs = self._run_check(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            md_with_spaced_array,
            verify_walkthrough_identifier_parity,
        )
        self.assertEqual(errs, [])

    def test_generic_decode_quic_varint_and_run_sandbox_bypasses(self) -> None:
        bad_varint = (
            "القيمة `0x4025`.\n"
            "```rust\n"
            "fn decode_quic_varint<'a, T: Copy>(input: &'a [u8], _t: T) -> Option<(u64, &'a [u8])>\n"
            "where T: PartialEq {\n"
            "    let val = 0u64;\n"
            "    let min_val = 0x40u64;\n"
            "    if val < min_val { return None; }\n"
            "    Some((val, input))\n"
            "}\n"
            "```\n"
        )
        errs_v = self._run_check(
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            bad_varint,
            verify_level09_quic_varint_and_vm_guards,
        )
        self.assertEqual(len(errs_v), 1, errs_v)
        self.assertIn("level09-quic-varint lint", errs_v[0])

        bad_sandbox = (
            "```rust\n"
            "fn run_sandbox<'a, T>(code: &'a [u8], _ctx: T) -> Result<i64, ()> where T: Copy { Ok(0) }\n"
            "```\n"
        )
        errs_s = self._run_check(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad_sandbox,
            verify_level09_quic_varint_and_vm_guards,
        )
        self.assertEqual(len(errs_s), 1, errs_s)
        self.assertIn("level09-vm-typestate lint", errs_s[0])

        # Partial fragment fallback (invalid full Rust file -> parse_ok=False)
        bad_fragment = (
            "```rust\n"
            "fn run_sandbox<'a, T: AsRef<[u8]>>(code: &'a [u8], _x: T) -> Result<i64, ()> { Ok(0) }\n"
            "let _ = ...;\n"
            "```\n"
        )
        errs_frag = self._run_check(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad_fragment,
            verify_level09_quic_varint_and_vm_guards,
        )
        self.assertEqual(len(errs_frag), 1, errs_frag)

        good_sandbox = (
            "```rust\n"
            "fn run_sandbox<'a, T: Copy>(prog: &VerifiedProgram<'a>, _ctx: T) -> Result<i64, ()> { Ok(0) }\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
                good_sandbox,
                verify_level09_quic_varint_and_vm_guards,
            ),
            [],
        )

    def test_generic_security_helpers_enforced(self) -> None:
        bad_eddsa = (
            "```rust\n"
            "fn validate_eddsa_header<'a>(hdr: &'a Header) -> Result<(), Error> { Ok(()) }\n"
            "fn verify_eddsa_jwt<'a, T>(tok: &'a str, _k: T) -> Result<Claims, Error> where T: Copy {\n"
            "    let data = decode::<Claims>(tok)?;\n"
            "    Ok(data.claims)\n"
            "}\n"
            "```\n"
        )
        errs_e = self._run_check(
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            bad_eddsa,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("validate_eddsa_header" in e for e in errs_e), errs_e)

        bad_kms = (
            "```rust\n"
            "pub fn validate_envelope_pre_kms<'a>(_e: &'a [u8]) -> Result<(), E> { Ok(()) }\n"
            "pub fn open_record<'a, K>(kms: &'a K) -> Result<(), E> where K: Unwrap {\n"
            "    let _dek = kms.unwrap_dek()?;\n"
            "    validate_envelope_pre_kms(&[])?;\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errs_k = self._run_check(
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            bad_kms,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("before `unwrap_dek`" in e for e in errs_k), errs_k)


if __name__ == "__main__":
    unittest.main()
