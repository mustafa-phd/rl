"""Wave 10A unit tests for Level 9 anti-regression guards and tightened walkthrough parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.level09_and_toolchain_guards import (  # noqa: E402
    verify_level09_quic_varint_and_vm_guards,
    verify_level09_security_helper_and_vm_invariants,
)
from verifier.markdown_checks.walkthrough_identifiers import (  # noqa: E402
    verify_walkthrough_identifier_parity,
)


class TestWave10ALevel09Guards(unittest.TestCase):
    def _run_guard(self, rel_path: str, content: str, fn) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            errors: list[str] = []
            fn(target, content, root, errors)
            return errors

    def test_rejects_noop_verify_stub_constructing_verified_program(self) -> None:
        bad = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn verify(c: &[u8]) -> VerifiedProgram<'_> { VerifiedProgram(c) }\n"
            "```\n"
        )
        errors = self._run_guard(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("no-op `verify` stub" in e for e in errors), errors)

        good = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn verify_program(code: &[u8]) -> Option<VerifiedProgram<'_>> {\n"
            "    (code.len() <= 128).then_some(())?;\n"
            "    for &op in code { if op > 11 { return None; } }\n"
            "    Some(VerifiedProgram(code))\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_guard(
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
                good,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_rejects_unwrap_in_non_compile_fail_level09_blocks(self) -> None:
        bad = (
            "```rust\n"
            "fn u32_le(b: &[u8], o: usize) -> u32 {\n"
            "    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())\n"
            "}\n"
            "```\n"
        )
        errors = self._run_guard(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            bad,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("level09-no-unwrap lint" in e for e in errors), errors)

        # compile_fail and .unwrap_or(...) remain allowed
        ok_md = (
            "```rust,compile_fail\n"
            "let _ = Some(1).unwrap();\n"
            "```\n"
            "```rust\n"
            "let x = Some(1).unwrap_or(0);\n"
            "assert_eq!(x, 1);\n"
            "```\n"
        )
        self.assertEqual(
            self._run_guard(
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
                ok_md,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_rejects_jwt_saturating_sub_without_iat_lt_exp_guard(self) -> None:
        bad = (
            "```rust\n"
            "struct Claims { iat: u64, exp: u64, nbf: u64 }\n"
            "fn check(c: Claims) -> bool {\n"
            "    !(c.nbf >= c.exp) && c.exp.saturating_sub(c.iat) <= 900\n"
            "}\n"
            "```\n"
        )
        errors = self._run_guard(
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            bad,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("level09-jwt-temporal lint" in e for e in errors), errors)

        good = (
            "```rust\n"
            "struct Claims { iat: u64, exp: u64, nbf: u64 }\n"
            "fn check(c: Claims) -> bool {\n"
            "    c.iat < c.exp && !(c.nbf >= c.exp) && c.exp.saturating_sub(c.iat) <= 900\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_guard(
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                good,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_rejects_false_hkdf_zeroize_feature_claims(self) -> None:
        bad_toml = '```toml\nhkdf = { version = "0.13", features = ["zeroize"] }\n```\n'
        errs_toml = self._run_guard(
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            bad_toml,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("level09-hkdf-zeroize lint" in e for e in errs_toml), errs_toml)

        bad_prose = "- يجب تفعيل ميزة `zeroize` في التبعيات التسع (`hmac` و`hkdf`).\n"
        errs_prose = self._run_guard(
            "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
            bad_prose,
            verify_level09_security_helper_and_vm_invariants,
        )
        self.assertTrue(any("level09-hkdf-zeroize lint" in e for e in errs_prose), errs_prose)

        good_prose = (
            "- لا تعرّف حزمة `hkdf 0.13` ميزة `zeroize` خاصة بها، بل ترثها عبر `hmac 0.13`.\n"
        )
        self.assertEqual(
            self._run_guard(
                "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
                good_prose,
                verify_level09_security_helper_and_vm_invariants,
            ),
            [],
        )

    def test_walkthrough_parity_rejects_companion_fallback_and_renamed_locals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            comp = root / "examples" / "level-09-crypto-pqc" / "src" / "aead.rs"
            comp.parent.mkdir(parents=True, exist_ok=True)
            comp.write_text(
                "pub const AES_GCM_TAG_LEN: usize = 16;\n"
                "pub struct AeadOpener { static_iv: [u8; 12], highest_seq: Option<u64> }\n"
                "impl AeadOpener { pub fn slot_id(&self) -> u32 { 1 } }\n",
                encoding="utf-8",
            )
            md = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)
            drifting = (
                "انظر `examples/level-09-crypto-pqc/src/aead.rs`.\n\n"
                "## مثال\n\n"
                "```rust\n"
                "struct AeadOpener { iv: [u8; 12], hi: Option<u64> }\n"
                "impl AeadOpener {\n"
                "    fn open(&mut self, seq: u64, s: &mut Vec<u8>) {\n"
                "        let rem = seq;\n"
                "        s.truncate(rem as usize);\n"
                "        self.hi = Some(seq);\n"
                "    }\n"
                "}\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. تفحص الدالة `AES_GCM_TAG_LEN` و`static_iv` و`slot_id()`.\n"
                "2. تحدّث `self.highest_seq` وتستدعي `stream.truncate(remaining)`.\n"
            )
            md.write_text(drifting, encoding="utf-8")
            errors: list[str] = []
            verify_walkthrough_identifier_parity(md, drifting, root, errors)
            joined = "\n".join(errors)
            for sym in ("AES_GCM_TAG_LEN", "static_iv", "slot_id()", "self.highest_seq", "stream", "remaining"):
                self.assertIn(sym, joined, f"Expected `{sym}` drift to be flagged, got:\n{joined}")

    def test_walkthrough_parity_rejects_mismatched_arith_helpers_and_quoted_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "05-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)
            drifting = (
                "### قسم تجريبي\n\n"
                "```rust\n"
                "fn earlier(a: u64, b: u64) -> Result<u64, &'static str> {\n"
                "    let _ = a.saturating_sub(b);\n"
                "    a.checked_add(b).ok_or(\"overflow\")\n"
                "}\n"
                "```\n\n"
                "والآن دالة ثانية ضمن نفس القسم الفرعي:\n\n"
                "```rust\n"
                "fn step(x: u64, y: u64) -> Result<u64, &'static str> {\n"
                "    if x >= y { return Err(\"full\"); }\n"
                "    Ok(y - x)\n"
                "}\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. تحسب `step` الفرق عبر `saturating_sub` وتفحص الحد عبر `checked_add`.\n"
                "2. عند الامتلاء تعيد الدالة الخطأ `\"overflow\"` بصفر انهيار.\n"
            )
            md.write_text(drifting, encoding="utf-8")
            errors: list[str] = []
            verify_walkthrough_identifier_parity(md, drifting, root, errors)
            joined = "\n".join(errors)
            for token in ("saturating_sub", "checked_add", '"overflow"'):
                self.assertIn(
                    token,
                    joined,
                    f"Expected `{token}` mismatch against preceding_rust[-1] to be flagged, got:\n{joined}",
                )

            aligned = (
                "### قسم تجريبي\n\n"
                "```rust\n"
                "fn step(x: u64, y: u64) -> Result<u64, &'static str> {\n"
                "    let d = y.saturating_sub(x);\n"
                "    d.checked_add(1).ok_or(\"overflow\")\n"
                "}\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. تحسب `step` الفرق عبر `saturating_sub` وتفحص الحد عبر `checked_add`.\n"
                "2. عند الامتلاء تعيد الدالة الخطأ `\"overflow\"` بصفر انهيار.\n"
            )
            md.write_text(aligned, encoding="utf-8")
            ok_errors: list[str] = []
            verify_walkthrough_identifier_parity(md, aligned, root, ok_errors)
            self.assertEqual(ok_errors, [], f"Unexpected errors on aligned walkthrough:\n{ok_errors}")

    def test_live_level09_lessons_pass_all_wave10a_guards(self) -> None:
        l09_dir = REPO_ROOT / "level-09-networking-crypto-and-pqc"
        for md in sorted(l09_dir.glob("*.md")):
            if md.name == "README.md":
                continue
            text = md.read_text(encoding="utf-8")
            errors: list[str] = []
            verify_level09_quic_varint_and_vm_guards(md, text, REPO_ROOT, errors)
            verify_level09_security_helper_and_vm_invariants(md, text, REPO_ROOT, errors)
            verify_walkthrough_identifier_parity(md, text, REPO_ROOT, errors)
            self.assertEqual(errors, [], f"Errors in {md.name}:\n" + "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
