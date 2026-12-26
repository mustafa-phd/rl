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
    verify_deny_toml_blocks,
    verify_level09_quic_varint_and_vm_guards,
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


if __name__ == "__main__":
    unittest.main()
