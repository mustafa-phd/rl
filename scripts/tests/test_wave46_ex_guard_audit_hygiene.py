"""Fast-tier unit tests for Wave 46 `ex-guard-audit` hygiene and fail-closed `parse_error` guards.

Uses ONLY isolated temporary directory fixtures (never scans `REPO_ROOT`).
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
from verifier.security_checks.level06_crate_hygiene import (
    _check_unconditional_generic_store_zeroize_on_drop,
)
from verifier.security_checks.primitives_boilerplate_guard import (
    verify_primitives_boilerplate_guard,
)


class ExGuardAuditHygieneFastTests(unittest.TestCase):
    def test_guard_stack_hygiene_rejects_cfg_test_in_ex_guard_audit_src(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cargo_toml = root / "exercises" / "ex-guard-audit" / "Cargo.toml"
            cargo_toml.parent.mkdir(parents=True, exist_ok=True)
            cargo_toml.write_text(
                '[package]\nname = "ex-guard-audit"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = false\n\n"
                '[[bin]]\nname = "ex-guard-audit"\npath = "src/bin/ex_guard_audit.rs"\ntest = false\n',
                encoding="utf-8",
            )
            lib_src = root / "exercises" / "ex-guard-audit" / "src" / "sample.rs"
            bin_src = root / "exercises" / "ex-guard-audit" / "src" / "bin" / "ex_guard_audit" / "reg.rs"
            doc_only = root / "exercises" / "ex-guard-audit" / "src" / "doc_only.rs"
            for path in (lib_src, bin_src, doc_only):
                path.parent.mkdir(parents=True, exist_ok=True)

            lib_src.write_text(
                "pub fn ok() {}\n\n#[cfg(test)]\nmod dead_lib_tests {\n    #[test]\n    fn dead() {}\n}\n",
                encoding="utf-8",
            )
            bin_src.write_text(
                "pub fn ok() {}\n\n#[cfg(test)]\nmod dead_bin_tests {\n    #[test]\n    fn dead() {}\n}\n",
                encoding="utf-8",
            )
            doc_only.write_text(
                "//! Mentions `#[cfg(test)]` only in documentation.\npub fn ok() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("exercises/ex-guard-audit/src/sample.rs:3:" in e and "#[cfg(test)]" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-guard-audit/src/bin/ex_guard_audit/reg.rs:3:" in e
                    and "#[cfg(test)]" in e
                    for e in errors
                ),
                errors,
            )

    def test_guard_stack_hygiene_allows_cfg_test_when_cargo_enables_harness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cargo_toml = root / "exercises" / "ex-guard-audit" / "Cargo.toml"
            cargo_toml.parent.mkdir(parents=True, exist_ok=True)
            cargo_toml.write_text(
                '[package]\nname = "ex-guard-audit"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = true\n\n"
                '[[bin]]\nname = "ex-guard-audit"\npath = "src/bin/ex_guard_audit.rs"\ntest = true\n',
                encoding="utf-8",
            )
            lib_src = root / "exercises" / "ex-guard-audit" / "src" / "sample.rs"
            lib_src.parent.mkdir(parents=True, exist_ok=True)
            lib_src.write_text(
                "#[cfg(test)]\nmod active_tests {\n    #[test]\n    fn ok() {}\n}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_primitives_boilerplate_audit_skips_cfg_test_and_flags_impl_items(self) -> None:
        cfg_only = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            '    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\n'
            "    fn hex_nibble(_b: u8) -> Option<u8> { None }\n"
            "}\n"
        )
        prod_findings = audit_ast_checks_via_audit(
            cfg_only,
            ("primitives_boilerplate",),
            skip_cfg_test=True,
        )
        self.assertEqual(prod_findings, [])

        all_findings = audit_ast_checks_via_audit(
            cfg_only,
            ("primitives_boilerplate",),
            skip_cfg_test=False,
        )
        self.assertEqual(
            [f.get("kind") for f in all_findings],
            ["hand_rolled_hex_table", "hand_rolled_hex_nibble"],
        )

        impl_src = (
            "struct H;\n"
            "impl H {\n"
            '    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\n'
            "    fn hex_nibble(_b: u8) -> Option<u8> { None }\n"
            "}\n"
        )
        impl_findings = audit_ast_checks_via_audit(
            impl_src,
            ("primitives_boilerplate",),
            skip_cfg_test=True,
        )
        self.assertEqual(
            [f.get("kind") for f in impl_findings],
            ["hand_rolled_hex_table", "hand_rolled_hex_nibble"],
        )

    def test_primitives_boilerplate_guard_fails_closed_on_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            broken = root / "examples" / "demo" / "src" / "broken.rs"
            broken.parent.mkdir(parents=True, exist_ok=True)
            broken.write_text(
                'const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\nfn broken( {\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitives_boilerplate_guard(root, errors)
            self.assertTrue(
                any("broken.rs" in e and "parse_error" in e for e in errors),
                errors,
            )

    def test_generic_zeroize_on_drop_guard_fails_closed_on_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            broken = root / "examples" / "demo" / "src" / "broken_zeroize.rs"
            broken.parent.mkdir(parents=True, exist_ok=True)
            broken.write_text(
                "impl<T> ZeroizeOnDrop for Store<T> {\n    fn broken( {\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            _check_unconditional_generic_store_zeroize_on_drop(root, errors)
            self.assertTrue(
                any("broken_zeroize.rs" in e and "parse_error" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
