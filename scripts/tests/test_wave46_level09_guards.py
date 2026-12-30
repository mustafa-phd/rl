"""Unit tests for Wave 46 Level 9 security, spacing, and snippet-coverage guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks import commonmark_spacing, snippet_harness_coverage
from verifier.security_checks import primitive_facade_guard


def _all_required_reexports_block(prefix: str = "pub use") -> str:
    syms = ",\n    ".join(primitive_facade_guard._REQUIRED_LEVEL09_TOKEN_REEXPORTS)
    return f"{prefix} token_primitives::{{\n    {syms},\n}};\n"


def _write_file(root: pathlib.Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


class TestWave46Level09Guards(unittest.TestCase):
    def test_primitive_facade_guard_requires_actual_pub_use_declarations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1) Valid pub use token_primitives::{...} passes.
            _write_file(
                root,
                "examples/level-09-crypto-pqc/src/tokens.rs",
                _all_required_reexports_block("pub use"),
            )
            errors: list[str] = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

            # 2) Private `use token_primitives::{...}` must be rejected.
            _write_file(
                root,
                "examples/level-09-crypto-pqc/src/tokens.rs",
                _all_required_reexports_block("use"),
            )
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("pub use token_primitives::" in e for e in errors),
                f"expected private `use` rejection, got: {errors}",
            )

            # 3) Comment-only mentions must be rejected.
            comment_only = "\n".join(
                f"// {sym}" for sym in primitive_facade_guard._REQUIRED_LEVEL09_TOKEN_REEXPORTS
            )
            _write_file(root, "examples/level-09-crypto-pqc/src/tokens.rs", comment_only + "\n")
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("JwtHeaderRef" in e and "HttpsUrl" in e for e in errors),
                f"expected comment-only rejection, got: {errors}",
            )

            # 4) Missing one of the 6 newly required symbols must fail.
            without_https_url = [
                s
                for s in primitive_facade_guard._REQUIRED_LEVEL09_TOKEN_REEXPORTS
                if s != "HttpsUrl"
            ]
            _write_file(
                root,
                "examples/level-09-crypto-pqc/src/tokens.rs",
                "pub use token_primitives::{" + ", ".join(without_https_url) + "};\n",
            )
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("HttpsUrl" in e for e in errors),
                f"expected missing HttpsUrl error, got: {errors}",
            )

    def test_eddsa_signature_first_anti_regression_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Signature-first ordering passes.
            _write_file(
                root,
                "examples/token-primitives/src/jwt/eddsa.rs",
                """
pub fn verify_jwt_eddsa() {
    let parts = split_jwt_parts()?;
    verify_eddsa_signature_only(parts, key)?;
    let _header = ValidatedJwtHeader::validate_eddsa(parts.header_b64, policy)?;
}
""",
            )
            errors: list[str] = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

            # Header-before-signature ordering fails.
            _write_file(
                root,
                "examples/token-primitives/src/jwt/eddsa.rs",
                """
pub fn verify_jwt_eddsa() {
    let parts = split_jwt_parts()?;
    let _header = ValidatedJwtHeader::validate_eddsa(parts.header_b64, policy)?;
    verify_eddsa_signature_only(parts, key)?;
}
""",
            )
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("verify_eddsa_signature_only" in e for e in errors),
                f"expected signature-first error, got: {errors}",
            )

    def test_commonmark_spacing_removed_lesson_9_2_legacy_budget(self) -> None:
        lesson_9_2 = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
        self.assertNotIn(lesson_9_2, commonmark_spacing._LEGACY_MD022_MD031_BUDGET)
        lesson_path = REPO_ROOT / lesson_9_2
        errors: list[str] = []
        commonmark_spacing.verify_commonmark_spacing(
            lesson_path,
            lesson_path.read_text(encoding="utf-8"),
            REPO_ROOT,
            errors,
            rel_posix=lesson_9_2,
        )
        self.assertEqual(errors, [])

    def test_level09_snippet_coverage_floors_raised_and_passing(self) -> None:
        self.assertGreaterEqual(
            snippet_harness_coverage.MIN_TRACK_BLOCK_COVERAGE_RATIO["level-09"], 0.70
        )
        self.assertGreaterEqual(
            snippet_harness_coverage.MIN_LESSON_BLOCK_COVERAGE_RATIO["level-09"], 0.40
        )
        errors: list[str] = []
        snippet_harness_coverage.verify_curriculum_snippet_harness_coverage(REPO_ROOT, errors)
        level09_errors = [e for e in errors if "level-09" in e]
        self.assertEqual(level09_errors, [])


if __name__ == "__main__":
    unittest.main()
