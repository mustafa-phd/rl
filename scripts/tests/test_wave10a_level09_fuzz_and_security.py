"""Wave 10A Seat 9 anti-regression tests for Level 9 security verifier blind spots."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.core import EX09_TOKEN_LIFETIME_VECTORS  # noqa: E402
from verifier.security_checks import (  # noqa: E402
    _CANONICAL_ENCODER_FILES,
    _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
    verify_canonical_encoder_no_panics,
    verify_exercise_security_parity,
)


def _write_rs(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _seed_all_canonical_encoder_files(root: pathlib.Path, content: str = "pub fn ok() {}\n") -> None:
    for rel_posix in _CANONICAL_ENCODER_FILES:
        _write_rs(root / rel_posix, content)
    _write_rs(root / "examples/secret-primitives/src/lib.rs", content)


class TestWave10ALevel09ZeroAllocPreauthErrors(unittest.TestCase):
    """Verify Level 9 crates are guarded by `_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES`."""

    def test_level09_prefixes_are_registered(self) -> None:
        self.assertIn("examples/level-09-crypto-pqc/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)
        self.assertIn("exercises/ex-09-constant-time/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)

    def test_heap_payload_error_in_level09_and_ex09_is_rejected(self) -> None:
        targets = (
            ("examples/level-09-crypto-pqc/src/framing/quic_varint.rs", "VarintError", "String"),
            ("examples/level-09-crypto-pqc/src/aead/envelope.rs", "EnvelopeError", "Box<str>"),
            ("exercises/ex-09-constant-time/src/tokens.rs", "JwtError", "Vec<u8>"),
        )
        for rel_posix, enum_name, heap_ty in targets:
            with self.subTest(rel_posix=rel_posix, heap_ty=heap_ty):
                code = f"pub enum {enum_name} {{\n    Bad({heap_ty}),\n}}\n"
                errors: list[str] = []
                verify_course.verify_preauth_error_zero_alloc_guardrails(code, rel_posix, errors)
                self.assertTrue(
                    any(enum_name in err for err in errors),
                    f"Expected zero-alloc pre-auth error for {rel_posix} ({heap_ty}), got {errors}",
                )

    def test_zero_alloc_error_enum_in_level09_passes(self) -> None:
        code = "pub enum FramingError {\n    Truncated,\n    TooLarge { len: usize },\n}\n"
        errors: list[str] = []
        verify_course.verify_preauth_error_zero_alloc_guardrails(
            code, "examples/level-09-crypto-pqc/src/framing.rs", errors
        )
        self.assertEqual(errors, [])


class TestWave10ACanonicalEncoderNoPanicsFailClosed(unittest.TestCase):
    """Verify `verify_canonical_encoder_no_panics` fails closed and covers split Level 9 modules."""

    def test_real_repo_passes_with_const_unwrap_preserved(self) -> None:
        errors: list[str] = []
        verify_canonical_encoder_no_panics(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_missing_tracked_level09_module_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_all_canonical_encoder_files(root)
            removed = "examples/level-09-crypto-pqc/src/framing/quic_varint.rs"
            (root / removed).unlink()

            errors: list[str] = []
            verify_canonical_encoder_no_panics(root, errors)
            self.assertTrue(
                any(removed in err and "missing" in err for err in errors),
                f"Expected missing tracked module error for {removed}, got {errors}",
            )

    def test_prod_unwrap_and_expect_in_split_modules_are_rejected(self) -> None:
        split_targets = (
            "examples/level-09-crypto-pqc/src/framing/quic_varint.rs",
            "examples/level-09-crypto-pqc/src/aead/session/opener.rs",
            "examples/level-09-crypto-pqc/src/binary_vm/bounds.rs",
            "examples/token-primitives/src/jwt/claims_ref.rs",
            "examples/secret-primitives/src/ct.rs",
            "examples/level-09-crypto-pqc/src/future_split_module.rs",
        )
        for rel_posix in split_targets:
            with self.subTest(rel_posix=rel_posix), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _seed_all_canonical_encoder_files(root)
                _write_rs(
                    root / rel_posix,
                    "use std::num::NonZeroU64;\n"
                    "pub(super) const SAFE_LIMIT: NonZeroU64 =\n"
                    "    NonZeroU64::new(1 << 23).unwrap();\n"
                    "pub fn bad_prod(x: Option<u8>) -> u8 {\n"
                    "    let _ = x.expect(\"boom\");\n"
                    "    x.unwrap()\n"
                    "}\n",
                )
                errors: list[str] = []
                verify_canonical_encoder_no_panics(root, errors)
                self.assertEqual(len(errors), 2, errors)
                self.assertTrue(all(rel_posix in err for err in errors), errors)

    def test_const_unwrap_alone_does_not_trigger_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_all_canonical_encoder_files(root)
            _write_rs(
                root / "examples/level-09-crypto-pqc/src/aead/primitives.rs",
                "use std::num::NonZeroU64;\n"
                "pub const DEFAULT_MAX_MESSAGES: u64 = 1 << 23;\n"
                "pub(super) const DEFAULT_MAX_MESSAGES_NONZERO: NonZeroU64 =\n"
                "    NonZeroU64::new(DEFAULT_MAX_MESSAGES).unwrap();\n",
            )
            errors: list[str] = []
            verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(errors, [])

    def test_secret_primitives_prod_unwrap_and_expect_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_all_canonical_encoder_files(root)
            target = "examples/secret-primitives/src/wrappers.rs"
            _write_rs(
                root / target,
                "pub fn bad_secret_unwrap(v: Option<u8>) -> u8 {\n"
                "    let _ = v.expect(\"boom\");\n"
                "    v.unwrap()\n"
                "}\n",
            )
            errors: list[str] = []
            verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all(target in err for err in errors), errors)


class TestWave10AExerciseSecurityParityFailClosed(unittest.TestCase):
    """Verify `verify_exercise_security_parity` fails closed when `ex-09-constant-time/tests` is missing."""

    def test_missing_ex09_tests_dir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            all_vecs = "\n".join(f"// {v}" for v in EX09_TOKEN_LIFETIME_VECTORS)
            _write_rs(
                root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs",
                all_vecs + "\n",
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-09-constant-time/tests" in err and "missing" in err
                    for err in errors
                ),
                f"Expected missing ex-09-constant-time/tests error, got {errors}",
            )


if __name__ == "__main__":
    unittest.main()
