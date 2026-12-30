"""Isolated fast-tier unit tests for automated companion-crate public-API
and method signature-parity enforcement (Wave 47)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks import lesson_prose_symbol  # noqa: E402
from verifier.exercise_checks.companion_api_parity import (  # noqa: E402
    COMPANION_INTERNAL_HELPER_OPT_OUT,
)
from verifier.exercise_checks.lesson_prose_symbol import (  # noqa: E402
    verify_lesson_prose_symbol_drift,
)


def _seed_workspace(
    root: pathlib.Path,
    *,
    level_dir: str,
    exercise_crate: str,
    example_crate: str,
    example_rs: str,
    lesson_md: str,
) -> None:
    (root / level_dir).mkdir(parents=True, exist_ok=True)
    (root / level_dir / "01-lesson.md").write_text(lesson_md, encoding="utf-8")
    (root / "exercises" / exercise_crate / "src").mkdir(parents=True, exist_ok=True)
    (root / "exercises" / exercise_crate / "src" / "lib.rs").write_text(
        "pub struct StarterPlaceholder;\n", encoding="utf-8"
    )
    (root / "examples" / example_crate / "src").mkdir(parents=True, exist_ok=True)
    (root / "examples" / example_crate / "src" / "lib.rs").write_text(
        example_rs, encoding="utf-8"
    )


class Wave47PublicApiParityTests(unittest.TestCase):
    def test_removes_static_curated_allowlist(self) -> None:
        self.assertFalse(hasattr(lesson_prose_symbol, "_CURATED_COMPANION_DOMAIN_TYPES"))
        self.assertFalse(hasattr(lesson_prose_symbol, "_collect_tracked_companion_types"))

    def test_discovers_public_struct_enum_trait_and_const_automatically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-11-reverse-engineering-and-hardening",
                exercise_crate="ex-11-hardening",
                example_crate="level-11-security",
                example_rs=(
                    "pub const NOISE_XX_PATTERN: &str = \"Noise_XX_25519_ChaChaPoly_SHA256\";\n"
                    "pub trait PinState {}\n"
                    "pub struct NoiseSession;\n"
                    "pub enum PinMode { Unpinned, Pinned }\n"
                    "pub struct InternalScratch;\n"
                    "pub enum NoiseError { Mismatch }\n"
                    "const PRIVATE_ONLY: usize = 16;\n"
                ),
                lesson_md=(
                    "# Lesson\n\n"
                    "We teach `NoiseSession` only.\n\n"
                    "```rust\n"
                    "struct NoiseSession;\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            joined = "\n".join(errors)
            self.assertIn("`PinState`", joined)
            self.assertIn("`PinMode`", joined)
            self.assertIn("`NOISE_XX_PATTERN`", joined)
            self.assertNotIn("`NoiseSession`", joined)
            # Exempted: InternalScratch (opt-out), NoiseError (*Error), PRIVATE_ONLY (non-pub)
            self.assertIn("InternalScratch", COMPANION_INTERNAL_HELPER_OPT_OUT)
            self.assertNotIn("InternalScratch", joined)
            self.assertNotIn("NoiseError", joined)
            self.assertNotIn("PRIVATE_ONLY", joined)

    def test_flags_receiver_mutability_and_parameter_list_signature_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-11-reverse-engineering-and-hardening",
                exercise_crate="ex-11-hardening",
                example_crate="level-11-security",
                example_rs=(
                    "pub struct VaultKeyRef;\n"
                    "pub struct RateLimitedVault;\n"
                    "impl RateLimitedVault {\n"
                    "    pub fn sign(&mut self, handle: &VaultKeyRef, message: &[u8]) -> u32 {\n"
                    "        let _ = (handle, message);\n"
                    "        0\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# Vault Lesson\n\n"
                    "Teaches `VaultKeyRef` and `RateLimitedVault`.\n\n"
                    "```rust\n"
                    "struct VaultKeyRef;\n"
                    "struct RateLimitedVault;\n"
                    "impl RateLimitedVault {\n"
                    "    pub fn sign(&self, handle: &VaultKeyRef) -> u32 {\n"
                    "        let _ = handle;\n"
                    "        0\n"
                    "    }\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertTrue(
                any(
                    "companion-signature-parity lint" in e
                    and "RateLimitedVault::sign(&self, &VaultKeyRef)" in e
                    and "RateLimitedVault::sign(&mut self, &VaultKeyRef, &[u8])" in e
                    for e in errors
                ),
                errors,
            )

    def test_flags_missing_owned_payload_parameter_on_upload_part(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-20-network-edge-and-protocols",
                exercise_crate="ex-20-network-edge",
                example_crate="level-20-network-edge",
                example_rs=(
                    "use std::num::NonZeroU16;\n"
                    "pub struct MultipartUploadGuard;\n"
                    "impl MultipartUploadGuard {\n"
                    "    pub fn upload_part(&mut self, part_number: NonZeroU16, bytes: Vec<u8>) -> Result<(), ()> {\n"
                    "        let _ = (part_number, bytes);\n"
                    "        Ok(())\n"
                    "    }\n"
                    "    pub fn complete(mut self) {}\n"
                    "}\n"
                ),
                lesson_md=(
                    "# S3 Lesson\n\n"
                    "Teaches `MultipartUploadGuard`.\n\n"
                    "```rust\n"
                    "use std::num::NonZeroU16;\n"
                    "struct MultipartUploadGuard;\n"
                    "impl MultipartUploadGuard {\n"
                    "    pub fn upload_part(&mut self, part_number: NonZeroU16) -> u16 {\n"
                    "        part_number.get()\n"
                    "    }\n"
                    "    pub fn complete(self) {}\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("companion-signature-parity lint", errors[0])
            self.assertIn("MultipartUploadGuard::upload_part", errors[0])
            # `complete(self)` matches `complete(mut self)` (both by-value self)
            self.assertNotIn("complete", errors[0])

    def test_passes_when_public_api_and_signatures_match_and_ignores_compile_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_workspace(
                root,
                level_dir="level-11-reverse-engineering-and-hardening",
                exercise_crate="ex-11-hardening",
                example_crate="level-11-security",
                example_rs=(
                    "pub const MAX_NOISE_MESSAGE_LEN: usize = 65_535;\n"
                    "pub struct NoiseSession;\n"
                    "impl NoiseSession {\n"
                    "    pub fn pin_remote_static(self, expected: &[u8; 32]) -> Self {\n"
                    "        let _ = expected;\n"
                    "        self\n"
                    "    }\n"
                    "}\n"
                ),
                lesson_md=(
                    "# Noise Lesson\n\n"
                    "Uses `NoiseSession` with `MAX_NOISE_MESSAGE_LEN`.\n\n"
                    "```rust\n"
                    "struct NoiseSession;\n"
                    "impl NoiseSession {\n"
                    "    pub fn pin_remote_static(self, expected: &[u8; 32]) -> Self {\n"
                    "        let _ = expected;\n"
                    "        self\n"
                    "    }\n"
                    "}\n"
                    "```\n\n"
                    "```rust,compile_fail\n"
                    "struct NoiseSession;\n"
                    "impl NoiseSession {\n"
                    "    pub fn pin_remote_static(&self) {}\n"
                    "}\n"
                    "```\n"
                ),
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
