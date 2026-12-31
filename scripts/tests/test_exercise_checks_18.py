"""Consolidated exercise_checks verifier tests (test_exercise_checks_18.py).

Consolidated from: test_wave9k_challenge_and_walkthrough_parity.py, test_wave47_public_api_parity.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import WALKTHROUGH_MARKER_RE  # noqa: E402
from verifier.exercise_checks import (  # noqa: E402
    extract_challenge_requested_signatures,
    verify_lesson_challenge_solution_parity,
    verify_lesson_walkthrough_consistency,
)
from verifier.rust_audit import symbol_index_via_audit  # noqa: E402
from verifier.exercise_checks import lesson_prose_symbol  # noqa: E402
from verifier.exercise_checks.companion_api_parity import (  # noqa: E402
    COMPANION_INTERNAL_HELPER_OPT_OUT,
)
from verifier.exercise_checks.lesson_prose_symbol import (  # noqa: E402
    verify_lesson_prose_symbol_drift,
)


class TestWave9KChallengeAndWalkthroughParity(unittest.TestCase):
    def test_rust_fn_symbol_emits_normalized_param_types_and_return_type(self) -> None:
        code = (
            "pub fn try_insert_bounded(\n"
            "    keys: &mut Vec<&'static str>,\n"
            "    cap: usize,\n"
            ") -> Result<(), &'static str> {\n"
            "    let _ = (keys, cap);\n"
            "    Ok(())\n"
            "}\n"
            "struct FileHandle;\n"
            "impl FileHandle {\n"
            "    pub fn write(&mut self, msg: &str) { let _ = msg; }\n"
            "}\n"
        )
        sym_idx = symbol_index_via_audit(code)
        self.assertTrue(sym_idx.parse_ok)
        by_name = {f.name: f for f in sym_idx.functions}
        self.assertEqual(
            by_name["try_insert_bounded"].param_types,
            ("&mut Vec<&'static str>", "usize"),
        )
        self.assertEqual(
            by_name["try_insert_bounded"].return_type,
            "Result<(), &'static str>",
        )
        self.assertEqual(by_name["write"].param_types, ("&mut self", "&str"))
        self.assertIsNone(by_name["write"].return_type)

    def test_extract_challenge_requested_signatures_captures_return_types(self) -> None:
        prompt = (
            "اكتب دالة `try_insert_bounded(keys: &mut Vec<&'static str>, cap: usize) -> Result<(), &'static str>`.\n"
            "وطبّق على `FileHandle<Open>` الدالتين `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`.\n"
            "وعرّف السمة `trait Verifier { fn verify(&self, data: &[u8]) -> bool; }`.\n"
        )
        free_fns, impl_methods, trait_methods = extract_challenge_requested_signatures(prompt)
        self.assertEqual(free_fns, {"try_insert_bounded": "Result<(), &'static str>"})
        self.assertEqual(
            impl_methods,
            {
                ("FileHandle", "write"): None,
                ("FileHandle", "close"): "FileHandle<Closed>",
            },
        )
        self.assertEqual(trait_methods, {("Verifier", "verify"): "bool"})

    def test_challenge_solution_parity_accepts_matching_and_rejects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases"
            l5.mkdir()
            lesson = l5 / "99-demo.md"

            # 1. Exact match passes
            good_md = (
                "# 5.99\n\n"
                "## تحدي\n\n"
                "اكتب `try_insert_bounded(keys: &mut Vec<&'static str>, cap: usize) -> Result<(), &'static str>`.\n\n"
                "<details><summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "fn try_insert_bounded(keys: &mut Vec<&'static str>, cap: usize) -> Result<(), &'static str> {\n"
                "    if keys.len() >= cap { return Err(\"cap\"); }\n"
                "    Ok(())\n"
                "}\n"
                "```\n\n"
                "</details>\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            errs: list[str] = []
            verify_lesson_challenge_solution_parity(root, errs)
            self.assertEqual(errs, [])

            # 2. Renamed function fails
            renamed_md = good_md.replace("fn try_insert_bounded(", "fn insert_bounded(")
            lesson.write_text(renamed_md, encoding="utf-8")
            errs = []
            verify_lesson_challenge_solution_parity(root, errs)
            self.assertTrue(any("try_insert_bounded" in e for e in errs), errs)

            # 3. Mismatched return type fails
            wrong_ret_md = good_md.replace(
                "fn try_insert_bounded(keys: &mut Vec<&'static str>, cap: usize) -> Result<(), &'static str>",
                "fn try_insert_bounded(keys: &mut Vec<&'static str>, cap: usize) -> bool",
            ).replace('return Err("cap");', "return false;").replace("Ok(())", "true")
            lesson.write_text(wrong_ret_md, encoding="utf-8")
            errs = []
            verify_lesson_challenge_solution_parity(root, errs)
            self.assertTrue(any("return type mismatch" in e for e in errs), errs)

            # 4. Missing impl method fails
            missing_method_md = (
                "# 5.99\n\n"
                "## تحدي\n\n"
                "`FileHandle<Open>` يملك `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`.\n\n"
                "<details><summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct Closed;\n"
                "struct Open;\n"
                "struct FileHandle<S>(S);\n"
                "impl FileHandle<Open> {\n"
                "    fn close(self) -> FileHandle<Closed> { FileHandle(Closed) }\n"
                "}\n"
                "```\n\n"
                "</details>\n"
            )
            lesson.write_text(missing_method_md, encoding="utf-8")
            errs = []
            verify_lesson_challenge_solution_parity(root, errs)
            self.assertTrue(any("FileHandle::write" in e for e in errs), errs)

    def test_challenge_solution_parity_supports_appendix_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l6 = root / "level-06-web-and-application-security"
            l6.mkdir()
            lesson = l6 / "99-demo.md"

            appendix_md = (
                "# 6.99\n\n"
                "## تحدي\n\n"
                "اكتب دالة `validate_upload(bytes: &[u8]) -> Result<(), &'static str>`.\n\n"
                "<details><summary>الحل المقترح</summary>\n\n"
                "تجد الدالة الكاملة `validate_upload` في **الملحق** أدناه:\n\n"
                "```rust\n"
                "fn helper() -> bool { true }\n"
                "```\n\n"
                "</details>\n\n"
                "---\n\n"
                "## ملحق: التنفيذ الكامل\n\n"
                "```rust\n"
                "fn validate_upload(bytes: &[u8]) -> Result<(), &'static str> {\n"
                "    if bytes.is_empty() { return Err(\"empty\"); }\n"
                "    Ok(())\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(appendix_md, encoding="utf-8")
            errs: list[str] = []
            verify_lesson_challenge_solution_parity(root, errs)
            self.assertEqual(errs, [])

    def test_walkthrough_consistency_catches_false_copy_and_undefined_local_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases"
            l5.mkdir()
            lesson = l5 / "99-demo.md"

            # 1. Struct without Copy + undefined InlineLabel -> both flagged
            bad_md = (
                "# 5.99\n\n"
                "```rust\n"
                "struct StackLabel { buf: [u8; 16], len: usize }\n"
                "let _ = StackLabel { buf: [0; 16], len: 0 };\n"
                "```\n\n"
                "**ما يحدث خطوة خطوة:**\n"
                "1. يحجز `StackLabel` مصفوفة ثابتة على المكدس ويطبّق `Copy`.\n\n"
                "## خطأ شائع\n\n"
                "- استعمل أخطاء `Copy` على المكدس (`InlineLabel`).\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errs: list[str] = []
            verify_lesson_walkthrough_consistency(root, errs)
            self.assertTrue(any("StackLabel" in e and "Copy" in e for e in errs), errs)
            self.assertTrue(any("InlineLabel" in e for e in errs), errs)

            # 2. Struct with #[derive(Copy, Clone)] + consistent StackLabel -> passes
            good_md = (
                "# 5.99\n\n"
                "```rust\n"
                "#[derive(Copy, Clone)]\n"
                "struct StackLabel { buf: [u8; 16], len: usize }\n"
                "let _ = StackLabel { buf: [0; 16], len: 0 };\n"
                "```\n\n"
                "**ما يحدث خطوة خطوة:**\n"
                "1. يحجز `StackLabel` مصفوفة ثابتة على المكدس ويطبّق `Copy`.\n\n"
                "## خطأ شائع\n\n"
                "- استعمل أخطاء `Copy` على المكدس (`StackLabel`).\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            errs = []
            verify_lesson_walkthrough_consistency(root, errs)
            self.assertEqual(errs, [])

    def test_walkthrough_consistency_covers_levels_7_to_12_markers(self) -> None:
        canonical_markers = (
            "**ما يحدث خطوة خطوة:**",
            "**شرح خطوةً بخطوة:**",
            "**شرح خطوة بخطوة:**",
            "**خطوة بخطوة:**",
            "**خطوةً بخطوة:**",
            "**شرح خطوةً بخطوة :**",
        )
        for marker in canonical_markers:
            with self.subTest(marker=marker):
                self.assertIsNotNone(WALKTHROUGH_MARKER_RE.search(marker))

        level_cases = (
            ("level-07-unsafe-ffi-and-miri", "**شرح خطوةً بخطوة:**"),
            ("level-08-performance-profiling-simd", "**شرح خطوة بخطوة:**"),
            ("level-10-os-nostd-and-ebpf", "**خطوة بخطوة:**"),
            ("level-12-formal-verification-and-capstone", "**خطوةً بخطوة :**"),
        )
        for level_dir, heading in level_cases:
            with self.subTest(level=level_dir, heading=heading):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    lvl = root / level_dir
                    lvl.mkdir()
                    lesson = lvl / "99-demo.md"

                    bad_md = (
                        "# 9.99\n\n"
                        "```rust\n"
                        "struct FrameGuard { len: usize }\n"
                        "let _ = FrameGuard { len: 0 };\n"
                        "```\n\n"
                        f"{heading}\n"
                        "1. يطبّق `FrameGuard` السمة `Copy` عند تمريره.\n"
                        "2. ثم يتحقق `BufferGuard` من الحجم.\n"
                    )
                    lesson.write_text(bad_md, encoding="utf-8")
                    errs: list[str] = []
                    verify_lesson_walkthrough_consistency(root, errs)
                    self.assertTrue(
                        any("FrameGuard" in e and "Copy" in e for e in errs),
                        f"expected false Copy error for {heading}: {errs}",
                    )
                    self.assertTrue(
                        any("BufferGuard" in e for e in errs),
                        f"expected undefined local type error for {heading}: {errs}",
                    )

                    good_md = (
                        "# 9.99\n\n"
                        "```rust\n"
                        "#[derive(Copy, Clone)]\n"
                        "struct FrameGuard { len: usize }\n"
                        "let _ = FrameGuard { len: 0 };\n"
                        "```\n\n"
                        f"{heading}\n"
                        "1. يطبّق `FrameGuard` السمة `Copy` عند تمريره.\n"
                        "2. ثم يتحقق `FrameGuard` من الحجم.\n"
                    )
                    lesson.write_text(good_md, encoding="utf-8")
                    errs = []
                    verify_lesson_walkthrough_consistency(root, errs)
                    self.assertEqual(errs, [])

    def test_walkthrough_consistency_respects_stop_boundaries_and_drops_unused_heading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l9 = root / "level-09-networking-crypto-and-pqc"
            l9.mkdir()
            lesson = l9 / "99-demo.md"

            # Unused `### الشرح` is not a walkthrough heading, and prose after code fences /
            # `---` / `##` / `###` / `<details>` stops walkthrough collection so valid surrounding
            # prose is not misclassified.
            md = (
                "# 9.99\n\n"
                "```rust\n"
                "struct PacketGuard { len: usize }\n"
                "let _ = PacketGuard { len: 0 };\n"
                "```\n\n"
                "### الشرح\n"
                "- يطبّق `PacketGuard` السمة `Copy` هنا، لكن العنوان لم يعد مُطابَقاً.\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. يتحقق `PacketGuard` من طول الحزمة.\n\n"
                "```rust\n"
                "let _ = PacketGuard { len: 1 };\n"
                "```\n"
                "يطبّق `PacketGuard` السمة `Copy` بعد كتلة الكود.\n\n"
                "**خطوة بخطوة:**\n"
                "1. يمرّر `PacketGuard` بالمرجع.\n\n"
                "---\n\n"
                "يطبّق `PacketGuard` السمة `Copy` بعد الفاصل.\n\n"
                "**شرح خطوة بخطوة:**\n"
                "1. يفحص `PacketGuard` الترويسة.\n\n"
                "### ملاحظة جانبية\n"
                "يطبّق `PacketGuard` السمة `Copy` كمثال خارج الشرح.\n\n"
                "**خطوةً بخطوة:**\n"
                "1. يبني `PacketGuard` حالة صالحة.\n\n"
                "<details><summary>ملاحظة</summary>\n"
                "يطبّق `PacketGuard` السمة `Copy` داخل التفاصيل.\n"
                "</details>\n"
            )
            lesson.write_text(md, encoding="utf-8")
            errs: list[str] = []
            verify_lesson_walkthrough_consistency(root, errs)
            self.assertEqual(errs, [])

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
