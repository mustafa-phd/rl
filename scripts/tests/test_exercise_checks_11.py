#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 11)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class LessonChallengeSelfSpoilerTests(unittest.TestCase):
    def _write_lesson(
        self,
        root: pathlib.Path,
        level_dir: str,
        lesson_name: str,
        content: str,
    ) -> pathlib.Path:
        md_path = root / level_dir / lesson_name
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(content, encoding="utf-8")
        return md_path

    def test_detects_self_spoiled_free_function_before_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-01-foundations",
                "04-borrowing-and-slices.md",
                "# Lesson 1.4\n\n"
                "```rust\n"
                "fn trim_bearer(s: &str) -> &str {\n"
                "    s.strip_prefix(\"Bearer \").unwrap_or(s)\n"
                "}\n"
                "fn main() { let _ = trim_bearer(\"Bearer abc\"); }\n"
                "```\n\n"
                "## تحدي\n\n"
                "اكتب دالة `trim_bearer(s: &str) -> &str` تعيد شريحة دون البادئة.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "fn trim_bearer(s: &str) -> &str { s.strip_prefix(\"Bearer \").unwrap_or(s) }\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-01-foundations/04-borrowing-and-slices.md:3:", errors[0])
            self.assertIn("challenge self-spoiler lint", errors[0])
            self.assertIn("fn trim_bearer", errors[0])

    def test_detects_self_spoiled_impl_methods_before_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-10-os-nostd-and-ebpf",
                "02-mmio-volatile-and-interrupts.md",
                "# Lesson 10.2\n\n"
                "```rust\n"
                "#![no_std]\n"
                "pub struct HwCell<T>(T);\n"
                "impl<T: Copy> HwCell<T> {\n"
                "    pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) { self.0 = f(self.0); }\n"
                "}\n"
                "impl HwCell<u32> {\n"
                "    pub fn enable_mask(&mut self, mask: u32) { self.update(|v| v | mask); }\n"
                "    pub fn disable_mask(&mut self, mask: u32) { self.update(|v| v & !mask); }\n"
                "}\n"
                "```\n\n"
                "## تحدي\n\n"
                "باستخدام دالة `HwCell::update`، أضف كتلة `impl HwCell<u32>` بدالتين: "
                "`fn enable_mask(&mut self, mask: u32)` و `fn disable_mask(&mut self, mask: u32)`.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "    fn disable_mask(&mut self, mask: u32) { self.0 &= !mask; }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md:3:" in e
                    and "impl HwCell::enable_mask" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md:3:" in e
                    and "impl HwCell::disable_mask" in e
                    for e in errors
                ),
                errors,
            )

    def test_detects_self_spoiled_trait_method_before_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-02-domain-and-abstractions",
                "03a-generics.md",
                "# Lesson 2.3a\n\n"
                "```rust\n"
                "trait Scorable {\n"
                "    fn raw(&self) -> u32;\n"
                "    fn passed(&self) -> bool { self.raw() >= 50 }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "## تحدي\n\n"
                "عرّف سمة `Scorable` بدالة `fn raw(&self) -> u32` ودالة افتراضية "
                "`fn passed(&self) -> bool { self.raw() >= 50 }`.\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level-02-domain-and-abstractions/03a-generics.md:3:", errors[0])
            self.assertIn("trait Scorable::passed", errors[0])

    def test_exempts_near_miss_blocks_and_challenge_solution_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-10-os-nostd-and-ebpf",
                "02-mmio-near-miss.md",
                "# Lesson 10.2\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "}\n"
                "fn trim_bearer(s: &str) -> &str { s }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss\n"
                "fn trim_bearer(s: &str) -> &str { s }\n"
                "fn main() { panic!(\"boom\"); }\n"
                "```\n\n"
                "```rust,compile_fail\n"
                "fn trim_bearer(s: &str) -> &str { s }\n"
                "fn main() {}\n"
                "```\n\n"
                "## تحدي\n\n"
                "اكتب دالة `trim_bearer(s: &str) -> &str` وأضف `impl HwCell<u32>` بدالة "
                "`fn enable_mask(&mut self, mask: u32)`.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "}\n"
                "fn trim_bearer(s: &str) -> &str { s.strip_prefix(\"Bearer \").unwrap_or(s) }\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_allows_clean_lesson_with_helper_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_lesson(
                root,
                "level-10-os-nostd-and-ebpf",
                "02-mmio-clean.md",
                "# Lesson 10.2\n\n"
                "```rust\n"
                "#![no_std]\n"
                "pub struct HwCell<T>(T);\n"
                "impl<T: Copy> HwCell<T> {\n"
                "    pub const fn new(init: T) -> Self { Self(init) }\n"
                "    pub fn load(&self) -> T { self.0 }\n"
                "    pub fn store(&mut self, val: T) { self.0 = val; }\n"
                "    pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) {\n"
                "        let next = f(self.load());\n"
                "        self.store(next);\n"
                "    }\n"
                "}\n"
                "```\n\n"
                "## تحدي\n\n"
                "باستخدام دالة `HwCell::update`، أضف كتلة `impl HwCell<u32>` بدالتين آمنتين: "
                "`fn enable_mask(&mut self, mask: u32)` و `fn disable_mask(&mut self, mask: u32)`، "
                "ثم اختبرهما في `main`.\n\n"
                "<details>\n<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "struct HwCell<T>(T);\n"
                "impl HwCell<u32> {\n"
                "    fn enable_mask(&mut self, mask: u32) { self.0 |= mask; }\n"
                "    fn disable_mask(&mut self, mask: u32) { self.0 &= !mask; }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "</details>\n",
            )
            errors: list[str] = []
            verify_course.verify_lesson_challenge_self_spoilers(root, errors)
            self.assertEqual(errors, [])

class TestWaveBUnified12LevelDrillAntiSpoilers(unittest.TestCase):
    def test_catches_colliding_drill_items_across_any_level_and_allows_orthogonal_domains(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Set up Level 9 and Level 12 drills + lessons
            for lvl, ex_crate, drill_name, drill_code in (
                (
                    "level-09-networking-crypto-and-pqc",
                    "ex-09-constant-time",
                    "01_nonce_counter.rs",
                    "pub fn next_nonce(counter: &mut u64) -> [u8; 12] { [0; 12] }\n"
                    "pub fn seal_record(buf: &[u8]) -> Vec<u8> { buf.to_vec() }\n"
                    "fn main() {}\n",
                ),
                (
                    "level-12-formal-verification-and-capstone",
                    "ex-12-invariants",
                    "02_sealed_tx.rs",
                    "pub struct TxEnvelope { pub amount: u64 }\n"
                    "pub fn verify_transition(_tx: &TxEnvelope) -> bool { true }\n"
                    "fn main() {}\n",
                ),
            ):
                (root / lvl).mkdir(parents=True)
                (root / "exercises" / ex_crate / "src").mkdir(parents=True)
                drills_dir = root / "exercises" / ex_crate / "drills"
                drills_dir.mkdir(parents=True)
                (drills_dir / drill_name).write_text(drill_code, encoding="utf-8")

            # Colliding definitions in L09 (previously exempted `next_nonce`/`seal_record`) and L12
            (root / "level-09-networking-crypto-and-pqc" / "02-crypto.md").write_text(
                "# L09\n\n```rust\nfn next_nonce() {}\nfn seal_record() {}\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            (root / "level-12-formal-verification-and-capstone" / "04-proofs.md").write_text(
                "# L12\n\n```rust\nstruct TxEnvelope { amount: u64 }\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            fail_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, fail_errors)
            self.assertTrue(
                any("next_nonce" in e and "seal_record" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(any("TxEnvelope" in e for e in fail_errors), fail_errors)

            # Orthogonal domain definitions pass with 0 errors
            (root / "level-09-networking-crypto-and-pqc" / "02-crypto.md").write_text(
                "# L09\n\n```rust\nfn derive_epoch_iv() {}\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            (root / "level-12-formal-verification-and-capstone" / "04-proofs.md").write_text(
                "# L12\n\n```rust\nstruct LedgerBatch { count: u64 }\nfn main() {}\n```\n",
                encoding="utf-8",
            )
            pass_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, pass_errors)
            self.assertEqual(pass_errors, [])

    def test_real_repo_passes_unified_12_level_drill_anti_spoilers(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_cross_level_drill_anti_spoilers(repo_root, errors)
        self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
