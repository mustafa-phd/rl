#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 06)."""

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


class TestExerciseSymbolDriftGuardrail(unittest.TestCase):
    def _seed_exercise_crate(
        self,
        root: pathlib.Path,
        crate_name: str,
        lib_rs: str,
        tests_rs: str | None = None,
    ) -> pathlib.Path:
        crate_dir = root / "exercises" / crate_name
        src_dir = crate_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "lib.rs").write_text(lib_rs, encoding="utf-8")
        if tests_rs is not None:
            tests_dir = crate_dir / "tests"
            tests_dir.mkdir(parents=True, exist_ok=True)
            (tests_dir / "integration.rs").write_text(tests_rs, encoding="utf-8")
        return crate_dir

    def test_valid_starter_lab_symbols_and_ignored_non_crate_tokens_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_exercise_crate(
                root,
                "ex-03-errors-and-macros",
                "pub enum RetryBudgetError { MissingDuration }\n"
                "pub fn parse_retry_delay_ms(_raw: &str) -> Result<u32, RetryBudgetError> { todo!() }\n"
                "pub struct ReleaseVer;\n"
                "impl ReleaseVer { pub fn evaluate_upgrade(self) -> bool { todo!() } }\n"
                "pub struct Wrapper<T>(pub T);\n"
                "#[macro_export]\n"
                "macro_rules! header_rules { () => {}; }\n"
                "// deleted_in_comment_only should not be indexed\n"
                "const DOC_HINT: &str = \"deleted_in_string_only\";\n",
                tests_rs="fn helper_in_test() {}\n",
            )
            lesson_dir = root / "level-03-tooling-errors-testing-macros"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "01-demo.md"
            text = (
                "# Lesson\n\n"
                "> **مختبر بداية عملي (`Starter Lab`):** طبّق `RetryBudgetError` "
                "(`Display` و `Error::source()` و `From<ParseIntError>`) و `parse_retry_delay_ms` "
                "و `ReleaseVer::evaluate_upgrade` و `Wrapper<State>` و `header_rules!` "
                "و `helper_in_test` مع `#[non_exhaustive]` و `audit-tags` و `>=1.0.0` "
                "و `tests/integration.rs` و `milestone::*` و `flush()` و `ExitCode` "
                "في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) "
                "عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_symbol_parity(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_starter_lab_reports_deleted_fn_type_macro_method_and_comment_only_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_exercise_crate(
                root,
                "ex-03-errors-and-macros",
                "pub struct ReleaseVer;\n"
                "impl ReleaseVer { pub fn evaluate_upgrade(self) -> bool { todo!() } }\n"
                "// ConfigError parse_port kv_pairs! old_only_in_comment\n"
                "const HINT: &str = \"old_only_in_string\";\n",
            )
            lesson_dir = root / "level-03-tooling-errors-testing-macros"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "02-errors.md"
            text = (
                "# Lesson\n\n"
                "> **مختبر بداية عملي (`Starter Lab`):** طبّق `ConfigError` و `parse_port` "
                "و `kv_pairs!` و `SemVer::is_cargo_compatible` و `ReleaseVer::deleted_method` "
                "و `old_only_in_comment` و `old_only_in_string` "
                "في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_symbol_parity(lesson, text, root, errors)
            joined = "\n".join(errors)
            for missing in (
                "`ConfigError`",
                "`parse_port`",
                "`kv_pairs!`",
                "`SemVer::is_cargo_compatible`",
                "`ReleaseVer::deleted_method`",
                "`old_only_in_comment`",
                "`old_only_in_string`",
            ):
                self.assertIn(missing, joined)
            self.assertEqual(len(errors), 7)

    def test_exercise_readme_fix_list_column_detects_stale_symbols_and_accepts_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_exercise_crate(
                root,
                "ex-03-errors-and-macros",
                "pub mod milestone { pub fn validate_policy_stream() {} }\n"
                "pub fn parse_retry_delay_ms() {}\n"
                "#[macro_export]\n"
                "macro_rules! header_rules { () => {}; }\n",
            )
            readme = root / "exercises" / "README.md"
            readme.write_text(
                "| الحزمة | المستوى | المفهوم الأساسي | المطلوب إصلاحه | أمر الاختبار |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | المستوى 3 | الأخطاء | "
                "`parse_retry_delay_ms`/`header_rules!`/`milestone::validate_policy_stream`، "
                "5 `drills/`، و`milestone::*` | "
                "`cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_readme_symbol_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            readme.write_text(
                "| الحزمة | المستوى | المفهوم الأساسي | المطلوب إصلاحه | أمر الاختبار |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | المستوى 3 | الأخطاء | "
                "`ConfigError`/`kv_pairs!`/`SemVer::is_cargo_compatible` | "
                "`cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` |\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_readme_symbol_parity(root, bad_errors)
            joined = "\n".join(bad_errors)
            self.assertIn("`ConfigError`", joined)
            self.assertIn("`kv_pairs!`", joined)
            self.assertIn("`SemVer::is_cargo_compatible`", joined)
            self.assertEqual(len(bad_errors), 3)

class TestLessonProseSymbolDrift(unittest.TestCase):
    def _create_fixture(self, root: pathlib.Path, lesson_md: str) -> None:
        level_dir = root / "level-10-os-nostd-and-ebpf"
        ex_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
        ex_ref = root / "examples" / "level-10-nostd" / "src"
        level_dir.mkdir(parents=True, exist_ok=True)
        ex_src.mkdir(parents=True, exist_ok=True)
        ex_ref.mkdir(parents=True, exist_ok=True)

        (ex_src / "lib.rs").write_text(
            "pub trait OutputPin {}\n"
            "pub trait SpiDevice {}\n"
            "pub struct FixedBuf<const N: usize> { used: usize }\n"
            "pub struct TempSensor<SPI, PIN>(SPI, PIN);\n"
            "pub enum XdpAction { Pass, Drop }\n"
            "pub fn pulse_reset() { todo!() }\n"
            "pub fn xdp_filter_packet(_pkt: &[u8]) -> XdpAction { todo!() }\n",
            encoding="utf-8",
        )
        (ex_ref / "lib.rs").write_text("pub struct FixedBuf<const N: usize>(usize);\n", encoding="utf-8")
        (level_dir / "01-sample.md").write_text(lesson_md, encoding="utf-8")

    def test_detects_stale_exercise_type_and_todo_fn_in_prose_table_and_text_diagram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                "# Sample Lesson\n\n"
                "```rust\n"
                "struct StackLog<const N: usize> { used: usize }\n"
                "fn strobe_latch() {}\n"
                "fn main() { let _ = StackLog::<8> { used: 0 }; strobe_latch(); }\n"
                "```\n\n"
                "Stale prose mentioning `FixedBuf<N>` and `pulse_reset`.\n\n"
                "| Component | Role |\n"
                "| --- | --- |\n"
                "| `TempSensor<SPI, PIN>` | Stale table row |\n\n"
                "```text\n"
                "[Packet] -> xdp_filter_packet -> XdpAction::Drop\n"
                "```\n"
            )
            self._create_fixture(root, lesson)
            errors: list[str] = []
            verify_course.verify_lesson_prose_symbol_drift(root, errors)

            self.assertTrue(
                any("01-sample.md:9:" in e and "`FixedBuf`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:9:" in e and "`pulse_reset`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:13:" in e and "`TempSensor`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:16:" in e and "`xdp_filter_packet`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-sample.md:16:" in e and "`XdpAction`" in e for e in errors),
                errors,
            )

    def test_allows_symbols_present_in_lesson_rust_blocks_and_generic_traits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                "# Sample Lesson\n\n"
                "```rust\n"
                "struct FixedBuf<const N: usize> { used: usize }\n"
                "fn main() { let _ = FixedBuf::<8> { used: 0 }; }\n"
                "```\n\n"
                "Prose referencing `FixedBuf<N>`, `OutputPin`, `SpiDevice`, `Write`, and `Error`.\n"
            )
            self._create_fixture(root, lesson)
            errors: list[str] = []
            verify_course.verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])

    def test_exempts_exercises_and_examples_callouts_including_multiline_starter_lab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                "# Sample Lesson\n\n"
                "```rust\n"
                "struct StackLog<const N: usize> { used: usize }\n"
                "fn main() { let _ = StackLog::<8> { used: 0 }; }\n"
                "```\n\n"
                "> **تطبيق مرجعي:** راجع `FixedBuf<N>` في [`examples/level-10-nostd/src/lib.rs`](../examples/level-10-nostd/src/lib.rs).\n\n"
                "> **مختبر بداية عملي (`Starter Lab`):**\n"
                "> - طبّق `TempSensor` و`pulse_reset` في [`exercises/ex-10-nostd-mmio/src/lib.rs`](../exercises/ex-10-nostd-mmio/src/lib.rs).\n"
                "> - وتحقق من `XdpAction` و`xdp_filter_packet` عبر الاختبارات.\n"
            )
            self._create_fixture(root, lesson)
            errors: list[str] = []
            verify_course.verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_level_10_has_zero_prose_symbol_drift_without_exemptions(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            errors,
            level_mappings=[("level-10-os-nostd-and-ebpf", "exercises/ex-10-nostd-mmio/src")],
        )
        self.assertEqual(errors, [])

    def test_real_repo_has_zero_prose_symbol_drift_and_no_legacy_allowlist(self) -> None:
        import inspect

        self.assertFalse(hasattr(verify_course, "PROSE_SYMBOL_DRIFT_LEGACY_EXEMPTIONS"))
        self.assertNotIn(
            "exempt_pairs",
            inspect.signature(verify_course.verify_lesson_prose_symbol_drift).parameters,
        )
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(repo_root, errors)
        self.assertEqual(errors, [])

class TestLevel08AbiAndAntiSpoilers(unittest.TestCase):
    def _create_valid_fixture(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        layout_rs = root / "exercises" / "ex-08-perf-swar" / "src" / "layout.rs"
        drills_dir = root / "exercises" / "ex-08-perf-swar" / "drills"
        level08_dir = root / "level-08-performance-profiling-simd"
        layout_rs.parent.mkdir(parents=True, exist_ok=True)
        drills_dir.mkdir(parents=True, exist_ok=True)
        level08_dir.mkdir(parents=True, exist_ok=True)

        layout_rs.write_text(
            "#[repr(C)]\n"
            "pub struct CompactRecord { pub tag: u8, pub timestamp: u64, pub flags: u8 }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    use std::mem::offset_of;\n"
            "    #[deny(improper_ctypes_definitions)]\n"
            '    extern "C" fn assert_c_abi(r: CompactRecord) -> CompactRecord { r }\n'
            "    #[test]\n"
            "    fn layout_check() {\n"
            "        let _ = offset_of!(CompactRecord, tag);\n"
            "        let _ = assert_c_abi;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (drills_dir / "04_fnmut_bench_capture_move.rs").write_text(
            "fn run_bench<F: FnMut() -> u64>(mut f: F) -> u64 { f() }\n"
            "fn main() {}\n",
            encoding="utf-8",
        )
        lesson = level08_dir / "01-memory-layout-and-cache-locality.md"
        lesson.write_text(
            "# Lesson 8.1\n\n"
            "```rust\n"
            "#[repr(C)]\n"
            "struct LooseRingDesc { flags: u16, dma_addr: u64, len: u32 }\n"
            "fn main() { let _ = std::mem::size_of::<LooseRingDesc>(); }\n"
            "```\n",
            encoding="utf-8",
        )
        return layout_rs, lesson

    def test_valid_level08_abi_guard_and_decoupled_lesson_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_fixture(root)
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_missing_improper_ctypes_guard_or_offset_of_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            layout_rs, _ = self._create_valid_fixture(root)
            layout_rs.write_text(
                "#[repr(C)]\n"
                "pub struct CompactRecord { pub tag: u8, pub timestamp: u64, pub flags: u8 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn layout_check() { assert_eq!(std::mem::size_of::<CompactRecord>(), 16); }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            self.assertTrue(any("improper_ctypes_definitions" in e for e in errors), errors)
            self.assertTrue(any("offset_of!(CompactRecord" in e for e in errors), errors)

    def test_commented_cfg_test_and_commented_or_non_c_abi_guards_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            layout_rs, _ = self._create_valid_fixture(root)
            # Commented-out #[cfg(test)] before struct definition must not hide the struct,
            # and commented-out guards inside #[cfg(test)] must not satisfy the check.
            layout_rs.write_text(
                "// #[cfg(test)]\n"
                "#[repr(C)]\n"
                "pub struct CompactRecord { pub tag: u8, pub timestamp: u64, pub flags: u8 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    /* #[deny(improper_ctypes_definitions)]\n"
                '       extern "C" fn fake_c_abi(r: CompactRecord) -> CompactRecord { r }\n'
                "       let _ = offset_of!(CompactRecord, tag); */\n"
                '    const DECOY: &str = "#[deny(improper_ctypes_definitions)] extern \\"C\\" fn s(r: CompactRecord) {} offset_of!(CompactRecord, tag)";\n'
                "    #[deny(improper_ctypes_definitions)]\n"
                '    extern "Rust" fn wrong_abi(r: CompactRecord) -> CompactRecord { r }\n'
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            self.assertTrue(any("improper_ctypes_definitions" in e for e in errors), errors)
            self.assertTrue(any("offset_of!(CompactRecord" in e for e in errors), errors)

    def test_reintroduced_level08_lesson_and_drill_spoilers_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, lesson = self._create_valid_fixture(root)
            lesson.write_text(
                "# Lesson 8.1\n\n"
                "```rust\n"
                "#[repr(align(48))]\n"
                "struct BadAlign { x: u64 }\n"
                "struct WireHeader { tag: u8, len: u32 }\n"
                "struct CachePaddedCounter { val: u64 }\n"
                "struct BadC { a: u8, b: u32, c: u8 }\n"
                "fn run_bench() {}\n"
                "fn bench_ns() {}\n"
                "fn sanitize(s: &str) -> bool { s.contains('\\t') }\n"
                "fn load_tail(rem: &[u8]) -> u64 { u64::from_le_bytes(rem) }\n"
                "fn count_active_commas() {}\n"
                "fn scan_structural() {}\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_level08_abi_and_anti_spoilers(root, errors)
            verify_course.verify_cross_level_drill_anti_spoilers(root, errors)
            for needle in (
                "#[repr(align(48))]",
                "WireHeader",
                "CachePaddedSlot",
                "CompactRecord",
                "measure_ns_per_iter",
                "sanitize_tabs",
                "u64::from_le_bytes(rem)",
                "count_structural_commas",
                "scan_flat_tape",
                "drill symbol(s) `run_bench`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle!r} in errors, got: {errors}",
                )

    def test_real_repo_level_08_passes_abi_anti_spoiler_and_prose_drift(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        abi_errors: list[str] = []
        verify_course.verify_level08_abi_and_anti_spoilers(repo_root, abi_errors)
        self.assertEqual(abi_errors, [])

        drift_errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            drift_errors,
            level_mappings=[
                ("level-08-performance-profiling-simd", "exercises/ex-08-perf-swar/src")
            ],
        )
        self.assertEqual(drift_errors, [])

if __name__ == "__main__":
    unittest.main()
