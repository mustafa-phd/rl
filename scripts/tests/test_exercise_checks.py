#!/usr/bin/env python3
"""Domain-aligned unit tests for `scripts/verifier/` (Exercise drills and anti-spoiler checks)."""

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


class TestDrillAndCompileFailDoctestVerification(unittest.TestCase):
    def test_drill_matching_error_code_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill = root / "exercises" / "ex-demo" / "drills" / "01_move_in_fnmut.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text(
                "//! تدريب: نقل قيمة مملوكة داخل `FnMut` (`E0507`).\n\n"
                "fn run<F: FnMut()>(mut f: F) { f(); }\n"
                "fn main() {\n"
                "    let s = String::from(\"ok\");\n"
                "    run(|| { let _moved = s; });\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.drills_ok, 1)

    def test_drill_mismatched_error_code_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill = root / "exercises" / "ex-demo" / "drills" / "02_wrong_code.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text(
                "//! تدريب: ادعاء خاطئ بالرمز (`E0525`).\n\n"
                "fn run<F: FnMut()>(mut f: F) { f(); }\n"
                "fn main() {\n"
                "    let s = String::from(\"ok\");\n"
                "    run(|| { let _moved = s; });\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("exercises/ex-demo/drills/02_wrong_code.rs:1", errors[0])
            self.assertIn("E0525", errors[0])
            self.assertIn("E0507", errors[0])

    def test_drill_uncoded_diagnostic_passes_without_code_and_fails_with_fake_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill_ok = root / "exercises" / "ex-demo" / "drills" / "03_uncoded_ok.rs"
            drill_bad = root / "exercises" / "ex-demo" / "drills" / "04_uncoded_fake.rs"
            drill_ok.parent.mkdir(parents=True)
            body = (
                "use std::marker::PhantomData;\n"
                "struct Inv<T>(PhantomData<*mut T>);\n"
                "fn shrink<'a>(x: Inv<&'static str>) -> Inv<&'a str> { x }\n"
                "fn main() { let _ = shrink(Inv(PhantomData)); }\n"
            )
            drill_ok.write_text(
                "//! تدريب: خطأ غير مرقّم (`lifetime may not live long enough`).\n\n" + body,
                encoding="utf-8",
            )
            drill_bad.write_text(
                "//! تدريب: ادعاء كاذب برمز (`E0597`).\n\n" + body,
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 1)
            self.assertEqual(len(errors), 1)
            self.assertIn("04_uncoded_fake.rs:1", errors[0])
            self.assertIn("E0597", errors[0])
            self.assertIn("uncoded diagnostic", errors[0])

    def test_drill_unexpectedly_compiling_cleanly_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drill = root / "exercises" / "ex-demo" / "drills" / "05_clean.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text("//! تدريب سليم بالخطأ.\nfn main() {}\n", encoding="utf-8")
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("unexpectedly compiled cleanly", errors[0])

    def test_drill_unpinned_coded_e0271_and_e0133_fails_until_pinned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_dir = root / "exercises" / "ex-demo" / "drills"
            drills_dir.mkdir(parents=True)

            e0133_drill = drills_dir / "06_unpinned_e0133.rs"
            e0133_drill.write_text(
                "//! تدريب بدون تثبيت الرمز.\n\n"
                "unsafe fn read_raw(p: *const u32) -> u32 {\n"
                "    core::ptr::read_volatile(p)\n"
                "}\n"
                "fn main() {\n"
                "    let x = 1u32;\n"
                "    let _ = unsafe { read_raw(&raw const x) };\n"
                "}\n",
                encoding="utf-8",
            )
            e0271_drill = drills_dir / "07_unpinned_e0271.rs"
            e0271_drill.write_text(
                "//! تدريب آخر بدون تثبيت الرمز.\n\n"
                "fn parse_u16(s: &str) -> Result<u16, &'static str> {\n"
                "    let v: u16 = s.parse()?;\n"
                "    Ok(v)\n"
                "}\n"
                "fn main() { let _ = parse_u16(\"42\"); }\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_exercise_drills(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.drills_ok, 0)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("06_unpinned_e0133.rs:1" in e and "E0133" in e for e in errors))
            self.assertTrue(any("07_unpinned_e0271.rs:1" in e and "E0271" in e for e in errors))

    def test_compile_fail_doctests_distinguish_tuple_e0423_and_braced_e0451(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "mini-fsm"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "mini-fsm"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "/// Tuple struct marker with private field.\n"
                "///\n"
                "/// ```compile_fail,E0423\n"
                "/// use mini_fsm::Committed;\n"
                "/// let _ = Committed(());\n"
                "/// ```\n"
                "pub struct Committed(());\n\n"
                "/// Braced struct with private field.\n"
                "///\n"
                "/// ```compile_fail,E0451\n"
                "/// use mini_fsm::Session;\n"
                "/// let _ = Session { secret: 1 };\n"
                "/// ```\n"
                "pub struct Session {\n"
                "    secret: u8,\n"
                "}\n\n"
                "impl Session {\n"
                "    pub fn new() -> Self { Self { secret: 0 } }\n"
                "    pub fn secret(&self) -> u8 { self.secret }\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.compile_fail_doctests_ok, 2)

            # Now introduce a mismatched E0451 tag on the tuple struct and confirm failure.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace("compile_fail,E0423", "compile_fail,E0451", 1),
                encoding="utf-8",
            )
            stats_bad = verify_course.Stats()
            errors_bad: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_bad, errors_bad
                )
            self.assertEqual(stats_bad.compile_fail_doctests_ok, 1)
            self.assertEqual(len(errors_bad), 1)
            self.assertIn("examples/mini-fsm/src/lib.rs:3", errors_bad[0])
            self.assertIn("E0451", errors_bad[0])
            self.assertIn("E0423", errors_bad[0])

    def test_bare_compile_fail_doctest_fails_without_uncoded_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "bare-doctest"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "bare-doctest"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "//! ```compile_fail\n"
                "//! let x: u32 = \"not a number\";\n"
                "//! ```\n"
                "pub struct Token;\n",
                encoding="utf-8",
            )
            extracted = verify_course.extract_compile_fail_doctests(
                lib_rs, lib_rs.read_text(encoding="utf-8")
            )
            self.assertEqual(len(extracted), 1)
            self.assertEqual(extracted[0].expected_codes, ())
            self.assertFalse(extracted[0].allow_uncoded)

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(stats.compile_fail_doctests_ok, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("examples/bare-doctest/src/lib.rs:1", errors[0])
            self.assertIn("bare `compile_fail` doctest", errors[0])
            self.assertIn("verify: uncoded-compile-fail", errors[0])

    def test_uncoded_compile_fail_marker_allows_bare_fence_only_when_adjacent_and_matching_prefix(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "uncoded-doctest"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "uncoded-doctest"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "//! verify: uncoded-compile-fail\n"
                "//! ```compile_fail\n"
                "//! use std::marker::PhantomData;\n"
                "//! struct Inv<T>(PhantomData<*mut T>);\n"
                "//! fn shrink<'a>(x: Inv<&'static str>) -> Inv<&'a str> { x }\n"
                "//! ```\n\n"
                "/// verify: uncoded-compile-fail\n"
                "/// ```compile_fail\n"
                "/// compile_error!(\"custom uncoded diagnostic\");\n"
                "/// ```\n"
                "pub struct Item;\n",
                encoding="utf-8",
            )
            extracted = verify_course.extract_compile_fail_doctests(
                lib_rs, lib_rs.read_text(encoding="utf-8")
            )
            self.assertEqual(len(extracted), 2)
            self.assertTrue(all(dt.expected_codes == () and dt.allow_uncoded for dt in extracted))

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])

            # Non-adjacent marker (intervening prose line) and mismatched prefix must both fail.
            lib_rs.write_text(
                "//! verify: uncoded-compile-fail\n"
                "//! intervening prose breaks adjacency\n"
                "//! ```compile_fail\n"
                "//! compile_error!(\"boom\");\n"
                "//! ```\n\n"
                "//! verify: uncoded-compile-fail\n"
                "/// ```compile_fail\n"
                "/// compile_error!(\"boom\");\n"
                "/// ```\n"
                "pub struct Item;\n",
                encoding="utf-8",
            )
            stats_bad = verify_course.Stats()
            errors_bad: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_bad, errors_bad
                )
            self.assertEqual(len(errors_bad), 2)
            self.assertTrue(any("lib.rs:3" in e for e in errors_bad))
            self.assertTrue(any("lib.rs:8" in e for e in errors_bad))

    def test_compile_fail_doctest_with_all_features_and_optional_path_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ws_dir = root / "examples"
            dep_dir = ws_dir / "opt-dep"
            main_dir = ws_dir / "feat-store"
            (dep_dir / "src").mkdir(parents=True)
            (main_dir / "src").mkdir(parents=True)

            (ws_dir / "Cargo.toml").write_text(
                '[workspace]\n'
                'members = ["opt-dep", "feat-store"]\n'
                'resolver = "2"\n',
                encoding="utf-8",
            )
            (dep_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "opt-dep"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            (dep_dir / "src" / "lib.rs").write_text(
                "pub struct SecretKey(pub [u8; 4]);\n"
                "pub trait Scrub { fn scrub(&mut self); }\n",
                encoding="utf-8",
            )
            (main_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "feat-store"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n\n'
                '[features]\n'
                'default = []\n'
                'keyed = ["dep:opt-dep"]\n\n'
                '[dependencies]\n'
                'opt-dep = { path = "../opt-dep", optional = true }\n',
                encoding="utf-8",
            )
            (main_dir / "src" / "lib.rs").write_text(
                '#[cfg(feature = "keyed")]\n'
                "pub mod keyed;\n",
                encoding="utf-8",
            )
            (main_dir / "src" / "keyed.rs").write_text(
                "/// Sealed wrapper that does not implement `Scrub`.\n"
                "///\n"
                "/// ```compile_fail,E0599\n"
                "/// use feat_store::keyed::Vault;\n"
                "/// use opt_dep::{Scrub, SecretKey};\n"
                "/// let mut v = Vault::new(SecretKey([1, 2, 3, 4]));\n"
                "/// v.scrub();\n"
                "/// ```\n"
                "pub struct Vault(opt_dep::SecretKey);\n\n"
                "impl Vault {\n"
                "    pub fn new(key: opt_dep::SecretKey) -> Self { Self(key) }\n"
                "    pub fn inner(&self) -> &opt_dep::SecretKey { &self.0 }\n"
                "}\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.compile_fail_doctests_ok, 1)

    def test_compile_fail_doctest_private_field_type_e0451_requires_all_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "priv-field-type"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "priv-field-type"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "enum HiddenHost {\n"
                "    Dns(String),\n"
                "}\n\n"
                "/// Sealed authority with private field of private type.\n"
                "///\n"
                "/// ```compile_fail,E0451\n"
                "/// use priv_field_type::Authority;\n"
                "/// let _ = Authority {\n"
                "///     host: todo!(),\n"
                "///     port: 443,\n"
                "/// };\n"
                "/// ```\n"
                "pub struct Authority {\n"
                "    host: HiddenHost,\n"
                "    port: u16,\n"
                "}\n\n"
                "impl Authority {\n"
                "    pub fn new(name: &str, port: u16) -> Self {\n"
                "        Self { host: HiddenHost::Dns(name.to_owned()), port }\n"
                "    }\n"
                "    pub fn port(&self) -> u16 { self.port }\n"
                "    pub fn host_len(&self) -> usize {\n"
                "        match &self.host { HiddenHost::Dns(s) => s.len() }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.compile_fail_doctests_ok, 1)

            # Omitting the private `host` field emits an uncoded error on rustc 1.100.1+ instead of E0451.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace("///     host: todo!(),\n", "", 1),
                encoding="utf-8",
            )
            stats_bad = verify_course.Stats()
            errors_bad: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_bad, errors_bad
                )
            self.assertEqual(stats_bad.compile_fail_doctests_ok, 0)
            self.assertEqual(len(errors_bad), 1)
            self.assertIn("E0451", errors_bad[0])

    def test_compile_fail_doctest_post_monomorphization_e0080_crate_and_standalone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "examples" / "const-cap"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\n'
                'name = "const-cap"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"
            lib_rs.write_text(
                "/// Bounded queue rejecting zero capacity at compile time.\n"
                "pub struct Bounded<const N: usize>;\n\n"
                "impl<const N: usize> Bounded<N> {\n"
                "    /// ```compile_fail,E0080\n"
                "    /// use const_cap::Bounded;\n"
                "    /// let _q = Bounded::<0>::new();\n"
                "    /// ```\n"
                "    pub fn new() -> Self {\n"
                "        const { assert!(N > 0, \"capacity N must be > 0\"); }\n"
                "        Self\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            standalone_rs = root / "exercises" / "standalone_const_e0080.rs"
            standalone_rs.parent.mkdir(parents=True, exist_ok=True)
            standalone_rs.write_text(
                "//! ```compile_fail,E0080\n"
                "//! fn check<const N: usize>() { const { assert!(N > 0); } }\n"
                "//! check::<0>();\n"
                "//! ```\n",
                encoding="utf-8",
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(root, pathlib.Path(work), stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.compile_fail_doctests_ok, 2)

            # Cleanly compiling N = 1 must fail verification for both crate-owned and standalone E0080 doctests.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace("Bounded::<0>::new()", "Bounded::<1>::new()"),
                encoding="utf-8",
            )
            standalone_rs.write_text(
                standalone_rs.read_text(encoding="utf-8").replace("check::<0>()", "check::<1>()"),
                encoding="utf-8",
            )
            stats_clean = verify_course.Stats()
            errors_clean: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_clean, errors_clean
                )
            self.assertEqual(stats_clean.compile_fail_doctests_ok, 0)
            self.assertEqual(len(errors_clean), 2)
            self.assertTrue(all("unexpectedly compiled cleanly" in e for e in errors_clean))

            # Wrong error code (E0308 instead of E0080) on N = 0 must escalate to MIR and report E0080 mismatch.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8")
                .replace("Bounded::<1>::new()", "Bounded::<0>::new()")
                .replace("compile_fail,E0080", "compile_fail,E0308"),
                encoding="utf-8",
            )
            standalone_rs.unlink()
            stats_wrong = verify_course.Stats()
            errors_wrong: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_wrong, errors_wrong
                )
            self.assertEqual(stats_wrong.compile_fail_doctests_ok, 0)
            self.assertEqual(len(errors_wrong), 1)
            self.assertIn("E0308", errors_wrong[0])
            self.assertIn("E0080", errors_wrong[0])



class TestStarterFailAndNearMissExpectError(unittest.TestCase):
    def test_parse_cargo_test_output_summaries_and_passing_names(self) -> None:
        stdout = (
            "\nrunning 3 tests\n"
            "test tests::alpha ... FAILED\n"
            "test tests::beta ... ok\n"
            "test tests::gamma ... FAILED\n\n"
            "test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n"
            "running 1 test\n"
            "test integ_case ... FAILED\n\n"
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
        summary = verify_course.parse_cargo_test_output(stdout, "")
        self.assertEqual(summary.summaries_found, 2)
        self.assertEqual(summary.passed, 1)
        self.assertEqual(summary.failed, 3)
        self.assertEqual(summary.ignored, 0)
        self.assertEqual(summary.passing_tests, ("tests::beta",))
        self.assertFalse(summary.compile_error)

        compile_err = verify_course.parse_cargo_test_output(
            "",
            "error[E0425]: cannot find value `missing` in this scope\n"
            "error: could not compile `ex-demo` (lib test) due to 1 previous error\n",
        )
        self.assertTrue(compile_err.compile_error)
        self.assertEqual(compile_err.summaries_found, 0)

        # `#[should_panic]` passing lines include ` - should panic` before `... ok`
        panic_stdout = (
            "\nrunning 3 tests\n"
            "test tests::panics_ok - should panic ... ok\n"
            "test tests::panics_fail - should panic ... FAILED\n"
            "test tests::normal_ok ... ok\n\n"
            "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        panic_summary = verify_course.parse_cargo_test_output(panic_stdout, "")
        self.assertEqual(panic_summary.passed, 2)
        self.assertEqual(panic_summary.failed, 1)
        self.assertEqual(panic_summary.passing_tests, ("tests::panics_ok", "tests::normal_ok"))

    def test_verify_starter_tests_fail_detects_passing_zero_tests_and_clean_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-01-mini"
            (crate_dir / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-mini"]\n\n'
                '[workspace.package]\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-mini"\nversion = "0.1.0"\nedition.workspace = true\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"

            # 1. Clean unsolved starter (all tests fail) -> passes starter-fail check
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    fn unsolved_two() { todo!(\"implement me\") }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_ok = verify_course.Stats()
            errors_ok: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_ok, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(stats_ok.starter_tests_failed, 2)

            # 2. Accidentally passing test -> fails starter-fail check and names the passing test
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    fn accidentally_passing() { assert_eq!(1 + 1, 2); }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_pass = verify_course.Stats()
            errors_pass: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_pass, errors_pass)
            self.assertEqual(len(errors_pass), 1)
            self.assertIn("starter-fail lint", errors_pass[0])
            self.assertIn("1 passed", errors_pass[0])
            self.assertIn("tests::accidentally_passing", errors_pass[0])

            # 2b. Accidentally passing `#[should_panic]` test -> names the passing test
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    #[should_panic]\n    fn accidentally_passing_panic() { todo!(\"boom\") }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_panic = verify_course.Stats()
            errors_panic: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_panic, errors_panic)
            self.assertEqual(len(errors_panic), 1)
            self.assertIn("starter-fail lint", errors_panic[0])
            self.assertIn("1 passed", errors_panic[0])
            self.assertIn("tests::accidentally_passing_panic", errors_panic[0])

            # 3. Zero tests discovered -> fails starter-fail check
            lib_rs.write_text("pub fn noop() {}\n", encoding="utf-8")
            stats_zero = verify_course.Stats()
            errors_zero: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_zero, errors_zero)
            self.assertEqual(len(errors_zero), 1)
            self.assertIn("zero starter tests discovered", errors_zero[0])

    def test_near_miss_expect_error_matches_and_rejects_mismatched_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # 1. Comment `// expect_error: E0382` matching E0382 -> passes
            ok_comment_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ expect_error: E0382\n"
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 2. Fence attribute `rust,compile_fail,E0382` matching E0382 -> passes
            ok_fence_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=20,
                fence_len=3,
                info="rust,compile_fail,E0382",
                body=(
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 3. `expect_error: E0382` failing with a syntax error instead of E0382 -> fails
            syntax_mismatch_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=30,
                fence_len=3,
                info="rust,compile_fail",
                body=(
                    "// expect_error: E0382\n"
                    "fn main( {\n"
                    "    let x = ;\n"
                    "}\n"
                ),
            )
            # 4. Fence `expect_error=E0507` emitting E0382 instead -> fails
            wrong_code_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=40,
                fence_len=3,
                info="rust,compile_fail,expect_error=E0507",
                body=(
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 5. Unannotated near-miss remains backward-compatible -> passes
            unannotated_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=50,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ خطأ مقصود\n"
                    "fn main() {\n"
                    "    let x: u32 = \"not_a_number\";\n"
                    "}\n"
                ),
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                work_dir = pathlib.Path(work)
                for blk in (
                    ok_comment_block,
                    ok_fence_block,
                    syntax_mismatch_block,
                    wrong_code_block,
                    unannotated_block,
                ):
                    verify_course.verify_rust_block(blk, root, work_dir, stats, errors, False)

            self.assertEqual(stats.nearmiss_ok, 3)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any(":30:" in e and "expects E0382" in e for e in errors))
            self.assertTrue(any(":40:" in e and "expects E0507" in e and "E0382" in e for e in errors))

    def test_extract_inline_error_codes_precedence_and_string_literal_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "05-lifetimes.md"
            lesson.parent.mkdir(parents=True)

            # 1. Inline Arabic `//` comment without `expect_error:` extracts E0515
            inline_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=73,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ مرجع معلّق\n"
                    "fn dangling<'a>() -> &'a str {\n"
                    '    let s = String::from("temp");\n'
                    "    &s // خطأ ترجمة E0515: إرجاع مرجع لقيمة محلية\n"
                    "}\n"
                    "fn main() { let _ = dangling(); }\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(inline_block),
                ["E0515"],
            )

            # 2. Explicit fence attribute takes precedence over general inline `//` comments
            fence_precedence = verify_course.CodeBlock(
                file_path=lesson,
                line_no=80,
                fence_len=3,
                info="rust,compile_fail,E0382",
                body=(
                    "// note: contrast with E0507\n"
                    "fn main() {\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}");\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(fence_precedence),
                ["E0382"],
            )

            # 3. Explicit `// expect_error:` takes precedence over general inline `//` comments
            comment_precedence = verify_course.CodeBlock(
                file_path=lesson,
                line_no=90,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ expect_error: E0382\n"
                    "// note: not E0507\n"
                    "fn main() {\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}");\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(comment_precedence),
                ["E0382"],
            )

            # 4. String literals containing `//` and `E####` are masked, while real trailing comments work
            literal_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=100,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ اختبار قناع النصوص\n"
                    "fn main() {\n"
                    '    let url = "https://example.com/E0999";\n'
                    '    let fake = "// expect_error: E0888";\n'
                    "    let _ = (url, fake);\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}"); // خطأ E0382\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(literal_block),
                ["E0382"],
            )

            # 5. End-to-end rustc --edition 2024 verification of inline E0515 and literal_block
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                work_dir = pathlib.Path(work)
                verify_course.verify_rust_block(inline_block, root, work_dir, stats, errors, False)
                verify_course.verify_rust_block(literal_block, root, work_dir, stats, errors, False)
            self.assertEqual(errors, [])
            self.assertEqual(stats.nearmiss_ok, 2)



class TestExerciseLoomCiAndInventoryParity(unittest.TestCase):
    def test_ci_exercise_loom_parity_requires_compile_and_clippy_steps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-04-atomics"
            (crate_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[target.'cfg(loom)'.dev-dependencies]\n"
                'loom = "0.7"\n',
                encoding="utf-8",
            )

            # Missing workflow file fails closed
            missing_wf_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, missing_wf_errors)
            self.assertEqual(len(missing_wf_errors), 1)
            self.assertIn("workflow file is missing", missing_wf_errors[0])

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(
                "steps:\n"
                "  - name: Compile exercises\n"
                "    run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                '  # - run: RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n',
                encoding="utf-8",
            )
            missing_steps: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, missing_steps)
            self.assertEqual(len(missing_steps), 2)
            self.assertTrue(any("cargo test" in e and "ex-04-atomics" in e for e in missing_steps))
            self.assertTrue(any("cargo clippy" in e and "ex-04-atomics" in e for e in missing_steps))

            # Both inline RUSTFLAGS steps present -> passes
            wf.write_text(
                "steps:\n"
                "  - name: Verify ex-04-atomics compiles under cfg(loom)\n"
                '    run: RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n'
                "  - name: Run Clippy on ex-04-atomics under cfg(loom)\n"
                '    run: RUSTFLAGS="--cfg loom" cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # YAML env: RUSTFLAGS form also passes
            wf.write_text(
                "steps:\n"
                "  - name: Compile loom\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "  - name: Clippy loom\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            env_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, env_ok_errors)
            self.assertEqual(env_ok_errors, [])

            # Multi-line `run: |` where cargo test has inline RUSTFLAGS but cargo clippy omits it -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Combined loom step\n"
                "    run: |\n"
                '      RUSTFLAGS="--cfg loom" cargo test --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n'
                "      cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            multiline_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, multiline_fail_errors)
            self.assertEqual(len(multiline_fail_errors), 1)
            self.assertIn("cargo clippy", multiline_fail_errors[0])

            # Compound `&&` command where RUSTFLAGS is only on cargo test -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Compound loom step\n"
                '    run: RUSTFLAGS="--cfg loom" cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run && cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n',
                encoding="utf-8",
            )
            compound_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, compound_fail_errors)
            self.assertEqual(len(compound_fail_errors), 1)
            self.assertIn("cargo clippy", compound_fail_errors[0])

            # `export RUSTFLAGS` in multi-line `run: |` applies to subsequent commands -> passes
            wf.write_text(
                "steps:\n"
                "  - name: Exported loom step\n"
                "    run: |\n"
                '      export RUSTFLAGS="--cfg loom"\n'
                "      cargo test --locked \\\n"
                "        --manifest-path exercises/Cargo.toml \\\n"
                "        -p ex-04-atomics --no-run\n"
                "      cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            export_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, export_ok_errors)
            self.assertEqual(export_ok_errors, [])

            # `unset RUSTFLAGS` clears exported RUSTFLAGS before cargo clippy -> fails
            wf.write_text(
                "steps:\n"
                "  - name: Export then unset loom\n"
                "    run: |\n"
                '      export RUSTFLAGS="--cfg loom"\n'
                "      cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "      unset RUSTFLAGS\n"
                "      cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n",
                encoding="utf-8",
            )
            unset_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, unset_fail_errors)
            self.assertEqual(len(unset_fail_errors), 1)
            self.assertIn("cargo clippy", unset_fail_errors[0])

            # Job-level `env:` inheritance applies to all steps in that job (and folded `run: >` works)
            wf.write_text(
                "jobs:\n"
                "  loom-job:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    steps:\n"
                "      - name: Compile loom\n"
                "        run: >\n"
                "          cargo test --locked\n"
                "          --manifest-path exercises/Cargo.toml\n"
                "          -p ex-04-atomics --no-run\n"
                "      - name: Clippy loom\n"
                "        run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            job_env_ok_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, job_env_ok_errors)
            self.assertEqual(job_env_ok_errors, [])

            # Job-level `env:` must NOT leak into a sibling job
            wf.write_text(
                "jobs:\n"
                "  loom-compile:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                '      RUSTFLAGS: "--cfg loom"\n'
                "    steps:\n"
                "      - name: Compile loom\n"
                "        run: cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics --no-run\n"
                "  plain-clippy:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Clippy without loom\n"
                "        run: cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets\n",
                encoding="utf-8",
            )
            sibling_fail_errors: list[str] = []
            verify_course.verify_ci_exercise_loom_parity(root, sibling_fail_errors)
            self.assertEqual(len(sibling_fail_errors), 1)
            self.assertIn("cargo clippy", sibling_fail_errors[0])

    def test_exercise_readme_inventory_requires_integration_tests_and_milestone_coverage(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-03-demo" / "src").mkdir(parents=True)
            (ex_dir / "ex-03-demo" / "tests").mkdir(parents=True)
            (ex_dir / "ex-09-demo" / "src").mkdir(parents=True)
            (ex_dir / "ex-09-demo" / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-demo", "ex-09-demo"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-03-demo" / "src" / "milestone.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-09-demo" / "src" / "milestone.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-03-demo" / "tests" / "semver_boundary.rs").write_text(
                "", encoding="utf-8"
            )
            (ex_dir / "ex-09-demo" / "tests" / "tlv_differential.rs").write_text(
                "", encoding="utf-8"
            )

            # Missing tlv_differential.rs and missing src/milestone.rs coverage
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`ex-03-demo/tests/semver_boundary.rs`.\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, missing_errors)
            self.assertEqual(len(missing_errors), 2)
            self.assertTrue(any("tlv_differential.rs" in e for e in missing_errors))
            self.assertTrue(any("src/milestone.rs" in e for e in missing_errors))

            # Partial src/milestone.rs mention without stating all crates -> fails
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` في `ex-03-demo`.\n"
                "2. اختبارات التكامل: `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs`.\n",
                encoding="utf-8",
            )
            partial_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, partial_errors)
            self.assertEqual(len(partial_errors), 1)
            self.assertIn("all 2 exercise crates", partial_errors[0])

            # Unqualified `tests/<name>` or partial crate-prefix collision (`foo-ex-03-demo/...`) -> fails
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارَي التكامل `foo-ex-03-demo/tests/semver_boundary.rs` "
                "و`tests/tlv_differential.rs`).\n",
                encoding="utf-8",
            )
            unqualified_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, unqualified_errors)
            self.assertEqual(len(unqualified_errors), 2)
            self.assertTrue(
                any("exercises/ex-03-demo/tests/semver_boundary.rs" in e for e in unqualified_errors)
            )
            self.assertTrue(
                any("exercises/ex-09-demo/tests/tlv_differential.rs" in e for e in unqualified_errors)
            )

            # Cross-crate filename collision: same `tests/smoke.rs` in both crates, only one documented -> fails
            (ex_dir / "ex-03-demo" / "tests" / "smoke.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-09-demo" / "tests" / "smoke.rs").write_text("", encoding="utf-8")
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارات التكامل `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-03-demo/tests/smoke.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs`).\n",
                encoding="utf-8",
            )
            collision_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, collision_errors)
            self.assertEqual(len(collision_errors), 1)
            self.assertIn("exercises/ex-09-demo/tests/smoke.rs", collision_errors[0])

            # Complete crate-qualified inventory -> passes
            (ex_dir / "README.md").write_text(
                "# Exercises\n\n"
                "1. راجع `src/lib.rs` و`src/milestone.rs` (الموجود في جميع الحزم الـ 2، "
                "واختبارات التكامل `ex-03-demo/tests/semver_boundary.rs` "
                "و`ex-03-demo/tests/smoke.rs` "
                "و`ex-09-demo/tests/tlv_differential.rs` "
                "و`ex-09-demo/tests/smoke.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_exercise_zero_dependency_claims_requires_default_scope_when_deps_exist(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-04-atomics" / "src").mkdir(parents=True)
            (ex_dir / "ex-09-constant-time" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics", "ex-09-constant-time"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-04-atomics" / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[target.'cfg(loom)'.dev-dependencies]\n"
                'loom = "0.7"\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples").mkdir(parents=True)
            (root / "level-04-demo").mkdir(parents=True)
            (root / "level-09-demo").mkdir(parents=True)

            # Blanket claims fail for workspace & ex-04-atomics, while dep-free ex-09 passes
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية) في [`../exercises/README.md`](../exercises/README.md).\n",
                encoding="utf-8",
            )
            (root / "level-04-demo" / "02-atomics.md").write_text(
                "- **مختبر البدء (بصفر تبعيات):** طبّق في `ex-04-atomics/src/lib.rs`.\n",
                encoding="utf-8",
            )
            (root / "level-09-demo" / "01-framing.md").write_text(
                "- **مختبر بداية:** طبّق بصفر تبعيات في `ex-09-constant-time/src/lib.rs` (راجع `exercises/README.md`).\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("exercises/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("level-04-demo/02-atomics.md:1:" in e for e in bad_errors))

            # Scoped claims pass cleanly
            (ex_dir / "README.md").write_text(
                'مساحة عمل بصفر تبعيات خارجية في الوضع الافتراضي، ومع `loom = "0.7"` اختياريًا تحت `cfg(loom)`.\n',
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية في الوضع الافتراضي، ومع `loom` اختياريًا تحت `cfg(loom)`) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (root / "level-04-demo" / "02-atomics.md").write_text(
                "- **مختبر البدء (صفر تبعيات افتراضيًا، و`loom` اختياريًا تحت `cfg(loom)`):** طبّق في `ex-04-atomics/src/lib.rs`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # An in-repo path dev-dependency with only disabled optional deps is not external
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nzeroize = [\"dep:zeroize\"]\n\n"
                "[dependencies]\nzeroize = { version = \"1\", optional = true }\n",
                encoding="utf-8",
            )
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\nrl-test-utils = { path = \"../../examples/rl-test-utils\" }\n",
                encoding="utf-8",
            )
            path_dep_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, path_dep_errors)
            self.assertEqual(path_dep_errors, [])

            # Enabling an optional external feature on the path dev-dependency must be flagged
            (ex_dir / "ex-09-constant-time" / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-constant-time"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                'rl-test-utils = { path = "../../examples/rl-test-utils", features = ["zeroize"] }\n',
                encoding="utf-8",
            )
            feat_dep_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, feat_dep_errors)
            self.assertEqual(len(feat_dep_errors), 3)
            self.assertTrue(any("level-09-demo/01-framing.md:1:" in e for e in feat_dep_errors))
            self.assertTrue(any("exercises/README.md:1:" in e for e in feat_dep_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in feat_dep_errors))

    def test_exercise_zero_dependency_claims_walks_transitive_workspace_dev_deps_and_cycles(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-05-web-db" / "src").mkdir(parents=True)
            (ex_dir / "ex-guard-kit" / "src").mkdir(parents=True)
            (ex_dir / "ex-cycle-a" / "src").mkdir(parents=True)
            (ex_dir / "ex-cycle-b" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\n'
                'members = ["ex-05-web-db", "ex-guard-kit", "ex-cycle-a", "ex-cycle-b"]\n\n'
                '[workspace.dependencies]\n'
                'ex-guard-kit = { path = "ex-guard-kit" }\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-05-web-db" / "Cargo.toml").write_text(
                '[package]\nname = "ex-05-web-db"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                "ex-guard-kit.workspace = true\n",
                encoding="utf-8",
            )
            (ex_dir / "ex-guard-kit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'proc-macro2 = "1"\n'
                'quote = "1"\n'
                'syn = "2"\n',
                encoding="utf-8",
            )
            # Mutual path cycle must terminate cleanly without infinite recursion
            (ex_dir / "ex-cycle-a" / "Cargo.toml").write_text(
                '[package]\nname = "ex-cycle-a"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'ex-cycle-b = { path = "../ex-cycle-b" }\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-cycle-b" / "Cargo.toml").write_text(
                '[package]\nname = "ex-cycle-b"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'ex-cycle-a = { path = "../ex-cycle-a" }\n',
                encoding="utf-8",
            )

            ws_pkgs = {"ex-05-web-db", "ex-guard-kit", "ex-cycle-a", "ex-cycle-b"}
            transitive_deps = verify_course._crate_external_dependency_names(
                ex_dir / "ex-05-web-db" / "Cargo.toml",
                ws_pkgs,
                root,
            )
            self.assertEqual(transitive_deps, {"proc-macro2", "quote", "syn"})
            cycle_deps = verify_course._crate_external_dependency_names(
                ex_dir / "ex-cycle-a" / "Cargo.toml",
                ws_pkgs,
                root,
            )
            self.assertEqual(cycle_deps, set())

            (root / "examples").mkdir(parents=True)
            lvl5 = root / "level-05-web-and-databases"
            lvl5.mkdir(parents=True)

            # Both blanket claims and default-offline claims must fail when transitive external dev-deps exist
            (lvl5 / "README.md").write_text(
                "الحزمة `ex-05-web-db` تبدأ فاشلة عمدًا بصفر تبعيات خارجية.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية في الوضع الافتراضي دون إنترنت) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية في الوضع الافتراضي.\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("level-05-web-and-databases/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("examples/README.md:1:" in e for e in bad_errors))
            self.assertTrue(any("exercises/README.md:1:" in e for e in bad_errors))

            # Explicit runtime scoping passes cleanly
            (lvl5 / "README.md").write_text(
                "الحزمة `ex-05-web-db` تبدأ فاشلة عمدًا بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "> تصفّح مختبرات البداية (بصفر تبعيات خارجية وقت التشغيل، مع `ex-guard-kit` في `[dev-dependencies]`) في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_exercise_test_counts_rejects_additive_phrasing_and_allows_inclusive_wording(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-09-demo"
            (crate_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-09-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n#[test]\nfn t3() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-09-demo`** | تمارين (3 تمرينًا + 1 `drills/` + `milestone`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-09-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 9\n\n"
                "### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n\n"
                "- الحزمة `ex-09-demo` وتضم **3 اختبارًا فاشلًا عمدًا**، إضافةً إلى مشروع المرحلة `src/milestone.rs`.\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 واختبارات مشروع المرحلة (`milestone.rs`) في `ex-09-demo`.\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(
                any("exercises/README.md" in e and "additive test-count" in e for e in bad_errors)
            )
            self.assertTrue(
                any("level-09-demo/README.md:5:" in e and "additive test-count" in e for e in bad_errors)
            )
            self.assertTrue(
                any("level-09-demo/README.md:6:" in e and "additive test-count" in e for e in bad_errors)
            )

            # Inclusive wording passes
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-09-demo`** | تمارين (3 اختبارًا: تشمل 1 `drills/` و`milestone`) |\n",
                encoding="utf-8",
            )
            (lvl_dir / "README.md").write_text(
                "# Level 9\n\n"
                "### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n\n"
                "- الحزمة `ex-09-demo` وتضم **3 اختبارًا فاشلًا عمدًا** (تشمل اختبارات `src/milestone.rs` و`drills/`).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 في `ex-09-demo` (بما فيها اختبارات `milestone.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_rejects_checklist_and_parenthetical_subcount_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_dir = root / "exercises"
            crate_src = ex_dir / "ex-07-demo" / "src"
            crate_src.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-07-demo"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-07-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-07-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_src / "lib.rs").write_text(
                "#[test]\nfn core_1() {}\n"
                "#[test]\nfn core_2() {}\n"
                "#[test]\nfn drills_compile_and_pass() {}\n"
                "#[test]\nfn milestone_1() {}\n"
                "#[test]\nfn milestone_2() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-07-demo`** | تمارين (5 اختبارًا: التمارين + 5 `drills/` + `milestone`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-07-demo"
            lvl_dir.mkdir(parents=True)
            lvl_readme = lvl_dir / "README.md"
            lvl_readme.write_text(
                "# Level 7\n\n"
                "### مختبر البداية العملي (`exercises` — 5 اختبارًا)\n\n"
                "- الحزمة `ex-07-demo` وتضم **7 اختبارًا** (4 اختبارًا للتمارين الأساسية + اختبار `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` + 2 اختبارات لمشروع المرحلة).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 7 في `ex-07-demo`.\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(any("declared body total" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("parenthetical sub-count sum" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("checklist total" in e for e in bad_errors), bad_errors)

            lvl_readme.write_text(
                "# Level 7\n\n"
                "### مختبر البداية العملي (`exercises` — 5 اختبارًا)\n\n"
                "- الحزمة `ex-07-demo` وتضم **5 اختبارًا** (2 اختبارًا للتمارين الأساسية + اختبار `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` + 2 اختبارات لمشروع المرحلة).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 5 في `ex-07-demo`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_rejects_per_file_drift_and_validates_both_readmes(
        self,
    ) -> None:
        from verifier import exercise_checks

        self.assertEqual(
            exercise_checks._parse_plus_subcount_terms(
                "بمجموع 34 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 7 اختبارات `loom`"
            ),
            [34, 1, 7],
        )
        self.assertEqual(
            exercise_checks._parse_plus_subcount_terms(
                "39 اختبارًا: 34 وحدة + 6 `drills/` + 7 `loom`"
            ),
            [34, 1, 7],
        )
        self.assertEqual(
            exercise_checks._parse_plus_subcount_terms(
                "35 قياسيًا تشمل `drills_compile_and_pass` + 7 فحص `loom`"
            ),
            [35, 7],
        )

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-04-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn u1() {}\n#[test]\nfn u2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "src" / "tokio_patterns.rs").write_text(
                "#[tokio::test]\nasync fn t1() {}\n"
                '#[tokio::test(flavor = "multi_thread", worker_threads = 2)]\nasync fn t2() {}\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "milestone.rs").write_text(
                '#[cfg(test)]\n#[path = "milestone_tests.rs"]\nmod tests;\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "milestone_tests.rs").write_text(
                "#[test]\nfn m1() {}\n#[test]\nfn m2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "drills.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "structural.rs").write_text(
                "#[test]\nfn s1() {}\n#[test]\nfn s2() {}\n",
                encoding="utf-8",
            )
            # Total = 2 + 2 + 2 + 1 + 2 = 9 tests.

            # 1. Stale parenthetical sum in exercises/README.md + stale per-file counts in level README
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-04-demo`** | تمارين (9 اختبارًا: 5 وحدة + 6 `drills/` + 1 `loom`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-04-demo"
            lvl_dir.mkdir(parents=True)
            lvl_readme = lvl_dir / "README.md"
            lvl_readme.write_text(
                "# Level 4\n\n"
                "### مختبر البداية العملي (`exercises` — 9 اختبارًا: 6 قياسيًا + 1 `loom`)\n\n"
                "- الحزمة `ex-04-demo` وتضم **9 اختبارًا** (بمجموع 5 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 1 اختبارات `loom`):\n"
                "  - **3 اختبارات** في `src/lib.rs` و**2 اختبارات لمشروع المرحلة** في `src/milestone.rs`.\n"
                "  - **3 اختبارات تكامل** في [`exercises/ex-04-demo/tests/structural.rs`](../exercises/ex-04-demo/tests/structural.rs).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 9 في `ex-04-demo` (3 في `src/lib.rs`، و2 في `src/milestone.rs`).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(
                any("exercises/README.md" in e and "parenthetical sub-count sum" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-04-demo/README.md:3:" in e and "parenthetical sub-count sum" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-04-demo/README.md:5:" in e and "parenthetical sub-count sum" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-04-demo/tests/structural.rs" in e and "(3)" in e and "(2)" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-04-demo/src/lib.rs" in e and "(3)" in e and "(2)" in e for e in bad_errors),
                bad_errors,
            )
            # Delegated `src/milestone.rs` (2 in `src/milestone_tests.rs`) must NOT raise a false positive.
            self.assertFalse(
                any("src/milestone.rs" in e for e in bad_errors),
                bad_errors,
            )

            # 2. Accurate totals, per-file counts, and parenthetical sums in both READMEs pass cleanly.
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-04-demo`** | تمارين (9 اختبارًا: 6 وحدة + 6 `drills/` + 2 تكامل) |\n",
                encoding="utf-8",
            )
            lvl_readme.write_text(
                "# Level 4\n\n"
                "### مختبر البداية العملي (`exercises` — 9 اختبارًا: 7 قياسيًا + 2 تكامل)\n\n"
                "- الحزمة `ex-04-demo` وتضم **9 اختبارًا** (بمجموع 6 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 2 اختبارات تكامل):\n"
                "  - **2 اختبارات** في `src/lib.rs` و**2 اختبارات لمشروع المرحلة** في `src/milestone.rs`.\n"
                "  - **2 اختبارات تكامل** في [`exercises/ex-04-demo/tests/structural.rs`](../exercises/ex-04-demo/tests/structural.rs).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 9 في `ex-04-demo` (2 في `src/lib.rs`، و2 في `src/milestone.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_skips_nested_proc_macro_subcrate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            ex03 = ex_dir / "ex-03-errors-and-macros"
            proc_macro = ex03 / "ex-03-proc-macro"
            (ex03 / "src").mkdir(parents=True)
            (proc_macro / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-errors-and-macros", "ex-03-errors-and-macros/ex-03-proc-macro"]\n',
                encoding="utf-8",
            )
            (ex03 / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex03 / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n",
                encoding="utf-8",
            )
            (proc_macro / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-proc-macro"\nversion = "0.1.0"\nedition = "2024"\n[lib]\nproc-macro = true\n',
                encoding="utf-8",
            )
            (proc_macro / "src" / "lib.rs").write_text("", encoding="utf-8")
            (ex_dir / "README.md").write_text(
                "| `ex-03-errors-and-macros` | 2 اختبارًا |\n",
                encoding="utf-8",
            )
            lvl_readme = root / "level-03-tooling-errors-testing-macros" / "README.md"
            lvl_readme.parent.mkdir(parents=True)
            lvl_readme.write_text(
                "# Level 3\n\n"
                "### مختبر البداية العملي (`exercises` — 2 اختبارًا)\n\n"
                "- [ ] تجتاز جميع الاختبارات الـ 2 في `ex-03-errors-and-macros`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, errors)
            self.assertEqual(errors, [])



class TestExerciseAntiSpoilerGuardrail(unittest.TestCase):
    def _seed_level_and_exercise(
        self,
        root: pathlib.Path,
        level_dir: str,
        exercise_src: str,
        exercise_rs: str,
        lesson_md: str,
        lesson_name: str = "01-lesson.md",
    ) -> None:
        ex_path = root / exercise_src / "lib.rs"
        ex_path.parent.mkdir(parents=True, exist_ok=True)
        ex_path.write_text(exercise_rs, encoding="utf-8")
        md_path = root / level_dir / lesson_name
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(lesson_md, encoding="utf-8")

    def test_detects_positive_spoilers_in_level4_and_level6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-04-concurrency-and-tokio",
                "exercises/ex-04-atomics/src",
                "pub fn block_on_reactor<F: std::future::Future>(_f: F) -> F::Output {\n"
                '    todo!("implement")\n'
                "}\n",
                "# Lesson 4.4\n\n```rust\nfn block_on_reactor() {}\nfn main() {}\n```\n",
                lesson_name="04-async.md",
            )
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                "pub fn escape_html(_s: &str) -> String {\n"
                '    todo!("implement")\n'
                "}\n",
                "# Lesson 6.4\n\n```rust\nfn escape_html(s: &str) -> String { s.into() }\nfn main() {}\n```\n",
                lesson_name="04-xss.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(
                any("level-04-concurrency-and-tokio/04-async.md:3:" in e and "block_on_reactor" in e for e in errors)
            )
            self.assertTrue(
                any("level-06-web-and-application-security/04-xss.md:3:" in e and "escape_html" in e for e in errors)
            )

    def test_exempts_near_miss_blocks_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                'pub fn is_admin_path(_p: &str) -> bool { todo!("implement") }\n',
                "# Lesson 6.6\n\n"
                "```rust\n// ❌ compile-fail near-miss\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust\n// ❌ [runtime] runtime near-miss\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust,compile_fail\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust\n// fn is_admin_path is only mentioned in a comment and string\n"
                "fn main() { let _s = \"fn is_admin_path() {}\"; }\n```\n",
                lesson_name="06-dos.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_ignores_impl_methods_and_non_todo_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                "pub struct Parser;\n"
                "impl Parser {\n"
                '    pub fn parse(_raw: &str) -> bool { todo!("method stub") }\n'
                "}\n\n"
                "pub fn helper_ready(x: usize) -> usize {\n"
                "    x + 1\n"
                "}\n\n"
                'pub fn sanitize_csv_cell(_cell: &str) -> String { todo!("free stub") }\n',
                "# Lesson 6.2\n\n"
                "```rust\n"
                "fn parse(raw: &str) -> bool { !raw.is_empty() }\n"
                "fn helper_ready(x: usize) -> usize { x + 1 }\n"
                "struct Demo;\n"
                "impl Demo {\n"
                "    fn sanitize_csv_cell(&self, s: &str) -> String { s.to_string() }\n"
                "}\n"
                "fn main() { let _ = (parse(\"ok\"), helper_ready(1), Demo.sanitize_csv_cell(\"x\")); }\n"
                "```\n",
                lesson_name="02-auth.md",
            )
            stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-06-web-security" / "src",
                repo_root=root,
            )
            self.assertEqual(set(stubs.keys()), {"sanitize_csv_cell"})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_auto_discovers_all_12_levels_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            expected: list[tuple[str, str]] = []
            for idx in range(1, 13):
                lvl = f"level-{idx:02d}-topic-{idx:02d}"
                ex = f"exercises/ex-{idx:02d}-crate-{idx:02d}/src"
                (root / lvl).mkdir(parents=True)
                (root / ex).mkdir(parents=True)
                expected.append((lvl, ex))
            errors: list[str] = []
            discovered = verify_course.discover_anti_spoiler_level_mappings(root, errors)
            self.assertEqual(errors, [])
            self.assertEqual(discovered, expected)

    def test_reports_orphan_level_and_orphan_exercise_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Paired level 01
            (root / "level-01-foundations").mkdir(parents=True)
            (root / "exercises" / "ex-01-ownership" / "src").mkdir(parents=True)
            # Orphan level 02 (no matching ex-02-*)
            (root / "level-02-orphan").mkdir(parents=True)
            # Orphan exercise crate 03 (no matching level-03-*)
            (root / "exercises" / "ex-03-orphan" / "src").mkdir(parents=True)
            # Paired level 04 missing src/
            (root / "level-04-missing-src").mkdir(parents=True)
            (root / "exercises" / "ex-04-missing-src").mkdir(parents=True)

            errors: list[str] = []
            discovered = verify_course.discover_anti_spoiler_level_mappings(root, errors)
            self.assertEqual(discovered, [("level-01-foundations", "exercises/ex-01-ownership/src")])
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("level-02-orphan" in e and "ex-02-*" in e for e in errors))
            self.assertTrue(any("exercises/ex-03-orphan" in e and "level-03-*" in e for e in errors))
            self.assertTrue(any("exercises/ex-04-missing-src" in e and "src/" in e for e in errors))

    def test_detects_free_fn_spoilers_in_levels_9_to_12(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "level-09-networking-crypto-and-pqc",
                    "exercises/ex-09-constant-time/src",
                    "02-crypto.md",
                    "ct_eq",
                    'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n',
                    "# L9\n\n```rust\nfn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\nfn main() {}\n```\n",
                ),
                (
                    "level-10-os-nostd-and-ebpf",
                    "exercises/ex-10-nostd-mmio/src",
                    "03-seccomp.md",
                    "eval_seccomp_filter",
                    'pub fn eval_seccomp_filter(_arch: u32, _nr: u32) -> bool { todo!("implement") }\n',
                    "# L10\n\n```rust\nfn eval_seccomp_filter(a: u32, n: u32) -> bool { a == n }\nfn main() {}\n```\n",
                ),
                (
                    "level-11-reverse-engineering-and-hardening",
                    "exercises/ex-11-hardening/src",
                    "01-re.md",
                    "rotl32",
                    'pub fn rotl32(_x: u32, _n: u32) -> u32 { todo!("implement") }\n',
                    "# L11\n\n```rust\nfn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\nfn main() {}\n```\n",
                ),
                (
                    "level-12-formal-verification-and-capstone",
                    "exercises/ex-12-invariants/src",
                    "02-kani.md",
                    "safe_midpoint",
                    'pub fn safe_midpoint(_a: u32, _b: u32) -> u32 { todo!("implement") }\n',
                    "# L12\n\n```rust\nfn safe_midpoint(a: u32, b: u32) -> u32 { a + (b - a) / 2 }\nfn main() {}\n```\n",
                ),
            ]
            for lvl, ex_src, lesson_name, _, ex_rs, lesson_md in cases:
                self._seed_level_and_exercise(root, lvl, ex_src, ex_rs, lesson_md, lesson_name=lesson_name)

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 4)
            for lvl, _, lesson_name, fn_name, _, _ in cases:
                self.assertTrue(
                    any(f"{lvl}/{lesson_name}:3:" in e and f"fn {fn_name}" in e for e in errors),
                    f"missing spoiler error for {fn_name} in {errors}",
                )

    def test_detects_type_qualified_impl_method_spoilers_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub struct FixedBuf<const N: usize> { buf: [u8; N], len: usize }\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    pub const fn new() -> Self { Self { buf: [0; N], len: 0 } }\n"
                '    pub fn push_byte(&mut self, _b: u8) -> bool { todo!("implement") }\n'
                "}\n"
                "impl<const N: usize> core::fmt::Write for FixedBuf<N> {\n"
                '    fn write_str(&mut self, _s: &str) -> core::fmt::Result { todo!("implement") }\n'
                "}\n"
            )
            lesson_md = (
                "# Level 10.1\n\n"
                "```rust\n"
                "struct FixedBuf<const N: usize> { buf: [u8; N], len: usize }\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn new() -> Self { Self { buf: [0; N], len: 0 } }\n"
                "    fn push_byte(&mut self, b: u8) -> bool { self.buf[0] = b; true }\n"
                "}\n"
                "impl<const N: usize> core::fmt::Write for FixedBuf<N> {\n"
                "    fn write_str(&mut self, _s: &str) -> core::fmt::Result { Ok(()) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated type sharing the same method names is allowed\n"
                "struct RingLog<const N: usize> { len: usize }\n"
                "impl<const N: usize> RingLog<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { self.len += 1; true }\n"
                "}\n"
                "impl<const N: usize> core::fmt::Write for RingLog<N> {\n"
                "    fn write_str(&mut self, _s: &str) -> core::fmt::Result { Ok(()) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss is exempt\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { true }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss is exempt\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { panic!() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-10-os-nostd-and-ebpf",
                "exercises/ex-10-nostd-mmio/src",
                exercise_rs,
                lesson_md,
                lesson_name="01-no-std.md",
            )
            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-10-nostd-mmio" / "src",
                repo_root=root,
            )
            self.assertEqual(
                set(impl_stubs.keys()),
                {("FixedBuf", "push_byte"), ("FixedBuf", "write_str")},
            )

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("impl FixedBuf::push_byte" in e and "01-no-std.md:3:" in e for e in errors))
            self.assertTrue(any("impl FixedBuf::write_str" in e and "01-no-std.md:3:" in e for e in errors))

    def test_detects_array_typed_todo_stubs_with_semicolon_in_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub fn ct_digest_eq(_a: &[u8; 32], _b: &[u8; 32]) -> bool {\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub fn read_slot<T: Copy, const N: usize>(_table: &[T; N], _idx: usize) -> T {\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub fn hash_block<const N: usize>(_input: &[u8])\n"
                "where\n"
                "    [u8; N]: Sized,\n"
                "{\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub struct CtDigest32([u8; 32]);\n"
                "impl CtDigest32 {\n"
                "    pub fn from_raw(_bytes: [u8; 32]) -> Self {\n"
                '        todo!("implement")\n'
                "    }\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 9.2\n\n"
                "```rust\n"
                "fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
                "fn read_slot<T: Copy, const N: usize>(table: &[T; N], idx: usize) -> T { table[idx] }\n"
                "fn hash_block<const N: usize>(_input: &[u8]) {}\n"
                "struct CtDigest32([u8; 32]);\n"
                "impl CtDigest32 {\n"
                "    fn from_raw(bytes: [u8; 32]) -> Self { Self(bytes) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-09-networking-crypto-and-pqc",
                "exercises/ex-09-constant-time/src",
                exercise_rs,
                lesson_md,
                lesson_name="02-crypto.md",
            )
            free_stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-09-constant-time" / "src",
                repo_root=root,
            )
            self.assertEqual(set(free_stubs.keys()), {"ct_digest_eq", "read_slot", "hash_block"})

            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-09-constant-time" / "src",
                repo_root=root,
            )
            self.assertEqual(set(impl_stubs.keys()), {("CtDigest32", "from_raw")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 4)
            for needle in ("fn ct_digest_eq", "fn read_slot", "fn hash_block", "impl CtDigest32::from_raw"):
                self.assertTrue(any(needle in e for e in errors), f"missing {needle} in {errors}")

    def test_impl_trait_signatures_and_comparisons_do_not_hide_nested_fn_spoilers(self) -> None:
        code = (
            "fn wrapper<T>(x: impl AsRef<[u8; 32]>, _y: T) -> impl Iterator<Item = [u8; 4]>\n"
            "where\n"
            "    T: Clone,\n"
            "{\n"
            "    let a = 1;\n"
            "    let b = 2;\n"
            "    if a < b {\n"
            "        fn leaked_nested_fn(_z: &[u8; 32]) -> bool { true }\n"
            "        let _ = leaked_nested_fn(x.as_ref());\n"
            "    }\n"
            "    struct LocalHelper;\n"
            "    impl LocalHelper {\n"
            "        fn ignored_method(&self) -> usize { 0 }\n"
            "    }\n"
            "    std::iter::empty()\n"
            "}\n"
        )
        extracted = verify_course.extract_free_fn_definitions(code)
        self.assertIn("wrapper", extracted)
        self.assertIn("leaked_nested_fn", extracted)
        self.assertNotIn("ignored_method", extracted)

    def test_detects_trait_method_todo_stubs_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub trait Metric {\n"
                "    fn name(&self) -> &str;\n"
                "    fn label(&self) -> String { self.name().to_string() }\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, _unit: U) -> String\n"
                "    where\n"
                "        Self: Sized,\n"
                "    {\n"
                '        todo!("implement tagged_label")\n'
                "    }\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 2.4\n\n"
                "```rust\n"
                "trait Metric {\n"
                "    fn name(&self) -> &str;\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, unit: U) -> String { format!(\"{}{}\", self.name(), unit) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "struct Counter;\n"
                "impl Metric for Counter {\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, unit: U) -> String { format!(\"{unit}\") }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated trait with same method name is allowed\n"
                "trait Gauge {\n"
                "    fn tagged_label(&self) -> String { String::new() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss is exempt\n"
                "trait Metric {\n"
                "    fn tagged_label(&self) -> String { String::new() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-02-domain-and-abstractions",
                "exercises/ex-02-typestate/src",
                exercise_rs,
                lesson_md,
                lesson_name="04-traits.md",
            )
            trait_stubs = verify_course.collect_exercise_todo_trait_methods(
                root / "exercises" / "ex-02-typestate" / "src",
                repo_root=root,
            )
            self.assertEqual(set(trait_stubs.keys()), {("Metric", "tagged_label")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("trait Metric::tagged_label" in e for e in errors))

    def test_detects_non_todo_broken_stubs_without_common_name_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    pub fn from_non_empty(raw: &str) -> Option<Self> {\n"
                "        // ثابت مكسور عمدًا: يقبل الأسرار الفارغة أو المليئة بالمسافات دون تحقق! أصلحه.\n"
                "        Some(Self(raw.to_string()))\n"
                "    }\n"
                "    pub fn new(raw: &str) -> Self {\n"
                "        // intentionally broken stub\n"
                "        Self(raw.to_string())\n"
                "    }\n"
                "    pub fn len(&self) -> usize { self.0.len() }\n"
                "}\n\n"
                "pub fn zeroize_bytes(buf: &mut [u8]) {\n"
                "    // ثابت مكسور عمدًا: لا يصفّر البايتات!\n"
                "    let _ = buf;\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 5.1\n\n"
                "```rust\n"
                "struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    fn from_non_empty(raw: &str) -> Option<Self> { (!raw.trim().is_empty()).then(|| Self(raw.to_string())) }\n"
                "    fn len(&self) -> usize { self.0.len() }\n"
                "}\n"
                "fn zeroize_bytes(buf: &mut [u8]) { buf.fill(0); }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated type using common names `new` and `len` must NOT trigger false positives\n"
                "struct LocalToken(String);\n"
                "impl LocalToken {\n"
                "    fn new(raw: &str) -> Self { Self(raw.to_string()) }\n"
                "    fn len(&self) -> usize { self.0.len() }\n"
                "}\n"
                "fn main() { let t = LocalToken::new(\"ok\"); assert_eq!(t.len(), 2); }\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss is exempt\n"
                "struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    fn from_non_empty(raw: &str) -> Option<Self> { Some(Self(raw.to_string())) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-05-web-and-databases",
                "exercises/ex-05-web-db/src",
                exercise_rs,
                lesson_md,
                lesson_name="01-cloud.md",
            )
            free_stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-05-web-db" / "src",
                repo_root=root,
            )
            self.assertEqual(set(free_stubs.keys()), {"zeroize_bytes"})

            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-05-web-db" / "src",
                repo_root=root,
            )
            self.assertEqual(set(impl_stubs.keys()), {("EnvSecret", "from_non_empty"), ("EnvSecret", "new")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("impl EnvSecret::from_non_empty" in e for e in errors))
            self.assertTrue(any("fn zeroize_bytes" in e for e in errors))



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



class Level05AntiSpoilerAndDrillHarnessRegressionTests(unittest.TestCase):
    """Verifier guardrails for embedded drill solutions, Lesson 5.3 auth decoupling,
    and maintainer-only regression checks for the 4 Level 5 compiler drills."""

    _REF_DRILL_01 = r"""
mod auth_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait TokenState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}
    pub struct AuthToken<S: TokenState> { subject: String, jti: String, _state: PhantomData<fn() -> S> }
    impl AuthToken<Unverified> {
        pub fn from_raw(subject: &str, jti: &str) -> Self {
            Self { subject: subject.to_string(), jti: jti.to_string(), _state: PhantomData }
        }
        pub fn verify(self, revoked: &[&str]) -> Result<AuthToken<Verified>, &'static str> {
            if self.jti.trim().is_empty() || revoked.contains(&self.jti.as_str()) {
                return Err("token revoked");
            }
            Ok(AuthToken { subject: self.subject, jti: self.jti, _state: PhantomData })
        }
    }
    impl AuthToken<Verified> { pub fn subject(&self) -> &str { &self.subject } }
}
fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
    format!("billing:{}", token.subject())
}
fn main() {
    let revoked = ["jti-stolen-99"];
    let raw = auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");
    let verified = raw.verify(&revoked).unwrap();
    let out = protected_billing_handler(&verified);
    assert_eq!(out, "billing:svc-payments");
    let stolen = auth_gate::AuthToken::from_raw("attacker", "jti-stolen-99");
    assert_eq!(stolen.verify(&revoked).err(), Some("token revoked"));
}
"""

    _REF_DRILL_02 = r"""
use std::sync::{Arc, Mutex};
struct AppState { in_flight: Arc<Mutex<usize>> }
fn mount_shared_state<S: Send + Sync + 'static>(state: S) -> S { state }
fn main() {
    let state = mount_shared_state(AppState { in_flight: Arc::new(Mutex::new(0)) });
    *state.in_flight.lock().unwrap() += 1;
    *state.in_flight.lock().unwrap() += 1;
    assert_eq!(*state.in_flight.lock().unwrap(), 2);
}
"""

    _REF_DRILL_03 = r"""
#[derive(Debug, PartialEq, Eq)]
struct IdempotencyLease { key: String, generation: u64 }
#[derive(Default)]
struct MiniIdemStore { completed: Vec<(String, u64)>, aborted: Vec<(String, u64)> }
impl MiniIdemStore {
    fn begin(&self, key: &str, generation: u64) -> IdempotencyLease {
        IdempotencyLease { key: key.to_string(), generation }
    }
    fn complete(&mut self, lease: IdempotencyLease) {
        self.completed.push((lease.key, lease.generation));
    }
    fn abort(&mut self, lease: IdempotencyLease) {
        self.aborted.push((lease.key, lease.generation));
    }
}
fn process_payment(store: &mut MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded { store.complete(lease); } else { store.abort(lease); }
}
fn main() {
    let mut store = MiniIdemStore::default();
    process_payment(&mut store, "idem-1", 1, true);
    process_payment(&mut store, "idem-2", 2, false);
    assert_eq!(store.completed, vec![("idem-1".to_string(), 1)]);
    assert_eq!(store.aborted, vec![("idem-2".to_string(), 2)]);
}
"""

    _REF_DRILL_04 = r"""
trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }
#[derive(Debug, PartialEq, Eq)]
struct UserRow { name: String }
impl<'r> FromRow<'r> for UserRow {
    fn from_row(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("user:").map(|name| Self { name: name.to_string() })
    }
}
fn fetch_one<T: for<'r> FromRow<'r>>(wire_bytes: &[u8]) -> Option<T> {
    let local_row = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::from_row(&local_row)
}
fn main() {
    let user: Option<UserRow> = fetch_one(b"user:salma");
    assert_eq!(user, Some(UserRow { name: "salma".to_string() }));
    assert_eq!(fetch_one::<UserRow>(b"invalid"), None);
}
"""

    def test_catches_embedded_drill_solutions_and_l05_auth_spoilers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_src = root / "exercises" / "ex-05-web-db" / "src"
            ex05_tests = root / "exercises" / "ex-05-web-db" / "tests"
            l05 = root / "level-05-web-and-databases"
            ex05_src.mkdir(parents=True)
            ex05_tests.mkdir(parents=True)
            l05.mkdir(parents=True)

            (ex05_src / "lib.rs").write_text(
                "fn assert_drill_harness_self_checks() {\n"
                '    let valid_01 = "spoiler";\n'
                "    let _ = valid_01;\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05_tests / "drill_harness.rs").write_text(
                'const valid_02: &str = "spoiler";\n',
                encoding="utf-8",
            )
            ex05_drills = root / "exercises" / "ex-05-web-db" / "drills"
            ex05_drills.mkdir(parents=True, exist_ok=True)
            (ex05_drills / "01_sealed_auth_typestate.rs").write_text(
                "fn protected_billing_handler() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (ex05_drills / "02_send_sync_app_state.rs").write_text(
                "fn mount_shared_state() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (l05 / "03-auth-oauth2-oidc-jwt-paseto.md").write_text(
                "# Lesson 5.3\n\n"
                "```rust\n"
                "fn is_safe_kid(_k: &str) -> bool { true }\n"
                "struct JwksCache;\n"
                "impl JwksCache { fn resolve_with_refresh(&mut self) {} }\n"
                "struct RevocationStore;\n"
                "fn protected_billing_handler() {}\n"
                "fn mount_shared_state() {}\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            verify_course.verify_cross_level_drill_anti_spoilers(root, errors)
            for needle in (
                "valid_01",
                "valid_02",
                "assert_drill_harness_self_checks",
                "`JwksCache`",
                "`validate_safe_kid`",
                "`JwksCache::resolve_and_pin_alg`",
                "`JtiRevocationStore`",
                "`protected_billing_handler`",
                "`mount_shared_state`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle!r} in errors, got: {errors}",
                )

    def test_real_repo_level_05_passes_anti_spoiler_and_l53_prose_drift(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(repo_root, errors)
        self.assertEqual(errors, [])

        drift_errors: list[str] = []
        verify_course.verify_lesson_prose_symbol_drift(
            repo_root,
            drift_errors,
            level_mappings=[
                ("level-05-web-and-databases", "exercises/ex-05-web-db/src")
            ],
        )
        self.assertEqual(drift_errors, [])

    def test_maintainer_level_05_drill_reference_solutions_compile_and_verify_harness(
        self,
    ) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        engine_path = (
            repo_root
            / "exercises"
            / "ex-05-web-db"
            / "tests"
            / "drill_engine"
            / "mod.rs"
        )
        self.assertTrue(engine_path.is_file(), f"missing drill engine at {engine_path}")

        refs = {
            "01_sealed_auth_typestate.rs": self._REF_DRILL_01,
            "02_send_sync_app_state.rs": self._REF_DRILL_02,
            "03_oneshot_idempotency_lease.rs": self._REF_DRILL_03,
            "04_hrtb_from_row_lifetime.rs": self._REF_DRILL_04,
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            # 1. Every reference solution compiles cleanly under Rust 2024 -D warnings and passes.
            for fname, src in refs.items():
                src_file = tmp_path / fname
                bin_file = tmp_path / fname.removesuffix(".rs")
                src_file.write_text(src, encoding="utf-8")
                comp = subprocess.run(
                    [
                        "rustc",
                        "--edition",
                        "2024",
                        "-D",
                        "warnings",
                        str(src_file),
                        "-o",
                        str(bin_file),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    comp.returncode,
                    0,
                    f"reference solution {fname} failed to compile:\n{comp.stderr}",
                )
                run = subprocess.run(
                    [str(bin_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    run.returncode,
                    0,
                    f"reference solution {fname} failed at runtime:\n{run.stderr}",
                )

            # 2. Verify drill_engine (single `ex_guard_kit::ParsedSource` AST verifier)
            #    via an offline, locked Cargo package on Rust 2024 sharing `exercises/target`.
            driver_pkg = tmp_path / "driver_pkg"
            (driver_pkg / "src").mkdir(parents=True)
            guard_kit_path = (repo_root / "exercises" / "ex-guard-kit").resolve()
            guard_kit_toml = str(guard_kit_path).replace("\\", "\\\\")
            (driver_pkg / "Cargo.toml").write_text(
                "[package]\n"
                'name = "ex-05-drill-regression-driver"\n'
                'version = "0.1.0"\n'
                'edition = "2024"\n\n'
                "[dependencies]\n"
                f'ex-guard-kit = {{ path = "{guard_kit_toml}" }}\n',
                encoding="utf-8",
            )

            # Derive a locked `Cargo.lock` from `exercises/Cargo.lock` containing the exact
            # reachable closure of `ex-guard-kit` plus the temporary driver package.
            ws_lock_path = repo_root / "exercises" / "Cargo.lock"
            self.assertTrue(ws_lock_path.is_file(), f"missing lockfile at {ws_lock_path}")
            ws_lock_data = verify_course.tomllib.loads(ws_lock_path.read_text(encoding="utf-8"))
            pkgs_by_key: dict[tuple[str, str], dict] = {}
            pkgs_by_name: dict[str, list[dict]] = {}
            for pkg in ws_lock_data.get("package", []):
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
                    pkgs_by_key[(pkg["name"], pkg["version"])] = pkg
                    pkgs_by_name.setdefault(pkg["name"], []).append(pkg)
            reachable: dict[tuple[str, str], dict] = {}
            root_entries = pkgs_by_name.get("ex-guard-kit", [])
            stack: list[tuple[str, str]] = [
                (e["name"], e["version"]) for e in root_entries
            ]
            while stack:
                key = stack.pop()
                if key in reachable or key not in pkgs_by_key:
                    continue
                pkg_entry = pkgs_by_key[key]
                reachable[key] = pkg_entry
                for dep in pkg_entry.get("dependencies", []):
                    parts = dep.split()
                    dep_name = parts[0]
                    if len(parts) >= 2:
                        dep_key = (dep_name, parts[1])
                        if dep_key in pkgs_by_key and dep_key not in reachable:
                            stack.append(dep_key)
                    else:
                        for cand in pkgs_by_name.get(dep_name, []):
                            dep_key = (cand["name"], cand["version"])
                            if dep_key not in reachable:
                                stack.append(dep_key)
            reachable[("ex-05-drill-regression-driver", "0.1.0")] = {
                "name": "ex-05-drill-regression-driver",
                "version": "0.1.0",
                "dependencies": ["ex-guard-kit"],
            }
            reachable_name_counts: dict[str, int] = {}
            for name, _ver in reachable:
                reachable_name_counts[name] = reachable_name_counts.get(name, 0) + 1
            lock_lines = [
                "# This file is automatically @generated by Cargo.",
                "# It is not intended for manual editing.",
                f"version = {ws_lock_data.get('version', 4)}",
                "",
            ]
            for key in sorted(reachable):
                pkg_entry = reachable[key]
                lock_lines.append("[[package]]")
                lock_lines.append(f'name = "{pkg_entry["name"]}"')
                lock_lines.append(f'version = "{pkg_entry["version"]}"')
                if "source" in pkg_entry:
                    lock_lines.append(f'source = "{pkg_entry["source"]}"')
                if "checksum" in pkg_entry:
                    lock_lines.append(f'checksum = "{pkg_entry["checksum"]}"')
                if pkg_entry.get("dependencies"):
                    lock_lines.append("dependencies = [")
                    for dep in pkg_entry["dependencies"]:
                        dep_parts = dep.split()
                        if len(dep_parts) >= 2 and reachable_name_counts.get(dep_parts[0], 0) == 1:
                            lock_lines.append(f' "{dep_parts[0]}",')
                        else:
                            lock_lines.append(f' "{dep}",')
                    lock_lines.append("]")
                lock_lines.append("")
            (driver_pkg / "Cargo.lock").write_text("\n".join(lock_lines), encoding="utf-8")

            engine_path_escaped = str(engine_path).replace("\\", "\\\\")
            (driver_pkg / "src" / "main.rs").write_text(
                f'#[path = "{engine_path_escaped}"]\n'
                "mod drill_engine;\n\n"
                "fn main() {\n"
                "    drill_engine::assert_drill_harness_self_checks();\n"
                f'    let r01 = r###"{self._REF_DRILL_01}"###;\n'
                f'    let r02 = r###"{self._REF_DRILL_02}"###;\n'
                f'    let r03 = r###"{self._REF_DRILL_03}"###;\n'
                f'    let r04 = r###"{self._REF_DRILL_04}"###;\n'
                '    assert!(drill_engine::verify_drill_source_invariants("01_sealed_auth_typestate.rs", r01).is_ok());\n'
                '    let b01 = r01.replace("pub struct Verified(());", "pub struct Verified(pub ());");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("01_sealed_auth_typestate.rs", &b01).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("02_send_sync_app_state.rs", r02).is_ok());\n'
                '    let b02 = r02.replace("S: Send + Sync + \'static", "S");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("02_send_sync_app_state.rs", &b02).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", r03).is_ok());\n'
                '    let b03 = r03.replace("#[derive(Debug, PartialEq, Eq)]", "#[derive(Debug, Clone, PartialEq, Eq)]");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("03_oneshot_idempotency_lease.rs", &b03).is_err());\n'
                '    assert!(drill_engine::verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", r04).is_ok());\n'
                '    let b04 = r04.replace("fn fetch_one<T: for<\'r> FromRow<\'r>>(wire_bytes: &[u8]) -> Option<T>", "fn fetch_one<\'a, T: FromRow<\'a>>(wire_bytes: &[u8]) -> Option<T>");\n'
                '    assert!(drill_engine::verify_drill_source_invariants("04_hrtb_from_row_lifetime.rs", &b04).is_err());\n'
                "}\n",
                encoding="utf-8",
            )

            cargo_env = dict(verify_course.os.environ)
            cargo_env["CARGO_TARGET_DIR"] = str((repo_root / "exercises" / "target").resolve())
            cargo_env["RUSTFLAGS"] = "-D warnings"
            run_drv = subprocess.run(
                [
                    "cargo",
                    "run",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(driver_pkg / "Cargo.toml"),
                ],
                env=cargo_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if run_drv.returncode != 0:
                stderr_lower = run_drv.stderr.lower()
                is_cold_cache_offline = any(
                    marker in stderr_lower
                    for marker in (
                        "no matching package named",
                        "attempting to make an http request, but --offline was specified",
                        "can't be built offline",
                        "failed to select a version",
                    )
                )
                if is_cold_cache_offline:
                    self.fail(
                        "offline locked Cargo harness regression driver failed due to a cold "
                        "Cargo cache. Pre-fetch locked workspace crates first by running:\n"
                        "  cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                        f"Original stderr:\n{run_drv.stderr}"
                    )
            self.assertEqual(
                run_drv.returncode,
                0,
                f"offline locked Cargo harness regression driver failed:\n{run_drv.stderr}",
            )

    def test_verify_no_exercise_test_fallback_engines_rejects_cfg_not_test_and_standalone_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tests_dir = root / "exercises" / "ex-05-web-db" / "tests"
            tests_dir.mkdir(parents=True)

            # Clean test file with #[cfg(not(test))] only inside a raw string fixture passes
            (tests_dir / "drill_harness.rs").write_text(
                'const FIXTURE: &str = r#"#[cfg(not(test))] mod decoy {}"#;\n'
                "#[test]\nfn ok() {}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Synthetic #[cfg(not(test))] fallback module is rejected
            bad_mod = tests_dir / "drill_engine" / "mod.rs"
            bad_mod.parent.mkdir(parents=True)
            bad_mod.write_text(
                "#[cfg(not(test))]\nmod fallback_engine {}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("exercise-test-fallback lint", bad_errors[0])

            # Synthetic standalone_fallback module is rejected
            bad_mod.write_text(
                "mod standalone_fallback {}\n",
                encoding="utf-8",
            )
            bad_errors2: list[str] = []
            verify_course.verify_no_exercise_test_fallback_engines(root, bad_errors2)
            self.assertEqual(len(bad_errors2), 1, bad_errors2)
            self.assertIn("standalone_fallback", bad_errors2[0])



class TestLoomDiscoveryAndStarterFail(unittest.TestCase):
    def _setup_loom_workspace(self, root: pathlib.Path) -> None:
        ex_dir = root / "exercises"
        ex_dir.mkdir(parents=True)
        (ex_dir / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["ex-04-atomics", "ex-01-basic"]\nresolver = "3"\n',
            encoding="utf-8",
        )
        loom_crate = ex_dir / "ex-04-atomics"
        loom_crate.mkdir()
        (loom_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
            "[target.'cfg(loom)'.dev-dependencies]\nloom = \"0.7\"\n",
            encoding="utf-8",
        )
        basic_crate = ex_dir / "ex-01-basic"
        basic_crate.mkdir()
        (basic_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-basic"\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )

    def test_discover_loom_exercise_crates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)
            found = verify_course.discover_loom_exercise_crates(root)
            self.assertEqual([pkg for pkg, _ in found], ["ex-04-atomics"])

    def test_verify_starter_tests_fail_runs_loom_profile_and_records_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)
            calls: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                calls.append((list(cmd), kwargs.get("env")))
                if "--profile" in cmd and "loom" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="test result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 0 filtered out\n",
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertEqual(errors, [])
            self.assertEqual(stats.starter_tests_failed, 10)
            self.assertEqual(stats.starter_loom_tests_failed, 4)
            self.assertEqual(len(calls), 2)
            loom_cmd, loom_env = calls[1]
            self.assertNotIn("--release", loom_cmd)
            profile_idx = loom_cmd.index("--profile")
            self.assertEqual(loom_cmd[profile_idx + 1], "loom")
            self.assertIn("ex-04-atomics", loom_cmd)
            self.assertIsNotNone(loom_env)
            assert loom_env is not None
            self.assertIn("--cfg loom", loom_env["RUSTFLAGS"])

    def test_verify_starter_tests_fail_rejects_passing_loom_starter_test(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "--profile" in cmd and "loom" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout=(
                            "test loom_tests::loom_counter ... ok\n"
                            "test result: FAILED. 1 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out\n"
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertTrue(
                any("cfg(loom)" in e and "1 passed" in e for e in errors),
                errors,
            )

    def test_verify_starter_tests_fail_handles_loom_sigabrt_via_per_test_exact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "--list" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=(
                            "loom_tests::loom_a: test\n"
                            "loom_tests::loom_b: test\n"
                            "other::regular_unit: test\n"
                        ),
                        stderr="",
                    )
                if "--exact" in cmd:
                    return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="SIGABRT")
                if "--profile" in cmd and "loom" in cmd:
                    return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="SIGABRT")
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertEqual(errors, [])
            self.assertEqual(stats.starter_loom_tests_failed, 2)

    def test_exercises_cargo_toml_defines_loom_profile_with_ast_opt_level_zero(self) -> None:
        import tomllib

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        manifest_path = repo_root / "exercises" / "Cargo.toml"
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))

        loom_profile = data.get("profile", {}).get("loom")
        self.assertIsInstance(loom_profile, dict, "exercises/Cargo.toml must define [profile.loom]")
        self.assertEqual(loom_profile.get("inherits"), "release")

        pkg_overrides = loom_profile.get("package", {})
        for crate in ("ex-guard-kit", "syn", "quote", "proc-macro2"):
            self.assertIn(
                crate,
                pkg_overrides,
                f"[profile.loom.package.{crate}] override missing in exercises/Cargo.toml",
            )
            self.assertEqual(
                pkg_overrides[crate].get("opt-level"),
                0,
                f"[profile.loom.package.{crate}] must set opt-level = 0",
            )

    def test_verify_starter_tests_fail_loom_timeout_reports_profile_loom(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._setup_loom_workspace(root)

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "--profile" in cmd and "loom" in cmd:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=300)
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 10 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_starter_tests_fail(root, stats, errors)

            self.assertTrue(
                any("cargo test --profile loom timed out after 300s" in e for e in errors),
                errors,
            )



class TestRawStringEmbeddedDrillDetector(unittest.TestCase):
    def test_rejects_compilable_raw_string_drill_solution_under_arbitrary_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\nfn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n        let sneaky = r#"\n'
                "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\n"
                "fn main() { assert_eq!(solve_demo_widget(1), 2); }\n"
                '"#;\n        let _ = sneaky;\n    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("compiles cleanly" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

    def test_allows_non_compiling_driver_and_rejects_valid_drill_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "pub fn solve_demo_widget(x: u32) -> u32 { x }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                'const DRIVER: &str = r#"\n'
                "fn main() { assert_eq!(drill_01::solve_demo_widget(1), 2); }\n"
                '"#;\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

            (src_dir / "lib.rs").write_text(
                'fn t() { let valid_drill01 = "x"; let _ = valid_drill01; }\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(any("valid_drill01" in e for e in errors), errors)

    def test_rejects_compilable_raw_string_drill_solution_in_exercise_tests_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            tests_dir = root / "exercises" / "ex-09-demo" / "tests"
            drills_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\nfn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            (tests_dir / "drill_harness.rs").write_text(
                '#[test]\nfn hidden_in_tests() {\n    let sneaky = r#"\n'
                "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\n"
                "fn main() { assert_eq!(solve_demo_widget(1), 2); }\n"
                '"#;\n    let _ = sneaky;\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-09-demo/tests/drill_harness.rs" in e
                    and "compiles cleanly" in e
                    and "solve_demo_widget" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_concat_macro_and_single_line_embedded_drill_solutions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\n"
                "fn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            # 1) concat!(...) working solution must be caught
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let snippet = concat!(\n'
                '            "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\\n",\n'
                '            "fn main() { assert_eq!(solve_demo_widget(1), 2); }\\n",\n'
                '        );\n'
                '        let _ = snippet;\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("concat!(...)" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

            # 2) Single-line string literal working solution must be caught
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let one_line = "fn solve_demo_widget(x: u32) -> u32 { x + 1 } fn main() { assert_eq!(solve_demo_widget(1), 2); }";\n'
                '        let _ = one_line;\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("string literal" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

            # 3) Commented-out concat! and single-line strings must be skipped
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        // let one_line = "fn solve_demo_widget(x: u32) -> u32 { x } fn main() {}";\n'
                '        /* let c = concat!("fn solve_demo_widget(x: u32) -> u32 { x }", "fn main() {}"); */\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_nostd_library_drill_without_fn_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-10-demo" / "drills"
            src_dir = root / "exercises" / "ex-10-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_nostd_lib.rs").write_text(
                "#![no_std]\n"
                "pub struct TinyLog;\n"
                "pub fn format_boot_tag(_out: &mut TinyLog, _cpu: u8) {}\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let leaked = r#"\n'
                "#![no_std]\n"
                "pub struct TinyLog;\n"
                "pub fn format_boot_tag(_out: &mut TinyLog, _cpu: u8) {}\n"
                '"#;\n        let _ = leaked;\n    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "--crate-type lib" in e
                    and "compiles cleanly" in e
                    and "TinyLog" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_generalized_drill_solution_binding_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-12-demo" / "drills"
            src_dir = root / "exercises" / "ex-12-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample.rs").write_text(
                "fn check_inv() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    const drill02_valid: &str = \"stub\";\n"
                "    static drill04_helper_derive_ok: &str = \"stub\";\n"
                "    fn t() {\n"
                "        let valid_drill_02_idioms = [\"stub\"];\n"
                "        for valid_04 in valid_drill_02_idioms {\n"
                "            let _ = (valid_04, drill02_valid, drill04_helper_derive_ok);\n"
                "        }\n"
                "        // let valid_09 = \"commented out\";\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            for needle in (
                "`drill02_valid`",
                "`drill04_helper_derive_ok`",
                "`valid_drill_02_idioms`",
                "`valid_04`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle} in errors, got: {errors}",
                )
            self.assertFalse(any("valid_09" in e for e in errors), errors)

    def test_embedded_src_todo_solution_lint_rejects_compiling_solutions_and_allows_fragments(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            tests_dir = root / "exercises" / "ex-09-demo" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                '    todo!("implement constant-time digest check")\n'
                "}\n",
                encoding="utf-8",
            )
            test_rs = tests_dir / "structural.rs"
            # 1) Compiling working solution in a non-negative binding must be rejected.
            test_rs.write_text(
                "fn self_test() {\n"
                '    let safe_cases = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "            let mut diff = 0u8;\n"
                "            for i in 0..32 { diff |= a[i] ^ b[i]; }\n"
                "            std::hint::black_box(diff) == 0\n"
                "        }\n"
                '    "#];\n'
                "    let _ = safe_cases;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, bad_errors)
            self.assertTrue(
                any(
                    "embedded-src-solution lint" in e and "ct_verify_digest" in e
                    for e in bad_errors
                ),
                bad_errors,
            )

            # 2) Negative bypass fixtures and minimal non-compiling AST fragments must pass.
            test_rs.write_text(
                "fn self_test() {\n"
                '    let ct_unsafe = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
                '    "#];\n'
                '    let safe_cases = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "            let mut acc = stub_init();\n"
                "            for i in stub_range() { acc |= a[i] ^ b[i]; }\n"
                "            stub_finalize(std::hint::black_box(acc))\n"
                "        }\n"
                '    "#];\n'
                "    let _ = (ct_unsafe, safe_cases);\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_legacy_src_todo_allowlist_removed_and_ex11_compiling_fixture_rejected(
        self,
    ) -> None:
        from verifier import exercise_checks

        self.assertFalse(
            hasattr(exercise_checks, "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST"),
            "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST must be retired",
        )
        self.assertFalse(
            hasattr(verify_course, "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST"),
            "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST must not be exported on verify_course",
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src_dir = root / "exercises" / "ex-11-hardening" / "src"
            tests_dir = root / "exercises" / "ex-11-hardening" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub fn verify_pinned_fingerprint(_expected: &[u8], _received: &[u8]) -> bool {\n"
                '    todo!("implement constant-time fingerprint verification")\n'
                "}\n",
                encoding="utf-8",
            )
            (tests_dir / "hardening_structural.rs").write_text(
                "fn self_test() {\n"
                '    let valid_fingerprint = r#"\n'
                "        pub fn verify_pinned_fingerprint(expected: &[u8], received: &[u8]) -> bool {\n"
                "            if expected.len() != received.len() {\n"
                "                return false;\n"
                "            }\n"
                "            let mut diff = 0u8;\n"
                "            for (&a, &b) in expected.iter().zip(received.iter()) {\n"
                "                diff |= a ^ b;\n"
                "            }\n"
                "            std::hint::black_box(diff) == 0\n"
                "        }\n"
                '    "#;\n'
                "    let _ = valid_fingerprint;\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "embedded-src-solution lint" in e and "verify_pinned_fingerprint" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_format_template_valid_cases_partial_fragment_and_negative_binding_spoilers_in_tests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-06-demo" / "drills"
            tests_dir = root / "exercises" / "ex-06-demo" / "tests"
            drills_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (drills_dir / "01_main_drill.rs").write_text(
                "pub trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Option<T> { let _ = raw; None }\n"
                "pub fn evaluate_mutation_policy(ok: bool) -> bool { ok }\n"
                "pub fn process_payment(ok: bool) -> bool { ok }\n"
                "pub fn authorize_and_bill(ok: bool) -> bool { ok }\n"
                "#[cfg(not(test))]\n"
                "fn main() { let _ = evaluate_mutation_policy(true); }\n",
                encoding="utf-8",
            )
            test_rs = tests_dir / "drill_guards.rs"

            # 1) format!(...) template with escaped braces and HRTB generic fn body
            test_rs.write_text(
                "fn self_check() {\n"
                '    let call_expr = "T::from_row(&local_row)";\n'
                "    let sample = format!(\n"
                '        r#"\n'
                "        pub trait FromRow<'r>: Sized {{ fn from_row(raw: &'r str) -> Option<Self>; }}\n"
                "        pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Option<T> {{\n"
                "            let local_row = String::from_utf8(raw.to_vec()).ok()?;\n"
                "            {call_expr}\n"
                "        }}\n"
                '        "#\n'
                "    );\n"
                "    let _ = sample;\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-06-demo/tests/drill_guards.rs" in e
                    and "`format!(...)` template" in e
                    and "fetch_one" in e
                    and "learner-facing tests/" in e
                    for e in errors
                ),
                errors,
            )

            # 2) Array/tuple fixture table (`valid_cases`) without `fn main()` when drill defines `fn main()`
            test_rs.write_text(
                "fn self_check() {\n"
                "    let valid_cases = [\n"
                '        ("01_main_drill.rs", r#"\n'
                "        pub fn evaluate_mutation_policy(ok: bool) -> bool {\n"
                "            if ok { true } else { false }\n"
                "        }\n"
                '        "#),\n'
                "    ];\n"
                "    let _ = valid_cases;\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-06-demo/tests/drill_guards.rs" in e
                    and "evaluate_mutation_policy" in e
                    and "learner-facing tests/" in e
                    for e in errors
                ),
                errors,
            )

            # 3) Non-compiling partial fragment embedding a real drill function body
            test_rs.write_text(
                "fn self_check() {\n"
                '    let fragment = r#"\n'
                "    pub fn process_payment(ok: bool) -> bool {\n"
                "        let lease = undefined_stub_lease();\n"
                "        if ok { complete(lease) } else { abort(lease) }\n"
                "    }\n"
                '    "#;\n'
                "    let _ = fragment;\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-06-demo/tests/drill_guards.rs" in e
                    and "process_payment" in e
                    and "non-stub drill function body" in e
                    and "learner-facing tests/" in e
                    for e in errors
                ),
                errors,
            )

            # 4) Negative-fixture binding embedding a real body for another drill function
            test_rs.write_text(
                "fn self_check() {\n"
                '    let drill01_pub_field_bypass = r#"\n'
                "    pub fn authorize_and_bill(ok: bool) -> bool {\n"
                "        let v = verify(ok);\n"
                "        protected(v)\n"
                "    }\n"
                '    "#;\n'
                "    let _ = drill01_pub_field_bypass;\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-06-demo/tests/drill_guards.rs" in e
                    and "authorize_and_bill" in e
                    and "learner-facing tests/" in e
                    for e in errors
                ),
                errors,
            )

            # 5) Legitimate negative bypass and synthetic fixtures with empty / todo!() stubs pass
            test_rs.write_text(
                "fn self_check() {\n"
                "    let tampering_cases = [\n"
                '        ("01_main_drill.rs", r#"\n'
                "        pub fn authorize_and_bill(_ok: bool) -> bool { todo!() }\n"
                "        pub fn process_payment(_ok: bool) -> bool {}\n"
                '        "#),\n'
                "    ];\n"
                "    let valid_cases = [\n"
                '        ("01_main_drill.rs", r#"\n'
                "        pub fn evaluate_mutation_policy(ok: bool) -> bool {\n"
                "            match ok { true => todo!(), false => todo!() }\n"
                "        }\n"
                '        "#),\n'
                "    ];\n"
                '    let call_expr = "T::from_row(todo!())";\n'
                "    let sample = format!(\n"
                '        r#"pub fn fetch_one<T: for<\'r> FromRow<\'r>>(_raw: &[u8]) -> Option<T> {{ let _ = {call_expr}; todo!() }}"#\n'
                "    );\n"
                "    let _ = (tampering_cases, valid_cases, sample);\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])



class TestAntiSpoilerParserFixes(unittest.TestCase):
    def test_collects_extern_abi_stubs_and_ignores_extern_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_dir = pathlib.Path(td)
            (src_dir / "ffi.rs").write_text(
                'unsafe extern "C" {\n'
                "    safe fn imported_c_fn(x: i32) -> i32;\n"
                "}\n"
                'pub extern "C" fn stub_safe_abi(x: i32) -> i32 {\n'
                "    // قيمة حارسة مكسورة عمدًا\n"
                "    x\n"
                "}\n"
                'pub unsafe extern "C" fn stub_unsafe_abi(x: i32) -> i32 {\n'
                "    todo!()\n"
                "}\n"
                "pub extern fn stub_bare_extern() {\n"
                "    unimplemented!()\n"
                "}\n",
                encoding="utf-8",
            )
            stubs = verify_course.collect_exercise_todo_free_fns(src_dir)
            self.assertEqual(
                set(stubs.keys()),
                {"stub_safe_abi", "stub_unsafe_abi", "stub_bare_extern"},
            )

    def test_detects_const_fn_panic_stubs_without_flagging_test_injection_panics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_dir = pathlib.Path(td)
            (src_dir / "handles.rs").write_text(
                "pub struct Handle;\n"
                "impl Handle {\n"
                "    pub const fn as_raw(&self) -> usize {\n"
                '        panic!("غير مُنفَّذ بعد")\n'
                "    }\n"
                "    pub const fn tag_mask(&self) -> usize {\n"
                '        panic!("not yet implemented")\n'
                "    }\n"
                "    pub fn test_helper(&self) {\n"
                "        // not yet implemented in comment only\n"
                '        panic!("ذعر محقون اختباريًا داخل بوابة FFI");\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            stubs = verify_course.collect_exercise_todo_impl_methods(src_dir)
            self.assertIn(("Handle", "as_raw"), stubs)
            self.assertIn(("Handle", "tag_mask"), stubs)
            self.assertNotIn(("Handle", "test_helper"), stubs)



class TestDrillHeaderLiteralHintGuard(unittest.TestCase):
    def test_rejects_literal_solution_bounds_in_leading_header_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-02-typestate" / "drills"
            drills_dir.mkdir(parents=True)
            tmp_dir = root / "tmp"
            tmp_dir.mkdir()

            bad_where = drills_dir / "02_bad_where.rs"
            bad_where.write_text(
                "//! تدريب 02 — توافق كائنات السمات مع `where Self: Sized` (`E0038`).\n"
                "trait Metric { fn fmt_with<T>(&self, v: T); }\n"
                "fn take(_m: &dyn Metric) {}\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors: list[str] = []
            verify_course.verify_drill_file(bad_where, root, tmp_dir, stats, errors)
            self.assertTrue(any("where Self: Sized" in e for e in errors), errors)
            self.assertEqual(stats.drills_ok, 0)

            bad_hrtb = drills_dir / "05_bad_hrtb.rs"
            bad_hrtb.write_text(
                "//! تدريب 05 — أصلح التوقيع باستخدام قيد `for<'a> SliceValidator<'a>` (`E0597`).\n"
                "fn main() { let r; { let x = 1; r = &x; } let _ = r; }\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors = []
            verify_course.verify_drill_file(bad_hrtb, root, tmp_dir, stats, errors)
            self.assertTrue(any("drill-header anti-spoiler lint" in e for e in errors), errors)
            self.assertEqual(stats.drills_ok, 0)

            clean_drill = drills_dir / "02_clean.rs"
            clean_drill.write_text(
                "//! تدريب 02 — توافق كائنات السمات (`Dyn-Compatibility` / `E0038`).\n\n"
                "// where Self: Sized in body comment is ignored\n"
                "trait Metric { fn fmt_with<T>(&self, v: T); }\n"
                "fn take(_m: &dyn Metric) {}\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            stats = verify_course.Stats()
            errors = []
            verify_course.verify_drill_file(clean_drill, root, tmp_dir, stats, errors)
            self.assertEqual(errors, [])
            self.assertEqual(stats.drills_ok, 1)



class TestLevel09StructuralAntiSpoilers(unittest.TestCase):
    def _write_l09_lesson(self, root: pathlib.Path, name: str, body: str) -> None:
        l9 = root / "level-09-networking-crypto-and-pqc"
        l9.mkdir(parents=True, exist_ok=True)
        (l9 / name).write_text(body, encoding="utf-8")

    def test_detects_renamed_tokens_and_elf64_and_drill_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills = root / "exercises" / "ex-09-constant-time" / "drills"
            drills.mkdir(parents=True)
            (drills / "03_tlv.rs").write_text(
                "struct TlvSlice<'a>(&'a [u8]);\n", encoding="utf-8"
            )
            self._write_l09_lesson(
                root,
                "02b-demo.md",
                "```rust\n"
                "struct RenamedClaims<'a> { iss: &'a str, aud: &'a str, exp: u64, nbf: Option<u64>, iat: Option<u64> }\n"
                "struct RenamedPolicy { leeway_secs: u64, max_token_age_secs: u64 }\n"
                "```\n",
            )
            self._write_l09_lesson(
                root,
                "05-demo.md",
                "```rust\n"
                "struct RenamedBinary { e_type: u16, phoff: u64, phentsize: u16, phnum: u16 }\n"
                "```\n",
            )
            self._write_l09_lesson(
                root,
                "01-demo.md",
                "```rust,compile_fail\n"
                "// E0515\n"
                "fn bad(raw: &[u8]) -> &[u8] { let v = raw.to_vec(); &v[..1] }\n"
                "```\n",
            )
            self._write_l09_lesson(
                root,
                "02-demo.md",
                "```rust\n"
                "use std::fmt;\n"
                "struct MyKey([u8; 32]);\n"
                'impl fmt::Debug for MyKey { fn fmt(&self, f: &mut fmt::Formatter<\'_>) -> fmt::Result { f.write_str("[REDACTED]") } }\n'
                "```\n",
            )
            errors: list[str] = []
            verify_course.verify_level09_structural_anti_spoilers(root, errors)
            self.assertTrue(any("tokens.rs" in e for e in errors), errors)
            self.assertTrue(any("binary_vm.rs" in e for e in errors), errors)
            self.assertTrue(any("03_zero_copy_tlv_lifetime.rs" in e for e in errors), errors)
            self.assertTrue(any("04_secret_redaction_no_clone.rs" in e for e in errors), errors)

    def test_allows_orthogonal_level09_examples(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_l09_lesson(
                root,
                "02b-clean.md",
                "```rust\n"
                "struct CapabilityLease<'a> { principal: &'a str, scope: &'a str, expires_at: u64 }\n"
                "struct FirmwareHeader { magic: [u8; 4], section_offset: u64, section_count: u16 }\n"
                "```\n",
            )
            errors: list[str] = []
            verify_course.verify_level09_structural_anti_spoilers(root, errors)
            self.assertEqual(errors, [])



class TestCrossLevelPermanentGuardrails(unittest.TestCase):
    def test_verify_drill_harness_guard_coverage_pass_and_fail(self) -> None:
        from verifier import exercise_checks

        self.assertFalse(
            hasattr(exercise_checks, "_DRILL_BINARY_HARNESS_ALLOWLIST"),
            "_DRILL_BINARY_HARNESS_ALLOWLIST must be retired",
        )
        self.assertFalse(
            hasattr(verify_course, "_DRILL_BINARY_HARNESS_ALLOWLIST"),
            "_DRILL_BINARY_HARNESS_ALLOWLIST must not be exported on verify_course",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 1) Crate with add_lib_with_driver_contract -> passes
            ex1 = root / "exercises" / "ex-01-contract-driver"
            (ex1 / "drills").mkdir(parents=True)
            (ex1 / "src").mkdir(parents=True)
            (ex1 / "drills" / "01_demo.rs").write_text("#![crate_type = \"lib\"]\n", encoding="utf-8")
            (ex1 / "src" / "lib.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").add_lib_with_driver_contract(c, \"c\", true, \"\").run(); }\n",
                encoding="utf-8",
            )
            # 2) Crate with add_lib_with_driver -> passes
            ex2 = root / "exercises" / "ex-02-driver"
            (ex2 / "drills").mkdir(parents=True)
            (ex2 / "tests").mkdir(parents=True)
            (ex2 / "drills" / "01_demo.rs").write_text("#![crate_type = \"lib\"]\n", encoding="utf-8")
            (ex2 / "tests" / "drills.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").add_lib_with_driver(\"01_demo.rs\", \"c\", true, \"\").run(); }\n",
                encoding="utf-8",
            )
            # 3) Crate with compile_and_run_driver -> passes
            ex3 = root / "exercises" / "ex-03-custom"
            (ex3 / "drills").mkdir(parents=True)
            (ex3 / "tests").mkdir(parents=True)
            (ex3 / "drills" / "01_demo.rs").write_text("#![crate_type = \"lib\"]\n", encoding="utf-8")
            (ex3 / "tests" / "drills.rs").write_text(
                "fn t() { let _ = DrillSuite::compile_and_run_driver(d, \"n\", \"\", &[]); }\n",
                encoding="utf-8",
            )

            pass_errors: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, pass_errors)
            self.assertEqual(pass_errors, [])

            # 4) ex-10-nostd-mmio with legacy with_source_guard + add_binary_contract -> now fails (zero exemptions)
            ex10 = root / "exercises" / "ex-10-nostd-mmio"
            (ex10 / "drills").mkdir(parents=True)
            (ex10 / "src").mkdir(parents=True)
            (ex10 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex10 / "src" / "lib.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").with_source_guard(g).add_binary_contract(c).run(); }\n",
                encoding="utf-8",
            )
            fail_ex10_legacy: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, fail_ex10_legacy)
            self.assertTrue(
                any("exercises/ex-10-nostd-mmio" in e and "drill-stub-guard lint" in e for e in fail_ex10_legacy),
                fail_ex10_legacy,
            )
            self.assertTrue(
                any("exercises/ex-10-nostd-mmio" in e and "drill-binary-harness lint" in e for e in fail_ex10_legacy),
                fail_ex10_legacy,
            )

            # 5) Crate with ONLY with_source_guard -> fails (no driver isolation)
            ex4 = root / "exercises" / "ex-04-source-guard-only"
            (ex4 / "drills").mkdir(parents=True)
            (ex4 / "src").mkdir(parents=True)
            (ex4 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex4 / "src" / "lib.rs").write_text(
                "fn t() { DrillSuite::new(\"x\", \".\").with_source_guard(g).run(); }\n",
                encoding="utf-8",
            )
            fail_source_guard_only: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, fail_source_guard_only)
            self.assertTrue(
                any("exercises/ex-04-source-guard-only" in e and "drill-stub-guard lint" in e for e in fail_source_guard_only),
                fail_source_guard_only,
            )

            # 6) Non-allowlisted crate mixing add_lib_with_driver_contract with add_binary_contract -> fails
            ex5 = root / "exercises" / "ex-05-mixed-binary"
            (ex5 / "drills").mkdir(parents=True)
            (ex5 / "src").mkdir(parents=True)
            (ex5 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex5 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    DrillSuite::new(\"x\", \".\")\n"
                "        .add_lib_with_driver_contract(c1, \"c1\", true, \"\")\n"
                "        .add_binary_contract(c2)\n"
                "        .run();\n"
                "}\n",
                encoding="utf-8",
            )
            # 7) Non-allowlisted crate using DrillKind::Binary -> fails
            ex6 = root / "exercises" / "ex-06-drillkind-binary"
            (ex6 / "drills").mkdir(parents=True)
            (ex6 / "src").mkdir(parents=True)
            (ex6 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex6 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    let _ = DrillKind::Binary;\n"
                "    DrillSuite::new(\"x\", \".\").add_lib_with_driver(\"01_demo.rs\", \"c\", true, \"\").run();\n"
                "}\n",
                encoding="utf-8",
            )
            # 8) Non-allowlisted crate with unguarded binary_drills (only comment mentioning driver) -> fails both checks
            ex7 = root / "exercises" / "ex-07-unguarded"
            (ex7 / "drills").mkdir(parents=True)
            (ex7 / "src").mkdir(parents=True)
            (ex7 / "drills" / "01_demo.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex7 / "src" / "lib.rs").write_text(
                "// add_lib_with_driver_contract(fake)\n"
                "fn t() { DrillSuite::new(\"x\", \".\").binary_drills(&[\"01_demo.rs\"]).run(); }\n",
                encoding="utf-8",
            )

            fail_errors: list[str] = []
            verify_course.verify_drill_harness_guard_coverage(root, fail_errors)
            self.assertTrue(
                any("exercises/ex-05-mixed-binary" in e and "drill-binary-harness lint" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(
                any("exercises/ex-06-drillkind-binary" in e and "drill-binary-harness lint" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(
                any("exercises/ex-07-unguarded" in e and "drill-stub-guard lint" in e for e in fail_errors),
                fail_errors,
            )
            self.assertTrue(
                any("exercises/ex-07-unguarded" in e and "drill-binary-harness lint" in e for e in fail_errors),
                fail_errors,
            )

    def test_verify_drill_stub_rejection_replaces_stubs_and_checks_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-05-sample"
            (crate_dir / "drills").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-05-sample"]\n', encoding="utf-8")
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "ex-05-sample"\n', encoding="utf-8")
            orig_bin = "fn main() { panic!(); }\n"
            orig_nostd = "#![no_std]\npub fn f() {}\n"
            (crate_dir / "drills" / "01_bin.rs").write_text(orig_bin, encoding="utf-8")
            (crate_dir / "drills" / "02_nostd.rs").write_text(orig_nostd, encoding="utf-8")

            prebuild_calls: list[list[str]] = []
            per_call_snapshots: list[dict[str, str]] = []

            def fake_run_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                if "--no-run" in cmd:
                    prebuild_calls.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                manifest = pathlib.Path(cmd[cmd.index("--manifest-path") + 1])
                drills_dir = manifest.parent / "ex-05-sample" / "drills"
                snap = {
                    df.name: df.read_text(encoding="utf-8")
                    for df in sorted(drills_dir.glob("*.rs"))
                }
                per_call_snapshots.append(snap)
                return subprocess.CompletedProcess(cmd, returncode=101, stdout="", stderr="failed as expected")

            errors_ok: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_fail):
                verify_course.verify_drill_stub_rejection(root, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(len(prebuild_calls), 1)
            self.assertEqual(len(per_call_snapshots), 2)
            # First run stubs ONLY 01_bin.rs; 02_nostd.rs remains original
            self.assertEqual(per_call_snapshots[0]["01_bin.rs"], "fn main() {}\n")
            self.assertEqual(per_call_snapshots[0]["02_nostd.rs"], orig_nostd)
            # Second run restores 01_bin.rs and stubs ONLY 02_nostd.rs
            self.assertEqual(per_call_snapshots[1]["01_bin.rs"], orig_bin)
            self.assertEqual(per_call_snapshots[1]["02_nostd.rs"], "#![no_std]\n")

            def fake_run_pass(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, returncode=0, stdout="ok", stderr="")

            errors_bad: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_pass):
                verify_course.verify_drill_stub_rejection(root, errors_bad)
            self.assertEqual(len(errors_bad), 2)
            self.assertTrue(any("01_bin.rs" in e and "drill-stub-rejection lint" in e for e in errors_bad))
            self.assertTrue(any("02_nostd.rs" in e and "drill-stub-rejection lint" in e for e in errors_bad))

    def test_verify_drill_stub_rejection_detects_single_unguarded_sibling_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-05-sample"
            (crate_dir / "drills").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-05-sample"]\n', encoding="utf-8")
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "ex-05-sample"\n', encoding="utf-8")
            (crate_dir / "drills" / "01_guarded.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")
            (crate_dir / "drills" / "02_unguarded.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")

            def fake_run_sibling_masks_unguarded(
                cmd: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                if "--no-run" in cmd:
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                # Simulate DrillSuite where 01_guarded.rs always fails, masking 02_unguarded.rs
                # when 02_unguarded.rs is stubbed with `fn main() {}` and silently passes.
                return subprocess.CompletedProcess(
                    cmd,
                    returncode=101,
                    stdout="توجد تدريبات غير مُصلَحة في drills/:\n\n[01_guarded.rs] rejected\n",
                    stderr="",
                )

            errors: list[str] = []
            with mock.patch.object(
                verify_course.subprocess,
                "run",
                side_effect=fake_run_sibling_masks_unguarded,
            ):
                verify_course.verify_drill_stub_rejection(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("02_unguarded.rs", errors[0])
            self.assertIn("unguarded sibling drill", errors[0])

    def test_verify_scientific_claims_hashdos_and_nested_niche(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_md = root / "level-06-web-and-application-security" / "demo.md"
            bad_md.parent.mkdir(parents=True)
            bad_md.write_text(
                "# Demo\n"
                "- **HashDoS:** يحوّل البحث من `O(1)` إلى `O(n²)` ويشلّ المعالج.\n"
                "- In `HashDoS`, lookup degrades from O(1) to O(n^2).\n"
                "- `Option<Option<bool>>` يستخدم `2` لـ `Some(None)` و `3` لـ `None`!\n"
                "- `Option<Option<bool>>` has guaranteed discriminant 2 for Some(None).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_scientific_claims(
                bad_md, bad_md.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertEqual(len(bad_errors), 4, bad_errors)
            self.assertEqual(
                sum("inaccurate HashDoS complexity" in e for e in bad_errors), 2, bad_errors
            )
            self.assertEqual(
                sum("unverified hardcoded nested niche" in e for e in bad_errors), 2, bad_errors
            )

            good_md = root / "level-06-web-and-application-security" / "good.md"
            good_md.write_text(
                "# Good\n"
                "- **HashDoS:** يرفع كلفة البحث الواحد من `O(1)` إلى `O(n)` والتكلفة الإجمالية لإدراج `n` مفاتيح إلى `O(n²)`.\n"
                "- In `HashDoS`, a single lookup degrades from O(1) to O(n), making n colliding keys O(n²).\n"
                "- `Option<Option<bool>>` يظل بحجم 1 بايت باستخدام فجوات `2..=255` وقيمتها الدقيقة غير مضمونة في مواصفة التخطيط.\n"
                "- `Option<Option<bool>>` uses unused niche values (exact discriminant 2/3 is unspecified by Rust layout guarantees).\n",
                encoding="utf-8",
            )
            good_errors: list[str] = []
            verify_course.verify_scientific_claims(
                good_md, good_md.read_text(encoding="utf-8"), root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_verify_json_redaction_validity_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "exercises" / "ex-07-unsafe-ffi" / "src" / "obs.rs"
            bad_rs.parent.mkdir(parents=True)
            bad_rs.write_text(
                'pub fn bad1() -> String { format!("{{\\"secret\\":[REDACTED]}}") }\n'
                'pub fn bad2() -> &\'static str { r#"{"secret":[REDACTED]}"# }\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_json_redaction_validity(
                bad_rs, bad_rs.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertEqual(len(bad_errors), 2, bad_errors)
            self.assertTrue(all("json-redaction-validity lint" in e for e in bad_errors))

            good_rs = root / "examples" / "demo" / "src" / "obs.rs"
            good_rs.parent.mkdir(parents=True)
            good_rs.write_text(
                '// comment "secret":[REDACTED] ignored\n'
                'pub fn ok1() -> String { format!("{{\\"secret\\":\\"[REDACTED]\\"}}") }\n'
                'pub fn ok2() -> &\'static str { "SecretBuffer([REDACTED])" }\n',
                encoding="utf-8",
            )
            good_errors: list[str] = []
            verify_course.verify_json_redaction_validity(
                good_rs, good_rs.read_text(encoding="utf-8"), root, good_errors
            )
            self.assertEqual(good_errors, [])
            self.assertFalse(hasattr(verify_course, "JSON_REDACTION_LEVEL1_PENDING_EXEMPTIONS"))

    def test_verify_level1_redaction_hardening_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prim_lib = root / "examples" / "redact-primitives" / "src" / "lib.rs"
            scanner_main = root / "examples" / "level-01-log-scanner" / "src" / "main.rs"
            borrow_norm = root / "examples" / "level-01-borrow-lab" / "src" / "normalize.rs"
            for p in (prim_lib, scanner_main, borrow_norm):
                p.parent.mkdir(parents=True, exist_ok=True)

            prim_lib.write_text(
                "fn skip_json_ws(s: &str, i: usize) -> usize { i }\n"
                "fn scan_json_value_end(s: &str, i: usize) -> usize {\n"
                "    match s.as_bytes()[i] { b'{' | b'[' => s.len(), _ => i }\n"
                "}\n"
                "fn match_auth_scheme(s: &str, pos: usize) -> Option<usize> {\n"
                "    let next_ch = s[pos..].chars().next()?;\n"
                "    if !matches!(next_ch, '\\n' | '\\r' | ';') { Some(pos) } else { None }\n"
                "}\n",
                encoding="utf-8",
            )
            scanner_main.write_text("pub use redact_primitives::redact_secrets;\n", encoding="utf-8")
            borrow_norm.write_text("pub use redact_primitives::is_sensitive_key;\n", encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_level1_redaction_hardening(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Regress: unredacted descent into `{`, missing `skip_json_ws`, quote rejection, and duplication.
            prim_lib.write_text(
                "fn redact(bytes: &[u8], val_start: usize, mut idx: usize) {\n"
                "    if bytes[val_start] == b'{' {\n"
                "        idx = val_start + 1;\n"
                "    }\n"
                "}\n"
                "fn match_auth_scheme(s: &str, pos: usize) -> Option<usize> {\n"
                "    let next_ch = s[pos..].chars().next()?;\n"
                "    if !matches!(next_ch, '\\n' | '\"' | '\\'') { Some(pos) } else { None }\n"
                "}\n",
                encoding="utf-8",
            )
            scanner_main.write_text("fn is_sensitive_key(_k: &str) -> bool { false }\n", encoding="utf-8")

            bad_errors: list[str] = []
            verify_course.verify_level1_redaction_hardening(root, bad_errors)
            self.assertGreaterEqual(len(bad_errors), 4, bad_errors)
            self.assertTrue(all("level1-redaction-hardening lint" in e for e in bad_errors))

    def test_verify_cross_level_drill_anti_spoilers_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl_dir = root / "level-05-web-and-databases"
            ex_src = root / "exercises" / "ex-05-web-db" / "src"
            drills_dir = root / "exercises" / "ex-05-web-db" / "drills"
            lvl_dir.mkdir(parents=True)
            ex_src.mkdir(parents=True)
            drills_dir.mkdir(parents=True)

            (drills_dir / "04_hrtb_from_row_lifetime.rs").write_text(
                "trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "fn fetch_one<T: for<'r> FromRow<'r>>(b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n",
                encoding="utf-8",
            )

            # Positive block with matching trait + fn pair -> fails
            spoiler_md = lvl_dir / "02-databases.md"
            spoiler_md.write_text(
                "# Lesson\n\n"
                "```rust\n"
                "trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "fn fetch_one<T: for<'r> FromRow<'r>>(_b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )
            fail_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, fail_errors)
            self.assertEqual(len(fail_errors), 1, fail_errors)
            self.assertIn("cross-level drill anti-spoiler lint", fail_errors[0])
            self.assertIn("FromRow", fail_errors[0])
            self.assertIn("fetch_one", fail_errors[0])

            # Distinct domain + compile_fail block -> passes
            spoiler_md.write_text(
                "# Lesson\n\n"
                "```rust\n"
                "trait DecodeHeader<'r>: Sized { fn decode(raw: &'r str) -> Option<Self>; }\n"
                "fn decode_header<T: for<'r> DecodeHeader<'r>>(_b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile_fail block may reference FromRow\n"
                "trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "fn fetch_one<'a, T: FromRow<'a>>(_b: &[u8]) -> Option<T> { None }\n"
                "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )
            pass_errors: list[str] = []
            verify_course.verify_cross_level_drill_anti_spoilers(root, pass_errors)
            self.assertEqual(pass_errors, [])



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



class TestExerciseGuardAntiRegression(unittest.TestCase):
    def _create_valid_guard_kit(self, root: pathlib.Path) -> None:
        drills_rs = root / "exercises" / "ex-guard-kit" / "src" / "drills.rs"
        drills_rs.parent.mkdir(parents=True, exist_ok=True)
        drills_rs.write_text(
            "pub fn run() { let _ = crate::verifier_audit::audit_parsed_verifiers(&parsed, \"a.rs\"); }\n",
            encoding="utf-8",
        )
        tests_rs = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
        tests_rs.parent.mkdir(parents=True, exist_ok=True)
        tests_rs.write_text(
            "fn test_ws() { let _ = ex_guard_kit::audit_parsed_verifiers(&parsed, \"a.rs\"); }\n",
            encoding="utf-8",
        )

    def test_rejects_body_compact_in_code_but_ignores_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-01-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn check(b: &FnBody) -> bool {\n"
                "    b.body_compact().contains(\"?\")\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("body_compact", errors[0])

            # Comments and string literals must not trigger false positives.
            crate_lib.write_text(
                "// body_compact was removed\n"
                "fn check() -> &'static str { \"body_compact\" }\n",
                encoding="utf-8",
            )
            clean_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, clean_errors)
            self.assertEqual(clean_errors, [])

    def test_rejects_raw_comment_stripper_and_string_enum_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            drills_test = root / "exercises" / "ex-06-demo" / "tests" / "drills.rs"
            drills_test.parent.mkdir(parents=True, exist_ok=True)
            drills_test.write_text(
                "fn strip_rust_comments(src: &str) -> String { src.to_string() }\n"
                "fn enum_decl_has_variants(src: &str) -> bool { !src.is_empty() }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("strip_rust_comments" in e for e in errors), errors)
            self.assertTrue(any("enum_decl_has_variants" in e for e in errors), errors)

    def test_rejects_missing_verifier_audit_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_rs = root / "exercises" / "ex-guard-kit" / "src" / "drills.rs"
            drills_rs.parent.mkdir(parents=True, exist_ok=True)
            drills_rs.write_text("pub fn run() {}\n", encoding="utf-8")
            tests_rs = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
            tests_rs.parent.mkdir(parents=True, exist_ok=True)
            tests_rs.write_text("fn main() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("src/drills.rs" in e and "verifier_audit" in e for e in errors), errors)
            self.assertTrue(
                any("tests/guard_kit_tests.rs" in e and "verifier_audit" in e for e in errors),
                errors,
            )

    def test_rejects_inline_parsed_source_parse_in_drill_suite_guard_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn run() {\n"
                "    let _ = DrillSuite::new()\n"
                "        .with_source_guard(|_, raw| {\n"
                "            let parsed = ParsedSource::parse(raw)?;\n"
                "            Ok(())\n"
                "        })\n"
                "        .with_parsed_guard(|_, raw, _parsed| {\n"
                "            let _ = ParsedSource::parse_or_panic(raw);\n"
                "            Ok(())\n"
                "        });\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any(".with_source_guard(...)" in e for e in errors), errors)
            self.assertTrue(any(".with_parsed_guard(...)" in e for e in errors), errors)

    def test_rejects_named_local_helper_calling_parsed_source_parse_in_drill_suite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn reparse_guard(_name: &str, raw: &str) -> Result<(), String> {\n"
                "    let _ = ParsedSource::parse(raw);\n"
                "    Ok(())\n"
                "}\n"
                "fn run() {\n"
                "    let _ = DrillSuite::new().with_source_guard(reparse_guard);\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("reparse_guard", errors[0])
            self.assertIn("ParsedSource::parse*", errors[0])

    def test_accepts_single_pass_drill_suite_guards_and_ignores_ex_guard_kit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            # ex-guard-kit's own tests may exercise with_source_guard + ParsedSource::parse directly.
            gk_tests = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
            gk_tests.write_text(
                "fn test_ws() {\n"
                "    let _ = ex_guard_kit::audit_parsed_verifiers(&parsed, \"a.rs\");\n"
                "    let _ = DrillSuite::new().with_source_guard(|_, raw| {\n"
                "        let _ = ParsedSource::parse(raw)?;\n"
                "        Ok(())\n"
                "    });\n"
                "}\n",
                encoding="utf-8",
            )
            # Learner crate using contract_backed_source_guard and single-pass with_parsed_guard.
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn run() {\n"
                "    let _ = DrillSuite::new()\n"
                "        .with_source_guard(ex_guard_kit::contract_backed_source_guard)\n"
                "        .with_parsed_guard(|_, _, parsed| {\n"
                "            let _ = parsed.find_fn(\"foo\");\n"
                "            Ok(())\n"
                "        });\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_repeated_uncached_include_str_parses_and_allows_cached_or_inline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            # Compliant file: cached parses repeated on the same include_str!, single uncached
            # include_str! parse, inline synthetic fixture parses, and commented-out parse calls.
            compliant_mod = root / "exercises" / "ex-08-demo" / "src" / "swar.rs"
            compliant_mod.parent.mkdir(parents=True, exist_ok=True)
            compliant_mod.write_text(
                "fn cached_helper() -> ParsedSource {\n"
                "    ParsedSource::parse_cached_or_panic(include_str!(\"swar.rs\"))\n"
                "}\n"
                "fn cached_again() -> ParsedSource {\n"
                "    ParsedSource::parse_cached(include_str!(\"swar.rs\")).unwrap()\n"
                "}\n"
                "fn single_uncached_other() {\n"
                "    let _ = ParsedSource::parse_or_panic(include_str!(\"other.rs\"));\n"
                "    // ParsedSource::parse_or_panic(include_str!(\"other.rs\"));\n"
                "}\n"
                "fn inline_fixtures() {\n"
                "    let _ = ParsedSource::parse_or_panic(\"fn a() {}\");\n"
                "    let _ = ParsedSource::parse_or_panic(\"fn b() {}\");\n"
                "    let src = \"fn c() {}\";\n"
                "    let _ = ParsedSource::parse(src);\n"
                "    let _ = ParsedSource::parse_or_panic(src);\n"
                "}\n",
                encoding="utf-8",
            )

            # ex-guard-kit itself is exempt from the repeated uncached include_str! lint.
            gk_mod = root / "exercises" / "ex-guard-kit" / "tests" / "raw_parse_test.rs"
            gk_mod.write_text(
                "fn raw_parse_twice() {\n"
                "    let _ = ParsedSource::parse(include_str!(\"../src/lib.rs\"));\n"
                "    let _ = ParsedSource::parse_or_panic(include_str!(\"../src/lib.rs\"));\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression 1: repeated direct uncached parse / parse_or_panic / parse_for_test_harness_drill
            reg_direct = root / "exercises" / "ex-08-demo" / "src" / "repeated_direct.rs"
            reg_direct.write_text(
                "fn t1() {\n"
                "    let _ = ex_guard_kit::ParsedSource::parse(include_str!(\"repeated_direct.rs\"));\n"
                "}\n"
                "fn t2() {\n"
                "    let _ = ex_guard_kit::ParsedSource::parse_or_panic(include_str!(\"repeated_direct.rs\"));\n"
                "}\n"
                "fn t3() {\n"
                "    let _ = ex_guard_kit::ParsedSource::parse_for_test_harness_drill(\n"
                "        include_str!(\"repeated_direct.rs\"),\n"
                "    );\n"
                "}\n",
                encoding="utf-8",
            )

            # Regression 2: repeated uncached parse via a module-level const include_str! binding
            reg_const = root / "exercises" / "ex-08-demo" / "tests" / "repeated_const.rs"
            reg_const.parent.mkdir(parents=True, exist_ok=True)
            reg_const.write_text(
                "const SRC: &str = include_str!(\"../src/swar.rs\");\n"
                "fn t1() { let _ = ParsedSource::parse(SRC); }\n"
                "fn t2() { let _ = ParsedSource::parse_or_panic(SRC); }\n",
                encoding="utf-8",
            )

            # Regression 3: formerly grandfathered paths now enforce zero legacy exceptions
            reg_ex03 = root / "exercises" / "ex-03-errors-and-macros" / "src" / "lib.rs"
            reg_ex03.parent.mkdir(parents=True, exist_ok=True)
            reg_ex03.write_text(
                "fn t1() { let _ = ParsedSource::parse(include_str!(\"lib.rs\")); }\n"
                "fn t2() { let _ = ParsedSource::parse(include_str!(\"lib.rs\")); }\n",
                encoding="utf-8",
            )
            reg_ex07 = root / "exercises" / "ex-07-unsafe-ffi" / "src" / "edition2024.rs"
            reg_ex07.parent.mkdir(parents=True, exist_ok=True)
            reg_ex07.write_text(
                "fn t1() { let _ = ParsedSource::parse(include_str!(\"edition2024.rs\")); }\n"
                "fn t2() { let _ = ParsedSource::parse_or_panic(include_str!(\"edition2024.rs\")); }\n",
                encoding="utf-8",
            )

            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(
                any(
                    "repeated_direct.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "3 uncached" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "repeated_const.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "2 uncached" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-03-errors-and-macros/src/lib.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "2 uncached" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-07-unsafe-ffi/src/edition2024.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "2 uncached" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_drill_guard_contracts_and_self_tests_in_learner_lib_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            # Compliant guarded crate: doc comment in src/lib.rs mentions drills_compile_and_pass,
            # while actual drill contract + self-checks live cleanly in tests/drills.rs.
            guarded = root / "exercises" / "ex-07-demo"
            (guarded / "drills").mkdir(parents=True)
            (guarded / "drills" / "01_sample.rs").write_text("fn main() {}\n", encoding="utf-8")
            (guarded / "src").mkdir(parents=True)
            (guarded / "src" / "lib.rs").write_text(
                "//! Run `cargo test -p ex-07-demo drills_compile_and_pass`.\n"
                "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
                encoding="utf-8",
            )
            (guarded / "tests").mkdir(parents=True)
            (guarded / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    let suite = DrillSuite::new();\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )

            # ex-04-atomics must also isolate drills_compile_and_pass under tests/drills.rs.
            ex04 = root / "exercises" / "ex-04-atomics"
            (ex04 / "drills").mkdir(parents=True)
            (ex04 / "drills" / "01_rc_not_send.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex04 / "src").mkdir(parents=True)
            (ex04 / "src" / "lib.rs").write_text(
                "//! Run `cargo test -p ex-04-atomics drills_compile_and_pass`.\n"
                "pub fn ok() {}\n",
                encoding="utf-8",
            )
            (ex04 / "tests").mkdir(parents=True)
            (ex04 / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    let suite = DrillSuite::new();\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression: placing drills_compile_and_pass in ex-04-atomics/src/lib.rs must fail.
            (ex04 / "src" / "lib.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("ex-04-atomics/src/lib.rs", errors[0])
            self.assertIn("drill-harness-isolation lint", errors[0])
            self.assertIn("drills_compile_and_pass", errors[0])
            (ex04 / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            # Regression: leak drill_contract, verify_drill_source_invariants, drills_compile_and_pass,
            # and assert_drill_contract_self_checks back into learner src/lib.rs.
            (guarded / "src" / "lib.rs").write_text(
                "fn drill_contract(_name: &str) {}\n"
                "fn verify_drill_source_invariants(_name: &str, _src: &str) {}\n"
                "fn assert_drill_contract_self_checks() {}\n"
                "#[test]\n"
                "fn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("drill-harness-isolation lint", errors[0])
            for sym in (
                "drill_contract",
                "verify_drill_source_invariants",
                "drills_compile_and_pass",
                "assert_drill_contract_self_checks",
            ):
                self.assertIn(sym, errors[0])

    def test_rejects_deprecated_fetch_update_guard_without_try_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            crate_dir = root / "exercises" / "ex-05-web-db"
            (crate_dir / "drills").mkdir(parents=True)
            (crate_dir / "drills" / "02_send_sync_app_state.rs").write_text(
                "fn main() {}\n", encoding="utf-8"
            )
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (crate_dir / "tests" / "drill_engine").mkdir(parents=True)
            (crate_dir / "tests" / "drill_harness.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )

            # Clean pass: guard checks `try_update` alongside `fetch_update`.
            guard_mod = crate_dir / "tests" / "drill_engine" / "mod.rs"
            guard_mod.write_text(
                "pub fn check(body: &FnBody) -> bool {\n"
                "    body.contains_call(\"try_update\") || body.contains_call(\"fetch_update\")\n"
                "}\n"
                "pub fn self_checks(suite: &DrillSuite) {\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression: guard checks deprecated `fetch_update` without accepting `try_update`.
            guard_mod.write_text(
                "pub fn check(body: &FnBody) -> bool {\n"
                "    body.contains_call(\"fetch_add\") || body.contains_call(\"fetch_update\")\n"
                "}\n"
                "pub fn self_checks(suite: &DrillSuite) {\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("deprecated-atomic-guard lint", errors[0])
            self.assertIn("fetch_update", errors[0])
            self.assertIn("try_update", errors[0])

    def test_requires_uniform_tests_harness_and_assert_contract_self_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            # Compliant ex-05-web-db split harness (tests/drill_engine/mod.rs + tests/drill_harness.rs)
            ex05 = root / "exercises" / "ex-05-web-db"
            (ex05 / "drills").mkdir(parents=True)
            (ex05 / "drills" / "01_typestate.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex05 / "src").mkdir(parents=True)
            (ex05 / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (ex05 / "tests" / "drill_engine").mkdir(parents=True)
            (ex05 / "tests" / "drill_engine" / "mod.rs").write_text(
                "pub fn assert_drill_contract_self_checks(suite: &DrillSuite) {\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05 / "tests" / "drill_harness.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )

            # Compliant standard guarded crate using DrillSuite::assert_contract_self_checks UFCS
            ex09 = root / "exercises" / "ex-09-demo"
            (ex09 / "drills").mkdir(parents=True)
            (ex09 / "drills" / "01_ct.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex09 / "src").mkdir(parents=True)
            (ex09 / "src" / "lib.rs").write_text("pub fn ct() {}\n", encoding="utf-8")
            (ex09 / "tests").mkdir(parents=True)
            (ex09 / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    DrillSuite::assert_contract_self_checks(&suite, &[]);\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression 1: drop assert_contract_self_checks (only mentioned in a comment) in ex-09
            (ex09 / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    // suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            # Regression 2: remove tests/drill_engine/mod.rs from ex-05-web-db
            (ex05 / "tests" / "drill_engine" / "mod.rs").unlink()

            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "ex-09-demo" in e
                    and "drill-self-check-coverage lint" in e
                    and "assert_contract_self_checks" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "ex-05-web-db" in e
                    and "drill-harness-uniformity lint" in e
                    and "tests/drill_engine/mod.rs" in e
                    for e in errors
                ),
                errors,
            )

    def test_real_repo_passes_exercise_guard_anti_regression(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_exercise_guard_anti_regression(repo_root, errors)
        self.assertEqual(errors, [])


class TestWave3ExerciseStructuralAndLevel3Parity(unittest.TestCase):
    def test_real_repo_passes_structural_and_level3_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_exercise_structural_and_level3_parity(repo_root, errors)
        self.assertEqual(errors, [])

    def test_ex01_level1_syntax_gate_rejects_synthetic_injections(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_ex01_level1_syntax_only(repo_root, real_errors)
        self.assertEqual(real_errors, [])

        # Valid Level 1 syntax (lifetimes, HRTB fn pointers, logical OR, comments, #[cfg(test)])
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-01-ownership" / "src"
            drills_dir = root / "exercises" / "ex-01-ownership" / "drills"
            src_dir.mkdir(parents=True)
            drills_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "// struct Foo {} enum Bar {} RefCell Cell\n"
                "pub fn longest<'a>(a: &'a str, b: &'a str) -> &'a str {\n"
                "    if a.is_empty() || b.is_empty() || matches!(a, \"x\" | \"y\" | \"z\") { a } else { b }\n"
                "}\n"
                "pub fn apply(f: for<'a> fn(&'a str) -> &'a str) -> usize { f(\"ok\").len() }\n"
                "#[cfg(test)]\n"
                "mod tests { #[test] fn t() { let _ = \"struct enum impl trait\"; } }\n",
                encoding="utf-8",
            )
            (drills_dir / "01.rs").write_text(
                "pub fn pick<'a>(a: &'a str, b: &'a str) -> &'a str { if a.len() >= b.len() { a } else { b } }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex01_level1_syntax_only(root, ok_errors)
            self.assertEqual(ok_errors, [])

        # Synthetic injections into src/ and drills/ must each be rejected
        injections = [
            ("src/lib.rs", "pub struct Leaked { pub x: usize }\n", "struct"),
            ("src/milestone.rs", "pub enum LeakedErr { Bad }\n", "enum"),
            ("src/lib.rs", "impl Foo { pub fn bar() {} }\n", "impl"),
            ("src/lib.rs", "pub trait LeakedTrait { fn f(&self); }\n", "trait"),
            ("src/lib.rs", "pub fn generic_fn<T>(x: T) -> T { x }\n", "generic type/const"),
            ("drills/04.rs", "pub fn with_closure() { let f = |x: i32| x + 1; let _ = f(1); }\n", "closure"),
            ("src/lib.rs", "use std::cell::RefCell;\npub fn f() { let _ = RefCell::new(0usize); }\n", "RefCell"),
            ("drills/05.rs", "use std::cell::Cell;\npub fn f() { let _ = Cell::new(0usize); }\n", "Cell"),
        ]
        for rel_file, snippet, expected_substr in injections:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                target = root / "exercises" / "ex-01-ownership" / rel_file
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(snippet, encoding="utf-8")
                inj_errors: list[str] = []
                verify_course.verify_ex01_level1_syntax_only(root, inj_errors)
                self.assertTrue(
                    any(expected_substr in e for e in inj_errors),
                    f"Expected {expected_substr!r} rejection for {rel_file}, got: {inj_errors}",
                )

    def test_detects_missing_level3_parity_and_cross_level_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Complete ex-03 + ex-10 should pass
            ex03 = root / "exercises" / "ex-03-errors-and-macros"
            (ex03 / "src").mkdir(parents=True)
            (ex03 / "ex-03-proc-macro" / "src").mkdir(parents=True)
            (ex03 / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex03 / "ex-03-proc-macro" / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-proc-macro"\n', encoding="utf-8"
            )
            (ex03 / "ex-03-proc-macro" / "src" / "lib.rs").write_text("", encoding="utf-8")
            (ex03 / "src" / "mutation_lab.rs").write_text(
                "pub const MUTANT_PARSERS: &[usize] = &[];\n"
                "pub fn assert_fault_catching_suite_kills_all_mutants() {}\n",
                encoding="utf-8",
            )
            (ex03 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    ast.assert_non_exhaustive(\"src/lib.rs\", &[\"E\"]);\n"
                "    ast.assert_newtype_private(\"src/lib.rs\", \"T\");\n"
                "    let _ = StreamingBudgetReader::new();\n"
                "    mutation_lab::assert_fault_catching_suite_kills_all_mutants();\n"
                "}\n",
                encoding="utf-8",
            )
            ex10 = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10.mkdir(parents=True)
            (ex10 / "sandbox.rs").write_text(
                "fn t() {\n"
                "    ast.assert_non_exhaustive(\"src/sandbox.rs\", &[\"PathError\"]);\n"
                "    ast.assert_newtype_private(\"src/sandbox.rs\", \"LandlockRelPath\");\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_structural_and_level3_parity(root, errors)
            self.assertEqual(errors, [])

            # Remove build.rs, StreamingBudgetReader, and ex-10 assert_newtype_private
            (ex03 / "build.rs").unlink()
            (ex03 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    ast.assert_non_exhaustive(\"src/lib.rs\", &[\"E\"]);\n"
                "    ast.assert_newtype_private(\"src/lib.rs\", \"T\");\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10 / "sandbox.rs").write_text(
                "fn t() { ast.assert_non_exhaustive(\"src/sandbox.rs\", &[\"PathError\"]); }\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_structural_and_level3_parity(root, errors)
            self.assertTrue(any("build.rs" in e for e in errors), errors)
            self.assertTrue(any("StreamingBudgetReader" in e for e in errors), errors)
            self.assertTrue(
                any("assert_fault_catching_suite_kills_all_mutants" in e for e in errors), errors
            )
            self.assertTrue(
                any("ex-10-nostd-mmio" in e and "assert_newtype_private" in e for e in errors),
                errors,
            )

    def test_ex10_nostd_mmio_non_exhaustive_and_clear_zeroize_parity(self) -> None:
        # Positive: real repo passes
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_ex10_nostd_mmio_parity(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)

            # Positive synthetic ex-10-nostd-mmio
            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\n#[derive(Debug)]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n"
                "#[cfg(test)]\nmod tests { #[test] fn t() { let _ = PathError::ControlChar; } }\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\n#[derive(Debug)]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)]\nmod tests { #[test] fn t() { let _ = PathError::ControlChar; } }\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn t() {\n"
                "        let _ = (ARP_MIN_HLEN - 1, TCP_MIN_HLEN - 1, UDP_MIN_HLEN - 1);\n"
                "        let (mut p, l) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);\n"
                "        p[20..22].copy_from_slice(&0x2000u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Drop);\n"
                "        p[ETH_HLEN + IPV4_MIN_HLEN + 12] = 4u8 << 4;\n"
                "        let (mut u4, _) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);\n"
                "        u4[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6].copy_from_slice(&7u16.to_be_bytes());\n"
                "        let chain = [(IPPROTO_FRAGMENT, &f)];\n"
                "        let (u, lu) = build_ipv6_with_exts(&chain, IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&u[..lu]), XdpAction::Drop);\n"
                "        let rh0 = [0u8, 0, 0, 1, 0, 0, 0, 0];\n"
                "        let _ = (IPPROTO_ROUTING, rh0);\n"
                "        let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];\n"
                "        let (p2, l2) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2[..l2]), XdpAction::Drop);\n"
                "        let rh2_done = [0u8, 0, 2, 0, 0, 0, 0, 0];\n"
                "        let (p2d, l2d) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_done)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2d[..l2d]), XdpAction::Pass);\n"
                "        let _ = [(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "hal.rs").write_text(
                "#[non_exhaustive]\n#[derive(Debug)]\npub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "impl<SpiE, PinE> core::fmt::Display for DriverError<SpiE, PinE> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl<SpiE: core::fmt::Debug, PinE: core::fmt::Debug> core::error::Error for DriverError<SpiE, PinE> {}\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf {\n"
                "    pub fn clear_zeroize(&mut self) { todo!() }\n"
                "}\n"
                "impl FixedStr {\n"
                "    pub fn clear_zeroize(&mut self) { todo!() }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn clears() { buf.clear_zeroize(); }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, errors)
            self.assertEqual(errors, [])

            # Negative: drop #[non_exhaustive] & ControlChar on PathError, drop clear_zeroize from FixedStr,
            # and drop ARP_MIN_HLEN / RH0 / Hop-by-Hop coverage from xdp.rs
            (ex10_src / "sandbox.rs").write_text(
                "#[derive(Debug)]\npub enum PathError { Empty }\n"
                "#[cfg(test)]\nmod tests { #[test] fn t() {} }\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "#[cfg(test)]\nmod tests { #[test] fn t() {} }\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf {\n"
                "    pub fn clear_zeroize(&mut self) { todo!() }\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_ex10_nostd_mmio_parity(root, errors)
            self.assertTrue(
                any("PathError" in e and "#[non_exhaustive]" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("sandbox.rs" in e and "ControlChar" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("xdp.rs" in e and "ARP_MIN_HLEN" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("xdp.rs" in e and "RFC 5095" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("xdp.rs" in e and "RFC 8200" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("fixed_buf.rs" in e and "clear_zeroize" in e for e in errors),
                errors,
            )

    def test_ex10_nostd_mmio_packet_builder_lengths_and_no_inline_guard_selftests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)
            ex_lib = root / "examples" / "level-10-nostd" / "src" / "lib.rs"
            ex_lib.parent.mkdir(parents=True)

            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n",
                encoding="utf-8",
            )
            (ex10_src / "hal.rs").write_text(
                "#[non_exhaustive]\npub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "impl<SpiE, PinE> core::fmt::Display for DriverError<SpiE, PinE> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl<SpiE: core::fmt::Debug, PinE: core::fmt::Debug> core::error::Error for DriverError<SpiE, PinE> {}\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "#[cfg(test)] mod tests { fn t() { b.clear_zeroize(); } }\n",
                encoding="utf-8",
            )

            # Positive: valid non-zero L3 lengths in milestone.rs & level-10-nostd/src/lib.rs, no inline guard self-tests
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv4_udp() -> [u8; 38] {\n"
                "        let mut pkt = [0u8; 38];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ex_lib.write_text(
                "//! ```\n"
                "//! let mut v6_telnet = [0u8; 58];\n"
                "//! v6_telnet[18..20].copy_from_slice(&4u16.to_be_bytes());\n"
                "//! ```\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: zero L3 lengths + inline guard self-test in mmio.rs + missing v6_telnet length
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "#[cfg(test)] mod tests {\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "mmio.rs").write_text(
                "#[cfg(test)] mod tests {\n"
                "    #[test] fn self_test() {\n"
                '        let _p = ParsedSource::parse_or_panic("fn f() {}");\n'
                "        assert_guard_rejects_bypasses(f, &[]);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ex_lib.write_text(
                "//! ```\n"
                "//! let mut v6_telnet = [0u8; 58];\n"
                "//! v6_telnet[14] = 6 << 4;\n"
                "//! ```\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, bad_errors)
            self.assertTrue(
                any("build_vlan_ipv4_tcp" in e and "[20..22]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("build_ipv6_tcp" in e and "[18..20]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("v6_telnet" in e and "[18..20]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("assert_guard_rejects_bypasses" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ParsedSource::parse*" in e for e in bad_errors),
                bad_errors,
            )

    def test_api_key_struct_encapsulation_anti_regression(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_exercise_guard_anti_regression(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_api = root / "exercises" / "ex-05-web-db" / "src" / "api_keys.rs"
            ref_api = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            ex_api.parent.mkdir(parents=True)
            ref_api.parent.mkdir(parents=True)

            # Positive synthetic repo: all fields private, KeyedTtlStore in example, bounded exercise store
            ref_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: Arc<str>, digest: CtDigest32, status: ApiKeyStatus }\n"
                "pub struct VerifiedApiKey<'a> { key_id: &'a str, owner_id: &'a str }\n"
                "pub struct ApiKeyStore { pepper: ApiKeyPepper, records: KeyedTtlStore<ApiKeyDomain, ApiKeyRecord> }\n",
                encoding="utf-8",
            )
            ex_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: String, digest: [u8; 32], status: ApiKeyStatus }\n"
                "pub struct VerifiedApiKey { key_id: String, owner_id: String }\n"
                "pub struct ApiKeyStore { pepper: [u8; 32], records: HashMap<String, ApiKeyRecord>, max_entries: usize }\n"
                "impl ApiKeyStore { pub fn prune_expired(&mut self, _now: u64) -> usize { 0 } }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative synthetic repo: public secret/digest/revoked fields + unbounded HashMap in example
            ref_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, pub secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: Arc<str>, pub digest: CtDigest32, pub status: ApiKeyStatus }\n"
                "pub struct ApiKeyStore { pepper: ApiKeyPepper, records: HashMap<Arc<str>, ApiKeyRecord> }\n",
                encoding="utf-8",
            )
            ex_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, pub(crate) secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: String, pub digest: [u8; 32], pub revoked: bool }\n"
                "pub struct ApiKeyStore { pepper: [u8; 32], records: HashMap<String, ApiKeyRecord> }\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, bad_errors)
            self.assertTrue(
                any("examples/level-05-web-db/src/api_keys.rs" in e and "`secret`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/src/api_keys.rs" in e and "`digest`" in e and "`status`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/src/api_keys.rs" in e and "KeyedTtlStore" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-05-web-db/src/api_keys.rs" in e and "`secret`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-05-web-db/src/api_keys.rs" in e and "`digest`" in e and "`revoked`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-05-web-db/src/api_keys.rs" in e and "max_entries" in e for e in bad_errors),
                bad_errors,
            )

    def test_sloc_and_inline_cfg_test_guardrails(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_sloc_and_inline_test_guardrails(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1. Passing synthetic repo: <15% inline #[cfg(test)], sibling *_tests.rs ignored,
            #    comments/strings ignored, and <= 600 SLOC in all guarded dirs including token-primitives.
            ex08_src = root / "examples" / "level-08-performance" / "src"
            ex08_src.mkdir(parents=True)
            prod_lines = ["pub fn work() -> usize { 1 }" for _ in range(90)]
            prod_lines.append('// #[cfg(test)] mod comment_decoy { fn f() {} }')
            prod_lines.append('pub const DECOY: &str = "#[cfg(test)] mod s { fn a() {} }";')
            prod_lines.append("#[cfg(test)]")
            prod_lines.append('#[path = "lib_tests.rs"]')
            prod_lines.append("mod tests;")
            (ex08_src / "lib.rs").write_text("\n".join(prod_lines) + "\n", encoding="utf-8")
            (ex08_src / "lib_tests.rs").write_text(
                "\n".join(["#[test] fn t() {}" for _ in range(500)]) + "\n",
                encoding="utf-8",
            )

            for guarded_rel in (
                "exercises/ex-05-web-db/src",
                "exercises/ex-06-web-security/src",
                "examples/authority-primitives/src",
                "examples/token-primitives/src",
                "examples/ttl-store/src",
            ):
                gdir = root / guarded_rel
                gdir.mkdir(parents=True)
                (gdir / "lib.rs").write_text(
                    "\n".join(["pub fn ok() {}" for _ in range(600)]) + "\n",
                    encoding="utf-8",
                )

            ok_errors: list[str] = []
            verify_course.verify_sloc_and_inline_test_guardrails(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # 2. Failing synthetic repo: >= 15% inline #[cfg(test)] in level-10-nostd
            #    and > 600 SLOC in ex-05-web-db, authority-primitives, and token-primitives.
            ex10_src = root / "examples" / "level-10-nostd" / "src"
            ex10_src.mkdir(parents=True)
            bloated_lines = ["pub fn prod() -> u32 { 1 }" for _ in range(80)]
            bloated_lines.append("#[cfg(test)]")
            bloated_lines.append("mod tests {")
            bloated_lines.extend(["    #[test] fn t() { assert_eq!(1, 1); }" for _ in range(18)])
            bloated_lines.append("}")
            (ex10_src / "lib.rs").write_text("\n".join(bloated_lines) + "\n", encoding="utf-8")

            (root / "exercises" / "ex-05-web-db" / "src" / "oversized.rs").write_text(
                "\n".join(["pub fn extra() {}" for _ in range(601)]) + "\n",
                encoding="utf-8",
            )
            (root / "examples" / "authority-primitives" / "src" / "oversized.rs").write_text(
                "\n".join(["pub fn extra() {}" for _ in range(605)]) + "\n",
                encoding="utf-8",
            )
            (root / "examples" / "token-primitives" / "src" / "oversized.rs").write_text(
                "\n".join(["pub fn extra() {}" for _ in range(602)]) + "\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_sloc_and_inline_test_guardrails(root, bad_errors)
            self.assertEqual(len(bad_errors), 4, bad_errors)
            self.assertTrue(
                any(
                    "examples/level-10-nostd/src" in e and "inline-cfg-test-budget lint" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-05-web-db/src/oversized.rs" in e and "601 SLOC" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "examples/authority-primitives/src/oversized.rs" in e and "605 SLOC" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "examples/token-primitives/src/oversized.rs" in e and "602 SLOC" in e
                    for e in bad_errors
                ),
                bad_errors,
            )


class TestEx04ConcurrencyCompletenessGuardrail(unittest.TestCase):
    def test_real_repo_passes_ex04_concurrency_completeness(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_ex04_concurrency_completeness(repo_root, errors)
        self.assertEqual(errors, [])

    def test_flags_missing_invariants_and_passes_complete_synthetic_ex04(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-04-atomics" / "src"
            drills = root / "exercises" / "ex-04-atomics" / "drills"
            src.mkdir(parents=True)
            drills.mkdir(parents=True)

            # Complete synthetic ex-04-atomics passes
            (src / "milestone.rs").write_text(
                "pub struct BoundedPermitPool;\n"
                "#[cfg(all(loom, test))]\n"
                "fn t() { loom::model(|| { let _p = BoundedPermitPool; }); }\n",
                encoding="utf-8",
            )
            (src / "lock_free.rs").write_text(
                "pub struct LockFreeRingQueue;\n"
                "#[cfg(all(loom, test))]\n"
                "fn t() { loom::model(|| { let _q = LockFreeRingQueue; }); }\n",
                encoding="utf-8",
            )
            (src / "raft.rs").write_text(
                "pub struct PersistentState;\n"
                "pub trait RaftStorage {}\n"
                "pub struct RaftNode<S>(S);\n"
                "fn sim() { for seed in 0..30u64 { let _ = seed; } }\n",
                encoding="utf-8",
            )
            (src / "tokio_patterns.rs").write_text(
                "pub async fn select_frame_or_interrupt() {}\n"
                "pub struct BoundedBlockingExecutor;\n"
                "pub async fn run_bounded_workers() {}\n",
                encoding="utf-8",
            )
            (drills / "06_borrowed_permit_across_spawn.rs").write_text(
                "pub struct SpawnPermitPool;\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_ex04_concurrency_completeness(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Regress every invariant and verify all 5 errors are caught
            (src / "milestone.rs").write_text("pub struct BoundedPermitPool;\n", encoding="utf-8")
            (src / "lock_free.rs").write_text("pub struct LockFreeRingQueue;\n", encoding="utf-8")
            (src / "raft.rs").write_text(
                "pub struct PersistentState;\npub trait RaftStorage {}\npub struct RaftNode<S>(S);\n",
                encoding="utf-8",
            )
            (src / "tokio_patterns.rs").write_text("pub struct Empty;\n", encoding="utf-8")
            (drills / "06_borrowed_permit_across_spawn.rs").unlink()

            bad_errors: list[str] = []
            verify_course.verify_ex04_concurrency_completeness(root, bad_errors)
            self.assertEqual(len(bad_errors), 5, bad_errors)
            self.assertTrue(all("ex04-completeness lint" in e for e in bad_errors), bad_errors)

    def test_ex10_clear_zeroize_cfg_test_scoping_arp_reexport_and_multi_vlan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)

            # Minimal valid baseline files
            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n",
                encoding="utf-8",
            )
            (ex10_src / "hal.rs").write_text(
                "#[non_exhaustive]\npub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "impl<SpiE, PinE> core::fmt::Display for DriverError<SpiE, PinE> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl<SpiE: core::fmt::Debug, PinE: core::fmt::Debug> core::error::Error for DriverError<SpiE, PinE> {}\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "pub use xdp::{ARP_MIN_HLEN, ETH_HLEN, TCP_MIN_HLEN, UDP_MIN_HLEN};\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr { pub fn clear_zeroize(&mut self) { self.buf.clear_zeroize(); } }\n"
                "#[cfg(test)]\n"
                "mod tests { #[test] fn clears() { buf.clear_zeroize(); } }\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_qinq_ipv4_tcp() -> [u8; 46] {\n"
                "        let mut pkt = [0u8; 46];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[24..26].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_qinq_ipv6_tcp() -> [u8; 66] {\n"
                "        let mut pkt = [0u8; 66];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[26..28].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative 1: `.clear_zeroize()` only in production code and in a comment inside #[cfg(test)]
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr {\n"
                "    pub fn clear_zeroize(&mut self) { self.buf.clear_zeroize(); }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn no_real_call() {\n"
                "        // buf.clear_zeroize();\n"
                '        let _s = "buf.clear_zeroize()";\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            # Negative 2: `lib.rs` omits `ARP_MIN_HLEN` from `pub use xdp::{...}` (only in comment & test)
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "// pub use xdp::ARP_MIN_HLEN;\n"
                "pub use xdp::{ETH_HLEN};\n"
                "#[cfg(test)]\n"
                "mod tests { pub use crate::xdp::ARP_MIN_HLEN; }\n",
                encoding="utf-8",
            )
            # Negative 3: QinQ (double-VLAN) builders write wrong/missing L3 length offsets
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_qinq_ipv4_tcp() -> [u8; 46] {\n"
                "        let mut pkt = [0u8; 46];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_qinq_ipv6_tcp() -> [u8; 66] {\n"
                "        let mut pkt = [0u8; 66];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[22..24].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, bad_errors)
            self.assertTrue(
                any("fixed_buf.rs" in e and "#[cfg(test)]" in e and "clear_zeroize" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("lib.rs" in e and "ARP_MIN_HLEN" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("build_qinq_ipv4_tcp" in e and "[24..26]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("build_qinq_ipv6_tcp" in e and "[26..28]" in e for e in bad_errors),
                bad_errors,
            )

    def test_ex10_hardened_xdp_l4_lengths_fragments_and_rh2_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)

            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n",
                encoding="utf-8",
            )
            (ex10_src / "hal.rs").write_text(
                "#[non_exhaustive]\npub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "impl<SpiE, PinE> core::fmt::Display for DriverError<SpiE, PinE> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl<SpiE: core::fmt::Debug, PinE: core::fmt::Debug> core::error::Error for DriverError<SpiE, PinE> {}\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "#[cfg(test)] mod tests { fn t() { b.clear_zeroize(); } }\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "pub use xdp::{ARP_MIN_HLEN, TCP_MIN_HLEN, UDP_MIN_HLEN};\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&40u16.to_be_bytes());\n"
                "        pkt[27] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv4_udp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&28u16.to_be_bytes());\n"
                "        pkt[23] = IPPROTO_UDP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 74] {\n"
                "        let mut pkt = [0u8; 74];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&20u16.to_be_bytes());\n"
                "        pkt[20] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_hopopts_tcp() -> [u8; 82] {\n"
                "        let mut pkt = [0u8; 82];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&28u16.to_be_bytes());\n"
                "        pkt[20] = IPPROTO_HOPOPTS;\n"
                "        pkt[54] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn t() {\n"
                "        let _ = (ARP_MIN_HLEN - 1, TCP_MIN_HLEN - 1, UDP_MIN_HLEN - 1);\n"
                "        let (mut p, l) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);\n"
                "        p[20..22].copy_from_slice(&0x2000u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Drop);\n"
                "        p[ETH_HLEN + IPV4_MIN_HLEN + 12] = 4u8 << 4;\n"
                "        let (mut u4, _) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);\n"
                "        u4[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6].copy_from_slice(&7u16.to_be_bytes());\n"
                "        let chain = [(IPPROTO_FRAGMENT, &f)];\n"
                "        let (u, lu) = build_ipv6_with_exts(&chain, IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&u[..lu]), XdpAction::Drop);\n"
                "        let rh0 = [0u8, 0, 0, 1, 0, 0, 0, 0];\n"
                "        let _ = (IPPROTO_ROUTING, rh0);\n"
                "        let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];\n"
                "        let (p2, l2) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2[..l2]), XdpAction::Drop);\n"
                "        let rh2_done = [0u8, 0, 2, 0, 0, 0, 0, 0];\n"
                "        let (p2d, l2d) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_done)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2d[..l2d]), XdpAction::Pass);\n"
                "        let _ = [(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: omit TCP_MIN_HLEN/UDP_MIN_HLEN re-exports, shrink milestone builders to 4B L4,
            # omit TCP/UDP truncation & fragment alignment tests, and regress active RH2 to XdpAction::Pass.
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "pub use xdp::{ARP_MIN_HLEN};\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt[27] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv4_udp() -> [u8; 38] {\n"
                "        let mut pkt = [0u8; 38];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt[23] = IPPROTO_UDP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt[20] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_hopopts_tcp() -> [u8; 66] {\n"
                "        let mut pkt = [0u8; 66];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&12u16.to_be_bytes());\n"
                "        pkt[20] = IPPROTO_HOPOPTS;\n"
                "        pkt[54] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn t() {\n"
                "        let _ = ARP_MIN_HLEN - 1;\n"
                "        let rh0 = [0u8, 0, 0, 1, 0, 0, 0, 0];\n"
                "        let _ = (IPPROTO_ROUTING, rh0);\n"
                "        let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];\n"
                "        let (p2, l2) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2[..l2]), XdpAction::Pass);\n"
                "        let _ = [(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, bad_errors)
            self.assertTrue(any("lib.rs" in e and "TCP_MIN_HLEN" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("lib.rs" in e and "UDP_MIN_HLEN" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_vlan_ipv4_tcp" in e and "total_length >= 40" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_ipv4_udp" in e and "total_length >= 28" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_ipv6_tcp" in e and "payload_length >= 20" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_ipv6_hopopts_tcp" in e and "payload_length >= 28" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "TCP_MIN_HLEN: usize = 20" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "UDP_MIN_HLEN: usize = 8" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "TCP_MIN_HLEN - 1" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "UDP_MIN_HLEN - 1" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "RFC 791" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "RFC 8200 §4.5" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "active non-RH0" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "inactive non-RH0" in e for e in bad_errors), bad_errors)


class TestCrossLevelChallengeAntiSpoilers(unittest.TestCase):
    def test_real_repo_passes_cross_level_challenge_anti_spoilers(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_cross_level_challenge_anti_spoilers(real_root, errors)
        self.assertEqual(errors, [])

    def test_rejects_cross_level_pae_encode_leak_and_allows_abstract_trait_and_nearmiss(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex09_src = root / "exercises" / "ex-09-constant-time" / "src"
            ex09_src.mkdir(parents=True)
            (ex09_src / "tokens.rs").write_text(
                "pub fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> {\n"
                "    let _ = pieces;\n"
                "    todo!()\n"
                "}\n",
                encoding="utf-8",
            )

            l05_dir = root / "level-05-web-and-databases"
            l05_dir.mkdir(parents=True)
            lesson = l05_dir / "03-auth-oauth2-oidc-jwt-paseto.md"

            # Negative: Level 5 challenge leaks Level 9 `fn pae_encode` inside `<details>`
            lesson.write_text(
                "# 5.3 المصادقة\n\n"
                "## تحدي عملي\n\n"
                "طبّق حارس PASETO.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> {\n"
                "    let mut out = Vec::new();\n"
                "    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());\n"
                "    out\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_cross_level_challenge_anti_spoilers(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("cross-level anti-spoiler lint", bad_errors[0])
            self.assertIn("fn pae_encode", bad_errors[0])
            self.assertIn("exercises/ex-09-constant-time/src/tokens.rs", bad_errors[0])

            # Positive: Level 5 challenge uses an abstract `PaeFramer` trait contract
            lesson.write_text(
                "# 5.3 المصادقة\n\n"
                "## تحدي عملي\n\n"
                "طبّق حارس PASETO عبر سمة مجرّدة.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "trait PaeFramer {\n"
                "    fn frame(&self, pieces: &[&[u8]]) -> Vec<u8>;\n"
                "}\n"
                "struct DummyFramer;\n"
                "impl PaeFramer for DummyFramer {\n"
                "    fn frame(&self, pieces: &[&[u8]]) -> Vec<u8> {\n"
                "        vec![pieces.len() as u8]\n"
                "    }\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_cross_level_challenge_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Exemptions: compile_fail, runtime_fail, and ignore/no_run near-miss blocks
            lesson.write_text(
                "# 5.3 المصادقة\n\n"
                "## تحدي عملي\n\n"
                "أمثلة أخطاء قريبة مقصودة:\n\n"
                "```rust,compile_fail\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                "```\n\n"
                "```rust,runtime_fail\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { panic!(\"boom\") }\n"
                "```\n\n"
                "```rust,ignore\n"
                "// ❌ خطأ قريب مقصود\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                "```\n\n"
                "```rust,no_run\n"
                "// ❌ خطأ قريب مقصود\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                "```\n",
                encoding="utf-8",
            )
            exempt_errors: list[str] = []
            verify_course.verify_cross_level_challenge_anti_spoilers(root, exempt_errors)
            self.assertEqual(exempt_errors, [])


class TestLevel04Guardrails(unittest.TestCase):
    """Regression tests for Level 4 verifier guardrails:
    1) Runtime-dependency crates reject zero-dependency claims even when default/loom-scoped.
    2) Challenge blocks reject exercise impl-method stubs and owned-permit drill spoilers.
    """

    def test_runtime_dependency_crate_rejects_default_or_loom_scoped_zero_dep_claims(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-04-atomics"
            crate_dir.mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\ntokio = { version = "1", features = ["rt", "sync"] }\n\n'
                '[target.\'cfg(loom)\'.dependencies]\nloom = "0.7"\n',
                encoding="utf-8",
            )
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            lesson = l4_dir / "02-atomics-and-memory-ordering.md"

            # Negative: default-scoped / cfg(loom)-scoped zero-dependency claim must fail
            # because `tokio` is an unconditional runtime dependency in `[dependencies]`.
            lesson.write_text(
                "# 4.2 الذرّيات\n\n"
                "تعمل الحزمة `ex-04-atomics` بدون تبعيات في الوضع الافتراضي (وتفعّل `loom` فقط تحت `cfg(loom)`).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("exercise-deps lint", bad_errors[0])
            self.assertIn("ex-04-atomics", bad_errors[0])

            # Positive: accurate runtime dependency description passes cleanly.
            lesson.write_text(
                "# 4.2 الذرّيات\n\n"
                "تعتمد الحزمة `ex-04-atomics` على `tokio` في الوضع الافتراضي وتفعّل `loom = \"0.7\"` تحت `cfg(loom)`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_challenge_block_rejects_exercise_method_and_owned_permit_drill_spoilers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises" / "ex-04-atomics"
            (ex_dir / "src").mkdir(parents=True)
            (ex_dir / "drills").mkdir(parents=True)
            (ex_dir / "src" / "tokio_patterns.rs").write_text(
                "pub struct BoundedBlockingExecutor;\n"
                "impl BoundedBlockingExecutor {\n"
                "    pub async fn spawn_with_permit(&self) -> usize {\n"
                '        todo!("implement")\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex_dir / "drills" / "06_borrowed_permit_across_spawn.rs").write_text(
                "struct Permit;\n"
                "pub fn spawn_with_owned_permit() {}\n",
                encoding="utf-8",
            )

            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            lesson = l4_dir / "05-tokio-runtime-patterns-and-pitfalls.md"

            # Negative 1: challenge block defines `fn spawn_with_permit` matching impl stub
            # AND defines `OwnedPermit` + `Drop` + `thread::spawn` mirroring drill 06.
            lesson.write_text(
                "# 4.5 Tokio\n\n"
                "## تحدي تطبيقي\n\n"
                "طبّق ناقل التصريح المملوك.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "use std::sync::Arc;\n"
                "use std::thread;\n"
                "struct OwnedPermit(Arc<()>);\n"
                "impl Drop for OwnedPermit {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "fn spawn_with_permit(p: OwnedPermit) {\n"
                "    thread::spawn(move || { let _ = p; }).join().unwrap();\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, bad_errors)
            self.assertTrue(
                any("spawn_with_permit" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("owned-permit `Drop` + `thread::spawn`" in e for e in bad_errors),
                bad_errors,
            )

            # Positive: unrelated challenge (`RingSubscriber`) passes cleanly.
            lesson.write_text(
                "# 4.5 Tokio\n\n"
                "## تحدي تطبيقي\n\n"
                "طبّق مشتركًا يتعافى من فقدان رسائل `broadcast`.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "struct RingSubscriber { missed: u64 }\n"
                "impl RingSubscriber {\n"
                "    fn record_lag(&mut self, skipped: u64) { self.missed += skipped; }\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_recursive_todo_collectors_discover_nested_submodule_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nested_dir = root / "exercises" / "ex-05-web-db" / "src" / "rest_patterns"
            nested_dir.mkdir(parents=True)
            (root / "exercises" / "ex-05-web-db" / "src" / "lib.rs").write_text(
                "pub mod rest_patterns;\n",
                encoding="utf-8",
            )
            (nested_dir / "nested.rs").write_text(
                "pub fn nested_free_stub() -> u32 {\n"
                "    todo!()\n"
                "}\n\n"
                "pub struct NestedSvc;\n"
                "impl NestedSvc {\n"
                "    pub fn nested_impl_stub(&self) -> bool {\n"
                "        todo!()\n"
                "    }\n"
                "}\n\n"
                "pub trait NestedTrait {\n"
                "    fn nested_trait_stub(&self) -> usize {\n"
                "        todo!()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            src_dir = root / "exercises" / "ex-05-web-db" / "src"
            free_stubs = verify_course.collect_exercise_todo_free_fns(src_dir, repo_root=root)
            impl_stubs = verify_course.collect_exercise_todo_impl_methods(src_dir, repo_root=root)
            trait_stubs = verify_course.collect_exercise_todo_trait_methods(src_dir, repo_root=root)

            expected_rel = "exercises/ex-05-web-db/src/rest_patterns/nested.rs"
            self.assertEqual(free_stubs.get("nested_free_stub"), expected_rel)
            self.assertEqual(impl_stubs.get(("NestedSvc", "nested_impl_stub")), expected_rel)
            self.assertEqual(trait_stubs.get(("NestedTrait", "nested_trait_stub")), expected_rel)


class TestWave2B1ExerciseGuardrails(unittest.TestCase):
    def test_ast_150_line_non_test_fn_cap_rejects_oversized_and_ignores_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            body_155 = "\n".join(f"    let x{i} = {i};" for i in range(155))
            src.write_text(
                f"pub fn too_long() -> usize {{\n{body_155}\n    0\n}}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                f"    fn long_test_allowed() {{\n{body_155}\n    }}\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_sloc_and_inline_test_guardrails(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("too_long", errors[0])
            self.assertIn("fn-sloc-budget lint", errors[0])

    def test_workspace_wide_zero_dep_claim_rejected_when_exercise_has_runtime_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-04-atomics" / "src").mkdir(parents=True)
            (root / "examples").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-04-atomics" / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\ntokio = "1"\n',
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "مختبرات البداية بصفر تبعيات خارجية وقت التشغيل في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("exercises/README.md:1:" in e for e in errors), errors)
            self.assertTrue(any("examples/README.md:1:" in e for e in errors), errors)


class TestWave3BSeat2ExerciseHardening(unittest.TestCase):
    def test_max_non_test_fn_lines_ratchet_is_deleted(self) -> None:
        from verifier import exercise_checks

        self.assertFalse(hasattr(exercise_checks, "_MAX_NON_TEST_FN_LINES_RATCHET"))

    def test_ex11_hardening_expects_assert_newtype_private(self) -> None:
        from verifier import exercise_checks

        expected_map = dict(exercise_checks._EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS)
        self.assertIn("assert_newtype_private", expected_map["ex-11-hardening"])

    def test_verify_exercise_newtype_privacy_rejects_public_tuple_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-11-hardening" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub struct ExposedToken(pub String);\n"
                "pub struct SealedToken(String);\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_newtype_privacy(root, errors)
            self.assertTrue(
                any("ExposedToken" in e and "newtype-privacy lint" in e for e in errors),
                errors,
            )
            self.assertFalse(any("SealedToken" in e for e in errors), errors)

    def test_verify_level04_readme_parity_checks_durable_queue_and_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l4 = root / "level-04-concurrency-and-tokio"
            l4.mkdir(parents=True)
            ex04_src = root / "exercises" / "ex-04-atomics" / "src"
            ex04_src.mkdir(parents=True)
            (ex04_src / "durable_queue.rs").write_text("pub struct Queue;\n", encoding="utf-8")

            # Missing src/durable_queue.rs documentation
            (l4 / "README.md").write_text("# المستوى 4\n\n- [4.1](01-threads.md)\n", encoding="utf-8")
            bad_errs: list[str] = []
            verify_course.verify_level04_readme_parity(root, bad_errs)
            self.assertTrue(
                any("durable_queue.rs" in e and "level04-readme-parity lint" in e for e in bad_errs),
                bad_errs,
            )

            # Documenting src/durable_queue.rs passes
            (l4 / "README.md").write_text(
                "# المستوى 4\n\n- `exercises/ex-04-atomics/src/durable_queue.rs`\n",
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_course.verify_level04_readme_parity(root, ok_errs)
            self.assertEqual(ok_errs, [])


if __name__ == "__main__":
    unittest.main()
