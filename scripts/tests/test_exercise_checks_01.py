#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 01)."""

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
            self.assertEqual(stats.compile_fail_doctests_ok, 2)

            # A cleanly-compiling snippet marked `verify: uncoded-compile-fail` must fail verification.
            lib_rs.write_text(
                "/// verify: uncoded-compile-fail\n"
                "/// ```compile_fail\n"
                "/// let ok: u32 = 42;\n"
                "/// assert_eq!(ok, 42);\n"
                "/// ```\n"
                "pub struct Item;\n",
                encoding="utf-8",
            )
            stats_clean = verify_course.Stats()
            errors_clean: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                verify_course.verify_compile_fail_doctests(
                    root, pathlib.Path(work), stats_clean, errors_clean
                )
            self.assertEqual(stats_clean.compile_fail_doctests_ok, 0)
            self.assertEqual(len(errors_clean), 1, errors_clean)
            self.assertIn("unexpectedly compiled cleanly", errors_clean[0])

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

if __name__ == "__main__":
    unittest.main()
