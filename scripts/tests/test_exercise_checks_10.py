#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 10)."""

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
            per_call_filters: list[object] = []
            observed_target_dirs: list[pathlib.Path] = []

            def fake_run_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                observed_target_dirs.append(pathlib.Path(cmd[cmd.index("--target-dir") + 1]))
                if "--no-run" in cmd:
                    prebuild_calls.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                env_arg = kwargs.get("env")
                per_call_filters.append(
                    env_arg.get("EX_GUARD_DRILL_FILTER") if isinstance(env_arg, dict) else None
                )
                manifest = pathlib.Path(cmd[cmd.index("--manifest-path") + 1])
                drills_dir = manifest.parent / "ex-05-sample" / "drills"
                snap = {
                    df.name: df.read_text(encoding="utf-8")
                    for df in sorted(drills_dir.glob("*.rs"))
                }
                per_call_snapshots.append(snap)
                stubbed = [
                    name for name, content in snap.items()
                    if content in ("fn main() {}\n", "#![no_std]\n")
                ]
                out = "\n".join(f"[{name}] failed as expected" for name in stubbed)
                return subprocess.CompletedProcess(cmd, returncode=101, stdout=out, stderr="")

            errors_ok: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_fail):
                verify_course.verify_drill_stub_rejection(root, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(len(prebuild_calls), 1)
            self.assertEqual(len(per_call_snapshots), 2)
            self.assertEqual(per_call_filters, ["01_bin.rs", "02_nostd.rs"])
            expected_cache = root / "exercises" / "target" / "drill-stub-cache"
            self.assertTrue(all(td == expected_cache for td in observed_target_dirs), observed_target_dirs)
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

    def test_verify_drill_stub_rejection_links_sibling_examples_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-05-sample"
            (crate_dir / "drills").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-05-sample"]\n', encoding="utf-8")
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "ex-05-sample"\n', encoding="utf-8")
            (crate_dir / "drills" / "01_bin.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")
            examples_dir = root / "examples" / "rl-alloc-counter"
            examples_dir.mkdir(parents=True)
            (examples_dir / "Cargo.toml").write_text('[package]\nname = "rl-alloc-counter"\n', encoding="utf-8")

            observed_examples: list[tuple[bool, pathlib.Path, bool]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                if "--no-run" in cmd:
                    manifest = pathlib.Path(cmd[cmd.index("--manifest-path") + 1])
                    tmp_examples = manifest.parent.parent / "examples"
                    observed_examples.append((
                        tmp_examples.is_symlink(),
                        tmp_examples.resolve(),
                        (tmp_examples / "rl-alloc-counter" / "Cargo.toml").is_file(),
                    ))
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, returncode=101, stdout="[01_bin.rs] failed\n", stderr="")

            errors: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run):
                verify_course.verify_drill_stub_rejection(root, errors)
            self.assertEqual(errors, [])
            self.assertEqual(len(observed_examples), 1)
            is_symlink, resolved_target, has_dep_manifest = observed_examples[0]
            self.assertTrue(is_symlink)
            self.assertEqual(resolved_target, (root / "examples").resolve())
            self.assertTrue(has_dep_manifest)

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
                "- حماية `SipHash-1-3` تمنع تباطؤ البحث إلى `O(n²)`.\n"
                "- `SipHash-1-3` prevents lookup slowdown to `O(n²)`.\n"
                "- `Option<Option<bool>>` يستخدم `2` لـ `Some(None)` و `3` لـ `None`!\n"
                "- `Option<Option<bool>>` has guaranteed discriminant 2 for Some(None).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_scientific_claims(
                bad_md, bad_md.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertEqual(len(bad_errors), 6, bad_errors)
            self.assertEqual(
                sum("inaccurate HashDoS complexity" in e for e in bad_errors), 4, bad_errors
            )
            self.assertEqual(
                sum("unverified hardcoded nested niche" in e for e in bad_errors), 2, bad_errors
            )

            good_md = root / "level-06-web-and-application-security" / "good.md"
            good_md.write_text(
                "# Good\n"
                "- **HashDoS:** يرفع كلفة البحث الواحد من `O(1)` إلى `O(n)` والتكلفة الإجمالية لإدراج `n` مفاتيح إلى `O(n²)`.\n"
                "- In `HashDoS`, a single lookup degrades from O(1) to O(n), making n colliding keys O(n²).\n"
                "- تمنع `SipHash-1-3` هجمات `HashDoS` التي تدهور إدراج `n` مفتاحًا متصادمًا إلى `O(n²)`.\n"
                "- استخدم `VecDeque::pop_front()` بدل `Vec::remove(0)` التي تُحوّل الحلقة من `O(n)` إلى `O(n²)`.\n"
                "- `Option<Option<bool>>` يظل بحجم 1 بايت باستخدام فجوات `2..=255` وقيمتها الدقيقة غير مضمونة في مواصفة التخطيط.\n"
                "- `Option<Option<bool>>` uses unused niche values (exact discriminant 2/3 is unspecified by Rust layout guarantees).\n",
                encoding="utf-8",
            )
            good_errors: list[str] = []
            verify_course.verify_scientific_claims(
                good_md, good_md.read_text(encoding="utf-8"), root, good_errors
            )
            self.assertEqual(good_errors, [])

    def test_verify_scientific_claims_black_box_constant_time_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_md = root / "level-05-web-and-databases" / "bad_bb.md"
            bad_md.parent.mkdir(parents=True)
            bad_md.write_text(
                "# Demo\n"
                "- نقارن البصمة بزمن ثابت عبر `black_box` (وفي الإنتاج `subtle::ConstantTimeEq`).\n"
                "- تقارن `black_box(diff) == 0` بزمن ثابت يمنع هجمات التوقيت.\n"
                "- تراكم `std::hint::black_box(a ^ b)` مع منع المترجم من اختصار الحلقة.\n"
                "- Compare digests in constant-time using `std::hint::black_box` to prevent timing attacks.\n"
                "- `black_box` stops the compiler from short-circuiting the secret comparison.\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_scientific_claims(
                bad_md, bad_md.read_text(encoding="utf-8"), root, bad_errors
            )
            self.assertEqual(len(bad_errors), 5, bad_errors)
            self.assertTrue(
                all("inaccurate `black_box` constant-time" in e for e in bad_errors),
                bad_errors,
            )

            good_md = root / "level-08-performance-profiling-simd" / "good_bb.md"
            good_md.parent.mkdir(parents=True)
            good_md.write_text(
                "# Good\n"
                "- توثّق `rustc 1.100.1` أن `std::hint::black_box` أداة قياس أداء تعليمية بلا ضمان تشفيري لثبات الزمن؛ الإنتاج يتطلب `subtle::ConstantTimeEq`.\n"
                "- تراكم فروق البايتات داخل `black_box` كتوضيح تعليمي بالمكتبة القياسية فقط (دون ضمان تشفيري لثبات الزمن).\n"
                "- `std::hint::black_box` provides no cryptographic constant-time guarantee; use `subtle::ConstantTimeEq` in production.\n"
                "- استخدم `criterion` مع `std::hint::black_box` لمنع حذف الشيفرة الميتة (Dead-Code Elimination) أثناء القياس.\n"
                "```rust\n"
                "// constant-time comment inside fenced code with black_box is ignored\n"
                "let _ = std::hint::black_box(1u8);\n"
                "```\n",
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

if __name__ == "__main__":
    unittest.main()
