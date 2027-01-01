"""Unit tests for `scripts/run_verifier_tests.py`."""

from __future__ import annotations

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import run_verifier_tests  # noqa: E402


class TestRunVerifierTestsClassification(unittest.TestCase):
    def test_all_declared_slow_modules_exist_on_disk(self) -> None:
        discovered = run_verifier_tests.discover_test_modules(
            run_verifier_tests.DEFAULT_TESTS_DIR
        )
        unknown = run_verifier_tests.validate_slow_modules(
            discovered, run_verifier_tests.SLOW_TEST_MODULES
        )
        self.assertEqual(unknown, [], f"Stale entries in SLOW_TEST_MODULES: {unknown}")

    def test_tier_partition_is_disjoint_and_exhaustive(self) -> None:
        discovered = run_verifier_tests.discover_test_modules(
            run_verifier_tests.DEFAULT_TESTS_DIR
        )
        fast, slow = run_verifier_tests.partition_modules(
            discovered, run_verifier_tests.SLOW_TEST_MODULES
        )
        self.assertEqual(set(fast) & set(slow), set())
        self.assertEqual(sorted(fast + slow), discovered)
        self.assertIn("test_run_verifier_tests.py", fast)
        self.assertIn("test_security_checks_15.py", fast)
        self.assertIn("test_exercise_checks_01.py", slow)
        self.assertIn("test_cargo_checks_09.py", slow)
        self.assertIn("test_exercise_checks_16.py", slow)
        self.assertIn("test_core_lex_cache_spans.py", slow)

    def test_unknown_slow_module_raises_and_exits_nonzero(self) -> None:
        discovered = ["test_alpha.py", "test_beta.py"]
        bad_slow = {"test_nonexistent.py": "stale entry"}
        with self.assertRaisesRegex(ValueError, "test_nonexistent.py"):
            run_verifier_tests.partition_modules(discovered, bad_slow)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_alpha.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n"
                "    def test_ok(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = run_verifier_tests.main(
                    ["--tier", "fast", "--tests-dir", str(tdir)],
                    slow_modules=bad_slow,
                )
            self.assertNotEqual(rc, 0)
            self.assertIn("test_nonexistent.py", stderr.getvalue())

    def test_fast_tier_rejects_unguarded_live_repo_scans(self) -> None:
        discovered = run_verifier_tests.discover_test_modules(
            run_verifier_tests.DEFAULT_TESTS_DIR
        )
        fast, _slow = run_verifier_tests.partition_modules(
            discovered, run_verifier_tests.SLOW_TEST_MODULES
        )
        violations = run_verifier_tests.find_unguarded_live_repo_scans(
            run_verifier_tests.DEFAULT_TESTS_DIR, fast
        )
        self.assertEqual(violations, [], f"Unguarded live-repo scans in fast tier: {violations}")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_bad_live.py").write_text(
                "import unittest\n"
                "class Bad(unittest.TestCase):\n"
                "    def test_live_walk(self):\n"
                "        list(REPO_ROOT.rglob('*.md'))\n"
                "    def test_live_snap(self):\n"
                "        RepoSnapshot.build(REPO_ROOT)\n",
                encoding="utf-8",
            )
            found = run_verifier_tests.find_unguarded_live_repo_scans(tdir, ["test_bad_live.py"])
            self.assertEqual(len(found), 2, found)
            self.assertTrue(any("REPO_ROOT.rglob" in v for v in found), found)
            self.assertTrue(any("RepoSnapshot.build(REPO_ROOT)" in v for v in found), found)


class TestRunVerifierTestsExecution(unittest.TestCase):
    def _write_synthetic_suite(self, root: pathlib.Path) -> None:
        (root / "test_fast_a.py").write_text(
            "import unittest\n"
            "class FastA(unittest.TestCase):\n"
            "    def test_one(self): self.assertEqual(1 + 1, 2)\n"
            "    def test_two(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (root / "test_slow_b.py").write_text(
            "import unittest\n"
            "class SlowB(unittest.TestCase):\n"
            "    def test_slow_ok(self): self.assertEqual(2 * 3, 6)\n",
            encoding="utf-8",
        )

    def test_tiers_fast_slow_all_and_list_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            self._write_synthetic_suite(tdir)
            slow_map = {"test_slow_b.py": "synthetic slow"}

            # --list
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_verifier_tests.main(
                    ["--list", "--tests-dir", str(tdir)],
                    slow_modules=slow_map,
                )
            self.assertEqual(rc, 0)
            self.assertIn("test_fast_a.py", buf.getvalue())
            self.assertIn("test_slow_b.py", buf.getvalue())

            # --tier fast
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_verifier_tests.main(
                    ["--tier", "fast", "--workers", "2", "--tests-dir", str(tdir)],
                    slow_modules=slow_map,
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("test_fast_a.py", out)
            self.assertNotIn("test_slow_b.py", out)
            self.assertIn("=== Tier Summary ===", out)
            self.assertIn("fast : 1/1 modules OK", out)

            # --tier slow
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_verifier_tests.main(
                    ["--tier", "slow", "--workers", "2", "--tests-dir", str(tdir)],
                    slow_modules=slow_map,
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("test_slow_b.py", out)
            self.assertNotIn("test_fast_a.py", out)
            self.assertIn("slow : 1/1 modules OK", out)

            # --tier all
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_verifier_tests.main(
                    ["--tier", "all", "--workers", "2", "--tests-dir", str(tdir)],
                    slow_modules=slow_map,
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("fast : 1/1 modules OK", out)
            self.assertIn("slow : 1/1 modules OK", out)
            self.assertIn("total: 2/2 modules OK", out)

    def test_failing_and_timed_out_modules_return_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_fail.py").write_text(
                "import unittest\n"
                "class FailCase(unittest.TestCase):\n"
                "    def test_boom(self): self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_verifier_tests.main(
                    ["--tier", "fast", "--workers", "1", "--tests-dir", str(tdir)],
                    slow_modules={},
                )
            self.assertEqual(rc, 1)
            out = buf.getvalue()
            self.assertIn("FAIL", out)
            self.assertIn("test_fail.py", out)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_hang.py").write_text(
                "import time, unittest\n"
                "class HangCase(unittest.TestCase):\n"
                "    def test_sleep(self): time.sleep(5)\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_verifier_tests.main(
                    [
                        "--tier",
                        "fast",
                        "--workers",
                        "1",
                        "--timeout",
                        "0.2",
                        "--tests-dir",
                        str(tdir),
                    ],
                    slow_modules={},
                )
            self.assertEqual(rc, 1)
            out = buf.getvalue()
            self.assertIn("TIMEOUT", out)
            self.assertIn("test_hang.py", out)

    def test_invalid_cli_arguments_return_nonzero(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = run_verifier_tests.main(["--workers", "0"])
        self.assertEqual(rc, 2)

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = run_verifier_tests.main(["--timeout", "0"])
        self.assertEqual(rc, 2)

    def test_discovery_covers_all_unittest_modules_under_scripts(self) -> None:
        discovered = set(
            run_verifier_tests.discover_test_modules(run_verifier_tests.DEFAULT_TESTS_DIR)
        )
        scripts_dir = run_verifier_tests.SCRIPTS_DIR
        expected: set[str] = set()
        for path in sorted(scripts_dir.rglob("test_*.py")):
            if not path.is_file():
                continue
            rel = path.relative_to(scripts_dir)
            if rel.parts[0] == "tests" and len(rel.parts) == 2:
                expected.add(rel.name)
            elif rel.parts[:2] == ("verifier", "tests") and len(rel.parts) == 3:
                expected.add(rel.as_posix())
        self.assertEqual(discovered, expected)
        self.assertIn("verifier/tests/test_level09_verifier_gaps.py", discovered)
        self.assertIn("verifier/tests/test_level10_guardrails.py", discovered)


class TestStrictDefaultsAndPerformanceGuardrails(unittest.TestCase):
    def test_verify_course_cli_defaults_are_strict_with_explicit_opt_outs(self) -> None:
        from verifier.cli.args import parse_cli_args

        default_args = parse_cli_args([])
        self.assertTrue(default_args.strict_source_urls)
        self.assertTrue(default_args.check_drill_stub_rejection)
        self.assertTrue(default_args.check_starter_fail)
        self.assertTrue(default_args.strict_pedagogy_all)
        self.assertTrue(default_args.check_post_table_duplication)

        opt_out_args = parse_cli_args(
            [
                "--no-strict-source-urls",
                "--no-check-drill-stub-rejection",
                "--no-check-starter-fail",
                "--no-strict-pedagogy-all",
                "--no-check-post-table-duplication",
            ]
        )
        self.assertFalse(opt_out_args.strict_source_urls)
        self.assertFalse(opt_out_args.check_drill_stub_rejection)
        self.assertFalse(opt_out_args.check_starter_fail)
        self.assertFalse(opt_out_args.strict_pedagogy_all)
        self.assertFalse(opt_out_args.check_post_table_duplication)

        skip_compile_args = parse_cli_args(["--skip-compile"])
        self.assertTrue(skip_compile_args.skip_compile)
        self.assertFalse(skip_compile_args.check_drill_stub_rejection)

        explicit_drill_args = parse_cli_args(
            ["--skip-compile", "--check-drill-stub-rejection"]
        )
        self.assertTrue(explicit_drill_args.check_drill_stub_rejection)

    def test_local_gate_defaults_to_all_tiers_and_strict_verify_course(self) -> None:
        import verify_local_gate

        default_steps = verify_local_gate.build_gate_steps(python_exe=sys.executable)
        by_name = {step.name: step.cmd for step in default_steps}
        self.assertIn("verifier-tests-all", by_name)
        self.assertIn("--tier", by_name["verifier-tests-all"])
        self.assertIn("all", by_name["verifier-tests-all"])
        self.assertIn("verify-course", by_name)
        course_cmd = by_name["verify-course"]
        self.assertIn("--strict-source-urls", course_cmd)
        self.assertIn("--strict-pedagogy-all", course_cmd)
        self.assertIn("--check-drill-stub-rejection", course_cmd)
        self.assertIn("--check-starter-fail", course_cmd)
        self.assertNotIn("--no-check-starter-fail", course_cmd)
        for capstone_step in (
            "cargo-mini-cms-reference-fmt",
            "cargo-mini-cms-reference-clippy",
            "cargo-mini-cms-reference-test",
        ):
            self.assertIn(capstone_step, by_name)

        fast_steps = verify_local_gate.build_gate_steps(
            python_exe=sys.executable, fast_only=True
        )
        fast_by_name = {step.name: step.cmd for step in fast_steps}
        self.assertIn("verifier-tests-fast", fast_by_name)
        for capstone_step in (
            "cargo-mini-cms-reference-fmt",
            "cargo-mini-cms-reference-clippy",
            "cargo-mini-cms-reference-test",
        ):
            self.assertNotIn(capstone_step, fast_by_name)
        fast_course = fast_by_name["verify-course"]
        self.assertIn("--skip-compile", fast_course)
        self.assertIn("--skip-external-compile", fast_course)
        self.assertIn("--no-check-starter-fail", fast_course)
        self.assertIn("--no-check-drill-stub-rejection", fast_course)
        self.assertNotIn("--check-exercises-clippy-matrix", course_cmd)
        self.assertNotIn("--check-exercises-clippy-matrix", fast_course)

        for extra_kwargs in ({"include_cargo": True}, {"full_ci": True}):
            extra_steps = verify_local_gate.build_gate_steps(
                python_exe=sys.executable, **extra_kwargs
            )
            names = [s.name for s in extra_steps]
            self.assertEqual(len(names), len(set(names)), f"Duplicate step names: {names}")

    def test_exercises_clippy_matrix_gate_parity_and_ex_ast_core_features(self) -> None:
        import re
        import verify_local_gate
        from verifier.cargo_checks.exercise_clippy_matrix import (
            build_exercises_clippy_matrix_commands,
        )

        wf_path = run_verifier_tests.REPO_ROOT / ".github" / "workflows" / "verify-lessons.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("--check-exercises-clippy-matrix", wf_text)
        self.assertRegex(wf_text, r"(?m)^on:\s*\n\s+workflow_dispatch:\s*$")
        self.assertIsNone(re.search(r"(?m)^\s+(?:pull_request|push):", wf_text))
        for required_cmd in (
            "cargo test --locked --manifest-path exercises/Cargo.toml -p ex-guard-audit --no-default-features --no-run",
            "cargo test --locked --manifest-path exercises/Cargo.toml -p ex-guard-audit --no-default-features --doc",
            "cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-guard-audit --no-default-features --all-targets -- -D warnings",
        ):
            self.assertIn(required_cmd, wf_text)

        for flag_kwargs in ({"include_cargo": True}, {"full_ci": True}):
            steps = verify_local_gate.build_gate_steps(
                python_exe=sys.executable, **flag_kwargs
            )
            by_name = {step.name: step.cmd for step in steps}
            self.assertIn("--check-exercises-clippy-matrix", by_name["verify-course"])
            if flag_kwargs.get("full_ci"):
                self.assertIn("cargo-exercises-clippy", by_name)
                ex_ws_cmd = by_name["cargo-exercises-clippy"]
                self.assertIn("--workspace", ex_ws_cmd)
                self.assertNotIn("--all-features", ex_ws_cmd)
                self.assertNotIn("--no-default-features", ex_ws_cmd)
                self.assertNotIn("cargo-exercises-ex-ast-core-default-clippy", by_name)
                for step_name in (
                    "cargo-exercises-ex-guard-audit-no-default-compile",
                    "cargo-exercises-ex-guard-audit-no-default-doctests",
                    "cargo-exercises-ex-guard-audit-no-default-clippy",
                ):
                    self.assertIn(step_name, by_name)
                    self.assertIn("-p", by_name[step_name])
                    self.assertIn("ex-guard-audit", by_name[step_name])
                    self.assertIn("--no-default-features", by_name[step_name])

        for flag_kwargs in (
            {"include_cargo": True, "fast_only": True},
            {"full_ci": True, "fast_only": True},
        ):
            steps = verify_local_gate.build_gate_steps(
                python_exe=sys.executable, **flag_kwargs
            )
            by_name = {step.name: step.cmd for step in steps}
            self.assertNotIn("--check-exercises-clippy-matrix", by_name["verify-course"])

        cmds = build_exercises_clippy_matrix_commands(run_verifier_tests.REPO_ROOT)
        joined = [" ".join(cmd) for _, cmd in cmds]
        expected_ast_core_features = (
            "cfg-normalize",
            "extra-traits",
            "quote-display",
            "taint",
        )
        for feat in expected_ast_core_features:
            self.assertTrue(
                any(
                    "-p ex-ast-core" in line
                    and "--no-default-features" in line
                    and f"--features {feat}" in line
                    for line in joined
                ),
                f"Missing ex-ast-core Clippy matrix command for feature `{feat}`",
            )
        expected_guard_audit_features = (
            "cli",
            "lifetime-audit",
            "safety",
            "verifier-audit",
        )
        self.assertTrue(
            any(
                "-p ex-guard-audit" in line
                and "--no-default-features" in line
                and "--features" not in line
                for line in joined
            ),
            "Missing ex-guard-audit Clippy matrix command for --no-default-features",
        )
        for feat in expected_guard_audit_features:
            self.assertTrue(
                any(
                    "-p ex-guard-audit" in line
                    and "--no-default-features" in line
                    and f"--features {feat}" in line
                    for line in joined
                ),
                f"Missing ex-guard-audit Clippy matrix command for feature `{feat}`",
            )
        self.assertTrue(
            any(
                "-p ex-guard-audit" in line and "--all-features" in line
                for line in joined
            ),
            "Missing ex-guard-audit Clippy matrix command for --all-features",
        )

    def test_fallback_audit_worker_reused_when_snapshot_is_none_and_respects_run_mock(
        self,
    ) -> None:
        import json
        import subprocess
        from unittest import mock

        from verifier import rust_audit

        rust_audit.close_all_audit_workers()
        popen_count = 0
        run_count = 0
        orig_popen = subprocess.Popen
        orig_run = subprocess.run

        def counting_popen(*args: object, **kwargs: object):
            nonlocal popen_count
            popen_count += 1
            return orig_popen(*args, **kwargs)

        def counting_run(*args: object, **kwargs: object):
            nonlocal run_count
            run_count += 1
            return orig_run(*args, **kwargs)

        with mock.patch.object(subprocess, "Popen", side_effect=counting_popen):
            with mock.patch.object(subprocess, "run", side_effect=counting_run):
                sym1 = rust_audit.symbol_index_via_audit("fn alpha() { let x = 1; }")
                sym2 = rust_audit.symbol_index_via_audit("fn beta() { let y = 2; }")
                lex1 = rust_audit.lex_rust2024_via_audit("let s = \"hi\"; // comment\n")

        self.assertTrue(sym1.parse_ok)
        self.assertTrue(sym2.parse_ok)
        self.assertEqual(len(lex1.comment_spans), 1)
        self.assertEqual(popen_count, 1)
        self.assertEqual(run_count, 0)

        # When subprocess.run is patched without patching subprocess.Popen,
        # run_ex_guard_audit_batch must preserve the --batch-stdin fallback.
        fake_resp = json.dumps(
            {
                "version": 1,
                "results": [
                    {
                        "id": "k1",
                        "ok": True,
                        "lex": {
                            "comment_spans": [],
                            "literal_spans": [],
                            "attr_spans": [],
                        },
                    }
                ],
            }
        )
        fake_proc = subprocess.CompletedProcess(
            args=["ex-guard-audit", "--batch-stdin"],
            returncode=0,
            stdout=fake_resp,
            stderr="",
        )
        with mock.patch.object(subprocess, "run", return_value=fake_proc) as mocked_run:
            res = rust_audit.run_ex_guard_audit_batch(
                [{"id": "k1", "code": "fn f() {}", "lex": True}],
                repo_root=run_verifier_tests.REPO_ROOT,
            )
        self.assertEqual(mocked_run.call_count, 1)
        self.assertIn("k1", res)

    def test_first_use_term_glossing_parity_with_hoisted_masking(self) -> None:
        from verifier.markdown_checks.arabic_term_glossing import (
            verify_first_use_term_glossing,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-gloss.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            # H1 and Sources line must be skipped; unglossed body mention must fail.
            bad_text = (
                "# درس حول Miri\n\n"
                "في هذا القسم نستخدم LLVM مباشرة دون شرح.\n\n"
                "**المصادر:** Ed25519\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_first_use_term_glossing(lesson, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("LLVM", bad_errors[0])

            # Properly glossed first mention must pass cleanly.
            good_text = (
                "# درس حول Miri\n\n"
                "في هذا القسم نستخدم مجمّع الشيفرة (`LLVM`) لتحويل الشيفرة الوسيطة.\n\n"
                "**المصادر:** Ed25519\n"
            )
            lesson.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_first_use_term_glossing(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])


if __name__ == "__main__":
    unittest.main()
