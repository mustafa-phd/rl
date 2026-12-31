"""Regression tests for Wave 46 fast-tier snapshot guards and tier-gated audit prebuild."""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import run_verifier_tests  # noqa: E402
from verifier.rust_audit import rust_comment_span  # noqa: E402


class TestExtendedLiveRepoScanGuard(unittest.TestCase):
    def test_flags_indirect_verify_and_check_calls_with_live_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_bad_verify.py").write_text(
                "import unittest\n"
                "class Bad(unittest.TestCase):\n"
                "    def test_direct_verify(self):\n"
                "        verify_lesson_prose_symbol_drift(REPO_ROOT, [])\n"
                "    def test_attr_verify(self):\n"
                "        verify_course.verify_stack_buf_and_zeroization_guardrails(repo_root, [])\n"
                "    def test_kwarg_verify(self):\n"
                "        verify_level09_security_parity(block, repo_root=real_root)\n"
                "    def test_self_root_verify(self):\n"
                "        verify_opening_concept_ordering_guard(p, '', self.repo_root, [])\n"
                "    def test_sloc_zero_slack(self):\n"
                "        check_sloc_ceilings_zero_slack(_REPO_ROOT)\n",
                encoding="utf-8",
            )
            found = run_verifier_tests.find_unguarded_live_repo_scans(tdir, ["test_bad_verify.py"])
            self.assertEqual(len(found), 5, found)
            for item in found:
                self.assertIn("scripts/tests/test_real_repo_smoke.py", item)
            joined = "\n".join(found)
            self.assertIn("verify_lesson_prose_symbol_drift(..., REPO_ROOT, ...)", joined)
            self.assertIn("verify_stack_buf_and_zeroization_guardrails(..., repo_root, ...)", joined)
            self.assertIn("verify_level09_security_parity(..., real_root, ...)", joined)
            self.assertIn("verify_opening_concept_ordering_guard(..., self.repo_root, ...)", joined)
            self.assertIn("check_sloc_ceilings_zero_slack(..., _REPO_ROOT, ...)", joined)

    def test_allows_temp_directory_fixtures_and_real_fast_tier_has_zero_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_good_temp.py").write_text(
                "import pathlib, tempfile, unittest\n"
                "class Good(unittest.TestCase):\n"
                "    def test_fixture_verify(self):\n"
                "        with tempfile.TemporaryDirectory() as tmp:\n"
                "            repo_root = pathlib.Path(tmp)\n"
                "            verify_lesson_prose_symbol_drift(repo_root, [])\n",
                encoding="utf-8",
            )
            found = run_verifier_tests.find_unguarded_live_repo_scans(tdir, ["test_good_temp.py"])
            self.assertEqual(found, [])

        discovered = run_verifier_tests.discover_test_modules(run_verifier_tests.DEFAULT_TESTS_DIR)
        fast_mods, _slow_mods = run_verifier_tests.partition_modules(
            discovered, run_verifier_tests.SLOW_TEST_MODULES
        )
        violations = run_verifier_tests.find_unguarded_live_repo_scans(
            run_verifier_tests.DEFAULT_TESTS_DIR, fast_mods
        )
        self.assertEqual(violations, [], f"Fast tier has unguarded live-repo scans: {violations}")

    def test_main_fast_tier_fails_immediately_on_unguarded_live_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "test_bad_live.py").write_text(
                "import unittest\n"
                "class Bad(unittest.TestCase):\n"
                "    def test_bad(self):\n"
                "        verify_lesson_prose_symbol_drift(REPO_ROOT, [])\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = run_verifier_tests.main(
                    ["--tier", "fast", "--tests-dir", str(tdir)],
                    slow_modules={},
                )
            self.assertEqual(rc, 1)
            self.assertIn("scripts/tests/test_real_repo_smoke.py", stderr.getvalue())


class TestTierGatedAuditPrebuild(unittest.TestCase):
    def test_fast_tier_never_invokes_prebuild_while_slow_and_all_do(self) -> None:
        fake_res = [
            run_verifier_tests.ModuleResult(
                module="test_run_verifier_tests.py",
                tier="fast",
                status="OK",
                returncode=0,
                duration_secs=0.01,
                tests_run=1,
                output="Ran 1 test in 0.01s\nOK\n",
            )
        ]

        # --tier fast must never call _prebuild_ex_guard_audit_bin
        with (
            mock.patch.object(run_verifier_tests, "find_unguarded_live_repo_scans", return_value=[]),
            mock.patch.object(run_verifier_tests, "_prebuild_ex_guard_audit_bin") as mock_prebuild,
            mock.patch.object(run_verifier_tests, "_detect_prebuilt_ex_guard_audit_bin", return_value=None),
            mock.patch.object(run_verifier_tests, "run_tier_plan", return_value=(fake_res, 0.01)) as mock_run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = run_verifier_tests.main(["--tier", "fast"])
        self.assertEqual(rc, 0)
        mock_prebuild.assert_not_called()
        mock_run.assert_called_once()

        # --tier slow must call _prebuild_ex_guard_audit_bin
        with (
            mock.patch.object(run_verifier_tests, "_prebuild_ex_guard_audit_bin") as mock_prebuild,
            mock.patch.object(run_verifier_tests, "run_tier_plan", return_value=(fake_res, 0.01)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = run_verifier_tests.main(["--tier", "slow"])
        self.assertEqual(rc, 0)
        mock_prebuild.assert_called_once()

        # --tier all must call _prebuild_ex_guard_audit_bin
        with (
            mock.patch.object(run_verifier_tests, "find_unguarded_live_repo_scans", return_value=[]),
            mock.patch.object(run_verifier_tests, "_prebuild_ex_guard_audit_bin") as mock_prebuild,
            mock.patch.object(run_verifier_tests, "run_tier_plan", return_value=(fake_res, 0.01)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = run_verifier_tests.main(["--tier", "all"])
        self.assertEqual(rc, 0)
        mock_prebuild.assert_called_once()

    def test_no_build_env_skips_without_spawning_cargo_and_prebuilt_probe_never_builds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            src_dir = ex_dir / "ex-guard-audit" / "src"
            src_dir.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text('[workspace]\nmembers = ["ex-guard-audit"]\n', encoding="utf-8")
            (ex_dir / "ex-guard-audit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-audit"\nversion = "0.1.0"\n', encoding="utf-8"
            )
            (src_dir / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

            rust_comment_span.reset_ex_guard_audit_freshness_cache(ex_dir)
            with mock.patch.dict(
                os.environ,
                {"RL_EX_GUARD_AUDIT_BIN": "", "RL_EX_GUARD_AUDIT_NO_BUILD": "1"},
                clear=False,
            ):
                with mock.patch.object(
                    rust_comment_span.subprocess,
                    "run",
                    side_effect=AssertionError("cargo build must not be invoked"),
                ):
                    self.assertIsNone(rust_comment_span.find_prebuilt_ex_guard_audit_bin(root))
                    with self.assertRaises(unittest.SkipTest):
                        rust_comment_span.resolve_ex_guard_audit_bin(root)

            # When a fresh prebuilt binary exists, find_prebuilt_ex_guard_audit_bin returns it without cargo.
            exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
            bin_path = ex_dir / "target" / "release" / exe_name
            bin_path.parent.mkdir(parents=True)
            bin_path.write_text("#!/bin/sh\n", encoding="utf-8")
            future_ts = time.time() + 60.0
            os.utime(bin_path, (future_ts, future_ts))

            rust_comment_span.reset_ex_guard_audit_freshness_cache(ex_dir)
            with mock.patch.dict(
                os.environ,
                {"RL_EX_GUARD_AUDIT_BIN": "", "RL_EX_GUARD_AUDIT_NO_BUILD": "1"},
                clear=False,
            ):
                with mock.patch.object(
                    rust_comment_span.subprocess,
                    "run",
                    side_effect=AssertionError("cargo build must not be invoked when prebuilt is fresh"),
                ):
                    found = rust_comment_span.find_prebuilt_ex_guard_audit_bin(root)
                    self.assertEqual(found, bin_path.resolve())
                    resolved = rust_comment_span.resolve_ex_guard_audit_bin(root)
                    self.assertEqual(resolved, bin_path.resolve())


if __name__ == "__main__":
    unittest.main()
