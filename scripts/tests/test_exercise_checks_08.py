#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 08)."""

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

if __name__ == "__main__":
    unittest.main()
