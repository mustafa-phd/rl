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
        self.assertIn("test_cargo_checks_09.py", slow)
        self.assertIn("test_level10_wave9d_guardrails.py", slow)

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


if __name__ == "__main__":
    unittest.main()
