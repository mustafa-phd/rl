#!/usr/bin/env python3
"""Backward-compatible unittest discovery shim for `scripts/tests/`.

Supports both:
  - `python3 -m unittest discover -s scripts` (and `-p 'test_*.py'`)
  - `python3 -m unittest scripts/test_verify_course.py`
without double-executing tests.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
TESTS_DIR = SCRIPTS_DIR / "tests"
VERIFIER_TESTS_DIR = SCRIPTS_DIR / "verifier" / "tests"
TEST_DISCOVERY_DIRS = (TESTS_DIR, VERIFIER_TESTS_DIR)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _discover_all(loader: unittest.TestLoader) -> unittest.TestSuite:
    suite = unittest.TestSuite()
    for test_dir in TEST_DISCOVERY_DIRS:
        if test_dir.is_dir():
            suite.addTests(
                loader.discover(
                    start_dir=str(test_dir),
                    pattern="test_*.py",
                    top_level_dir=str(SCRIPTS_DIR),
                )
            )
    return suite


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    # When invoked via `unittest discover -s scripts`, `pattern` is set and
    # unittest discovery already descends into `scripts/tests/` and `scripts/verifier/tests/`.
    # Return an empty suite in that case to prevent double execution.
    if pattern is not None:
        return unittest.TestSuite()
    return _discover_all(loader)


if __name__ == "__main__":
    suite = _discover_all(unittest.defaultTestLoader)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
