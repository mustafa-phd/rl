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
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    # When invoked via `unittest discover -s scripts`, `pattern` is set and
    # unittest discovery already descends into `scripts/tests/` automatically.
    # Return an empty suite in that case to prevent double execution.
    if pattern is not None:
        return unittest.TestSuite()
    return loader.discover(start_dir=str(TESTS_DIR), pattern="test_*.py")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(start_dir=str(TESTS_DIR), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
