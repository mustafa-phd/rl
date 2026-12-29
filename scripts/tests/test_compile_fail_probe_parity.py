#!/usr/bin/env python3
"""Unit tests for `_REQUIRED_COMPILE_FAIL_PROBE_CRATES` and `verify_exercise_compile_fail_probe_parity`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks.starter_tests_fail import (  # noqa: E402
    _REQUIRED_COMPILE_FAIL_PROBE_CRATES,
    verify_exercise_compile_fail_probe_parity,
)

REPO_ROOT = SCRIPTS_DIR.parent

EXPECTED_FLOORS = {
    "ex-02-typestate": (3, 0),
    "ex-03-errors-and-macros": (4, 0),
    "ex-04-atomics": (4, 2),
    "ex-05-web-db": (4, 2),
    "ex-06-web-security": (8, 0),
    "ex-07-unsafe-ffi": (2, 4),
    "ex-08-perf-swar": (0, 4),
    "ex-09-constant-time": (2, 4),
    "ex-10-nostd-mmio": (4, 0),
    "ex-11-hardening": (4, 2),
    "ex-12-invariants": (8, 2),
    "ex-20-network-edge": (31, 31),
}


def _populate_synthetic_repo(
    root: pathlib.Path,
    overrides: dict[str, tuple[int, int]] | None = None,
) -> None:
    overrides = overrides or {}
    for crate, ext_cnt, forbid_cnt in _REQUIRED_COMPILE_FAIL_PROBE_CRATES:
        actual_ext, actual_forbid = overrides.get(crate, (ext_cnt, forbid_cnt))
        tdir = root / "exercises" / crate / "tests"
        tdir.mkdir(parents=True, exist_ok=True)
        body = (
            "fn check(s: &DrillSuite) {\n"
            + "".join(
                f'    s.expect_external_compile_fail("p{i}");\n'
                for i in range(actual_ext)
            )
            + "".join(
                f'    s.forbid_trait_compile_fail("f{i}");\n'
                for i in range(actual_forbid)
            )
            + "}\n"
        )
        (tdir / "drills.rs").write_text(body, encoding="utf-8")


class TestCompileFailProbeParity(unittest.TestCase):
    """Verify all 12 guarded exercise crates are enforced and dropped probes fail."""

    def test_required_table_registers_all_twelve_guarded_crates(self) -> None:
        actual = {c: (ext, forbid) for c, ext, forbid in _REQUIRED_COMPILE_FAIL_PROBE_CRATES}
        self.assertEqual(actual, EXPECTED_FLOORS)
        self.assertGreaterEqual(actual["ex-09-constant-time"][0], 2)

    def test_drills_self_checks_probes_are_excluded_from_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _populate_synthetic_repo(root, overrides={"ex-20-network-edge": (30, 30)})
            sc_dir = root / "exercises" / "ex-20-network-edge" / "tests" / "drills_self_checks"
            sc_dir.mkdir(parents=True, exist_ok=True)
            (sc_dir / "probe_checks.rs").write_text(
                'fn sc(s: &DrillSuite) { s.expect_external_compile_fail("sc"); s.forbid_trait_compile_fail("sc"); }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_exercise_compile_fail_probe_parity(root, errors)
            self.assertTrue(any("ex-20-network-edge" in e and "expect_external_compile_fail" in e and "expected at least 31" in e for e in errors), errors)
            self.assertTrue(any("ex-20-network-edge" in e and "forbid_trait_compile_fail" in e and "expected at least 31" in e for e in errors), errors)

    def test_live_repo_passes_compile_fail_probe_parity(self) -> None:
        errors: list[str] = []
        verify_exercise_compile_fail_probe_parity(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_dropping_external_probe_fails_each_newly_hardened_crate(self) -> None:
        targets = (
            "ex-03-errors-and-macros",
            "ex-04-atomics",
            "ex-07-unsafe-ffi",
            "ex-09-constant-time",
            "ex-12-invariants",
            "ex-20-network-edge",
        )
        for crate in targets:
            expected_ext, expected_forbid = EXPECTED_FLOORS[crate]
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _populate_synthetic_repo(
                    root, overrides={crate: (expected_ext - 1, expected_forbid)}
                )
                errors: list[str] = []
                verify_exercise_compile_fail_probe_parity(root, errors)
                self.assertTrue(
                    any(
                        crate in err
                        and "expect_external_compile_fail" in err
                        and f"expected at least {expected_ext}" in err
                        for err in errors
                    ),
                    f"expected shortfall error for {crate}, got: {errors}",
                )

    def test_dropping_forbid_trait_probe_fails_ex04_ex07_ex09_ex12(self) -> None:
        targets = (
            "ex-04-atomics",
            "ex-07-unsafe-ffi",
            "ex-09-constant-time",
            "ex-12-invariants",
            "ex-20-network-edge",
        )
        for crate in targets:
            expected_ext, expected_forbid = EXPECTED_FLOORS[crate]
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _populate_synthetic_repo(
                    root, overrides={crate: (expected_ext, expected_forbid - 1)}
                )
                errors: list[str] = []
                verify_exercise_compile_fail_probe_parity(root, errors)
                self.assertTrue(
                    any(
                        crate in err
                        and "forbid_trait_compile_fail" in err
                        and f"expected at least {expected_forbid}" in err
                        for err in errors
                    ),
                    f"expected forbid_trait shortfall error for {crate}, got: {errors}",
                )

    def test_synthetic_repo_at_exact_floors_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _populate_synthetic_repo(root)
            errors: list[str] = []
            verify_exercise_compile_fail_probe_parity(root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
