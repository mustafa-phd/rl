"""Unit tests for Wave 10C workspace allocation-budget gates and exercise GlobalAlloc hygiene."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    REQUIRED_ALLOC_BUDGET_EXERCISES,
    verify_no_contains_key_before_insert,
)

_VALID_ALLOC_TEST = """\
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn single_sequential_budget() {}
"""


class Wave10cAllocGatesTests(unittest.TestCase):
    def test_requires_alloc_budget_test_across_all_examples_members(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["rl-alloc-counter", "crate-ok", "crate-missing"]\n',
                encoding="utf-8",
            )
            ok_tests = root / "examples" / "crate-ok" / "tests"
            ok_tests.mkdir(parents=True)
            (ok_tests / "allocation_budgets.rs").write_text(_VALID_ALLOC_TEST, encoding="utf-8")

            missing_tests = root / "examples" / "crate-missing" / "tests"
            missing_tests.mkdir(parents=True)
            (missing_tests / "public_api.rs").write_text("#[test]\nfn api() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/crate-missing: global-alloc-harness lint:", errors[0])
            self.assertIn("missing `rl-alloc-counter`", errors[0])

    def test_requires_alloc_budget_test_across_all_12_learner_exercises(self) -> None:
        self.assertEqual(len(REQUIRED_ALLOC_BUDGET_EXERCISES), 13)
        self.assertIn("ex-01-ownership", REQUIRED_ALLOC_BUDGET_EXERCISES)
        self.assertIn("ex-12-invariants", REQUIRED_ALLOC_BUDGET_EXERCISES)
        self.assertIn("ex-20-network-edge", REQUIRED_ALLOC_BUDGET_EXERCISES)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "exercises").mkdir(parents=True)
            members = ["ex-guard-kit", *REQUIRED_ALLOC_BUDGET_EXERCISES]
            members_toml = ", ".join(f'"{m}"' for m in members)
            (root / "exercises" / "Cargo.toml").write_text(
                f'[workspace]\nresolver = "3"\nmembers = [{members_toml}]\n',
                encoding="utf-8",
            )
            # Create valid allocation_budgets.rs for all 12 required exercises except ex-01-ownership.
            for member in REQUIRED_ALLOC_BUDGET_EXERCISES:
                if member == "ex-01-ownership":
                    continue
                tdir = root / "exercises" / member / "tests"
                tdir.mkdir(parents=True)
                (tdir / "allocation_budgets.rs").write_text(_VALID_ALLOC_TEST, encoding="utf-8")

            # ex-guard-kit is a helper crate (not in REQUIRED_ALLOC_BUDGET_EXERCISES) so omitting it passes.
            (root / "exercises" / "ex-guard-kit" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-guard-kit" / "src" / "lib.rs").write_text(
                "pub fn f() {}\n", encoding="utf-8"
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("exercises/ex-01-ownership: global-alloc-harness lint:", errors[0])
            self.assertIn("missing `rl-alloc-counter`", errors[0])

    def test_flags_contains_key_followed_by_insert_and_allows_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bad_src = root / "examples" / "demo-bad" / "src"
            bad_src.mkdir(parents=True)
            (bad_src / "lib.rs").write_text(
                "use std::collections::HashMap;\n"
                "pub fn put(map: &mut HashMap<String, u32>, key_id: &str, v: u32) -> bool {\n"
                "    if map.contains_key(key_id) {\n"
                "        return false;\n"
                "    }\n"
                "    map.insert(key_id.to_string(), v);\n"
                "    true\n"
                "}\n",
                encoding="utf-8",
            )

            ok_src = root / "examples" / "demo-ok" / "src"
            ok_src.mkdir(parents=True)
            (ok_src / "lib.rs").write_text(
                "use std::collections::HashMap;\n"
                "use std::collections::hash_map::Entry;\n"
                "pub fn put(map: &mut HashMap<String, u32>, key: String, v: u32) -> bool {\n"
                "    match map.entry(key) {\n"
                "        Entry::Occupied(_) => false,\n"
                "        Entry::Vacant(vac) => { vac.insert(v); true }\n"
                "    }\n"
                "}\n"
                "pub fn distinct_keys(map: &mut HashMap<u32, u32>, a: u32, b: u32) {\n"
                "    if !map.contains_key(&a) {\n"
                "        map.insert(b, 1);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_no_contains_key_before_insert(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/demo-bad/src/lib.rs:3: map-entry-lookup lint:", errors[0])
            self.assertIn("HashMap::entry", errors[0])

    def test_enforces_single_global_alloc_and_single_test_hygiene_in_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Duplicate unsafe impl GlobalAlloc in exercises/
            dup_src = root / "exercises" / "ex-07-unsafe-ffi" / "src"
            dup_src.mkdir(parents=True)
            (dup_src / "lib.rs").write_text(
                "unsafe impl std::alloc::GlobalAlloc for BadExerciseAlloc {}\n",
                encoding="utf-8",
            )
            # 2. Multi-test #[global_allocator] binary + #[path] import in exercises/
            bad_tests = root / "exercises" / "ex-05-web-db" / "tests"
            bad_tests.mkdir(parents=True)
            (bad_tests / "allocation_budgets.rs").write_text(
                '#[path = "../../../examples/rl-alloc-counter/src/lib.rs"]\n'
                "mod rl_alloc_counter;\n"
                "#[global_allocator]\n"
                "static ALLOC: rl_alloc_counter::CountingAllocator = rl_alloc_counter::CountingAllocator::new();\n"
                "#[test]\n"
                "fn first() {}\n"
                "#[test]\n"
                "fn second() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any(
                    "exercises/ex-07-unsafe-ffi/src/lib.rs:1:" in e
                    and "duplicate `unsafe impl GlobalAlloc`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-05-web-db/tests/allocation_budgets.rs:7:" in e
                    and "defines 2 `#[test]` functions" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-05-web-db/tests/allocation_budgets.rs:1:" in e
                    and "`#[path = ...]`" in e
                    for e in errors
                ),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
