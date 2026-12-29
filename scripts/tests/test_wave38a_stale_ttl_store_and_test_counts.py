"""Unit tests for Wave 38A Seat 191 verifier guards: stale `ttl_store::` paths and test-count helpers."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks import (
    _check_exercises_readme_count_row,
    _parse_plus_subcount_terms,
)
from verifier.markdown_checks import verify_stale_ttl_store_paths

_REPO_ROOT = _SCRIPTS_DIR.parent


class StaleTtlStorePathsGuardTests(unittest.TestCase):
    def test_rejects_removed_paths_in_prose_and_fenced_rust_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = root / "capstones" / "mini-cms" / "README.md"
            doc.parent.mkdir(parents=True)
            text = (
                "# Mini CMS\n\n"
                "يستخدم `ttl_store::keyed::IdempotencyStore` للتكرارية و`ttl_store::AuthIssuer::try_new()` للجلسات.\n\n"
                "```rust\n"
                "use ttl_store::keyed::{KeyBlinder, IdempotencyStore};\n"
                "use ttl_store::{BoundedTtlStore, AuthIssuer, SessionAuthIssuer};\n"
                "```\n"
            )
            doc.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_stale_ttl_store_paths(doc, text, root, errors)
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(any("ttl_store::keyed::IdempotencyStore" in e for e in errors), errors)
            self.assertTrue(any("ttl_store::AuthIssuer" in e for e in errors), errors)
            self.assertTrue(any("IdempotencyStore" in e and ":6:" in e for e in errors), errors)
            self.assertTrue(any(":7:" in e for e in errors), errors)

    def test_allows_valid_ttl_store_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = root / "level-06-web-and-application-security" / "sample.md"
            doc.parent.mkdir(parents=True)
            text = (
                "# Valid ttl_store usage\n\n"
                "يستخدم `ttl_store::BoundedTtlStore` و`ttl_store::MonotonicReplayStore` "
                "و`ttl_store::keyed::KeyedTtlStore` و`ttl_store::keyed::KeyBlinder` "
                "و`ttl_store::define_key_domains!`.\n\n"
                "```rust\n"
                "use ttl_store::{BoundedTtlStore, OverflowPolicy, SystemClock};\n"
                "use ttl_store::keyed::{BlindedKey, KeyBlinder, KeyedTtlStore};\n"
                "use idempotency_primitives::IdempotencyStore;\n"
                "use session_primitives::SessionAuthIssuer;\n"
                "```\n"
            )
            doc.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_stale_ttl_store_paths(doc, text, root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_updated_docs_pass_guard(self) -> None:
        targets = (
            "capstones/mini-cms/README.md",
            "capstones/mini-cms-reference/README.md",
            "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
            "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
        )
        errors: list[str] = []
        for rel in targets:
            path = _REPO_ROOT / rel
            verify_stale_ttl_store_paths(path, path.read_text(encoding="utf-8"), _REPO_ROOT, errors, rel_posix=rel)
        self.assertEqual(errors, [])


class TestCountHelpersTighteningTests(unittest.TestCase):
    def test_numbered_drills_parses_as_n_while_unnumbered_stays_one(self) -> None:
        self.assertEqual(
            _parse_plus_subcount_terms(
                "46 اختبارًا: 37 وحدة + 6 `drills/` + 1 فحص تخصيص + 7 `loom`"
            ),
            [37, 6, 1, 7],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "46 اختبارًا: 37 وحدة + 1 `drills/` (6 ملفات) + 1 فحص تخصيص + 7 `loom`"
            ),
            [37, 1, 1, 7],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "بمجموع 37 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 1 اختبار تخصيص + 7 اختبارات `loom`"
            ),
            [37, 1, 1, 7],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "38 اختبارًا: 37 وحدة + `drills/`"
            ),
            [37, 1],
        )

    def test_bare_integers_and_allocation_terms_do_not_bypass_sum_checks(self) -> None:
        self.assertEqual(
            _parse_plus_subcount_terms("31 اختبارًا: 24 + 5 `drills/` + 5 `milestone`"),
            [24, 5, 5],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 1 تخصيص"
            ),
            [30, 1, 4, 1],
        )

        bad_rows = [
            "| **`ex-04-atomics`** | المستوى 4 | (46 اختبارًا: 37 وحدة + 6 `drills/` + 1 فحص تخصيص + 7 `loom`) |",
            "| **`ex-08-perf-swar`** | المستوى 8 | (31 اختبارًا: 24 + 5 `drills/` + 5 `milestone`) |",
            "| **`ex-06-web-security`** | المستوى 6 | (36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 2 تخصيص) |",
        ]
        for crate, expected in (("ex-04-atomics", 46), ("ex-08-perf-swar", 31), ("ex-06-web-security", 36)):
            errors: list[str] = []
            _check_exercises_readme_count_row(crate, expected, bad_rows, errors)
            self.assertTrue(
                any("parenthetical sub-count sum" in e for e in errors),
                f"expected sum mismatch error for {crate}, got: {errors}",
            )

        good_rows = [
            "| **`ex-04-atomics`** | المستوى 4 | (46 اختبارًا: 37 وحدة + 1 `drills/` (6 ملفات) + 1 فحص تخصيص + 7 `loom`) |",
            "| **`ex-08-perf-swar`** | المستوى 8 | (31 اختبارًا: 24 وحدة + 5 `milestone` + 1 `drills/` (5 ملفات) + 1 فحص تخصيص) |",
            "| **`ex-06-web-security`** | المستوى 6 | (36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 1 تخصيص) |",
        ]
        for crate, expected in (("ex-04-atomics", 46), ("ex-08-perf-swar", 31), ("ex-06-web-security", 36)):
            errors = []
            _check_exercises_readme_count_row(crate, expected, good_rows, errors)
            self.assertEqual(errors, [], f"unexpected error for {crate}: {errors}")


if __name__ == "__main__":
    unittest.main()
