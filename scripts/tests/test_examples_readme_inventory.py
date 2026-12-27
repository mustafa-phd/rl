"""Unit tests for reverse `pub mod`, lesson-range, and exercise sub-crate catalog parity checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.cargo_checks.examples_readme_inventory import (  # noqa: E402
    verify_examples_lesson_range_parity,
    verify_examples_reverse_pub_mod_coverage,
    verify_exercises_catalog_subcrate_parity,
)


class ExamplesReadmeCatalogParityTests(unittest.TestCase):
    def test_reverse_pub_mod_detects_omission_and_ignores_private_or_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_src = root / "examples" / "level-05-web-db" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text(
                "//! Crate docs covering `web` and `uploads`.\n"
                "pub mod web;\n"
                "pub mod uploads;\n"
                "pub(crate) mod internal_only;\n"
                "mod private_mod;\n"
                "#[cfg(test)]\n"
                "pub mod test_helpers {}\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-05-web-and-databases"
            lvl_dir.mkdir()
            (lvl_dir / "README.md").write_text(
                "# Level 5\nReference crate exports `web` only.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-05-web-db`** | المستوى 5 (5.1–5.4) | وحدة `web` فقط | `cargo test` |\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_examples_reverse_pub_mod_coverage(root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("examples/README.md" in e and "uploads" in e for e in errs), errs)
            self.assertTrue(
                any("level-05-web-and-databases/README.md" in e and "uploads" in e for e in errs),
                errs,
            )
            self.assertFalse(any("internal_only" in e or "private_mod" in e or "test_helpers" in e for e in errs))

            # Fix both READMEs -> 0 errors
            (lvl_dir / "README.md").write_text(
                "# Level 5\nReference crate exports `web` and `uploads`.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-05-web-db`** | المستوى 5 (5.1–5.4) | وحدتا `web` و`uploads` | `cargo test` |\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_examples_reverse_pub_mod_coverage(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_reverse_pub_mod_detects_lib_rs_doc_omission_and_ignores_fenced_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_src = root / "examples" / "level-05-web-db" / "src"
            crate_src.mkdir(parents=True)
            # `uploads` appears ONLY inside a fenced rustdoc code block, not in the crate doc index.
            (crate_src / "lib.rs").write_text(
                "//! Crate docs:\n"
                "//! - [`web`]: router.\n"
                "//! ```\n"
                "//! use level_05_web_db::uploads;\n"
                "//! ```\n"
                "pub mod web;\n"
                "pub mod uploads;\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-05-web-and-databases"
            lvl_dir.mkdir()
            (lvl_dir / "README.md").write_text(
                "# Level 5\nExports `web` and `uploads`.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-05-web-db`** | المستوى 5 (5.1–5.5) | وحدتا `web` و`uploads` | `cargo test` |\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_examples_reverse_pub_mod_coverage(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("examples/level-05-web-db/src/lib.rs", errs[0])
            self.assertIn("uploads", errs[0])

            # Document `uploads` outside the fenced block -> 0 errors
            (crate_src / "lib.rs").write_text(
                "//! Crate docs:\n"
                "//! - [`web`]: router.\n"
                "//! - [`uploads`]: bounded uploads.\n"
                "//! ```\n"
                "//! use level_05_web_db::uploads;\n"
                "//! ```\n"
                "pub mod web;\n"
                "pub mod uploads;\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_examples_reverse_pub_mod_coverage(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_level04_tokio_undocumented_modules_fail_reverse_pub_mod_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_src = root / "examples" / "level-04-tokio" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text(
                "//! `async_internals`, `bft_dst`, `blocking_isolation`, `dst_primitives`, `durable_queue`, `raft_dst`.\n"
                "pub mod async_internals;\n"
                "pub mod bft_dst;\n"
                "pub mod blocking_isolation;\n"
                "pub mod dst_primitives;\n"
                "pub mod durable_queue;\n"
                "pub mod raft_dst;\n",
                encoding="utf-8",
            )
            lvl4 = root / "level-04-concurrency-and-tokio"
            lvl4.mkdir()
            (lvl4 / "README.md").write_text(
                "# Level 4\nMentions `dst_primitives` and `durable_queue` only.\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-04-tokio`** | المستوى 4 (4.4–4.6) | `async_internals`, `bft_dst`, `blocking_isolation`, `dst_primitives`, `durable_queue`, `raft_dst` | `cargo test` |\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_examples_reverse_pub_mod_coverage(root, errs)
            joined = "\n".join(errs)
            for mod_name in ("async_internals", "bft_dst", "blocking_isolation", "raft_dst"):
                self.assertIn(mod_name, joined, errs)

    def test_lesson_range_parity_discovers_non_numeric_h1_headings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl5 = root / "level-05-web-and-databases"
            lvl5.mkdir()
            for n in range(1, 5):
                (lvl5 / f"0{n}-lesson.md").write_text(f"# 5.{n} Lesson\n", encoding="utf-8")
            (lvl5 / "advanced-hardening.md").write_text(
                "# 5.5 دليل التحصين المتقدّم\n",
                encoding="utf-8",
            )
            # Non-numeric files whose H1 does not match this level must be ignored.
            (lvl5 / "notes.md").write_text("# Appendix Notes\n", encoding="utf-8")
            (lvl5 / "other-level.md").write_text("# 6.1 Wrong Level\n", encoding="utf-8")

            l5_src = root / "examples" / "level-05-web-db" / "src"
            l5_src.mkdir(parents=True)
            (l5_src / "lib.rs").write_text("//! المستوى 5\n", encoding="utf-8")

            # Stale 5.1–5.4 must fail because advanced-hardening.md provides 5.5
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-05-web-db`** | المستوى 5 (5.1–5.4) | وصف | `cargo test` |\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_examples_lesson_range_parity(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("level-05-web-db", errs[0])
            self.assertIn("1–5", errs[0])

            # Updated 5.1–5.5 passes
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-05-web-db`** | المستوى 5 (5.1–5.5) | وصف | `cargo test` |\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_examples_lesson_range_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_lesson_range_parity_detects_stale_range_nonexistent_and_proc_macro(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Level 2: single crate, lessons 01..07, docstring says 2.1–2.7
            lvl2 = root / "level-02-domain"
            lvl2.mkdir()
            for n in range(1, 8):
                (lvl2 / f"0{n}-topic.md").write_text("# Lesson\n", encoding="utf-8")
            l2_src = root / "examples" / "level-02-auth-fsm" / "src"
            l2_src.mkdir(parents=True)
            (l2_src / "lib.rs").write_text("//! دروس 2.1–2.7\n", encoding="utf-8")

            # Level 3: proc-macro crate with 04-declarative-macros.md & 04b-procedural-macros.md
            lvl3 = root / "level-03-tooling"
            lvl3.mkdir()
            (lvl3 / "04-declarative-macros.md").write_text("# Decl\n", encoding="utf-8")
            (lvl3 / "04b-procedural-macros.md").write_text("# Proc\n", encoding="utf-8")
            l3_dir = root / "examples" / "level-03-derive"
            (l3_dir / "src").mkdir(parents=True)
            (l3_dir / "Cargo.toml").write_text(
                '[package]\nname = "level-03-derive"\n[lib]\nproc-macro = true\n',
                encoding="utf-8",
            )
            (l3_dir / "src" / "lib.rs").write_text("//! proc-macro\n", encoding="utf-8")

            # Bad examples/README.md: stale 2.1–2.6, wrong 3.4, nonexistent 2.9
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-02-auth-fsm`** | المستوى 2 (دروس 2.1–2.6) | وصف | `cargo test` |\n"
                "| **`level-03-derive`** | المستوى 3 (درس 3.4) | وصف | `cargo test` |\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_examples_lesson_range_parity(root, errs)
            self.assertTrue(any("level-02-auth-fsm" in e and "2.1–2.7" in e for e in errs), errs)
            self.assertTrue(any("level-03-derive" in e and "3.4ب" in e for e in errs), errs)

            # Fix examples/README.md -> 0 errors
            (root / "examples" / "README.md").write_text(
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`level-02-auth-fsm`** | المستوى 2 (دروس 2.1–2.7) | وصف | `cargo test` |\n"
                "| **`level-03-derive`** | المستوى 3 (درس 3.4ب) | وصف | `cargo test` |\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_examples_lesson_range_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_exercises_subcrate_and_core_lab_files_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-03-errors-and-macros" / "src").mkdir(parents=True)
            (ex_dir / "ex-03-errors-and-macros" / "tests").mkdir(parents=True)
            (ex_dir / "ex-03-errors-and-macros" / "ex-03-proc-macro").mkdir(parents=True)
            (ex_dir / "ex-03-errors-and-macros" / "src" / "mutation_lab.rs").write_text("", encoding="utf-8")
            (ex_dir / "ex-03-errors-and-macros" / "tests" / "ui_diagnostics.rs").write_text("", encoding="utf-8")
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n'
                '  "ex-03-errors-and-macros",\n'
                '  "ex-03-errors-and-macros/ex-03-proc-macro",\n'
                ']\n',
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المستوى | المفهوم | المطلوب | الأمر |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | المستوى 3 | الماكروز | `drills/` | `cargo test` |\n",
                encoding="utf-8",
            )

            errs: list[str] = []
            verify_exercises_catalog_subcrate_parity(root, errs)
            self.assertEqual(len(errs), 3, errs)
            self.assertTrue(any("ex-03-proc-macro" in e for e in errs), errs)
            self.assertTrue(any("src/mutation_lab.rs" in e for e in errs), errs)
            self.assertTrue(any("tests/ui_diagnostics.rs" in e for e in errs), errs)

            (ex_dir / "README.md").write_text(
                "| الحزمة | المستوى | المفهوم | المطلوب | الأمر |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| **`ex-03-errors-and-macros`** | المستوى 3 | `ex-03-proc-macro`، `src/mutation_lab.rs`، `tests/ui_diagnostics.rs` | `drills/` | `cargo test` |\n",
                encoding="utf-8",
            )
            errs_ok: list[str] = []
            verify_exercises_catalog_subcrate_parity(root, errs_ok)
            self.assertEqual(errs_ok, [])


if __name__ == "__main__":
    unittest.main()
