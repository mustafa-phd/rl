#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 02)."""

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


class TestMarkdownEditionAndMiriDefaults(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, info: str, body: str) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=root / "level-01-foundations" / "01-demo.md",
            line_no=10,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_resolve_block_edition_enforces_2024_only(self) -> None:
        root = pathlib.Path("/tmp")
        self.assertEqual(
            verify_course.resolve_block_edition(self._make_block(root, "rust", "")),
            verify_course.REQUIRED_WORKSPACE_EDITION,
        )
        for disallowed_info in (
            "rust,edition2024",
            "rust,edition2021",
            "rust,edition2018",
            "rust,edition2015",
            "rust,edition2021,edition2024",
        ):
            with self.assertRaises(ValueError):
                verify_course.resolve_block_edition(self._make_block(root, disallowed_info, ""))

    def test_verify_rust_block_enforces_2024_only_and_unsafe_op_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            work = root / "work"
            work.mkdir()

            # Untagged block compiles with Rust 2024 (let chains stabilized in 2024).
            stats = verify_course.Stats()
            errors: list[str] = []
            block_2024_default = self._make_block(
                root,
                "rust",
                "fn main() {\n    if let Some(x) = Some(42) && x == 42 {\n        assert_eq!(x, 42);\n    }\n}\n",
            )
            verify_course.verify_rust_block(block_2024_default, root, work, stats, errors, False)
            self.assertEqual(errors, [])
            self.assertEqual(stats.positive_ok, 1)

            # Redundant edition2024 fence tag is rejected (Rust 2024 is the sole course edition).
            stats_explicit_2024 = verify_course.Stats()
            errors_explicit_2024: list[str] = []
            block_explicit_2024 = self._make_block(
                root,
                "rust,edition2024",
                "fn main() {\n    if let Some(x) = Some(7) && x == 7 {\n        assert_eq!(x, 7);\n    }\n}\n",
            )
            verify_course.verify_rust_block(
                block_explicit_2024, root, work, stats_explicit_2024, errors_explicit_2024, False
            )
            self.assertEqual(len(errors_explicit_2024), 1)
            self.assertIn("redundant Rust edition", errors_explicit_2024[0])
            self.assertEqual(stats_explicit_2024.positive_ok, 0)

            # Legacy edition2021 fence tag is rejected outright (Rust 2024 only).
            stats_2021 = verify_course.Stats()
            errors_2021: list[str] = []
            block_2021 = self._make_block(
                root,
                "rust,edition2021",
                "fn main() {\n    let gen = 7;\n    assert_eq!(gen, 7);\n}\n",
            )
            verify_course.verify_rust_block(block_2021, root, work, stats_2021, errors_2021, False)
            self.assertEqual(len(errors_2021), 1)
            self.assertIn("disallowed legacy Rust edition", errors_2021[0])
            self.assertEqual(stats_2021.positive_ok, 0)

            # Untagged `gen` identifier fails compilation under Rust 2024 (`gen` is reserved).
            stats_gen = verify_course.Stats()
            errors_gen: list[str] = []
            block_gen = self._make_block(
                root,
                "rust",
                "fn main() {\n    let gen = 7;\n    assert_eq!(gen, 7);\n}\n",
            )
            verify_course.verify_rust_block(block_gen, root, work, stats_gen, errors_gen, False)
            self.assertEqual(len(errors_gen), 1)
            self.assertEqual(stats_gen.positive_ok, 0)

            # Untagged positive block fails on `unsafe_op_in_unsafe_fn` violation.
            stats_unsafe = verify_course.Stats()
            errors_unsafe: list[str] = []
            block_unsafe_op = self._make_block(
                root,
                "rust",
                (
                    "unsafe fn read_ptr(p: *const i32) -> i32 {\n"
                    "    *p\n"
                    "}\n"
                    "fn main() {\n"
                    "    let x = 5;\n"
                    "    assert_eq!(unsafe { read_ptr(&x) }, 5);\n"
                    "}\n"
                ),
            )
            verify_course.verify_rust_block(
                block_unsafe_op, root, work, stats_unsafe, errors_unsafe, False
            )
            self.assertEqual(len(errors_unsafe), 1)
            self.assertIn("unsafe", errors_unsafe[0].lower())

            # `compile_fail` blocks must still omit `-D warnings` so warning-only code does not pass as a near-miss.
            stats_cf = verify_course.Stats()
            errors_cf: list[str] = []
            block_cf_warning_only = self._make_block(
                root,
                "rust,compile_fail",
                "// ❌\nfn main() {\n    let unused = 1;\n}\n",
            )
            verify_course.verify_rust_block(
                block_cf_warning_only, root, work, stats_cf, errors_cf, False
            )
            self.assertEqual(len(errors_cf), 1)
            self.assertIn("unexpectedly compiled cleanly", errors_cf[0])

    def test_setup_miri_crate_and_verify_miri_block_manifest_edition_and_lints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            miri_dir = verify_course.setup_miri_crate(root)
            manifest = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
            self.assertIn('edition = "2024"', manifest)
            self.assertIn("[lints.rust]", manifest)
            self.assertIn('unsafe_op_in_unsafe_fn = "deny"', manifest)

            fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            with mock.patch("verify_course.subprocess.run", return_value=fake_ok):
                stats = verify_course.Stats()
                errors: list[str] = []
                untagged_unsafe = self._make_block(
                    root,
                    "rust",
                    "fn main() {\n    let x = 1;\n    let p: *const i32 = &x;\n    assert_eq!(unsafe { *p }, 1);\n}\n",
                )
                verify_course.verify_miri_block(untagged_unsafe, root, miri_dir, stats, errors, False)
                self.assertEqual(errors, [])
                self.assertEqual(stats.miri_ok, 1)
                manifest_default = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
                self.assertIn('edition = "2024"', manifest_default)
                self.assertIn("[lints.rust]", manifest_default)
                self.assertIn('unsafe_op_in_unsafe_fn = "deny"', manifest_default)

                legacy_unsafe = self._make_block(
                    root,
                    "rust,edition2021",
                    "fn main() {\n    let gen = 1;\n    let p: *const i32 = &gen;\n    assert_eq!(unsafe { *p }, 1);\n}\n",
                )
                verify_course.verify_miri_block(legacy_unsafe, root, miri_dir, stats, errors, False)
                self.assertEqual(len(errors), 1)
                self.assertIn("disallowed legacy Rust edition", errors[0])
                self.assertEqual(stats.miri_ok, 1)
                manifest_after = (miri_dir / "Cargo.toml").read_text(encoding="utf-8")
                self.assertIn('edition = "2024"', manifest_after)

class TestRootPathsBacklinksCountsAndFeaturesParity(unittest.TestCase):
    def test_root_manifest_paths_accepts_repo_root_and_md_links_rejects_parent_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-12-formal"
            level_dir.mkdir(parents=True)
            ok_readme = level_dir / "README.md"
            ok_text = (
                "# Level 12\n\n"
                "> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع.\n\n"
                "راجع [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).\n\n"
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p level-12-verification\n"
                "cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants\n"
                "./examples/level-12-verification/verify_formal.sh --strict\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_root_manifest_paths(ok_readme, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "# Level 12\n\n"
                "> تُنفَّذ الأوامر التالية من داخل مجلد هذا المستوى (`cd level-12-formal`).\n\n"
                "شغّل `cargo test --manifest-path ../exercises/Cargo.toml -p ex-12-invariants`.\n\n"
                "```bash\n"
                "cargo test --manifest-path ../examples/Cargo.toml -p level-12-verification\n"
                "../examples/level-12-verification/verify_formal.sh --strict\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_root_manifest_paths(ok_readme, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 4)
            self.assertTrue(any("cd level-NN-..." in e for e in bad_errors))
            self.assertTrue(any("--manifest-path ../" in e for e in bad_errors))
            self.assertTrue(any("../examples/*.sh" in e for e in bad_errors))

            bad_lesson = level_dir / "01-demo.md"
            lesson_errors: list[str] = []
            verify_course.verify_root_manifest_paths(
                bad_lesson,
                "```bash\ncargo test --manifest-path ../exercises/Cargo.toml -p ex-12-invariants\n```\n",
                root,
                lesson_errors,
            )
            self.assertEqual(len(lesson_errors), 1)
            self.assertIn("--manifest-path ../", lesson_errors[0])

    def test_lesson_readme_backlink_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-01-foundations"
            level_dir.mkdir(parents=True)
            (level_dir / "README.md").write_text("# Level 1\n", encoding="utf-8")
            lesson = level_dir / "01-demo.md"

            ok_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | **الدليل:** [دليل المستوى](./README.md)\n",
                root,
                ok_errors,
            )
            self.assertEqual(ok_errors, [])

            ok_plain_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "راجع [دليل المستوى](README.md#المنهج).\n",
                root,
                ok_plain_errors,
            )
            self.assertEqual(ok_plain_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_lesson_readme_backlink(
                lesson,
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | **التالي:** [الرئيسية](../README.md)\n",
                root,
                bad_errors,
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("missing a relative back-link to './README.md'", bad_errors[0])

    def test_lesson_nav_chain_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-01-foundations"
            l2 = root / "level-02-domain"
            l1.mkdir(parents=True)
            l2.mkdir(parents=True)
            (root / "README.md").write_text("# Course\n", encoding="utf-8")

            f1 = l1 / "01-cargo-variables-and-types.md"
            f2 = l1 / "02-ownership.md"
            f3 = l2 / "01-structs.md"

            # 1) Valid multi-level chain with backticked/nested-bracket link labels containing `|`
            f1.write_text(
                "# 1.1\n\n"
                "**المصادر:** [Book](https://doc.rust-lang.org/book/) | "
                "**التالي:** [1.2 `a | b` [nested] الملكية](02-ownership.md)\n",
                encoding="utf-8",
            )
            f2.write_text(
                "# 1.2\n\n"
                "**السابق:** [1.1 `x | y`](01-cargo-variables-and-types.md) | "
                "**التالي:** [2.1 `Structs | Enums`](../level-02-domain/01-structs.md)\n",
                encoding="utf-8",
            )
            f3.write_text(
                "# 2.1\n\n"
                "**السابق:** [1.2 الملكية](../level-01-foundations/02-ownership.md) | "
                "**التالي:** [خريطة الدورة](../README.md)\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_lesson_nav_chain(root, ok_errors, lesson_files=[f1, f2, f3])
            self.assertEqual(ok_errors, [])

            # Subset of fewer than 2 lessons skips the full-chain check.
            single_errors: list[str] = []
            verify_course.verify_lesson_nav_chain(root, single_errors, lesson_files=[f1])
            self.assertEqual(single_errors, [])

            # 2) Skipped lesson (f1 <-> f3 skips f2)
            f1.write_text(
                "# 1.1\n\n**التالي:** [2.1](../level-02-domain/01-structs.md)\n",
                encoding="utf-8",
            )
            f3.write_text(
                "# 2.1\n\n**السابق:** [1.1](../level-01-foundations/01-cargo-variables-and-types.md) | "
                "**التالي:** [خريطة](../README.md)\n",
                encoding="utf-8",
            )
            skip_errors: list[str] = []
            verify_course.verify_lesson_nav_chain(root, skip_errors, lesson_files=[f1, f2, f3])
            self.assertTrue(
                any("02-ownership.md" in e and "unreachable" in e for e in skip_errors),
                skip_errors,
            )

            # 3) Missing next link on f2
            f1.write_text("# 1.1\n\n**التالي:** [1.2](02-ownership.md)\n", encoding="utf-8")
            f2.write_text("# 1.2\n\n**السابق:** [1.1](01-cargo-variables-and-types.md)\n", encoding="utf-8")
            f3.write_text(
                "# 2.1\n\n**السابق:** [1.2](../level-01-foundations/02-ownership.md) | "
                "**التالي:** [خريطة](../README.md)\n",
                encoding="utf-8",
            )
            missing_next_errors: list[str] = []
            verify_course.verify_lesson_nav_chain(root, missing_next_errors, lesson_files=[f1, f2, f3])
            self.assertTrue(
                any("02-ownership.md" in e and "missing `**التالي:**`" in e for e in missing_next_errors),
                missing_next_errors,
            )

            # 4) Backward asymmetry (f2 -> f3, but f3 prev -> f1)
            f2.write_text(
                "# 1.2\n\n**السابق:** [1.1](01-cargo-variables-and-types.md) | "
                "**التالي:** [2.1](../level-02-domain/01-structs.md)\n",
                encoding="utf-8",
            )
            f3.write_text(
                "# 2.1\n\n**السابق:** [1.1](../level-01-foundations/01-cargo-variables-and-types.md) | "
                "**التالي:** [خريطة](../README.md)\n",
                encoding="utf-8",
            )
            asym_errors: list[str] = []
            verify_course.verify_lesson_nav_chain(root, asym_errors, lesson_files=[f1, f2, f3])
            self.assertTrue(
                any("bidirectional asymmetry" in e for e in asym_errors),
                asym_errors,
            )

    def test_exercise_test_counts_matches_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-03-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "boundary.rs").write_text(
                "#[test]\nfn t3() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-03-demo`** | تمارين (3 تمارين) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-03-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 3\n\n### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Drift in both READMEs
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-03-demo`** | تمارين (5 تمارين) |\n",
                encoding="utf-8",
            )
            (lvl_dir / "README.md").write_text(
                "# Level 3\n\n### مختبر البداية العملي (`exercises`)\n",
                encoding="utf-8",
            )
            drift_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, drift_errors)
            self.assertEqual(len(drift_errors), 2)
            self.assertTrue(any("exercises/README.md" in e and "(5)" in e and "(3)" in e for e in drift_errors))
            self.assertTrue(any("level-03-demo/README.md" in e and "missing declared test count" in e for e in drift_errors))

    def test_count_crate_test_functions_ignores_comments_and_raw_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "ex-03-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                'const FIXTURE: &str = r#"\n'
                "#[test]\n"
                "fn inside_raw_string() {}\n"
                '"#;\n'
                "// #[test]\n"
                "// fn inside_line_comment() {}\n"
                "/*\n"
                "#[test]\n"
                "fn inside_block_comment() {}\n"
                "*/\n"
                "#[test]\n"
                "fn real_test() {}\n",
                encoding="utf-8",
            )
            from verifier import exercise_checks

            self.assertEqual(sum(exercise_checks._count_crate_test_functions_by_file(crate_dir).values()), 1)

    def test_count_crate_test_functions_handles_tokio_test_and_excludes_cfg_attrs(self) -> None:
        from verifier import exercise_checks

        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "ex-04-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[cfg_attr(not(test), expect(dead_code))]\n"
                "    #[cfg_attr(feature = \"extra\", test)]\n"
                "    #[test]\n"
                "    fn sync_unit() {}\n"
                "}\n",
                encoding="utf-8",
            )
            (crate_dir / "src" / "tokio_patterns.rs").write_text(
                'const RAW: &str = r#"\n'
                "#[tokio::test]\n"
                "async fn ignored_raw() {}\n"
                '"#;\n'
                "// #[tokio::test]\n"
                "/*\n"
                "#[tokio::test(flavor = \"multi_thread\", worker_threads = 2)]\n"
                "async fn ignored_block() {}\n"
                "*/\n"
                "#[cfg(all(test, not(loom)))]\n"
                "mod tests {\n"
                "    #[tokio::test]\n"
                "    async fn async_single() {}\n\n"
                '    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]\n'
                "    async fn async_multi_a() {}\n\n"
                '    #[::tokio::test(flavor = "multi_thread", worker_threads = 2)]\n'
                "    async fn async_multi_b() {}\n"
                "}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "drills.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            per_file = exercise_checks._count_crate_test_functions_by_file(crate_dir)
            self.assertEqual(
                per_file,
                {
                    "src/lib.rs": 1,
                    "src/tokio_patterns.rs": 3,
                    "tests/drills.rs": 1,
                },
            )
            self.assertEqual(sum(per_file.values()), 5)

    def test_all_features_flag_usage_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "examples"
            (ex_dir / "with-feat").mkdir(parents=True)
            (ex_dir / "no-feat").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["with-feat", "no-feat"]\n',
                encoding="utf-8",
            )
            (ex_dir / "with-feat" / "Cargo.toml").write_text(
                '[package]\nname = "with-feat"\nversion = "0.1.0"\n\n[features]\ndefault = []\nextra = []\n',
                encoding="utf-8",
            )
            (ex_dir / "no-feat" / "Cargo.toml").write_text(
                '[package]\nname = "no-feat"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            fmap = verify_course.collect_crate_features_map(root)
            self.assertTrue(fmap["with-feat"])
            self.assertFalse(fmap["no-feat"])

            doc = root / "README.md"
            ok_text = (
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p with-feat --all-features\n"
                "cargo test --manifest-path examples/Cargo.toml -p with-feat -p no-feat --all-features\n"
                "cargo test --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "```\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_all_features_flag_usage(doc, ok_text, root, fmap, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "شغّل `cargo test -p no-feat --all-features`.\n\n"
                "```bash\n"
                "cargo clippy --manifest-path examples/Cargo.toml \\\n"
                "  -p no-feat --all-targets --all-features -- -D warnings\n"
                "```\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_all_features_flag_usage(doc, bad_text, root, fmap, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(all("all-features lint" in e and "no-feat" in e for e in bad_errors))

    def test_main_wires_root_paths_backlinks_counts_and_all_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Minimal workspace with one example crate (no features) and one exercise crate (1 test)
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["demo"]\n\n'
                '[workspace.package]\nedition = "2024"\n\n'
                '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition.workspace = true\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "examples" / "README.md").write_text(
                "# Examples\n\n- `demo`\n",
                encoding="utf-8",
            )

            (root / "exercises" / "ex-01-demo" / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-demo"]\n\n'
                '[workspace.package]\nedition = "2024"\n\n'
                '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-demo"\nversion = "0.1.0"\nedition.workspace = true\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-01-demo" / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n",
                encoding="utf-8",
            )
            (root / "exercises" / "README.md").write_text(
                "# Exercises\n\n| الحزمة | المفهوم |\n| --- | --- |\n| **`ex-01-demo`** | بدون عدد |\n",
                encoding="utf-8",
            )

            lvl_dir = root / "level-01-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 1\n\n"
                "## المنهج المرتّب (1 درس)\n\n"
                "- [1.1](./01-demo.md)\n\n"
                "```bash\n"
                "cargo test --manifest-path ../examples/Cargo.toml -p demo --all-features\n"
                "```\n\n"
                "### مختبر البداية العملي (`exercises`)\n",
                encoding="utf-8",
            )
            (lvl_dir / "01-demo.md").write_text(
                "# 1.1\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "# Course (1 درسًا)\n\n- [1.1](level-01-demo/01-demo.md)\n",
                encoding="utf-8",
            )

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            err_text = stderr_buf.getvalue()
            self.assertIn("root-path lint", err_text)
            self.assertIn("nav-parity lint", err_text)
            self.assertIn("exercise-count lint", err_text)
            self.assertIn("all-features lint", err_text)

if __name__ == "__main__":
    unittest.main()
