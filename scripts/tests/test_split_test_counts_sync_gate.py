#!/usr/bin/env python3
"""Fast-tier unit tests for split exercise/example test counts and dual verifier sync gate."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.examples_readme_inventory import (  # noqa: E402
    count_crate_doctests,
    count_example_crate_tests_static,
    verify_examples_readme_inventory,
)
from verifier.exercise_checks.exercise_test_counts import (  # noqa: E402
    verify_exercise_test_counts,
    verify_live_cargo_test_inventory,
)
from verifier.markdown_checks.prose_hygiene_and_h2_guards import (  # noqa: E402
    verify_no_primitive_parse_in_prose,
)


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class SplitTestCountsSyncGateTests(unittest.TestCase):
    def test_count_crate_doctests_counts_rustdoc_fences_and_ignores_text_fences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate = pathlib.Path(tmp) / "ex-demo"
            _write(
                crate / "src" / "lib.rs",
                "//! ```text\n//! not a doctest\n//! ```\n"
                "/// ```compile_fail,E0597\n/// let x = 1;\n/// ```\n"
                "/// ```rust,ignore\n/// fn f() {}\n/// ```\n"
                "/// ```\n/// assert_eq!(1 + 1, 2);\n/// ```\n"
                "pub fn demo() {}\n",
            )
            self.assertEqual(count_crate_doctests(crate), 3)

    def test_level_and_crate_readme_1_test_drift_detected_with_file_line_claimed_actual(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "exercises" / "Cargo.toml", '[workspace]\nmembers = ["ex-01-ownership"]\n')
            _write(
                root / "exercises" / "ex-01-ownership" / "Cargo.toml",
                '[package]\nname = "ex-01-ownership"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            _write(
                root / "exercises" / "ex-01-ownership" / "src" / "lib.rs",
                "/// ```compile_fail,E0597\n/// let x = 1;\n/// ```\n"
                "/// ```compile_fail,E0382\n/// let y = 2;\n/// ```\n"
                "pub fn f() {}\n"
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n#[test]\nfn t3() {}\n",
            )
            # Actual: 3 starter #[test] + 2 compile_fail doctests = 5 total.
            ex_readme = _write(
                root / "exercises" / "README.md",
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-01-ownership`** | (3 اختبار بداية + 1 اختبار توثيق `compile_fail` = 4 اختبارًا) |\n",
            )
            crate_readme = _write(
                root / "exercises" / "ex-01-ownership" / "README.md",
                "## خريطة المسار التدرّجي (3 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 6 اختبارًا)\n",
            )
            lvl_readme = _write(
                root / "level-01-foundations" / "README.md",
                "# Level 1\n\n"
                "### مختبر البداية العملي (`exercises/ex-01-ownership` — 4 اختبارًا + 2 اختبار توثيق `compile_fail`، الإجمالي 5 اختبارًا)\n\n"
                "- [ ] تجتاز جميع الاختبارات الـ 4 في `ex-01-ownership`.\n",
            )

            bad_errors: list[str] = []
            verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(
                any("exercises/README.md:3:" in e and "1" in e and "2" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/README.md:3:" in e and "(4)" in e and "(5)" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-01-ownership/README.md:1:" in e and "(6)" in e and "(5)" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-01-foundations/README.md:3:" in e and "(4)" in e and "(3)" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-01-foundations/README.md:5:" in e and "(4)" in e and "(5)" in e for e in bad_errors),
                bad_errors,
            )

            # Reconciled counts pass with zero errors.
            ex_readme.write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-01-ownership`** | (3 اختبار بداية + 2 اختبار توثيق `compile_fail` = 5 اختبارًا) |\n",
                encoding="utf-8",
            )
            crate_readme.write_text(
                "## خريطة المسار التدرّجي (3 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 5 اختبارًا)\n",
                encoding="utf-8",
            )
            lvl_readme.write_text(
                "# Level 1\n\n"
                "### مختبر البداية العملي (`exercises/ex-01-ownership` — 3 اختبارًا + 2 اختبار توثيق `compile_fail`، الإجمالي 5 اختبارًا)\n\n"
                "- [ ] تجتاز جميع الاختبارات الـ 5 في `ex-01-ownership`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level_readme_example_test_count_1_test_drift_and_build_rs_snippets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "examples" / "Cargo.toml", '[workspace]\nmembers = ["level-04-tokio"]\n')
            _write(
                root / "examples" / "README.md",
                "| الحزمة | المستوى | الوصف |\n| --- | --- | --- |\n"
                "| `level-04-tokio` | 4 | Tokio |\n",
            )
            _write(
                root / "examples" / "level-04-tokio" / "Cargo.toml",
                '[package]\nname = "level-04-tokio"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            _write(
                root / "examples" / "level-04-tokio" / "src" / "lib.rs",
                "/// ```\n/// assert_eq!(1, 1);\n/// ```\n"
                "/// ```compile_fail,E0451\n/// let x = 1;\n/// ```\n"
                "#[test]\nfn u1() {}\n#[test]\nfn u2() {}\n",
            )
            _write(
                root / "examples" / "level-04-tokio" / "build.rs",
                'fn main() {\n'
                '    let lessons_dir = manifest_dir.join("../../level-04-concurrency-and-tokio");\n'
                '    let specs = vec![\n'
                '        SnippetSpec::new("demo", "01-demo.md", &["fn demo_test()"]),\n'
                '    ];\n'
                '}\n',
            )
            _write(
                root / "level-04-concurrency-and-tokio" / "01-demo.md",
                "```rust\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn demo_test() {}\n}\n```\n",
            )
            # Actual: 2 src #[test] + 1 build.rs snippet #[test] = 3 tests, 2 doctests, 5 total.
            self.assertEqual(
                count_example_crate_tests_static(root / "examples" / "level-04-tokio"),
                (3, 2),
            )

            lvl_readme = _write(
                root / "level-04-concurrency-and-tokio" / "README.md",
                "# Level 4\n\n"
                "- مرجع (**2 اختبارًا و 3 اختبارات توثيق بإجمالي 6 اختبارًا**): [`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
            )
            bad_errors: list[str] = []
            verify_examples_readme_inventory(root, bad_errors)
            self.assertTrue(
                any("level-04-concurrency-and-tokio/README.md:3:" in e and "2 test(s)" in e and "has 3" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-04-concurrency-and-tokio/README.md:3:" in e and "3 doctest(s)" in e and "has 2" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-04-concurrency-and-tokio/README.md:3:" in e and "6 combined test(s)" in e and "has 5" in e for e in bad_errors),
                bad_errors,
            )

            lvl_readme.write_text(
                "# Level 4\n\n"
                "- مرجع (**3 اختبارًا و 2 اختبارات توثيق بإجمالي 5 اختبارًا**): [`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_examples_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_live_cargo_test_inventory_detects_mismatches_across_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "exercises" / "Cargo.toml",
                '[workspace]\nmembers = ["ex-03-errors-and-macros", "ex-04-atomics"]\n',
            )
            _write(root / "exercises" / "Cargo.lock", "# lock\n")
            _write(
                root / "exercises" / "ex-03-errors-and-macros" / "Cargo.toml",
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\n'
                "[features]\ndefault = []\naudit-tags = []\n",
            )
            _write(
                root / "exercises" / "ex-03-errors-and-macros" / "src" / "lib.rs",
                "/// ```compile_fail,E0451\n/// let x = 1;\n/// ```\n"
                "#[test]\nfn t1() {}\n"
                '#[cfg(feature = "audit-tags")]\n#[test]\nfn t2() {}\n',
            )
            _write(
                root / "exercises" / "ex-04-atomics" / "Cargo.toml",
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\n'
                "[target.'cfg(loom)'.dependencies]\nloom = \"0.7\"\n",
            )
            _write(
                root / "exercises" / "ex-04-atomics" / "src" / "lib.rs",
                "#[test]\nfn std_t1() {}\n#[test]\nfn loom_t1() {}\n",
            )

            real_run = subprocess.run

            def _fake_ok(cmd, *args, **kwargs):
                if not isinstance(cmd, (list, tuple)) or not cmd or cmd[0] != "cargo":
                    return real_run(cmd, *args, **kwargs)
                pkg = cmd[cmd.index("-p") + 1]
                if "--doc" in cmd:
                    out = "src/lib.rs - d1 (line 1): test\n" if pkg == "ex-03-errors-and-macros" else ""
                elif "--all-features" in cmd:
                    out = "t1: test\nt2: test\n"
                elif "--profile" in cmd and "loom" in cmd:
                    out = "loom_t1: test\n"
                else:
                    out = "t1: test\n" if pkg == "ex-03-errors-and-macros" else "std_t1: test\n"
                return subprocess.CompletedProcess(cmd, 0, out, "")

            with mock.patch("subprocess.run", side_effect=_fake_ok):
                ok_errors: list[str] = []
                verify_live_cargo_test_inventory(root, ok_errors)
                self.assertEqual(ok_errors, [])

            def _fake_drift(cmd, *args, **kwargs):
                if not isinstance(cmd, (list, tuple)) or not cmd or cmd[0] != "cargo":
                    return real_run(cmd, *args, **kwargs)
                pkg = cmd[cmd.index("-p") + 1]
                if "--doc" in cmd:
                    out = "d1: test\nd2: test\n" if pkg == "ex-03-errors-and-macros" else ""
                elif "--all-features" in cmd:
                    out = "t1: test\n"
                elif "--profile" in cmd and "loom" in cmd:
                    out = "loom_t1: test\nloom_t2: test\n"
                else:
                    out = "t1: test\n" if pkg == "ex-03-errors-and-macros" else "std_t1: test\n"
                return subprocess.CompletedProcess(cmd, 0, out, "")

            with mock.patch("subprocess.run", side_effect=_fake_drift):
                bad_errors: list[str] = []
                verify_live_cargo_test_inventory(root, bad_errors)
                self.assertTrue(
                    any("ex-03-errors-and-macros" in e and "`--doc` count (2)" in e for e in bad_errors),
                    bad_errors,
                )
                self.assertTrue(
                    any("ex-03-errors-and-macros" in e and "`--all-features` count (1)" in e for e in bad_errors),
                    bad_errors,
                )
                self.assertTrue(
                    any("ex-04-atomics" in e and "1 + 2 loom = 3" in e for e in bad_errors),
                    bad_errors,
                )

    def test_level_readme_missing_compile_fail_count_rejected_when_nonzero_and_ignored_when_zero(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root / "exercises" / "Cargo.toml",
                '[workspace]\nmembers = ["ex-08-demo", "ex-11-demo"]\n',
            )
            _write(
                root / "exercises" / "ex-08-demo" / "Cargo.toml",
                '[package]\nname = "ex-08-demo"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            _write(
                root / "exercises" / "ex-08-demo" / "src" / "lib.rs",
                "#[test]\nfn t1() {}\n",
            )
            _write(
                root / "exercises" / "ex-11-demo" / "Cargo.toml",
                '[package]\nname = "ex-11-demo"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            _write(
                root / "exercises" / "ex-11-demo" / "src" / "lib.rs",
                "/// ```compile_fail,E0382\n/// let x = 1;\n/// ```\n"
                "/// ```rust,compile_fail\n/// let y = 2;\n/// ```\n"
                "pub fn f() {}\n"
                "#[test]\nfn t1() {}\n",
            )
            _write(
                root / "level-08-demo" / "README.md",
                "# Level 8\n\n"
                "### مختبر البداية العملي (`exercises/ex-08-demo` — 1 اختبار فاشل عمدًا)\n",
            )
            lvl11 = _write(
                root / "level-11-demo" / "README.md",
                "# Level 11\n\n"
                "### مختبر البداية العملي (`exercises/ex-11-demo` — 1 اختبار فاشل عمدًا)\n\n"
                "- [ ] تجتاز جميع الاختبارات الـ 1 واختبارات `compile_fail` في `ex-11-demo`.\n",
            )

            bad_errors: list[str] = []
            verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(
                any(
                    "level-11-demo/README.md:" in e
                    and "exercise-compile-fail-count lint" in e
                    and "expected 2" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertFalse(
                any("level-08-demo/README.md" in e for e in bad_errors),
                bad_errors,
            )

            lvl11.write_text(
                "# Level 11\n\n"
                "### مختبر البداية العملي (`exercises/ex-11-demo` — 1 اختبار + 2 اختبار توثيق `compile_fail`، الإجمالي 3 اختبارًا)\n\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 في `ex-11-demo`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_no_primitive_parse_in_prose_rejects_prose_and_ignores_fenced_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = _write(
                root / "level-20-demo" / "02-demo.md",
                "# Demo\n\n"
                "لا تعتمد على `f32::parse` أو u64::parse في التحليل.\n\n"
                "استخدم `str::parse::<f32>()` بدلًا من ذلك.\n\n"
                "```rust\n"
                "// f32::parse inside fenced code block is ignored\n"
                "let _ = \"1.0\".parse::<f32>();\n"
                "```\n",
            )
            errors: list[str] = []
            verify_no_primitive_parse_in_prose(
                md, md.read_text(encoding="utf-8"), root, errors
            )
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("level-20-demo/02-demo.md:3:" in e and "str::parse::<f32>()" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("level-20-demo/02-demo.md:3:" in e and "str::parse::<u64>()" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
