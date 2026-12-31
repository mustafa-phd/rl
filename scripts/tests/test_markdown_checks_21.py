"""Consolidated markdown_checks verifier tests (test_markdown_checks_21.py).

Consolidated from: test_wave9b_l1_guards.py, test_wave38c_lesson_symbol_audit.py, test_wave50_cohesion_appendix_and_statements.py, test_wave48_h2_continuity_and_l12_prose.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.markdown_checks.concept_first_opening import (  # noqa: E402
    verify_concept_first_opening,
)
from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)
from verifier.markdown_checks.short_fn_main import (  # noqa: E402
    verify_level_quality_guardrails,
    verify_short_fn_main_wrappers,
)
from verifier.markdown_checks.readme_symbol_location import (  # noqa: E402
    verify_level_readme_symbol_locations,
    verify_primitives_lesson_coverage,
)
from verifier.markdown_checks.rust_block_length import verify_rust_block_cohesion
from verifier.rust_audit import (
    RustSymbolIndex,
    symbol_index_via_audit as real_symbol_index_via_audit,
)
from verifier.markdown_checks.level08_level12_regression_guards import (  # noqa: E402
    verify_level12_slabstorage_unsafe_prose_guard,
)
from verifier.markdown_checks.prose_hygiene_and_h2_guards import (  # noqa: E402
    verify_h2_numbering_continuity,
)


L1_1_REL = "level-01-foundations/01-cargo-variables-and-types.md"

L1_2_REL = "level-01-foundations/02-functions-and-control-flow.md"

class TestWave9BLevel1VerifierGuards(unittest.TestCase):
    """Ensure early Lesson 1.1 Cargo/fn main() and early Lesson 1.2 Turbofish are permanently rejected."""

    def _run_l1_checks(self, rel_path: str, md_body: str) -> tuple[list[str], list[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            ped_errs: list[str] = []
            cf_errs: list[str] = []
            fn_errs: list[str] = []
            verify_pedagogical_ordering(md_file, md_body, root, ped_errs)
            verify_concept_first_opening(md_file, md_body, root, cf_errs)
            verify_short_fn_main_wrappers(md_file, md_body, root, fn_errs)
            return ped_errs, cf_errs, fn_errs

    def test_l1_1_rejects_early_cargo_and_fn_main_under_opening_heading(self) -> None:
        bad_opening = (
            "# 1.1 المتغيرات\n\n"
            "## مثال عملي: تشغيل أول برنامج\n\n"
            "شغّل `cargo new hello_rust` ثم `cargo run` واطبع بـ `println!`.\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n"
        )
        ped_errs, cf_errs, fn_errs = self._run_l1_checks(L1_1_REL, bad_opening)
        self.assertTrue(any("fn main()" in e for e in ped_errs), ped_errs)
        self.assertTrue(any("cargo new" in e or "cargo run" in e for e in cf_errs), cf_errs)
        self.assertTrue(any("short-fn-main lint" in e for e in fn_errs), fn_errs)

    def test_l1_1_rejects_cargo_run_heading_before_tuples_section(self) -> None:
        bad_order = (
            "# 1.1 المتغيرات\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "## كيف تشغّل أول برنامج؟\n\n"
            "شغّل المشروع بـ `cargo run`:\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n\n"
            "## الأنواع البدائية\n\n"
            "شرح.\n\n"
            "## الثوابت (`const` ثم `static`)\n\n"
            "شرح.\n\n"
            "## المصفوفات (`Arrays`)\n\n"
            "شرح.\n\n"
            "## الصفوف (`Tuples`)\n\n"
            "شرح.\n"
        )
        ped_errs, _, _ = self._run_l1_checks(L1_1_REL, bad_order)
        self.assertTrue(
            any("Cargo run section must appear AFTER the Tuples section" in e for e in ped_errs),
            ped_errs,
        )

    def test_l1_1_accepts_valid_closing_cargo_section_after_tuples(self) -> None:
        good_l1_1 = (
            "# 1.1 المتغيرات\n\n"
            "## 1. طباعة أول رسالة (`println!`)\n\n"
            "**المشكلة:** كيف نطبع أول رسالة في Rust؟\n\n"
            "**التشبيه:** مثل كتابة سطر واحد على شاشة العرض.\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            'println!("Hello, Rust!");\n'
            "// Hello, Rust!\n"
            "```\n\n"
            "## 2. الأنواع البدائية\n\n"
            "شرح الأنواع.\n\n"
            "## 3. الثوابت (`const` ثم `static`)\n\n"
            "شرح الثوابت.\n\n"
            "## 4. المصفوفات (`Arrays`)\n\n"
            "شرح المصفوفات.\n\n"
            "## 5. الصفوف (`Tuples`)\n\n"
            "شرح الصفوف.\n\n"
            "## كيف تشغّل برامجك على جهازك عبر Cargo؟\n\n"
            "شغّل المشروع بـ `cargo new hello_rust` ثم `cargo run` داخل `fn main()`:\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n"
        )
        ped_errs, cf_errs, fn_errs = self._run_l1_checks(L1_1_REL, good_l1_1)
        self.assertEqual(ped_errs, [])
        self.assertEqual(cf_errs, [])
        self.assertEqual(fn_errs, [])

    def test_l1_2_rejects_unexplained_turbofish_and_accepts_type_inferred_parse(self) -> None:
        bad_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "شرح المطابقة.\n\n"
            "```rust\n"
            "fn port_bytes() -> usize {\n"
            "    std::mem::size_of::<u16>()\n"
            "}\n"
            'println!("{}", port_bytes());\n'
            "// 2\n"
            "```\n"
        )
        ped_errs, _, _ = self._run_l1_checks(L1_2_REL, bad_l1_2)
        self.assertTrue(
            any("::<" in e and "Turbofish" in e for e in ped_errs),
            ped_errs,
        )

        good_l1_2_inferred = bad_l1_2.replace("std::mem::size_of::<u16>()", "2usize")
        ped_errs_ok, _, _ = self._run_l1_checks(L1_2_REL, good_l1_2_inferred)
        self.assertEqual(ped_errs_ok, [])

        good_l1_2_explained = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "شرح المطابقة.\n\n"
            "### صيغة Turbofish (`::<T>`)\n\n"
            "نشرح `::<T>` صراحةً قبل استخدامها.\n\n"
            "```rust\n"
            "fn port_bytes() -> usize {\n"
            "    std::mem::size_of::<u16>()\n"
            "}\n"
            'println!("{}", port_bytes());\n'
            "// 2\n"
            "```\n"
        )
        ped_errs_explained, _, _ = self._run_l1_checks(L1_2_REL, good_l1_2_explained)
        self.assertEqual(ped_errs_explained, [])

def _seed_synthetic_workspace(root: pathlib.Path) -> pathlib.Path:
    """Create a synthetic workspace with an extracted `*-primitives` crate and a level lesson."""
    prim_src = root / "examples" / "demo-primitives" / "src"
    prim_src.mkdir(parents=True)
    (root / "examples" / "demo-primitives" / "Cargo.toml").write_text(
        '[package]\nname = "demo-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (prim_src / "lib.rs").write_text(
        "mod lease;\n"
        "pub use self::lease::DemoLease;\n"
        "pub struct DemoStore;\n"
        "impl DemoStore {\n"
        "    pub fn reserve_at(&self) -> DemoLease { DemoLease }\n"
        "}\n",
        encoding="utf-8",
    )
    (prim_src / "lease.rs").write_text(
        "pub struct DemoLease;\n"
        "impl DemoLease {\n"
        "    pub fn complete_at(self) {}\n"
        "}\n",
        encoding="utf-8",
    )

    lvl_dir = root / "level-05-web-and-databases"
    lvl_dir.mkdir(parents=True)
    (lvl_dir / "README.md").write_text("# المستوى 5\n", encoding="utf-8")
    return lvl_dir / "01-demo-lesson.md"

class Wave38cLessonSymbolAuditTests(unittest.TestCase):
    def test_lesson_body_stale_parenthesized_reexport_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\n"
                "راجع [`demo-primitives/src/lib.rs`](../examples/demo-primitives/src/lib.rs) "
                "(`DemoStore` و`DemoLease`).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("01-demo-lesson.md:2", errs[0])
            self.assertIn("`DemoLease`", errs[0])
            self.assertIn("examples/demo-primitives/src/lease.rs", errs[0])

    def test_lesson_body_stale_backticked_symbol_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\n"
                "استخدم [`DemoLease`](../examples/demo-primitives/src/lib.rs) "
                "مع [`DemoStore`](../examples/demo-primitives/src/lib.rs).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("01-demo-lesson.md:2", errs[0])
            self.assertIn("`DemoLease`", errs[0])
            self.assertIn("examples/demo-primitives/src/lease.rs", errs[0])

    def test_lesson_body_accurate_symbol_attributions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\n"
                "راجع [`DemoStore`](../examples/demo-primitives/src/lib.rs) "
                "([`lib.rs`](../examples/demo-primitives/src/lib.rs) (`DemoStore::reserve_at`)) "
                "وتذكرة [`DemoLease`](../examples/demo-primitives/src/lease.rs) "
                "([`lease.rs`](../examples/demo-primitives/src/lease.rs) (`DemoLease::complete_at`)).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(errs, [])

    def test_undocumented_primitives_crate_fails_even_if_in_readme_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            (root / "level-05-web-and-databases" / "README.md").write_text(
                "# المستوى 5\n- حزمة `demo-primitives`\n",
                encoding="utf-8",
            )
            lesson.write_text(
                "# 5.1 درس تجريبي\nلا يذكر الحزمة المشتركة إطلاقًا.\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("primitives-lesson-coverage lint", errs[0])
            self.assertIn("examples/demo-primitives", errs[0])

    def test_documented_primitives_crate_in_primary_lesson_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\nتشرح هذه الفقرة حزمة `demo-primitives`.\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_primitives_lesson_coverage(root, errs)
            self.assertEqual(errs, [])

class AppendixAndStatementCohesionTests(unittest.TestCase):
    """Verify non-`<details>` appendix monoliths and unwrapped statement blocks are inspected."""

    def _run(self, rel_path: str, markdown: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(markdown, encoding="utf-8")
            errors: list[str] = []
            verify_rust_block_cohesion(target, markdown, root, errors)
            return errors

    def _monolith_rust_body(self) -> str:
        padding = "\n".join(f"    let step_{idx} = value + {idx};" for idx in range(52))
        return (
            "struct Alpha(u32);\n"
            "struct Beta(u32);\n"
            "impl Alpha {\n"
            "    fn read(&self) -> u32 { self.0 }\n"
            "}\n"
            "impl Beta {\n"
            "    fn read(&self) -> u32 { self.0 }\n"
            "}\n"
            "fn driver(value: u32) -> u32 {\n"
            f"{padding}\n"
            "    step_0 + Alpha(value).read() + Beta(value).read()\n"
            "}\n"
        )

    def test_flags_monolith_after_appendix_and_advanced_headings(self) -> None:
        body = self._monolith_rust_body()
        for heading in (
            "## ملحق: التحصين المتقدّم للإنتاج",
            "## قسم متقدم يمكن تخطيه",
        ):
            with self.subTest(heading=heading):
                md = f"# Lesson\n\n{heading}\n\n```rust\n{body}```\n"
                errs = self._run("level-09-networking-crypto-and-pqc/05-demo.md", md)
                self.assertEqual(len(errs), 1)
                self.assertIn("rust-block-cohesion", errs[0].lower())

    def test_keeps_details_block_inside_appendix_exempt(self) -> None:
        body = self._monolith_rust_body()
        md = (
            "# Lesson\n\n"
            "## ملحق: حلول مقترحة\n\n"
            "<details><summary>الحل الكامل</summary>\n\n"
            f"```rust\n{body}```\n\n"
            "</details>\n"
        )
        errs = self._run("level-09-networking-crypto-and-pqc/05-demo.md", md)
        self.assertEqual(errs, [])

    def test_synthetic_fn_wrapper_fallback_parses_unwrapped_statement_monolith(self) -> None:
        padding = "\n".join(f"let acc_{idx} = acc_{idx - 1} + {idx};" for idx in range(1, 56))
        body = (
            "struct Token(u32);\n"
            "struct Guard(u32);\n"
            "fn check_token(tok: Token) -> u32 {\n"
            "    tok.0\n"
            "}\n"
            "let acc_0 = check_token(Token(1)) + Guard(2).0;\n"
            f"{padding}\n"
            "assert!(acc_55 > 0);\n"
        )
        md = f"# Lesson\n\n## Section\n\n```rust\n{body}```\n"
        seen_probes: list[str] = []

        def fake_symbol_index(code: str) -> RustSymbolIndex:
            seen_probes.append(code)
            if not code.startswith("fn __cohesion_probe() {"):
                return RustSymbolIndex(parse_ok=False)
            return real_symbol_index_via_audit(code)

        with mock.patch("verifier.rust_audit.symbol_index_via_audit", side_effect=fake_symbol_index):
            errs = self._run("level-05-web-and-databases/03b-demo.md", md)

        self.assertEqual(len(seen_probes), 2)
        self.assertTrue(seen_probes[1].startswith("fn __cohesion_probe() {\n"))
        self.assertEqual(len(errs), 1)
        self.assertIn("rust-block-cohesion", errs[0].lower())
        self.assertIn("2 types, 0 impls, 1 fns", errs[0])

    def test_synthetic_fn_wrapper_does_not_count_probe_fn_against_single_concern_block(self) -> None:
        padding = "\n".join(f"let acc_{idx} = acc_{idx - 1} + {idx};" for idx in range(1, 60))
        body = (
            "fn helper_a(val: u32) -> u32 { val + 1 }\n"
            "fn helper_b(val: u32) -> u32 { val + 2 }\n"
            "let acc_0 = helper_a(1) + helper_b(2);\n"
            f"{padding}\n"
            "assert!(acc_59 > 0);\n"
        )
        md = f"# Lesson\n\n## Section\n\n```rust\n{body}```\n"

        def fake_symbol_index(code: str) -> RustSymbolIndex:
            if not code.startswith("fn __cohesion_probe() {"):
                return RustSymbolIndex(parse_ok=False)
            return real_symbol_index_via_audit(code)

        with mock.patch("verifier.rust_audit.symbol_index_via_audit", side_effect=fake_symbol_index):
            errs = self._run("level-08-performance-profiling-simd/03-demo.md", md)

        # Only 2 user functions (0 types, 0 impls); __cohesion_probe must not inflate f_cnt to 3.
        self.assertEqual(errs, [])

_L12_05_REL = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"

class TestWave48H2ContinuityAndLevel12Prose(unittest.TestCase):
    """Isolated temp-dir tests for H2 continuity and Level 12.5 SlabStorage prose."""

    def test_h2_continuity_accepts_sequences_starting_at_0_or_1_and_skips_fences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            valid_from_0 = (
                "# درس\n\n"
                "## 0. الهجوم أولًا\n\n"
                "## 1. الدفاع\n\n"
                "## مثال عملي\n\n"
                "```markdown\n"
                "## 9. عنوان داخل كتلة كود يجب تجاهله\n"
                "```\n\n"
                "## 2. الخلاصة\n"
            )
            errors_0: list[str] = []
            verify_h2_numbering_continuity(md, valid_from_0, root, errors_0)
            self.assertEqual(errors_0, [])

            valid_from_1 = (
                "# درس\n\n"
                "## 1. البداية\n\n"
                "## مثال عملي\n\n"
                "## 2. المتابعة\n\n"
                "## 3. الختام\n"
            )
            errors_1: list[str] = []
            verify_h2_numbering_continuity(md, valid_from_1, root, errors_1)
            self.assertEqual(errors_1, [])

            valid_after_unnumbered = (
                "# درس\n\n"
                "## مثال عملي: افتتاحية غير مرقّمة\n\n"
                "## 1. البداية\n\n"
                "## 2. المتابعة\n"
            )
            errors_after_unnumbered: list[str] = []
            verify_h2_numbering_continuity(md, valid_after_unnumbered, root, errors_after_unnumbered)
            self.assertEqual(errors_after_unnumbered, [])

    def test_h2_continuity_rejects_skipped_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-03-tooling-errors-testing-macros" / "demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            for seq_label, text, expected_msg in (
                ("2->4", "# درس\n## 1. أ\n## 2. ب\n## مثال عملي\n## 4. ج\n", "expected `## 3.`"),
                ("1->3", "# درس\n## 1. أ\n## مثال عملي\n## 3. ب\n", "expected `## 2.`"),
                ("0->2", "# درس\n## 0. أ\n## مثال عملي\n## 2. ب\n", "expected `## 1.`"),
                ("unnumbered->2", "# درس\n## مثال عملي\n## 2. أ\n## 3. ب\n", "expected `## 1.`"),
                (
                    "two-unnumbered->3",
                    "# درس\n## مخطط\n## مثال عملي\n## 3. أ\n## 4. ب\n",
                    "expected `## 1.`",
                ),
                ("unnumbered->0", "# درس\n## مثال عملي\n## 0. أ\n## 1. ب\n", "expected `## 1.`"),
                ("bare-start-2", "# درس\n## 2. أ\n## 3. ب\n", "expected `## 1.`"),
            ):
                errors: list[str] = []
                verify_h2_numbering_continuity(md, text, root, errors)
                self.assertEqual(len(errors), 1, (seq_label, errors))
                self.assertIn("h2-continuity lint", errors[0])
                self.assertIn(expected_msg, errors[0])

    def test_level12_slabstorage_unsafe_prose_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / _L12_05_REL
            md.parent.mkdir(parents=True, exist_ok=True)

            bad_prose = (
                "# 12.5 المشروع\n\n"
                "| **L7–L8** | `SlabStorage` + `RingQueue` | تحت `#![forbid(unsafe_code)]` |\n"
            )
            errors: list[str] = []
            verify_level12_slabstorage_unsafe_prose_guard(
                md, bad_prose, root, errors, rel_posix=_L12_05_REL
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level12-slabstorage-unsafe-prose lint", errors[0])

            good_prose = (
                "# 12.5 المشروع\n\n"
                "| **L7–L8** | `SlabStorage` + `RingQueue` | جذر `#![deny(unsafe_code)]` مع "
                "`#[forbid(unsafe_code)]` لسائر الوحدات وحصر `slot_pool` تحت `Miri` |\n"
            )
            errors_ok: list[str] = []
            verify_level12_slabstorage_unsafe_prose_guard(
                md, good_prose, root, errors_ok, rel_posix=_L12_05_REL
            )
            self.assertEqual(errors_ok, [])


if __name__ == "__main__":
    unittest.main()
