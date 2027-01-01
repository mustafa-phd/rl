"""Consolidated markdown_checks verifier tests (test_markdown_checks_18.py).

Consolidated from: test_wave47_snippet_coverage_assertions.py, test_arabic_glossing_wave22.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
import unittest.mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.snippet_harness_coverage import (  # noqa: E402
    CURRICULUM_SNIPPET_HARNESS_MAP,
    MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO,
    MIN_LESSON_BLOCK_COVERAGE_RATIO,
    MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO,
    MIN_TRACK_BLOCK_COVERAGE_RATIO,
    verify_curriculum_snippet_harness_coverage,
)
from verifier.markdown_checks.arabic_glossary_registry import (  # noqa: E402
    PROSE_ACRONYM_EXEMPTIONS,
    PROSE_MIXED_CASE_EXEMPTIONS,
    PROSE_SINGLE_WORD_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
)
from verifier.markdown_checks.arabic_term_glossing import (  # noqa: E402
    _has_local_arabic_gloss,
    verify_first_use_term_glossing,
    verify_glossary_registry_parity,
    verify_prose_acronym_coverage,
    verify_prose_mixed_case_term_coverage,
    verify_prose_single_word_term_coverage,
)


def _write_minimal_track_and_crate(
    root: pathlib.Path,
    track_dir_name: str,
    crate_rel: str,
    lessons: dict[str, str],
    build_rs: str,
    test_rs: str,
) -> None:
    track_dir = root / track_dir_name
    track_dir.mkdir(parents=True, exist_ok=True)
    for fname, content in lessons.items():
        (track_dir / fname).write_text(content, encoding="utf-8")
    (root / "examples").mkdir(parents=True, exist_ok=True)
    (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    crate_dir = root / crate_rel
    (crate_dir / "tests").mkdir(parents=True, exist_ok=True)
    (crate_dir / "build.rs").write_text(build_rs, encoding="utf-8")
    (crate_dir / "tests" / "lesson_snippets.rs").write_text(test_rs, encoding="utf-8")

class Wave47SnippetCoverageAndAssertionGateTests(unittest.TestCase):
    def test_all_14_tracks_have_raised_track_and_per_lesson_floors(self) -> None:
        all_tracks = set(CURRICULUM_SNIPPET_HARNESS_MAP.keys())
        self.assertEqual(len(all_tracks), 14)
        self.assertEqual(set(MIN_TRACK_BLOCK_COVERAGE_RATIO.keys()), all_tracks)
        self.assertEqual(set(MIN_LESSON_BLOCK_COVERAGE_RATIO.keys()), all_tracks)
        self.assertEqual(set(MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO.keys()), all_tracks)

        for track in all_tracks:
            self.assertGreaterEqual(
                MIN_TRACK_BLOCK_COVERAGE_RATIO[track],
                0.65,
                f"track {track} floor must be >= 0.65",
            )
            self.assertGreaterEqual(
                MIN_LESSON_BLOCK_COVERAGE_RATIO[track],
                0.40,
                f"lesson floor for {track} must be >= 0.40",
            )
        # Preserve higher existing floors and security-critical external floors.
        self.assertGreaterEqual(MIN_TRACK_BLOCK_COVERAGE_RATIO["level-09"], 0.70)
        self.assertEqual(MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO["level-06"], 1.00)
        self.assertGreaterEqual(MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO["level-05"], 0.85)
        self.assertGreaterEqual(MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO, 0.80)

    def test_per_lesson_floor_enforced_for_level07_and_level10(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Lesson 1: 1/8 covered (12.5% < 25%); Lesson 2: 6/6 covered (100%)
            # Track total: 7/14 = 50% >= 40%, so only per-lesson floor catches Lesson 1.
            l1 = "\n".join(f"```rust\nfn f{i}() -> u32 {{ {i} }}\n```\n" for i in range(8))
            l2 = "\n".join(f"```rust\nfn g{i}() -> u32 {{ {i} }}\n```\n" for i in range(6))
            specs = ['SnippetSpec::new("l101_f0", "01-a.md", &["fn f0()"])'] + [
                f'SnippetSpec::new("l102_g{i}", "02-b.md", &["fn g{i}()"])' for i in range(6)
            ]
            asserts = ["assert_eq!(l101_f0::f0(), 0);"] + [
                f"assert_eq!(l102_g{i}::g{i}(), {i});" for i in range(6)
            ]
            _write_minimal_track_and_crate(
                root,
                "level-10-os-nostd-and-ebpf",
                "examples/level-10-nostd",
                {"01-a.md": f"# L1\n{l1}", "02-b.md": f"# L2\n{l2}"},
                "fn main() {\n    let _ = [\n        " + ",\n        ".join(specs) + ",\n    ];\n}\n",
                "use level_10_nostd::FixedBuf;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n    let _ = core::mem::size_of::<FixedBuf<8>>();\n    "
                + "\n    ".join(asserts)
                + "\n}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("01-a.md" in e and "below required per-lesson floor" in e for e in errors),
                f"expected per-lesson floor error for level-10 01-a.md, got: {errors}",
            )
            self.assertFalse(any("02-b.md" in e for e in errors), errors)

    def test_track_floor_rejects_sub_65_percent_track_even_when_all_lessons_pass_40(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Two lessons each 3/5 covered (60% >= 55% lesson floor, but track is 6/10 = 60% < 70%).
            l1 = "\n".join(f"```rust\nfn a{i}() -> u32 {{ {i} }}\n```\n" for i in range(5))
            l2 = "\n".join(f"```rust\nfn b{i}() -> u32 {{ {i} }}\n```\n" for i in range(5))
            _write_minimal_track_and_crate(
                root,
                "level-07-unsafe-ffi-and-miri",
                "examples/level-07-unsafe-miri",
                {"01-a.md": f"# L1\n{l1}", "02-b.md": f"# L2\n{l2}"},
                "fn main() {\n    let _ = [\n"
                '        SnippetSpec::new("l71_a0", "01-a.md", &["fn a0()"]),\n'
                '        SnippetSpec::new("l71_a1", "01-a.md", &["fn a1()"]),\n'
                '        SnippetSpec::new("l71_a2", "01-a.md", &["fn a2()"]),\n'
                '        SnippetSpec::new("l72_b0", "02-b.md", &["fn b0()"]),\n'
                '        SnippetSpec::new("l72_b1", "02-b.md", &["fn b1()"]),\n'
                '        SnippetSpec::new("l72_b2", "02-b.md", &["fn b2()"]),\n'
                "    ];\n}\n",
                "use level_07_unsafe_miri::SafeSlice;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n"
                "    let _ = core::mem::size_of::<SafeSlice>();\n"
                "    assert_eq!(l71_a0::a0(), 0);\n"
                "    assert_eq!(l71_a1::a1(), 1);\n"
                "    assert_eq!(l71_a2::a2(), 2);\n"
                "    assert_eq!(l72_b0::b0(), 0);\n"
                "    assert_eq!(l72_b1::b1(), 1);\n"
                "    assert_eq!(l72_b2::b2(), 2);\n"
                "}\n",
            )
            errors: list[str] = []
            with (
                unittest.mock.patch.dict(MIN_TRACK_BLOCK_COVERAGE_RATIO, {"level-07": 0.70}),
                unittest.mock.patch.dict(MIN_LESSON_BLOCK_COVERAGE_RATIO, {"level-07": 0.55}),
            ):
                verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("below required floor 70.0%" in e for e in errors),
                f"expected 70.0% track floor error, got: {errors}",
            )
            self.assertFalse(
                any("below required per-lesson floor" in e for e in errors),
                f"both lessons are 60.0% >= 55%, should not trigger lesson floor: {errors}",
            )

    def test_external_crate_gate_rejects_uncovered_external_blocks_even_when_track_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 3 std blocks covered + 1 external block uncovered -> 3/4 = 75% >= 65% track & 40% lesson,
            # but external-crate coverage is 0/1 = 0% < 100% for level-06!
            lesson = (
                "# Auth\n"
                "```rust\nfn s0() -> u32 { 0 }\n```\n"
                "```rust\nfn s1() -> u32 { 1 }\n```\n"
                "```rust\nfn s2() -> u32 { 2 }\n```\n"
                "```rust\n// [خارجي: يتطلب axum]\nfn ext0() -> u32 { 9 }\n```\n"
                "```rust\n// [أداة: يتطلب cargo-kani]\nfn tool_only() {}\n```\n"
            )
            _write_minimal_track_and_crate(
                root,
                "level-06-web-and-application-security",
                "examples/level-06-web-security",
                {"01-auth.md": lesson},
                "fn main() {\n    let _ = [\n"
                '        SnippetSpec::new("l61_s0", "01-auth.md", &["fn s0()"]),\n'
                '        SnippetSpec::new("l61_s1", "01-auth.md", &["fn s1()"]),\n'
                '        SnippetSpec::new("l61_s2", "01-auth.md", &["fn s2()"]),\n'
                "    ];\n}\n",
                "use level_06_web_security::protocol;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n"
                "    let _ = protocol::is_safe_ssrf_ip;\n"
                "    assert_eq!(l61_s0::s0(), 0);\n"
                "    assert_eq!(l61_s1::s1(), 1);\n"
                "    assert_eq!(l61_s2::s2(), 2);\n"
                "}\n",
            )
            errors: list[str] = []
            with (
                unittest.mock.patch.dict(MIN_TRACK_BLOCK_COVERAGE_RATIO, {"level-06": 0.65}),
                unittest.mock.patch.dict(MIN_LESSON_BLOCK_COVERAGE_RATIO, {"level-06": 0.45}),
            ):
                verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("external-crate" in e and "0/1" in e and "100.0%" in e for e in errors),
                f"expected external-crate coverage gate error, got: {errors}",
            )
            self.assertFalse(
                any("below required floor" in e or "below required per-lesson floor" in e for e in errors),
                f"track and lesson floors should pass (3/4 = 75%, tool block excluded): {errors}",
            )

    def test_overall_external_crate_gate_enforces_80_percent_across_tracks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Track 1 (level-10, per-track ext floor 30%): 1/2 external covered (50% >= 30%) + 3/3 std -> 4/5 = 80%.
            l10 = (
                "# L10\n"
                "```rust\nfn a0() -> u32 { 0 }\n```\n"
                "```rust\nfn a1() -> u32 { 1 }\n```\n"
                "```rust\nfn a2() -> u32 { 2 }\n```\n"
                "```rust\n// [خارجي: يتطلب crate_a]\nfn e0() -> u32 { 3 }\n```\n"
                "```rust\n// [خارجي: يتطلب crate_b]\nfn e1() -> u32 { 4 }\n```\n"
            )
            _write_minimal_track_and_crate(
                root,
                "level-10-os-nostd-and-ebpf",
                "examples/level-10-nostd",
                {"01-a.md": l10},
                "fn main() {\n    let _ = [\n"
                '        SnippetSpec::new("l101_a0", "01-a.md", &["fn a0()"]),\n'
                '        SnippetSpec::new("l101_a1", "01-a.md", &["fn a1()"]),\n'
                '        SnippetSpec::new("l101_a2", "01-a.md", &["fn a2()"]),\n'
                '        SnippetSpec::new("l101_e0", "01-a.md", &["fn e0()"]),\n'
                "    ];\n}\n",
                "use level_10_nostd::FixedBuf;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n"
                "    let _ = core::mem::size_of::<FixedBuf<8>>();\n"
                "    assert_eq!(l101_a0::a0(), 0);\n"
                "    assert_eq!(l101_a1::a1(), 1);\n"
                "    assert_eq!(l101_a2::a2(), 2);\n"
                "    assert_eq!(l101_e0::e0(), 3);\n"
                "}\n",
            )
            # Track 2 (level-07, per-track ext floor 50%): 1/2 external covered (50% >= 50%) + 3/3 std -> 4/5 = 80%.
            l07 = l10.replace("# L10", "# L07")
            _write_minimal_track_and_crate(
                root,
                "level-07-unsafe-ffi-and-miri",
                "examples/level-07-unsafe-miri",
                {"01-a.md": l07},
                "fn main() {\n    let _ = [\n"
                '        SnippetSpec::new("l71_a0", "01-a.md", &["fn a0()"]),\n'
                '        SnippetSpec::new("l71_a1", "01-a.md", &["fn a1()"]),\n'
                '        SnippetSpec::new("l71_a2", "01-a.md", &["fn a2()"]),\n'
                '        SnippetSpec::new("l71_e0", "01-a.md", &["fn e0()"]),\n'
                "    ];\n}\n",
                "use level_07_unsafe_miri::SafeSlice;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n"
                "    let _ = core::mem::size_of::<SafeSlice>();\n"
                "    assert_eq!(l71_a0::a0(), 0);\n"
                "    assert_eq!(l71_a1::a1(), 1);\n"
                "    assert_eq!(l71_a2::a2(), 2);\n"
                "    assert_eq!(l71_e0::e0(), 3);\n"
                "}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            expected_ext_floor = f"{MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO * 100.0:.1f}%"
            self.assertTrue(
                any("overall external-crate" in e and "2/4" in e and expected_ext_floor in e for e in errors),
                f"expected overall {expected_ext_floor} external-crate floor error, got: {errors}",
            )

    def test_bare_run_without_tied_assertion_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_minimal_track_and_crate(
                root,
                "level-02-domain-and-abstractions",
                "examples/level-02-auth-fsm",
                {"01-adt.md": "# ADT\n```rust\nlet x = 42;\n```\n"},
                'fn main() { let _ = [SnippetSpec::new("l21_demo", "01-adt.md", &["let x = 42;"]).with_run_fn()]; }\n',
                "use level_02_auth_fsm::normalize_label;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn smoke_only() {\n"
                "    l21_demo::run();\n"
                '    assert_eq!(normalize_label("A"), "a");\n'
                "}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("l21_demo" in e and "lack a non-trivial behavioral assertion" in e for e in errors),
                f"expected bare ::run() rejection for l21_demo, got: {errors}",
            )

    def test_tautological_assertions_are_rejected(self) -> None:
        tautologies = [
            "assert!(true);",
            "assert_eq!(1, 1);",
            "let x = l11_intro::run(); assert_eq!(x, x);",
            "let x = l11_intro::run(); assert!(matches!(x, _));",
        ]
        for taut in tautologies:
            with self.subTest(tautology=taut):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    _write_minimal_track_and_crate(
                        root,
                        "level-01-foundations",
                        "examples/level-01-basics",
                        {"01-intro.md": "# Intro\n```rust\nlet x = 1;\n```\n"},
                        'fn main() { let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])]; }\n',
                        "use level_01_basics::longest_slice;\n"
                        'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                        "#[test]\nfn bad() {\n"
                        "    let _ = longest_slice;\n"
                        f"    {taut}\n"
                        "}\n",
                    )
                    errors: list[str] = []
                    verify_curriculum_snippet_harness_coverage(root, errors)
                    self.assertTrue(
                        any("tautological assertion" in e for e in errors),
                        f"expected tautology rejection for `{taut}`, got: {errors}",
                    )

    def test_genuine_behavioral_assertions_and_tokio_test_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_minimal_track_and_crate(
                root,
                "level-04-concurrency-and-tokio",
                "examples/level-04-tokio",
                {
                    "01-sync.md": (
                        "# Sync\n"
                        "```rust\nfn calc(v: u32) -> u32 { v + 1 }\n```\n"
                        "```rust\nasync fn fetch() -> Result<u32, ()> { Ok(7) }\n```\n"
                    )
                },
                "fn main() {\n    let _ = [\n"
                '        SnippetSpec::new("l41_calc", "01-sync.md", &["fn calc("]),\n'
                '        SnippetSpec::new("l41_fetch", "01-sync.md", &["async fn fetch("]),\n'
                "    ];\n}\n",
                "use level_04_tokio::bounded_channel;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn sync_ok() {\n"
                "    let _ = bounded_channel;\n"
                "    let out = l41_calc::calc(41);\n"
                "    assert_eq!(out, 42);\n"
                "}\n"
                "#[tokio::test]\nasync fn async_ok() {\n"
                "    let res = l41_fetch::fetch().await;\n"
                "    assert!(matches!(res, Ok(7)));\n"
                "}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertEqual(errors, [])

    def test_wave49_rejects_glob_import_unit_smoke_and_disjunctive_tautologies(self) -> None:
        cases = [
            (
                "glob_import_unrelated_assert",
                "use l11_intro::*;\n#[test]\nfn t() {\n    let _ = longest_slice;\n    let other = 2 + 2;\n    assert_eq!(other, 4);\n}\n",
                "not included/tested",
            ),
            (
                "direct_unit_assert_eq",
                "#[test]\nfn t() {\n    let _ = longest_slice;\n    assert_eq!(l11_intro::run(), ());\n}\n",
                "tautological assertion",
            ),
            (
                "bound_unit_assert_eq",
                "#[test]\nfn t() {\n    let _ = longest_slice;\n    let r = l11_intro::run();\n    assert_eq!(r, ());\n}\n",
                "tautological assertion",
            ),
            (
                "or_true_tautology",
                "#[test]\nfn t() {\n    let _ = longest_slice;\n    let x = l11_intro::run();\n    assert!(x == x || true);\n}\n",
                "tautological assertion",
            ),
            (
                "flag_or_true_tautology",
                "#[test]\nfn t() {\n    let _ = longest_slice;\n    assert!(l11_intro::flag() || true);\n}\n",
                "tautological assertion",
            ),
        ]
        for label, test_body, expected_substr in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    _write_minimal_track_and_crate(
                        root,
                        "level-01-foundations",
                        "examples/level-01-basics",
                        {"01-intro.md": "# Intro\n```rust\nlet x = 1;\n```\n"},
                        'fn main() { let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])]; }\n',
                        "use level_01_basics::longest_slice;\n"
                        'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                        + test_body,
                    )
                    errors: list[str] = []
                    verify_curriculum_snippet_harness_coverage(root, errors)
                    self.assertTrue(
                        any(expected_substr in e for e in errors),
                        f"case {label}: expected `{expected_substr}`, got: {errors}",
                    )

class ArabicGlossingWave22Tests(unittest.TestCase):
    def test_ascii_removed_from_exemptions_and_tracked(self) -> None:
        self.assertNotIn("ASCII", PROSE_ACRONYM_EXEMPTIONS)
        tracked = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
        self.assertIn("ASCII", tracked)

    def test_key_recurring_acronyms_and_mixed_case_terms_registered(self) -> None:
        tracked = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
        expected_acronyms = {
            "LLVM", "OWASP", "ASCII", "POSIX", "FSM", "SAT", "SMT", "CORS",
            "QUIC", "ROP", "HAL", "SIEM", "ASVS", "SRE", "BFT", "JOSE",
            "mTLS", "ASLR", "KASLR", "GAT", "NLL", "MIR",
        }
        expected_mixed_case = {
            "Inlining", "Auto-Vectorization", "Flamegraph",
            "Cache Miss", "Nibble", "Bad Speculation",
        }
        self.assertEqual(set(), expected_acronyms - tracked)
        self.assertEqual(set(), expected_mixed_case - tracked)

    def test_single_file_acronym_flagged_by_default_min_files_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# عنوان XYZZY\n\n"
                "يستخدم هذا النظام تقنية QWXRT في المسار الحرج.\n\n"
                "```rust\nlet _ = ZZZZZ;\n```\n\n"
                "الكود المضمّن `YYYYY` والرابط https://example.com/WWWWW والمسار src/VVVVV/mod.rs.\n\n"
                "**المصادر:** مرجع UUUUU\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_prose_acronym_coverage(root, [lesson], errors)
            self.assertEqual(len(errors), 1, f"Unexpected errors: {errors}")
            self.assertIn("`QWXRT`", errors[0])

    def test_mixed_case_scanner_flags_recurring_jargon_and_ignores_code_and_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson1 = root / "level-01-foundations" / "01-a.md"
            lesson2 = root / "level-01-foundations" / "02-b.md"
            lesson1.parent.mkdir(parents=True)
            lesson1.write_text(
                "# عنوان HyperTurbo\n\n"
                "نعتمد على تقنية Zero-Friction لتحسين المسار.\n\n"
                "```rust\nlet _ = FakeCamel;\n```\n\n"
                "مع `InlineCamel` و https://example.com/UrlCamel و src/PathCamel/lib.rs.\n\n"
                "**المصادر:** SourceCamel\n",
                encoding="utf-8",
            )
            lesson2.write_text(
                "# عنوان ثانٍ\n\n"
                "تظهر تقنية Zero-Friction مجددًا في الاختبار.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_prose_mixed_case_term_coverage(root, [lesson1, lesson2], errors)
            self.assertEqual(len(errors), 1, f"Unexpected errors: {errors}")
            self.assertIn("`Zero-Friction`", errors[0])
            self.assertIn("prose-mixed-case-coverage lint", errors[0])

    def test_mixed_case_exemptions_are_strictly_bounded(self) -> None:
        self.assertIn("Near-Miss", PROSE_MIXED_CASE_EXEMPTIONS)
        self.assertLessEqual(len(PROSE_MIXED_CASE_EXEMPTIONS), 30)

    def test_single_word_exemptions_are_strictly_bounded(self) -> None:
        self.assertIn("Linux", PROSE_SINGLE_WORD_EXEMPTIONS)
        self.assertIn("Rust", PROSE_SINGLE_WORD_EXEMPTIONS)
        for jargon in ("Fuzzing", "Deadlock", "Firmware", "Bootloaders", "Meltdown"):
            self.assertNotIn(jargon, PROSE_SINGLE_WORD_EXEMPTIONS)
        self.assertLessEqual(len(PROSE_SINGLE_WORD_EXEMPTIONS), 90)

    def test_local_arabic_gloss_rejects_proximity_tautology_and_accepts_explicit_syntax(self) -> None:
        # Tautological two-word Arabic proximity without explicit gloss syntax must be rejected.
        tautological_lines = [
            "يستخدم هذا النظام تقنية QWXRT في المسار الحرج.",
            "نفعّل QWXRT قبل تشغيل الاختبار الآلي.",
            "يعتمد الخادم على Frobnicate لمعالجة الطلبات.",
        ]
        for line in tautological_lines:
            term = "QWXRT" if "QWXRT" in line else "Frobnicate"
            start = line.index(term)
            self.assertFalse(
                _has_local_arabic_gloss(line, start, start + len(term)),
                f"Expected proximity tautology to be rejected: {line}",
            )

        # Explicit gloss syntax patterns must be accepted.
        valid_lines = [
            ("أداة التحليل السكوني (QWXRT) تمنع الأخطاء.", "QWXRT"),
            ("أداة التحليل السكوني (`QWXRT`) تمنع الأخطاء.", "QWXRT"),
            ("QWXRT (أداة التحليل السكوني) تمنع الأخطاء.", "QWXRT"),
            ("QWXRT: أداة التحليل السكوني للمشروع.", "QWXRT"),
            ("QWXRT — أداة التحليل السكوني للمشروع.", "QWXRT"),
            ("QWXRT – أداة التحليل السكوني للمشروع.", "QWXRT"),
            ("نعتمد على التحليل السكوني أي QWXRT في البناء.", "QWXRT"),
            ("نستخدم Frobnicate يعني إعادة الترتيب التلقائي.", "Frobnicate"),
            ("التنقيح المسبق وهو Frobnicate يختصر الزمن.", "Frobnicate"),
        ]
        for line, term in valid_lines:
            start = line.index(term)
            self.assertTrue(
                _has_local_arabic_gloss(line, start, start + len(term)),
                f"Expected explicit gloss syntax to be accepted: {line}",
            )

    def test_single_word_jargon_scanner_flags_unglossed_terms_and_ignores_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-single.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# عنوان Headingjargon\n\n"
                "يعمل النظام فوق Linux بلغة Rust ويطبّق Frobnicate في المسار الساخن.\n"
                "أما التحقق التلقائي (Autocheck) فيعمل بأمان تام.\n\n"
                "```rust\nlet _ = Codejargon;\n```\n\n"
                "الكود المضمّن `Inlinejargon` والرابط https://example.com/Urljargon والمسار src/Pathjargon/mod.rs.\n\n"
                "**المصادر:** مرجع Sourcejargon\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_prose_single_word_term_coverage(root, [lesson], errors)
            self.assertEqual(len(errors), 1, f"Unexpected errors: {errors}")
            self.assertIn("`Frobnicate`", errors[0])
            self.assertIn("prose-single-word-coverage lint", errors[0])
            for ignored in (
                "Linux",
                "Rust",
                "Autocheck",
                "Headingjargon",
                "Codejargon",
                "Inlinejargon",
                "Urljargon",
                "Pathjargon",
                "Sourcejargon",
            ):
                self.assertNotIn(f"`{ignored}`", errors[0])


if __name__ == "__main__":
    unittest.main()
