"""Isolated fast-tier tests for Wave 47 universal snippet coverage floors and AST assertion gate."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.snippet_harness_coverage import (  # noqa: E402
    CURRICULUM_SNIPPET_HARNESS_MAP,
    MIN_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO,
    MIN_LESSON_BLOCK_COVERAGE_RATIO,
    MIN_OVERALL_EXTERNAL_CRATE_BLOCK_COVERAGE_RATIO,
    MIN_TRACK_BLOCK_COVERAGE_RATIO,
    verify_curriculum_snippet_harness_coverage,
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
            verify_curriculum_snippet_harness_coverage(root, errors)
            expected_floor = f"{MIN_TRACK_BLOCK_COVERAGE_RATIO['level-07'] * 100.0:.1f}%"
            self.assertTrue(
                any(f"below required floor {expected_floor}" in e for e in errors),
                f"expected {expected_floor} track floor error, got: {errors}",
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


if __name__ == "__main__":
    unittest.main()
