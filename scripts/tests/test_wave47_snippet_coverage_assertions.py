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
    MIN_LESSON_BLOCK_COVERAGE_RATIO,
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

        for track in all_tracks:
            self.assertGreaterEqual(
                MIN_TRACK_BLOCK_COVERAGE_RATIO[track],
                0.40,
                f"track {track} floor must be >= 0.40",
            )
            self.assertGreaterEqual(
                MIN_LESSON_BLOCK_COVERAGE_RATIO[track],
                0.25,
                f"lesson floor for {track} must be >= 0.25",
            )
        # Preserve higher existing floors.
        self.assertGreaterEqual(MIN_TRACK_BLOCK_COVERAGE_RATIO["level-06"], 0.46)
        self.assertGreaterEqual(MIN_TRACK_BLOCK_COVERAGE_RATIO["level-09"], 0.70)
        self.assertGreaterEqual(MIN_TRACK_BLOCK_COVERAGE_RATIO["level-11"], 0.45)
        self.assertGreaterEqual(MIN_LESSON_BLOCK_COVERAGE_RATIO["level-09"], 0.40)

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

    def test_track_floor_rejects_sub_40_percent_track_even_when_all_lessons_pass_25(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Two lessons each 1/3 covered (33.3% >= 25% lesson floor, but track is 2/6 = 33.3% < 40%).
            l1 = "\n".join(f"```rust\nfn a{i}() -> u32 {{ {i} }}\n```\n" for i in range(3))
            l2 = "\n".join(f"```rust\nfn b{i}() -> u32 {{ {i} }}\n```\n" for i in range(3))
            _write_minimal_track_and_crate(
                root,
                "level-07-unsafe-ffi-and-miri",
                "examples/level-07-unsafe-miri",
                {"01-a.md": f"# L1\n{l1}", "02-b.md": f"# L2\n{l2}"},
                "fn main() {\n    let _ = [\n"
                '        SnippetSpec::new("l71_a0", "01-a.md", &["fn a0()"]),\n'
                '        SnippetSpec::new("l72_b0", "02-b.md", &["fn b0()"]),\n'
                "    ];\n}\n",
                "use level_07_unsafe_miri::SafeSlice;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n"
                "    let _ = core::mem::size_of::<SafeSlice>();\n"
                "    assert_eq!(l71_a0::a0(), 0);\n"
                "    assert_eq!(l72_b0::b0(), 0);\n"
                "}\n",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("below required floor 40.0%" in e for e in errors),
                f"expected 40% track floor error, got: {errors}",
            )
            self.assertFalse(
                any("below required per-lesson floor" in e for e in errors),
                f"both lessons are 33.3% >= 25%, should not trigger lesson floor: {errors}",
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
