"""Tests for the curriculum-wide `rl-snippet-harness` in-process behavioral coverage gate."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import verify_curriculum_snippet_harness_coverage

_REPO_ROOT = _SCRIPTS_DIR.parent


class CurriculumSnippetHarnessCoverageTests(unittest.TestCase):
    def test_missing_lesson_in_track_fails_coverage_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "README.md").write_text("# Level 1\n", encoding="utf-8")
            (track / "01-intro.md").write_text("# Lesson 1\n```rust\nlet x = 1;\n```\n", encoding="utf-8")
            (track / "02-missing.md").write_text("# Lesson 2\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() {\n'
                '    let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])];\n'
                '}\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn l11_ok() {\n"
                "    l11_intro::run();\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("02-missing.md" in e and "snippet-harness-coverage" in e for e in errors),
                f"expected missing lesson error, got: {errors}",
            )

    def test_untested_build_rs_extracted_snippet_fails_coverage_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "principal-judgment"
            track.mkdir(parents=True)
            (track / "01-rfc.md").write_text("# PJ 1\n```rust\nfn check() {}\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-03-core-lib"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() {\n'
                '    let _ = [SnippetSpec::new("pj01_rfc", "01-rfc.md", &["fn check()"])];\n'
                '}\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn other() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("pj01_rfc" in e and "snippet-harness-coverage" in e for e in errors),
                f"expected unused extracted snippet error, got: {errors}",
            )

    def test_pure_in_process_suite_passes_and_allows_compile_fail_proofs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-06-web-and-application-security"
            track.mkdir(parents=True)
            (track / "02-authz.md").write_text(
                "# Authz\n```rust\nfn update_profile() {}\n```\n```rust\nfn extract_actor() {}\n```\n",
                encoding="utf-8",
            )

            ex = root / "examples" / "level-06-web-security"
            (ex / "tests" / "lesson_snippets").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                "fn main() {\n"
                "    let _ = [\n"
                '        SnippetSpec::new("l62_update_profile", "02-authz.md", &["fn update_profile("]),\n'
                '        SnippetSpec::new("l62_extract_actor", "02-authz.md", &["fn extract_actor("]),\n'
                "    ];\n"
                "}\n",
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                "use level_06_web_security::protocol;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn run_specs() {\n"
                "    let _ = protocol::is_safe_ssrf_ip;\n"
                "    assert_eq!(l62_update_profile::update_profile(), ());\n"
                '    rl_snippet_harness::assert_std_snippet_compile_fails("cf", "", "", None);\n'
                "}\n",
                encoding="utf-8",
            )

            # `l62_extract_actor` is not referenced yet -> must fail.
            missing_errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, missing_errors)
            self.assertTrue(
                any("l62_extract_actor" in e and "snippet-harness-coverage" in e for e in missing_errors),
                f"expected unused generated module error, got: {missing_errors}",
            )
            self.assertFalse(
                any("l62_update_profile" in e for e in missing_errors),
                f"referenced generated module must not be flagged, got: {missing_errors}",
            )

            # Referencing `l62_extract_actor` in a submodule under `tests/lesson_snippets/` passes.
            (ex / "tests" / "lesson_snippets" / "parity.rs").write_text(
                "#[test]\nfn actor_ok() { assert_eq!(crate::l62_extract_actor::extract_actor(), ()); }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_runnable_subprocess_call_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "01-intro.md").write_text("# Intro\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() { let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])]; }\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn bad() {\n"
                "    l11_intro::run();\n"
                '    rl_snippet_harness::compile_and_run_std_snippet("l11", "", "");\n'
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("compile_and_run_std_snippet" in e for e in errors),
                f"expected forbidden subprocess error, got: {errors}",
            )

    def test_block_coverage_ratio_below_floor_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-06-web-and-application-security"
            track.mkdir(parents=True)
            # 10 runnable blocks, only 1 covered -> 10% < 45% floor for level-06.
            blocks = "\n".join(f"```rust\nfn f{i}() {{}}\n```\n" for i in range(10))
            (track / "01-auth.md").write_text(f"# Auth\n{blocks}", encoding="utf-8")

            ex = root / "examples" / "level-06-web-security"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() { let _ = [SnippetSpec::new("l61_f0", "01-auth.md", &["fn f0()"])]; }\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() { l61_f0::f0(); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("below required floor" in e for e in errors),
                f"expected block coverage floor error, got: {errors}",
            )

    def test_commented_out_specs_and_calls_do_not_satisfy_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "01-intro.md").write_text("# Intro\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                "fn main() {\n"
                '    // SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"]);\n'
                '    /* SnippetSpec::new("l11_intro2", "01-intro.md", &["let x = 1;"]); */\n'
                "}\n",
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                '// include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn fake() { /* l11_intro::run(); 01-intro.md */ }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(any("lesson_snippets_gen.rs" in e for e in errors), errors)
            self.assertTrue(any("01-intro.md" in e for e in errors), errors)
            self.assertTrue(any("below required floor" in e for e in errors), errors)

    def test_per_lesson_floor_rejects_under_covered_lesson_even_when_track_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-09-networking-crypto-and-pqc"
            track.mkdir(parents=True)
            # Lesson 1: 1/8 covered (12.5% < 25% per-lesson floor)
            l1_blocks = "\n".join(f"```rust\nfn a{i}() {{}}\n```\n" for i in range(8))
            (track / "01-binary.md").write_text(f"# L1\n{l1_blocks}", encoding="utf-8")
            # Lesson 2: 6/6 covered (100%), so track total is 7/14 = 50% >= 40% track floor
            l2_blocks = "\n".join(f"```rust\nfn b{i}() {{}}\n```\n" for i in range(6))
            (track / "02-crypto.md").write_text(f"# L2\n{l2_blocks}", encoding="utf-8")

            ex = root / "examples" / "level-09-crypto-pqc"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            specs = ['SnippetSpec::new("l91_a0", "01-binary.md", &["fn a0()"])'] + [
                f'SnippetSpec::new("l92_b{i}", "02-crypto.md", &["fn b{i}()"])' for i in range(6)
            ]
            (ex / "build.rs").write_text(
                "fn main() {\n    let _ = [\n        "
                + ",\n        ".join(specs)
                + ",\n    ];\n}\n",
                encoding="utf-8",
            )
            calls = ["l91_a0::a0();"] + [f"l92_b{i}::b{i}();" for i in range(6)]
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n    " + "\n    ".join(calls) + "\n}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any(
                    "01-binary.md" in e and "below required per-lesson floor" in e
                    for e in errors
                ),
                f"expected per-lesson floor error for 01-binary.md, got: {errors}",
            )
            self.assertFalse(
                any("02-crypto.md" in e for e in errors),
                f"02-crypto.md meets floor and must not be flagged: {errors}",
            )

    def test_bare_word_snippet_reference_does_not_satisfy_module_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "01-intro.md").write_text("# Intro\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() { let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])]; }\n',
                encoding="utf-8",
            )
            # Mentioning `l11_intro` only as a bare identifier/string (no `::` or `use ...::`) must fail.
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn bare_word_only() {\n"
                '    let l11_intro = "l11_intro";\n'
                "    assert!(!l11_intro.is_empty());\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("l11_intro" in e and "not included/tested" in e for e in errors),
                f"expected bare-word false positive rejection for l11_intro, got: {errors}",
            )

            # Using `use crate::l11_intro::run;` with an assertion and importing `level_01_basics` satisfies the gate.
            (ex / "tests" / "lesson_snippets.rs").write_text(
                "use level_01_basics::longest_slice;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "use crate::l11_intro::run;\n"
                "#[test]\nfn use_import_ok() { let _ = longest_slice; assert_eq!(run(), 1); }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_substring_lesson_mention_without_snippet_spec_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "01-intro.md").write_text("# L1\n```rust\nlet x = 1;\n```\n", encoding="utf-8")
            (track / "02-missing.md").write_text("# L2\n```rust\nlet y = 2;\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() {\n'
                '    let _unrelated = "02-missing.md";\n'
                '    let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])];\n'
                '}\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn fake_lesson_mention() {\n"
                '    let _ = "02-missing.md";\n'
                "    l11_intro::run();\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("02-missing.md" in e and "without `rl-snippet-harness` coverage" in e for e in errors),
                f"expected missing lesson error despite substring mention, got: {errors}",
            )

    def test_duplicate_specs_for_same_block_do_not_inflate_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-06-web-and-application-security"
            track.mkdir(parents=True)
            # 10 runnable blocks; 5 distinct specs all target the same block `fn f0() {}`.
            # Unique block coverage is 1/10 (10%) < 45% floor for level-06.
            blocks = "\n".join(f"```rust\nfn f{i}() {{}}\n```\n" for i in range(10))
            (track / "01-auth.md").write_text(f"# Auth\n{blocks}", encoding="utf-8")

            ex = root / "examples" / "level-06-web-security"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            dup_specs = [
                f'SnippetSpec::new("l61_dup_{i}", "01-auth.md", &["fn f0()"])'
                for i in range(5)
            ]
            (ex / "build.rs").write_text(
                "fn main() {\n    let _ = [\n        "
                + ",\n        ".join(dup_specs)
                + ",\n    ];\n}\n",
                encoding="utf-8",
            )
            calls = [f"l61_dup_{i}::f0();" for i in range(5)]
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() {\n    " + "\n    ".join(calls) + "\n}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("1/10" in e and "below required floor" in e for e in errors),
                f"expected duplicate block specs to count as 1/10, got: {errors}",
            )

    def test_stub_module_and_build_rewrite_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-06-web-and-application-security"
            track.mkdir(parents=True)
            (track / "01-auth.md").write_text("# Auth\n```rust\nfn hash() {}\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-06-web-security"
            (ex / "build_specs").mkdir(parents=True)
            (ex / "tests" / "lesson_snippets").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build_specs" / "auth.rs").write_text(
                'fn specs() { let _ = SnippetSpec::new("l61_hash", "01-auth.md", &["fn hash()"])'
                '.with_replacements(&[("use argon2;", "use crate::argon2_stub as argon2;")]); }\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                "use level_06_web_security::protocol;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() { let _ = protocol::is_safe_ssrf_ip; l61_hash::hash(); }\n",
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets" / "auth.rs").write_text(
                "mod reqwest_stub {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("argon2_stub" in e and "reqwest_stub" in e for e in errors),
                f"expected forbidden stub error for both stubs, got: {errors}",
            )

    def test_decoupled_harness_without_companion_crate_import_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "01-intro.md").write_text("# Intro\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() { let _ = [SnippetSpec::new("l11_intro", "01-intro.md", &["let x = 1;"])]; }\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() { l11_intro::run(); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("decoupled from its companion crate `level_01_basics`" in e for e in errors),
                f"expected decoupled harness error, got: {errors}",
            )

    def test_expression_edit_import_deletion_and_strip_tokio_main_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-05-web-and-databases"
            track.mkdir(parents=True)
            (track / "01-web.md").write_text("# Web\n```rust\nfn ok() {}\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-05-web-db"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() {\n'
                '    let _ = [\n'
                '        SnippetSpec::new("l51_ok", "01-web.md", &["fn ok()"])\n'
                '            .with_strip_tokio_main()\n'
                '            .with_replacements(&[\n'
                '                ("result.ok()", "result.as_ref().ok()"),\n'
                '                ("use async_graphql_axum::GraphQL;\\n", ""),\n'
                '                ("transport::{Endpoint, Server},", ""),\n'
                '            ]),\n'
                '    ];\n'
                '}\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                "use level_05_web_db::auth;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() { let _ = auth::TokenError::Expired; assert_eq!(l51_ok::ok(), ()); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("with_strip_tokio_main" in e for e in errors),
                f"expected strip_tokio_main rejection, got: {errors}",
            )
            self.assertTrue(
                any("semantic expression or code mutation" in e and "result.ok()" in e for e in errors),
                f"expected expression edit rejection, got: {errors}",
            )
            self.assertTrue(
                any("import deletion or mutation" in e and "async_graphql_axum" in e for e in errors),
                f"expected use import deletion rejection, got: {errors}",
            )
            self.assertTrue(
                any("import deletion or mutation" in e and "transport::{Endpoint, Server}" in e for e in errors),
                f"expected nested import deletion rejection, got: {errors}",
            )

    def test_non_destructive_tokio_main_attr_and_entrypoint_rename_pass_while_manual_pub_crate_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-05-web-and-databases"
            track.mkdir(parents=True)
            (track / "01-web.md").write_text("# Web\n```rust\nfn ok() {}\n```\n", encoding="utf-8")

            ex = root / "examples" / "level-05-web-db"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() {\n'
                '    let _ = [\n'
                '        SnippetSpec::new("l51_ok", "01-web.md", &["fn ok()"])\n'
                '            .with_replacements(&[\n'
                '                ("#[tokio::main]", ""),\n'
                '                ("async fn main() -> Result<(), Box<dyn std::error::Error>>", "pub(crate) async fn run_demo() -> Result<(), Box<dyn std::error::Error>>"),\n'
                '            ]),\n'
                '    ];\n'
                '}\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                "use level_05_web_db::auth;\n"
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "#[test]\nfn ok() { let _ = auth::TokenError::Expired; assert_eq!(l51_ok::ok(), ()); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertEqual(errors, [])

            # Manual visibility-only pub(crate) replacements are now rejected in favor of auto_pub_crate = true.
            (ex / "build.rs").write_text(
                'fn main() {\n'
                '    let _ = [\n'
                '        SnippetSpec::new("l51_ok", "01-web.md", &["fn ok()"])\n'
                '            .with_replacements(&[("fn ok()", "pub(crate) fn ok()")]),\n'
                '    ];\n'
                '}\n',
                encoding="utf-8",
            )
            vis_errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, vis_errors)
            self.assertTrue(
                any("auto_pub_crate" in e for e in vis_errors),
                f"expected manual pub(crate) replacement rejection, got: {vis_errors}",
            )


if __name__ == "__main__":
    unittest.main()
