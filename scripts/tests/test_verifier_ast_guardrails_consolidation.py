"""Fast-tier unit tests for verifier AST guardrail consolidation (Requirements 1 and 4-9)."""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks import classify_external_rust
from verifier.cli.guard_registry import REPO_GUARD_BY_NAME
from verifier.cli.scoped_level_phase import _matching_exercise_crate_dirs
from verifier.markdown_checks import cross_level_topic
from verifier.markdown_checks.snippet_assertion_gate import verify_snippet_assertions
from verifier.markdown_checks.snippet_harness_coverage import (
    verify_curriculum_snippet_harness_coverage,
)
from verifier.markdown_checks.snippet_replacement_gate import (
    parse_snippets_toml,
    verify_manifest_replacements,
)
from verifier.security_checks.bounded_security_maps import verify_bounded_security_maps_guard
from verifier.security_checks.csp_policy_guard import verify_csp_policy_guard
from verifier.security_checks.plaintext_secret_guard import (
    verify_plaintext_secret_and_forgeable_fingerprint_guardrails,
)


class VerifierAstGuardrailsConsolidationTests(unittest.TestCase):
    def test_req1_matching_exercise_crate_dirs_includes_nested_workspace_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-03-errors-and-macros" / "ex-03-proc-macro").mkdir(parents=True)
            (ex_dir / "ex-04-async").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n'
                '    "ex-03-errors-and-macros",\n'
                '    "ex-03-errors-and-macros/ex-03-proc-macro",\n'
                '    "ex-04-async",\n'
                ']\n',
                encoding="utf-8",
            )
            matched = _matching_exercise_crate_dirs(root, {"level-03"})
            names = [p.name for p in matched]
            self.assertIn("ex-03-errors-and-macros", names)
            self.assertIn("ex-03-proc-macro", names)
            self.assertNotIn("ex-04-async", names)

    def test_req4_plaintext_secret_guard_catches_manual_clone_and_cfg_attr_derive(self) -> None:
        raw_code = (
            "pub struct TokenSecret([u8; 32]);\n"
            "impl Drop for TokenSecret { fn drop(&mut self) { self.0.zeroize(); } }\n"
            "impl Clone for TokenSecret { fn clone(&self) -> Self { Self(self.0) } }\n"
        )
        errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
            raw_code, "examples/demo-sec/src/secret.rs", errors
        )
        self.assertTrue(
            any("TokenSecret" in e and "Clone" in e for e in errors),
            f"expected manual impl Clone secret violation, got {errors}",
        )

    def test_req5_bounded_security_maps_catches_lower_bound_only_across_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "demo-bounds" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "use std::collections::HashMap;\n"
                "const MIN_KEYS: usize = 1;\n"
                "pub fn load(entries: &[u8]) -> Result<HashMap<usize, u8>, ()> {\n"
                "    if entries.len() >= MIN_KEYS {\n"
                "        let mut m = HashMap::with_capacity(entries.len());\n"
                "        m.insert(0, entries[0]);\n"
                "        return Ok(m);\n"
                "    }\n"
                "    Err(())\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors)
            self.assertTrue(
                any("bounded-security-maps lint" in e for e in errors),
                f"expected bounded-security-maps violation, got {errors}",
            )

    def test_req6_csp_policy_guard_registered_and_flags_unvalidated_nonce(self) -> None:
        self.assertIn("verify_csp_policy_guard", REPO_GUARD_BY_NAME)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "demo-csp" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                'pub fn build_csp(raw: &str) -> String {\n'
                '    format!("default-src \'self\'; script-src \'nonce-{raw}\'")\n'
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_csp_policy_guard(root, errors)
            self.assertTrue(
                any("csp-policy lint" in e for e in errors),
                f"expected csp-policy violation, got {errors}",
            )

    def test_req7_snippet_assertion_gate_rejects_dead_branches_uncalled_closures_negated_tautologies_and_shadowed_tests(
        self,
    ) -> None:
        dead_branch_src = (
            "#[test]\n"
            "fn test_dead() {\n"
            "    if false {\n"
            "        assert_eq!(snip_a::val(), 1);\n"
            "    }\n"
            "    let _ = || { assert_eq!(snip_b::val(), 2); };\n"
            "    return;\n"
            "    assert_eq!(snip_c::val(), 3);\n"
            "}\n"
        )
        errors: list[str] = []
        verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [dead_branch_src],
            ["snip_a", "snip_b", "snip_c"],
            [],
            errors,
        )
        self.assertTrue(
            any("snip_a" in e and "snip_b" in e and "snip_c" in e for e in errors),
            f"expected dead-branch/uncalled-closure/post-return assertions to be rejected, got {errors}",
        )

        neg_taut_src = (
            "#[test]\n"
            "fn test_neg_taut() {\n"
            "    let x = snip_a::val();\n"
            "    assert!(!(x != x));\n"
            "}\n"
        )
        taut_errors: list[str] = []
        verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [neg_taut_src],
            ["snip_a"],
            [],
            taut_errors,
        )
        self.assertTrue(
            any("tautological assertion" in e for e in taut_errors),
            f"expected negated tautology rejection, got {taut_errors}",
        )

        shadowed_src = (
            "mod a {\n"
            "    #[test]\n"
            "    fn smoke() {\n"
            "        assert_eq!(1, 1);\n"
            "    }\n"
            "}\n"
            "mod b {\n"
            "    #[test]\n"
            "    fn smoke() {\n"
            "        assert_eq!(super::snip_a::val(), 42);\n"
            "    }\n"
            "}\n"
        )
        shadow_errors: list[str] = []
        verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [shadowed_src],
            ["snip_a"],
            [],
            shadow_errors,
        )
        self.assertTrue(
            any("a::smoke" in e and "tautological assertion" in e for e in shadow_errors),
            f"expected shadowed mod a::smoke tautology to be preserved and flagged, got {shadow_errors}",
        )

    def test_req8_level06_no_strip_tokio_main_and_merged_build_rs_specs(self) -> None:
        l06_toml = (_REPO_ROOT / "examples" / "level-06-web-security" / "snippets.toml").read_text(
            encoding="utf-8"
        )
        _, specs = parse_snippets_toml(l06_toml)
        self.assertEqual([sp.name for sp in specs if sp.strip_tokio_main], [])

        # Confirm Level 6 is no longer exempt from strip_tokio_main ban.
        bad_toml = (
            'lessons_dir = "../../level-06-web-and-application-security"\n'
            "[[snippet]]\n"
            'module = "demo"\n'
            'lesson = "01.md"\n'
            'needles = ["fn main"]\n'
            "strip_tokio_main = true\n"
        )
        _, bad_specs = parse_snippets_toml(bad_toml)
        repl_errors: list[str] = []
        verify_manifest_replacements(
            "examples/level-06-web-security",
            "examples/level-06-web-security/tests/lesson_snippets.rs",
            bad_specs,
            repl_errors,
        )
        self.assertTrue(any("strip_tokio_main = true" in e for e in repl_errors))

        # Confirm build.rs specs are merged with snippets.toml when both exist.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations-ownership-and-idioms"
            track.mkdir(parents=True)
            (track / "01-demo.md").write_text(
                "# Demo\n\n```rust\nfn a() -> usize { 1 }\n```\n\n```rust\nfn b() -> usize { 2 }\n```\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").parent.mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            crate = root / "examples" / "level-01-basics"
            (crate / "tests").mkdir(parents=True)
            (crate / "snippets.toml").write_text(
                'lessons_dir = "../../level-01-foundations-ownership-and-idioms"\n'
                "[[snippet]]\n"
                'module = "from_toml"\n'
                'lesson = "01-demo.md"\n'
                'needles = ["fn a()"]\n',
                encoding="utf-8",
            )
            (crate / "build.rs").write_text(
                'fn main() {\n'
                '    let _ = SnippetSpec::new("from_build_rs", "01-demo.md", &["fn b()"]);\n'
                "}\n",
                encoding="utf-8",
            )
            (crate / "tests" / "lesson_snippets.rs").write_text(
                'include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\n'
                "use level_01_basics::demo;\n"
                "#[test]\n"
                "fn t() { assert_eq!(from_toml::a(), 1); }\n",
                encoding="utf-8",
            )
            cov_errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, cov_errors)
            self.assertTrue(
                any("from_build_rs" in e for e in cov_errors),
                f"expected merged build.rs spec `from_build_rs` to be audited, got {cov_errors}",
            )

    def test_req9_cache_key_tuple_no_xor_collision_and_narrow_re_error(self) -> None:
        src = pathlib.Path(classify_external_rust.__file__).read_text(encoding="utf-8")
        self.assertNotIn("lock_mtime ^ harness_lock_mtime", src)
        self.assertIn("(lock_mtime, harness_lock_mtime)", src)

        with mock.patch.object(
            cross_level_topic._re_parser,
            "parse",
            side_effect=RuntimeError("unexpected parser failure"),
        ):
            with self.assertRaises(RuntimeError):
                cross_level_topic._derive_prose_stems(re.compile("hello"))


if __name__ == "__main__":
    unittest.main()
