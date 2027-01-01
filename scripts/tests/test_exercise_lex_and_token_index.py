"""Unit tests for lex reuse in `test_count_helpers` and token indexing in `starter_tests_fail`."""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks.starter_tests_fail import (  # noqa: E402
    _build_crate_test_token_index,
    _is_starter_api_tested,
)
from verifier.exercise_checks.test_count_helpers import (  # noqa: E402
    _count_crate_feature_gated_tests,
    _count_crate_test_functions_by_file,
    _resolve_effective_file_test_counts,
)


class TestCountHelpersLexReuseTests(unittest.TestCase):
    def test_counts_delegated_paths_and_feature_gates_with_lex_masked_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "ex-demo"
            src_dir = crate_dir / "src"
            tests_dir = crate_dir / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)

            (src_dir / "lib.rs").write_text(
                '// #[test]\n'
                '// #[path = "fake_tests.rs"] mod fake;\n'
                'const SAMPLE: &str = "#[test] fn not_a_test() {}";\n'
                '#[cfg(test)]\n'
                '#[path = "lib_tests.rs"]\n'
                'mod tests;\n',
                encoding="utf-8",
            )
            (src_dir / "lib_tests.rs").write_text(
                "#[test]\nfn unit_one() {}\n\n"
                '#[cfg(feature = "extra")]\n'
                "#[test]\nfn unit_feature() {}\n",
                encoding="utf-8",
            )
            (tests_dir / "integration.rs").write_text(
                "#[tokio::test]\nasync fn integ_one() {}\n",
                encoding="utf-8",
            )

            per_file = _count_crate_test_functions_by_file(crate_dir)
            self.assertEqual(
                per_file,
                {
                    "src/lib.rs": 0,
                    "src/lib_tests.rs": 2,
                    "tests/integration.rs": 1,
                },
            )
            effective = _resolve_effective_file_test_counts(crate_dir, per_file)
            self.assertEqual(effective["src/lib.rs"], {0, 2})
            self.assertEqual(effective["src/lib_tests.rs"], {2})
            self.assertEqual(_count_crate_feature_gated_tests(crate_dir), 1)


class StarterTestsFailTokenIndexTests(unittest.TestCase):
    def test_word_boundary_cfg_test_and_owner_delegation_without_per_api_regex_compile(self) -> None:
        rs_rel = "exercises/ex-demo/src/lib.rs"
        rs_text = (
            "pub struct Vault;\n"
            "impl Vault {\n"
            "    pub fn open(&self) { todo!() }\n"
            "    pub fn helper_delegated(&self) { self.open(); todo!() }\n"
            "    pub fn seal(&self) { todo!() }\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn checks_seal() { let _ = seal(); }\n"
            "}\n"
        )
        test_corpus = [
            (rs_rel, rs_text),
            (
                "exercises/ex-demo/tests/integ.rs",
                "#[test]\nfn tests_vault() {\n    let v = Vault;\n    let _ = v.open_extended();\n}\n",
            ),
        ]
        token_index = _build_crate_test_token_index(test_corpus)

        with mock.patch.object(re, "compile", side_effect=AssertionError("unexpected re.compile")):
            # Partial substring `open_extended` must NOT match `open`
            self.assertFalse(_is_starter_api_tested("open", None, rs_rel, rs_text, token_index))
            # Owner-delegated `self.open(` with `Vault` tested in another test file MUST match
            self.assertTrue(_is_starter_api_tested("open", "Vault", rs_rel, rs_text, token_index))
            # Same-file post-`#[cfg(test)]` reference MUST match
            self.assertTrue(_is_starter_api_tested("seal", "Vault", rs_rel, rs_text, token_index))
            # Unreferenced method without `self.untested(` delegation MUST NOT match
            self.assertFalse(_is_starter_api_tested("untested", "Vault", rs_rel, rs_text, token_index))


if __name__ == "__main__":
    unittest.main()
