"""Unit tests for Wave 38A Level 9 glossary and descriptive-binding verifier guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import LEVEL09_GLOSSARY_TERMS
from verifier.markdown_checks.level09_wave37_guards import (
    verify_level09_wave37_parity_and_glosses,
)

_REPO_ROOT = _SCRIPTS_DIR.parent
_L09_DIR = _REPO_ROOT / "level-09-networking-crypto-and-pqc"


class Level09Wave38GuardsTests(unittest.TestCase):
    def test_level09_glossary_registry_covers_required_wave38_terms(self) -> None:
        terms = {spec.term for spec in LEVEL09_GLOSSARY_TERMS}
        expected = {"QUIC", "Noise", "EOF", "Nonce", "AES-NI", "ARMv8", "X-Wing", "KMAC256"}
        self.assertTrue(expected.issubset(terms), f"missing terms: {expected - terms}")

    def test_real_level09_lessons_pass_wave38_guards(self) -> None:
        for path in sorted(_L09_DIR.glob("*.md")):
            if path.name == "README.md":
                continue
            text = path.read_text(encoding="utf-8")
            errors: list[str] = []
            verify_level09_wave37_parity_and_glosses(path, text, _REPO_ROOT, errors)
            self.assertEqual(errors, [], f"unexpected errors in {path.name}: {errors}")

    def test_unexplained_level09_glossary_term_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "03-quantum-threats-and-post-quantum-crypto.md"
            lesson.parent.mkdir(parents=True)
            text = "# الدرس\n\nنستخدم بروتوكول `KMAC256` و`X-Wing` مباشرةً هنا.\n"
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_level09_wave37_parity_and_glosses(lesson, text, root, errors)
            self.assertTrue(
                any("level09-term-gloss" in err and "KMAC256" in err for err in errors),
                f"expected KMAC256 gloss error, got: {errors}",
            )
            self.assertTrue(
                any("level09-term-gloss" in err and "X-Wing" in err for err in errors),
                f"expected X-Wing gloss error, got: {errors}",
            )

    def test_glossed_level09_terms_pass_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# الدرس\n\n"
                "يستخدم بروتوكول النقل `QUIC` (فوق `UDP`) ومصافحة التشفير `Noise`، "
                "ويرفض نهاية الدفق (`EOF`) المبكرة.\n"
            )
            lesson.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_level09_wave37_parity_and_glosses(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_single_letter_non_index_bindings_flagged_while_indices_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "04-fuzzing-and-supply-chain-hardening.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "# الدرس\n\n"
                "```rust\n"
                "fn check(v: &[u8]) -> usize {\n"
                "    let s = v.iter().filter(|&&b| b != 0).count();\n"
                "    for x in v {\n"
                "        let _ = x;\n"
                "    }\n"
                "    s\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            errors: list[str] = []
            verify_level09_wave37_parity_and_glosses(lesson, bad_text, root, errors)
            self.assertTrue(
                any("level09-binding-clarity" in err for err in errors),
                f"expected binding clarity error, got: {errors}",
            )
            joined = "\n".join(errors)
            for ident in ("`b`", "`s`", "`v`", "`x`"):
                self.assertIn(ident, joined)

            good_text = (
                "# الدرس\n\n"
                "```rust\n"
                "fn sum_matrix(rows: &[&[u8]]) -> usize {\n"
                "    let mut total = 0;\n"
                "    for i in 0..rows.len() {\n"
                "        for j in 0..rows[i].len() {\n"
                "            total += usize::from(rows[i][j]);\n"
                "        }\n"
                "    }\n"
                "    total\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(good_text, encoding="utf-8")
            ok_errors: list[str] = []
            verify_level09_wave37_parity_and_glosses(lesson, good_text, root, ok_errors)
            self.assertEqual(ok_errors, [])


if __name__ == "__main__":
    unittest.main()
