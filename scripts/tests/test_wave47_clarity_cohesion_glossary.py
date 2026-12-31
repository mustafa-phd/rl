"""Fast-tier isolated unit tests for Wave 47 clarity, cohesion, and glossary gates."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import verify_glossary_acronym_completeness
from verifier.markdown_checks.parity_rules import verify_global_binding_clarity
from verifier.markdown_checks.rust_block_length import verify_rust_block_cohesion


class GlobalBindingClarityTests(unittest.TestCase):
    """Verify `verify_global_binding_clarity` across bindings, params, closures, and exemptions."""

    def _run(self, rel_path: str, markdown: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(markdown, encoding="utf-8")
            errors: list[str] = []
            verify_global_binding_clarity(target, markdown, root, errors)
            return errors

    def test_rejects_single_letter_let_fn_param_destructure_and_closure(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust\n"
            "fn compute(a: u32, b: u32) -> u32 {\n"
            "    let x = a + b;\n"
            "    let (p, q) = (x, x + 1);\n"
            "    let f = |v: u32| v + p + q;\n"
            "    f(x)\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-01-foundations/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        for ident in ("`a`", "`b`", "`x`", "`p`", "`q`", "`f`", "`v`"):
            self.assertIn(ident, errs[0])

    def test_rejects_if_let_and_for_non_index_binding(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust\n"
            "let items = [Some(1u8), None];\n"
            "for e in items {\n"
            "    if let Some(v) = e {\n"
            "        println!(\"{v}\");\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-05-web-and-databases/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("`e`", errs[0])
        self.assertIn("`v`", errs[0])

    def test_allows_fmt_formatter_and_loop_indices_i_j_k(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust\n"
            "use std::fmt;\n"
            "struct Point(usize, usize);\n"
            "impl fmt::Display for Point {\n"
            "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
            "        write!(f, \"{},{}\", self.0, self.1)\n"
            "    }\n"
            "}\n"
            "for i in 0..3 {\n"
            "    for j in 0..2 {\n"
            "        for k in 0..1 {\n"
            "            println!(\"{}\", Point(i + j, k));\n"
            "        }\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-02-ownership-types-generics/01-demo.md", md)
        self.assertEqual(errs, [])

    def test_allows_descriptive_bindings_and_checks_compile_fail_while_ignoring_non_lesson(self) -> None:
        md = (
            "# Lesson\n\n"
            "```rust,compile_fail\n"
            "let x = 1;\n"
            "```\n\n"
            "```rust\n"
            "fn add_pair(lhs: u32, rhs: u32) -> u32 {\n"
            "    let total = lhs + rhs;\n"
            "    total\n"
            "}\n"
            "```\n"
        )
        errs = self._run("level-04-concurrency-and-async/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("`x`", errs[0])
        self.assertEqual(self._run("README.md", "```rust\nlet x = 1;\n```\n"), [])


class RustBlockCohesionTests(unittest.TestCase):
    """Verify `verify_rust_block_cohesion` flags >60L monoliths without imposing a 15-line cap."""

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

    def test_flags_over_60_line_main_body_monolith(self) -> None:
        md = f"# Lesson\n\n## Section 1\n\n```rust\n{self._monolith_rust_body()}```\n"
        errs = self._run("level-06-web-and-application-security/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("rust-block-cohesion", errs[0].lower())

    def test_allows_45_line_main_body_fence_with_no_15_line_cap(self) -> None:
        lines = ["fn focused_flow(input: u32) -> u32 {"]
        lines.extend(f"    let val_{idx} = input.wrapping_add({idx});" for idx in range(42))
        lines.append("    val_0")
        lines.append("}")
        md = "# Lesson\n\n## Section 1\n\n```rust\n" + "\n".join(lines) + "\n```\n"
        errs = self._run("level-06-web-and-application-security/01-demo.md", md)
        self.assertEqual(errs, [])

    def test_exempts_details_and_compile_fail_while_checking_appendix_blocks(self) -> None:
        body = self._monolith_rust_body()
        md = (
            "# Lesson\n\n"
            "<details><summary>Full code</summary>\n\n"
            f"```rust\n{body}```\n\n"
            "</details>\n\n"
            f"```rust,compile_fail\n{body}```\n\n"
            "## ملحق: التنفيذ الكامل\n\n"
            f"```rust\n{body}```\n"
        )
        errs = self._run("level-11-reverse-engineering-and-hardening/01-demo.md", md)
        self.assertEqual(len(errs), 1)
        self.assertIn("rust-block-cohesion", errs[0].lower())


class GlossaryAcronymCompletenessTests(unittest.TestCase):
    """Verify `verify_glossary_acronym_completeness` catches undocumented uppercase acronyms."""

    def test_flags_missing_acronym_and_passes_when_documented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            glossary_path = root / "glossary.json"
            lesson = root / "level-09-networking-crypto-and-pqc/01-demo.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            lesson.write_text(
                "# Lesson\n\nنستخدم بروتوكول VOPR للتحقق من محاكاة الأعطال.\n",
                encoding="utf-8",
            )

            glossary_path.write_text(
                json.dumps(
                    {
                        "tracked_terms": [
                            {
                                "term": "QUIC",
                                "arabic": "بروتوكول نقل سريع",
                                "definition": "بروتوكول نقل حديث.",
                                "markers": ["نقل"],
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            missing_errs: list[str] = []
            verify_glossary_acronym_completeness(
                root, [lesson], missing_errs, manifest_path=glossary_path
            )
            self.assertEqual(len(missing_errs), 1)
            self.assertIn("`VOPR`", missing_errs[0])

            glossary_path.write_text(
                json.dumps(
                    {
                        "tracked_terms": [
                            {
                                "term": "VOPR",
                                "arabic": "محرّك اختبار المحاكاة الحتمية",
                                "definition": "محرّك لاختبار الأعطال الحتمية.",
                                "markers": ["محاكاة"],
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_glossary_acronym_completeness(
                root, [lesson], ok_errs, manifest_path=glossary_path
            )
            self.assertEqual(ok_errs, [])


if __name__ == "__main__":
    unittest.main()
