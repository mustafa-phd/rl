"""Fast-tier isolated unit tests for appendix cohesion enforcement and statement-block parse fallback."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.rust_block_length import verify_rust_block_cohesion
from verifier.rust_audit import (
    RustSymbolIndex,
    symbol_index_via_audit as real_symbol_index_via_audit,
)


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


if __name__ == "__main__":
    unittest.main()
