"""Unit tests for prediction-section spoiler and `println!` output-label parity guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import verify_predict_section_no_comment_spoilers  # noqa: E402


class TestPredictSpoilerGuard(unittest.TestCase):
    def test_rejects_println_output_label_mismatch_in_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / "level-03-tooling-errors-testing-macros/04-declarative-macros.md"
            bad_md = (
                "## توقّع النتيجة\n\n"
                "```rust\n"
                "let res = 3;\n"
                "let count = 2;\n"
                'println!("res={res}, count={count}");\n'
                "```\n\n"
                "<details><summary>تحقق من توقعك</summary>\n\n"
                "سيطبع **`res=3, n=2`**.\n\n"
                "</details>\n"
            )
            errors: list[str] = []
            verify_predict_section_no_comment_spoilers(path, bad_md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("predict-output-label-parity lint", errors[0])
            self.assertIn("`n`", errors[0])

            good_md = bad_md.replace("res=3, n=2", "res=3, count=2")
            errors.clear()
            verify_predict_section_no_comment_spoilers(path, good_md, root, errors)
            self.assertEqual(errors, [])

    def test_allows_mixed_named_and_positional_println_labels_and_quoted_equals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md"
            md = (
                "## توقّع النتيجة\n\n"
                "```rust\n"
                'println!("chunks={}, remainder={remainder:?}", 2);\n'
                'println!("ok={ok:?} boundary={}", true);\n'
                "```\n\n"
                "<details><summary>تحقق من توقعك</summary>\n\n"
                'سيطبع `chunks=2, remainder=[9, 10]` و `ok=Some("A=1&B=2") boundary=true`.\n'
                "ويمكن أيضًا ذكر متغير مستقل `step = 1` أو شرح دون أزواج طباعة.\n\n"
                "</details>\n"
            )
            errors: list[str] = []
            verify_predict_section_no_comment_spoilers(path, md, root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
