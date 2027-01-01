"""Unit tests for duplicate `(lesson, start_line)` snippet extraction detection."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.snippet_harness_coverage import (  # noqa: E402
    _extract_rust_blocks,
    _find_duplicate_snippet_extractions,
    verify_curriculum_snippet_harness_coverage,
)
from verifier.markdown_checks.snippet_replacement_gate import (  # noqa: E402
    ParsedSnippetSpec,
    parse_snippets_toml,
)


def _write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


SAMPLE_LESSON = """# Sample Lesson

Intro text.

```rust,lib
pub fn alpha() -> u32 { 1 }
pub fn beta() -> u32 { 2 }
```

More text.

```rust
pub fn gamma() -> u32 { 3 }
```
"""


class TestDuplicateSnippetExtractionGate(unittest.TestCase):
    """Tests for `_find_duplicate_snippet_extractions` and end-to-end harness coverage."""

    def test_rejects_two_specs_targeting_same_lesson_and_start_line(self) -> None:
        blocks_with_lines = {
            "01-sample.md": _extract_rust_blocks(SAMPLE_LESSON, with_lines=True),
        }
        manifest = """
[[snippet]]
module = "mod_alpha"
lesson = "01-sample.md"
needles = ["pub fn alpha("]

[[snippet]]
module = "mod_beta"
lesson = "01-sample.md"
needles = ["pub fn beta("]
"""
        _, specs = parse_snippets_toml(manifest)
        errors: list[str] = []
        _find_duplicate_snippet_extractions(
            specs, blocks_with_lines, "examples/level-09-crypto-pqc/snippets.toml", errors
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("duplicate snippet extraction", errors[0])
        self.assertIn("01-sample.md:5", errors[0])
        self.assertIn("mod_beta", errors[0])
        self.assertIn("mod_alpha", errors[0])

    def test_allows_distinct_blocks_in_same_lesson(self) -> None:
        blocks_with_lines = {
            "01-sample.md": _extract_rust_blocks(SAMPLE_LESSON, with_lines=True),
        }
        manifest = """
[[snippet]]
module = "mod_first"
lesson = "01-sample.md"
needles = ["pub fn alpha(", "pub fn beta("]

[[snippet]]
module = "mod_second"
lesson = "01-sample.md"
needles = ["pub fn gamma("]
"""
        _, specs = parse_snippets_toml(manifest)
        errors: list[str] = []
        _find_duplicate_snippet_extractions(
            specs, blocks_with_lines, "examples/level-09-crypto-pqc/snippets.toml", errors
        )
        self.assertEqual(errors, [])

    def test_ignores_raw_only_specs_when_checking_duplicates(self) -> None:
        blocks_with_lines = {
            "01-sample.md": _extract_rust_blocks(SAMPLE_LESSON, with_lines=True),
        }
        specs = [
            ParsedSnippetSpec(
                name="mod_alpha",
                lesson_arg="01-sample.md",
                needles=("pub fn alpha(",),
                first_match=False,
                raw_only=False,
                line_no=2,
            ),
            ParsedSnippetSpec(
                name="mod_alpha_raw",
                lesson_arg="01-sample.md",
                needles=("pub fn alpha(",),
                first_match=False,
                raw_only=True,
                line_no=8,
            ),
        ]
        errors: list[str] = []
        _find_duplicate_snippet_extractions(
            specs, blocks_with_lines, "examples/level-09-crypto-pqc/snippets.toml", errors
        )
        self.assertEqual(errors, [])

    def test_end_to_end_curriculum_check_reports_duplicate_in_temp_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(root / "examples" / "Cargo.toml", "[workspace]\nmembers = [\"level-09-crypto-pqc\"]\n")
            _write(
                root / "level-09-networking-crypto-and-pqc" / "05-sample.md",
                SAMPLE_LESSON,
            )
            _write(
                root / "examples" / "level-09-crypto-pqc" / "snippets.toml",
                """
[[snippet]]
module = "l95_first"
lesson = "05-sample.md"
needles = ["pub fn alpha("]

[[snippet]]
module = "l95_second"
lesson = "05-sample.md"
needles = ["pub fn beta("]

[[snippet]]
module = "l95_gamma"
lesson = "05-sample.md"
needles = ["pub fn gamma("]
""",
            )
            _write(
                root / "examples" / "level-09-crypto-pqc" / "tests" / "lesson_snippets.rs",
                """
use level_09_crypto_pqc::aead;
include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[test]
fn covers_all() {
    let _ = aead::AES_GCM_TAG_LEN;
    assert_eq!(l95_first::alpha(), 1);
    assert_eq!(l95_second::beta(), 2);
    assert_eq!(l95_gamma::gamma(), 3);
}
""",
            )
            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors, non_host_manifest=())
            dup_errors = [e for e in errors if "duplicate snippet extraction" in e]
            self.assertEqual(len(dup_errors), 1, f"expected 1 duplicate error, got: {errors}")
            self.assertIn("05-sample.md:5", dup_errors[0])
            self.assertIn("l95_second", dup_errors[0])
            self.assertIn("l95_first", dup_errors[0])


if __name__ == "__main__":
    unittest.main()
