"""Isolated fast-tier unit tests for leading `#![...]` attribute skipping in snippet coverage."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.snippet_harness_coverage import _extract_rust_blocks


class SnippetHarnessAttrSkipTests(unittest.TestCase):
    def test_leading_crate_attrs_skipped_before_non_runnable_markers(self) -> None:
        md = (
            "# Sample\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n\n"
            "// ❌ compile-fail example\n"
            "#[allow(unsafe_code)]\n"
            "fn bad() {}\n"
            "```\n\n"
            "```rust\n"
            "#![no_main]\n"
            "// [أداة: requires cargo-fuzz]\n"
            "fn fuzz() {}\n"
            "```\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n"
            "// [خارجي: requires trybuild]\n"
            "fn ext_excluded() {}\n"
            "```\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n"
            "fn runnable_ok() {}\n"
            "```\n"
        )

        # Path 1: raw markdown scan (md_file=None)
        blocks_raw = _extract_rust_blocks(md, md_file=None)
        self.assertEqual([is_runnable for _, is_runnable in blocks_raw], [False, False, False, True])

        # Path 2: parsed markdown document path (md_file=Path inside TemporaryDirectory)
        with tempfile.TemporaryDirectory() as tmp:
            md_path = pathlib.Path(tmp) / "sample.md"
            md_path.write_text(md, encoding="utf-8")
            blocks_parsed = _extract_rust_blocks(md, md_file=md_path)
            self.assertEqual(
                [is_runnable for _, is_runnable in blocks_parsed],
                [False, False, False, True],
            )


if __name__ == "__main__":
    unittest.main()
