"""Isolated fast-tier unit tests for leading `#![...]` attribute skipping in snippet coverage."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.snippet_harness_coverage import (
    _extract_rust_blocks,
    _is_external_crate_block,
)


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

    def test_leading_crate_attrs_counted_for_external_crate_blocks(self) -> None:
        md = (
            "# External Sample\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n\n"
            "// [خارجي: يتطلب حزمة aes-gcm]\n"
            "fn ext_with_attr() {}\n"
            "```\n\n"
            "```rust\n"
            "// [خارجي: يتطلب حزمة tokio]\n"
            "fn ext_plain() {}\n"
            "```\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n"
            "// [خارجي: requires proc-macro]\n"
            "fn ext_proc_macro_excluded() {}\n"
            "```\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n"
            "fn std_only() {}\n"
            "```\n"
        )

        for use_parsed in (False, True):
            if use_parsed:
                with tempfile.TemporaryDirectory() as tmp:
                    md_path = pathlib.Path(tmp) / "ext_sample.md"
                    md_path.write_text(md, encoding="utf-8")
                    blocks = _extract_rust_blocks(md, md_file=md_path)
            else:
                blocks = _extract_rust_blocks(md, md_file=None)

            self.assertEqual([is_runnable for _, is_runnable in blocks], [True, True, False, True])
            self.assertEqual(
                [_is_external_crate_block(raw) for raw, _ in blocks],
                [True, True, True, False],
            )
            ext_runnable = sum(
                1 for raw, is_runnable in blocks if is_runnable and _is_external_crate_block(raw)
            )
            self.assertEqual(ext_runnable, 2)


if __name__ == "__main__":
    unittest.main()
