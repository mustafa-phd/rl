#!/usr/bin/env python3
"""Wave 11 regression tests for shifted lex spans on doc-exempted and cfg_test-stripped Rust files."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier import rust_audit  # noqa: E402
from verifier.rust_audit import crate_id_for  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


def _write(path: pathlib.Path, content: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestWave11LexCacheSpans(unittest.TestCase):
    """Verify `_strip_doc_only_exemptions` preserves exact shifted spans with zero extra IPC."""

    def test_synthetic_doc_exempted_file_matches_fresh_lex_and_zero_extra_ipc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            _write(
                root / "examples" / "demo-crate" / "Cargo.toml",
                '[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            src = (
                "/// Header doc comment kept.\n"
                "/// ```compile_fail\n"
                "/// let bad = \"removed\";\n"
                "/// ```\n"
                "// ❌ removed comment-only line\n"
                "#[allow(dead_code)]\n"
                "pub fn greet() -> &'static str {\n"
                "    // surviving inner comment\n"
                "    \"hello world\"\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn sample() {\n"
                "        // comment inside test\n"
                "        let _ = \"test literal\";\n"
                "    }\n"
                "}\n"
            )
            rs_file = _write(root / "examples" / "demo-crate" / "src" / "lib.rs", src)
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as batch_spy:
                    crate_id_for._ensure_snapshot_rs_batch(snap)
                    self.assertEqual(batch_spy.call_count, 1)

                orig_lex = rust_audit.lex_rust2024_via_audit(src)
                doc_entry = crate_id_for._strip_doc_only_exemptions(src, orig_lex)
                self.assertIsNotNone(doc_entry)
                assert doc_entry is not None
                doc_text, cached_doc_lex, _ = doc_entry

                self.assertGreater(len(cached_doc_lex.comment_spans), 0)
                self.assertGreater(len(cached_doc_lex.literal_spans), 0)
                self.assertGreater(len(cached_doc_lex.attr_spans), 0)

                # Verify cached lookup triggers zero extra IPC calls.
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as post_spy:
                    from_cache = rust_audit.lex_rust2024_via_audit(doc_text)
                    self.assertEqual(post_spy.call_count, 0)

            # Fresh lex outside snapshot for ground truth comparison.
            fresh_lex = rust_audit.lex_rust2024_via_audit(doc_text)
            self.assertEqual(from_cache.comment_spans, fresh_lex.comment_spans)
            self.assertEqual(from_cache.literal_spans, fresh_lex.literal_spans)
            self.assertEqual(from_cache.attr_spans, fresh_lex.attr_spans)

    def test_grpc_rs_cached_doc_exempted_spans_match_fresh_lex(self) -> None:
        grpc_path = REPO_ROOT / "examples" / "level-05-web-db" / "src" / "grpc.rs"
        self.assertTrue(grpc_path.is_file(), f"Missing {grpc_path}")
        src = grpc_path.read_text(encoding="utf-8")

        snap = RepoSnapshot.build(REPO_ROOT)
        with use_snapshot(snap):
            crate_id_for._ensure_snapshot_rs_batch(snap)
            orig_lex = rust_audit.lex_rust2024_via_audit(src)
            doc_entry = crate_id_for._strip_doc_only_exemptions(src, orig_lex)
            self.assertIsNotNone(doc_entry, "grpc.rs should have doc-only exemptions")
            assert doc_entry is not None
            doc_text, _, _ = doc_entry
            cached_lex = rust_audit.lex_rust2024_via_audit(doc_text)

        fresh_lex = rust_audit.lex_rust2024_via_audit(doc_text)
        self.assertGreater(len(cached_lex.comment_spans), 0)
        self.assertGreater(len(cached_lex.literal_spans), 0)
        self.assertGreater(len(cached_lex.attr_spans), 0)
        self.assertEqual(cached_lex.comment_spans, fresh_lex.comment_spans)
        self.assertEqual(cached_lex.literal_spans, fresh_lex.literal_spans)
        self.assertEqual(cached_lex.attr_spans, fresh_lex.attr_spans)


if __name__ == "__main__":
    unittest.main()
