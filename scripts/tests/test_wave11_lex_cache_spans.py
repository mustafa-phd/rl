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

    def test_only_level_rs_batch_prewarm_filters_crates_and_falls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            _write(
                root / "examples" / "level-06-web-security" / "Cargo.toml",
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            l6_lib = "// l6 lib\npub mod sub;\npub fn ok_l6() -> &'static str { \"ok\" }\n"
            l6_sub = "// l6 sub\npub fn helper_l6() -> &'static str { \"sub\" }\n"
            _write(root / "examples" / "level-06-web-security" / "src" / "lib.rs", l6_lib)
            _write(root / "examples" / "level-06-web-security" / "src" / "sub.rs", l6_sub)
            _write(
                root / "examples" / "level-01-foundations" / "Cargo.toml",
                '[package]\nname = "level-01-foundations"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            l1_lib = "// l1 lib\npub fn ok_l1() -> &'static str { \"l1\" }\n"
            _write(root / "examples" / "level-01-foundations" / "src" / "lib.rs", l1_lib)

            # 1) Prewarm with rs_crate_ids scoped to level-06 batches only level-06 files in 1 IPC call.
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as batch_spy:
                    rust_audit.prewarm_snapshot_snippets(
                        snap,
                        (),
                        include_rs_files=True,
                        rs_crate_ids=["examples/level-06-web-security"],
                    )
                    self.assertEqual(batch_spy.call_count, 1)
                    sent_reqs = batch_spy.call_args.args[0]
                    self.assertTrue(sent_reqs)
                    self.assertTrue(
                        all(r.get("crate_id") == "examples/level-06-web-security" for r in sent_reqs),
                        sent_reqs,
                    )
                    # Scoped prewarm does not mark full-repo batch done, yet scoped files hit cache with 0 IPC.
                    self.assertNotIn(snap, rust_audit._SNAPSHOT_RS_BATCH_DONE)
                    _ = rust_audit.lex_rust2024_via_audit(l6_lib)
                    _ = rust_audit.lex_rust2024_via_audit(l6_sub)
                    self.assertEqual(batch_spy.call_count, 1)

            # 2) Prewarm with include_rs_files=False leaves _SNAPSHOT_RS_BATCH_DONE unset, so first
            #    .rs lookup triggers _ensure_snapshot_rs_batch once instead of N standalone IPCs.
            snap2 = RepoSnapshot.build(root)
            with use_snapshot(snap2):
                rust_audit.prewarm_snapshot_snippets(snap2, ("fn main() {}",), include_rs_files=False)
                self.assertNotIn(snap2, rust_audit._SNAPSHOT_RS_BATCH_DONE)
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as fallback_spy:
                    _ = rust_audit.lex_rust2024_via_audit(l6_lib)
                    _ = rust_audit.lex_rust2024_via_audit(l1_lib)
                    self.assertEqual(fallback_spy.call_count, 1)
                    self.assertIn(snap2, rust_audit._SNAPSHOT_RS_BATCH_DONE)

    def test_run_scoped_level_phase_enforces_nav_chain_and_level06_guards(self) -> None:
        import argparse
        from verifier.cli.repo_phase import run_scoped_level_phase

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            l1 = _write(
                root / "level-06-web-and-application-security" / "01-auth.md",
                "# 01\n\n[السابق](README.md) | [التالي](99-missing.md)\n",
            )
            l2 = _write(
                root / "level-06-web-and-application-security" / "02-authz.md",
                "# 02\n\n[السابق](01-auth.md)\n",
            )
            args = argparse.Namespace(
                skip_compile=True,
                check_starter_fail=False,
                check_drill_stub_rejection=False,
                verbose=False,
            )
            errors: list[str] = []
            run_scoped_level_phase(
                [l1, l2],
                root,
                args,
                errors,
                only_levels={"level-06-web-and-application-security"},
            )
            self.assertTrue(
                any("nav-chain" in e or "navigation" in e.lower() or "التالي" in e for e in errors),
                errors,
            )

    def test_ast_verified_cfg_test_free_rejects_spaced_inner_trait_and_stmt_test_attrs(self) -> None:
        from verifier.rust_audit.lex_rust2024_via import (
            _canonical_cache_key,
            _source_is_cfg_test_free,
            inspect_exercise_via_audit,
        )

        must_not_be_free = [
            ("inner file #![cfg(test)]", "#![cfg(test)]\npub fn f() {}\n"),
            ("spaced #[ cfg(test) ]", "#[ cfg(test) ]\nmod t {}\n"),
            ("spaced #[ test ]", "#[ test ]\nfn t() {}\n"),
            ("trait item #[cfg(test)]", "pub trait T { #[cfg(test)] fn t(&self) {} }\n"),
            ("stmt item #[cfg(test)]", "pub fn f() { #[cfg(test)] fn h() {} }\n"),
        ]
        clean_with_comment_and_str = (
            "// cfg(test) and #[test] in comments are not test attributes\n"
            'pub fn prod() -> &\'static str { "#[cfg(test)] #[test]" }\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                for label, src in must_not_be_free:
                    insp = inspect_exercise_via_audit(src)
                    self.assertTrue(
                        insp.get("has_test_attr"),
                        f"Expected has_test_attr=True for {label}, got {insp}",
                    )
                    self.assertFalse(
                        _source_is_cfg_test_free(snap, _canonical_cache_key(src)),
                        f"Expected _source_is_cfg_test_free to return False for {label}",
                    )

                insp_clean = inspect_exercise_via_audit(clean_with_comment_and_str)
                self.assertIs(insp_clean.get("has_test_attr"), False, insp_clean)
                self.assertTrue(
                    _source_is_cfg_test_free(snap, _canonical_cache_key(clean_with_comment_and_str)),
                    "Clean production file with cfg(test) only in comments/strings must be cfg_test_free",
                )


if __name__ == "__main__":
    unittest.main()
