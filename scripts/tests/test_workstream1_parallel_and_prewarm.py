"""Unit tests for Workstream 1: unified prewarm, balanced sharding, lazy decoding, and parallel lockfile checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.rust_audit import crate_id_for, lex_rust2024_via, run_ex_guard_audit_batch
from verifier.snapshot import RepoSnapshot, use_snapshot


class Workstream1Tests(unittest.TestCase):
    def test_large_batch_executes_via_unified_ndjson_with_internal_sharding(self) -> None:
        repo_root = _SCRIPTS_DIR.parent
        requests = [
            {"id": f"c1:{i}", "crate_id": "crate-big", "source": f"pub fn a_{i}() {{}}\n", "checks": ["symbol_index"]}
            for i in range(36)
        ] + [
            {"id": f"s:{i}", "source": f"pub fn b_{i}() {{}}\n", "checks": ["symbol_index"]}
            for i in range(36)
        ]
        results = run_ex_guard_audit_batch(requests, repo_root=repo_root)
        self.assertEqual(len(results), len(requests))
        self.assertTrue(results["c1:0"]["symbol_index"]["parse_ok"])
        self.assertTrue(results["s:35"]["symbol_index"]["parse_ok"])

    def test_lazy_lex_and_symbol_index_decoding_defers_until_first_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            code = "pub fn demo_lazy() -> u32 { 42 }\n"
            fake_results = {
                "snip:0": {
                    "id": "snip:0",
                    "lex": {
                        "masked_code": code,
                        "comment_spans": [],
                        "literal_spans": [],
                        "attr_spans": [],
                    },
                    "exercise_inspect": {},
                    "symbol_index": {
                        "parse_ok": True,
                        "functions": [{"name": "demo_lazy", "visibility": "pub"}],
                    },
                    "findings": [],
                }
            }
            with use_snapshot(snap):
                with (
                    mock.patch(
                        "verifier.rust_audit.run_ex_guard_audit_batch",
                        return_value=fake_results,
                    ),
                    mock.patch.object(
                        crate_id_for,
                        "_decode_lex_result",
                        wraps=crate_id_for._decode_lex_result,
                    ) as mock_dec_lex,
                    mock.patch.object(
                        lex_rust2024_via,
                        "_decode_symbol_index",
                        wraps=lex_rust2024_via._decode_symbol_index,
                    ) as mock_dec_sym,
                ):
                    crate_id_for.prewarm_snapshot_snippets(
                        snap, [code], include_security_checks=False, include_rs_files=False
                    )
                    # Prewarm must NOT eagerly decode lex or symbol_index!
                    self.assertEqual(mock_dec_lex.call_count, 0)
                    self.assertEqual(mock_dec_sym.call_count, 0)

                    # First read decodes once and memoizes.
                    sym = lex_rust2024_via.symbol_index_via_audit(code)
                    self.assertTrue(sym.parse_ok)
                    self.assertEqual(sym.functions[0].name, "demo_lazy")
                    self.assertEqual(mock_dec_sym.call_count, 1)

                    # Second read hits memoized decoded RustSymbolIndex.
                    sym2 = lex_rust2024_via.symbol_index_via_audit(code)
                    self.assertIs(sym, sym2)
                    self.assertEqual(mock_dec_sym.call_count, 1)


if __name__ == "__main__":
    unittest.main()
