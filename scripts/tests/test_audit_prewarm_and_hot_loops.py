"""Fast-tier unit tests for unified audit prewarm, warm worker detachment, and hot-loop caches."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.capstone_parity import (
    verify_borrowed_semaphore_spawn_blocking_guard,
    verify_minicms_projection_and_credential_guards,
)
from verifier.cli import entrypoint as cli_entrypoint
from verifier.markdown_checks.lesson_readme_backlink import (
    verify_no_near_duplicate_positive_blocks,
)
from verifier.markdown_checks.snippet_assertion_gate import (
    _body_asserts_snippet,
    _extract_assertions,
    verify_snippet_assertions,
)
from verifier.markdown_checks.snippet_harness_coverage import (
    verify_curriculum_snippet_harness_coverage,
)
from verifier.rust_audit import close_snapshot_audit, crate_id_for, lex_rust2024_via
from verifier.snapshot import RepoSnapshot, use_snapshot


def _make_fake_batch_runner(batch_log: list[list[dict[str, object]]]):
    def _fake_batch(requests, *, repo_root=None):  # type: ignore[no-untyped-def]
        req_list = list(requests)
        batch_log.append(req_list)
        snap = lex_rust2024_via.get_active_snapshot(repo_root)
        if snap is not None:
            metrics = snap.get_cache("_audit_metrics")
            metrics["batch_calls"] = int(metrics.get("batch_calls", 0)) + 1
        out: dict[str, dict[str, object]] = {}
        for req in req_list:
            src = str(req.get("source", ""))
            out[str(req["id"])] = {
                "id": req["id"],
                "lex": {
                    "masked_code": src,
                    "comment_spans": [],
                    "literal_spans": [],
                    "attr_spans": [],
                },
                "exercise_inspect": {"cfg_test_spans": [], "inline_cfg_test_lines": 0},
                "symbol_index": {
                    "parse_ok": True,
                    "functions": [
                        {"name": "test_demo", "is_test": True, "visibility": "private"}
                    ],
                },
                "findings": [],
            }
        return out

    return _fake_batch


class AuditPrewarmAndHotLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        lex_rust2024_via._audit_ast_checks_standalone.cache_clear()
        crate_id_for._lex_rust2024_standalone.cache_clear()

    def test_snippet_assertion_gate_avoids_per_assertion_lex_ipc_and_detects_tautology(self) -> None:
        test_src = (
            "#[test]\n"
            "fn test_demo() {\n"
            "    let val = demo_snip::compute(7); // call snippet\n"
            "    assert_eq!(val, 14); // inline comment inside assertion\n"
            "    assert!(true);\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            batch_log: list[list[dict[str, object]]] = []
            with use_snapshot(snap):
                with mock.patch(
                    "verifier.rust_audit.run_ex_guard_audit_batch",
                    side_effect=_make_fake_batch_runner(batch_log),
                ):
                    crate_id_for.prewarm_snapshot_snippets(
                        snap, [test_src], include_security_checks=False, include_rs_files=False
                    )
                    self.assertEqual(len(batch_log), 1)
                    errors: list[str] = []
                    verify_snippet_assertions(
                        "examples/level-01-basics",
                        "examples/level-01-basics/tests/lesson_snippets.rs",
                        [test_src],
                        ["demo_snip"],
                        [],
                        errors,
                    )
                    # Zero additional lex IPC calls after prewarm.
                    self.assertEqual(len(batch_log), 1)
                    self.assertTrue(any("tautological assertion" in e for e in errors))

    def test_body_asserts_snippet_precomputed_idents_matches_fallback(self) -> None:
        body = "{ let res = alpha_mod::calc(3); assert_eq!(res, 9); }"
        assertions = _extract_assertions(body, body, comments_stripped=True)
        inv1, ass1 = _body_asserts_snippet("alpha_mod", body, assertions, {}, {})
        inv2, ass2 = _body_asserts_snippet(
            "alpha_mod",
            body,
            assertions,
            {},
            {},
            body_idents={"let", "res", "alpha_mod", "calc", "assert_eq"},
            mod_qualified_prefixes={"alpha_mod"},
        )
        self.assertEqual((inv1, ass1), (True, True))
        self.assertEqual((inv2, ass2), (inv1, ass1))

        inv3, ass3 = _body_asserts_snippet(
            "other_mod",
            body,
            assertions,
            {},
            {},
            body_idents={"let", "res", "alpha_mod", "calc", "assert_eq"},
            mod_qualified_prefixes={"alpha_mod"},
        )
        self.assertEqual((inv3, ass3), (False, False))

    def test_snippet_harness_coverage_strips_comments_per_prewarmed_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir()
            (root / "examples" / "Cargo.toml").write_text('[workspace]\nmembers = ["level-01-basics"]\n', encoding="utf-8")
            crate_dir = root / "examples" / "level-01-basics"
            (crate_dir / "tests" / "lesson_snippets").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "level-01-basics"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8")
            build_rs = '// build comment\nfn main() { let _ = SnippetSpec::new("s1", "level-01-foundations/01-intro.md", &["let x = 1;"]); }\n'
            test_main = '// main comment\ninclude!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));\nuse level_01_basics::helper;\nmod lesson_snippets;\n'
            test_sub = '// sub comment\n#[test]\nfn test_demo() {\n    let v = s1::run_val();\n    assert_eq!(v, 1);\n}\n'
            (crate_dir / "build.rs").write_text(build_rs, encoding="utf-8")
            (crate_dir / "tests" / "lesson_snippets.rs").write_text(test_main, encoding="utf-8")
            (crate_dir / "tests" / "lesson_snippets" / "part1.rs").write_text(test_sub, encoding="utf-8")
            lesson_dir = root / "level-01-foundations"
            lesson_dir.mkdir()
            (lesson_dir / "01-intro.md").write_text("# Intro\n\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            batch_log: list[list[dict[str, object]]] = []
            with use_snapshot(snap):
                with mock.patch(
                    "verifier.rust_audit.run_ex_guard_audit_batch",
                    side_effect=_make_fake_batch_runner(batch_log),
                ):
                    crate_id_for.prewarm_snapshot_snippets(
                        snap, [], include_security_checks=False, include_rs_files=True
                    )
                    self.assertEqual(len(batch_log), 1)
                    errors: list[str] = []
                    verify_curriculum_snippet_harness_coverage(root, errors)
                    # Zero cache-missing lex IPC calls when stripping comments per file before joining.
                    self.assertEqual(len(batch_log), 1)

    def test_capstone_parity_uses_prewarmed_lex_cache_without_extra_ipc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ref_routes = root / "capstones" / "mini-cms-reference" / "src" / "routes"
            ref_routes.mkdir(parents=True)
            (root / "capstones" / "mini-cms-reference" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms-ref"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            pub_rs = (
                "pub async fn list_public_posts_html(sem: &Sem) {\n"
                "    let _p = sem.acquire().await;\n"
                "    let _ = spawn_blocking(|| list_published_contents());\n"
                "}\n"
            )
            (ref_routes / "public.rs").write_text(pub_rs, encoding="utf-8")
            snap = RepoSnapshot.build(root)
            batch_log: list[list[dict[str, object]]] = []
            with use_snapshot(snap):
                with mock.patch(
                    "verifier.rust_audit.run_ex_guard_audit_batch",
                    side_effect=_make_fake_batch_runner(batch_log),
                ):
                    crate_id_for.prewarm_snapshot_snippets(
                        snap, [], include_security_checks=False, include_rs_files=True
                    )
                    self.assertEqual(len(batch_log), 1)
                    errors: list[str] = []
                    verify_borrowed_semaphore_spawn_blocking_guard(root, errors)
                    verify_minicms_projection_and_credential_guards(root, errors)
                    self.assertEqual(len(batch_log), 1)
                    self.assertTrue(any("borrowed-permit-spawn-blocking" in e for e in errors))
                    self.assertTrue(any("minicms-narrow-projection" in e for e in errors))

    def test_detach_inherited_audit_workers_clears_registries_without_killing_proc(self) -> None:
        fake_proc = mock.MagicMock()
        worker = close_snapshot_audit._AuditWorker(pathlib.Path("/nonexistent/bin"))
        worker.proc = fake_proc
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            close_snapshot_audit._SNAPSHOT_WORKERS[snap] = worker
            close_snapshot_audit._LIVE_WORKERS.add(worker)
            try:
                lex_rust2024_via.detach_inherited_audit_workers()
                self.assertIsNone(worker.proc)
                self.assertNotIn(snap, close_snapshot_audit._SNAPSHOT_WORKERS)
                self.assertNotIn(worker, close_snapshot_audit._LIVE_WORKERS)
                fake_proc.terminate.assert_not_called()
                fake_proc.kill.assert_not_called()
                fake_proc.wait.assert_not_called()
            finally:
                close_snapshot_audit._SNAPSHOT_WORKERS.pop(snap, None)
                close_snapshot_audit._LIVE_WORKERS.discard(worker)

    def test_duplicate_positive_blocks_populates_and_reuses_shingle_cache(self) -> None:
        block = "\n".join(f"let v{i} = {i} + 1;" for i in range(12))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-01-foundations"
            l2 = root / "level-02-ownership"
            l1.mkdir()
            l2.mkdir()
            (l1 / "01-a.md").write_text(f"# A\n\n```rust\n{block}\n```\n", encoding="utf-8")
            (l2 / "01-b.md").write_text(f"# B\n\n```rust\n{block}\n```\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                with mock.patch(
                    "verifier.rust_audit.run_ex_guard_audit_batch",
                    side_effect=_make_fake_batch_runner([]),
                ):
                    errors: list[str] = []
                    verify_no_near_duplicate_positive_blocks(root, errors)
                    shingle_cache = snap.get_cache("_positive_block_shingles")
                    self.assertGreaterEqual(len(shingle_cache), 1)
                    self.assertTrue(any("near-duplicate-positive lint" in e for e in errors))

    def test_ipc_budget_guard_catches_synthetic_unbatched_miss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples" / "ex-demo" / "src").mkdir(parents=True)
            (root / "examples" / "ex-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            src_rs = "pub struct Token(u64);\n"
            (root / "examples" / "ex-demo" / "src" / "lib.rs").write_text(src_rs, encoding="utf-8")
            (root / "README.md").write_text("# Demo\n\n```rust\nlet a = 1;\n```\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            batch_log: list[list[dict[str, object]]] = []
            with use_snapshot(snap):
                with mock.patch(
                    "verifier.rust_audit.run_ex_guard_audit_batch",
                    side_effect=_make_fake_batch_runner(batch_log),
                ):
                    import verifier.cli as cli_mod

                    cli_entrypoint._prewarm_standard_audit_cache(
                        cli_mod, snap, [root / "README.md"], root, set(), True
                    )
                    metrics = snap.get_cache("_audit_metrics")
                    self.assertLessEqual(int(metrics.get("batch_calls", 0)), 5)
                    self.assertEqual(int(metrics.get("standalone_ast_misses", 0)), 0)

                    # Introducing a synthetic unbatched lex call must increase batch_calls.
                    before_batches = int(metrics.get("batch_calls", 0))
                    lex_rust2024_via.lex_rust2024_via_audit('let s = "synthetic_unbatched";\n')
                    self.assertGreater(int(metrics.get("batch_calls", 0)), before_batches)

                    # Introducing a synthetic unbatched AST call must trip standalone_ast_misses > 0.
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        "pub struct SyntheticUnbatched(pub u8);\n",
                        ("newtype_privacy",),
                        repo_root=root,
                    )
                    self.assertGreater(int(metrics.get("standalone_ast_misses", 0)), 0)


if __name__ == "__main__":
    unittest.main()
