"""Unit tests for Rust audit check scoping, byte-weighted LPT sharding, and parity."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.rust_audit.check_profiles import (  # noqa: E402
    needs_exercise_inspect,
    resolve_rs_batch_checks,
    resolve_snippet_batch_checks,
)
from verifier.rust_audit.crate_id_for import (  # noqa: E402
    _RS_BATCH_CHECKS,
    _SNIPPET_SECURITY_CHECKS,
    _build_rs_batch_requests,
    _executed_ast_checks_for_request,
)
from verifier.rust_audit import audit_ast_checks_via_audit, run_ex_guard_audit_batch  # noqa: E402
from verifier.snapshot import RepoSnapshot, snapshot_rel_posix, use_snapshot  # noqa: E402

REPO_ROOT = _SCRIPTS_DIR.parent


class RustAuditScopingAndShardingTests(unittest.TestCase):
    def test_check_profiles_scope_internal_crates_tests_and_always_include_slsa_gate(self) -> None:
        internal_checks = resolve_rs_batch_checks(
            "exercises/ex-guard-audit/src/lib.rs",
            "exercises/ex-guard-audit",
            "pub fn audit() {}\n",
            _RS_BATCH_CHECKS,
        )
        self.assertEqual(
            internal_checks, ["lex", "symbol_index", "fn_length_budget"]
        )

        test_file_checks = resolve_rs_batch_checks(
            "exercises/ex-05-web-db/tests/drills.rs",
            "exercises/ex-05-web-db",
            "#[test]\nfn t() { assert_eq!(1, 1); }\n",
            _RS_BATCH_CHECKS,
        )
        self.assertIn("lex", test_file_checks)
        self.assertIn("level11_slsa_gate", test_file_checks)
        self.assertLess(len(test_file_checks), len(_RS_BATCH_CHECKS))

        plain_prod = "pub fn add(a: u64, b: u64) -> u64 { a.saturating_add(b) }\n"
        plain_prod_checks = resolve_rs_batch_checks(
            "examples/level-01-foundations/src/lib.rs",
            "examples/level-01-foundations",
            plain_prod,
            _RS_BATCH_CHECKS,
        )
        self.assertIn("level11_slsa_gate", plain_prod_checks)

        snip_plain = resolve_snippet_batch_checks(
            plain_prod, _SNIPPET_SECURITY_CHECKS, include_security_checks=True
        )
        self.assertIn("level11_slsa_gate", snip_plain)
        snip_slsa = resolve_snippet_batch_checks(
            "fn verify_artifact_signature(sig_verified: bool) {}\n",
            _SNIPPET_SECURITY_CHECKS,
            include_security_checks=True,
        )
        self.assertIn("level11_slsa_gate", snip_slsa)
        self.assertNotIn(
            "level11_slsa_gate",
            _executed_ast_checks_for_request(["jwt"], plain_prod),
        )

    def test_verify_build_policy_reports_slsa_caller_key_violation(self) -> None:
        code = "pub fn verify_build_policy(key: &[u8]) -> bool { !key.is_empty() }\n"
        findings = audit_ast_checks_via_audit(
            code, ["level11_slsa_gate"], repo_root=REPO_ROOT
        )
        self.assertTrue(
            any(f.get("kind") == "slsa_caller_key" for f in findings),
            f"Expected slsa_caller_key finding for verify_build_policy(key: &[u8]), got {findings}",
        )

    def test_internal_parallel_sharding_preserves_crate_context_and_results(self) -> None:
        requests = [
            {
                "id": f"crate_a:{i}",
                "crate_id": "crate-big",
                "source": f"pub fn f_{i}() -> u32 {{ {i} }}\n",
                "checks": ["symbol_index"],
            }
            for i in range(40)
        ] + [
            {
                "id": f"loose:{i}",
                "source": f"pub fn g_{i}() -> u32 {{ {i} }}\n",
                "checks": ["symbol_index"],
            }
            for i in range(40)
        ]
        results = run_ex_guard_audit_batch(requests, repo_root=REPO_ROOT)
        self.assertEqual(len(results), len(requests))
        for i in range(40):
            self.assertIn(f"crate_a:{i}", results)
            self.assertIn(f"loose:{i}", results)

    def test_scoped_rs_checks_match_unfiltered_baseline_findings(self) -> None:
        sample_rels = [
            "examples/level-05-web-db/src/lib.rs",
            "examples/level-11-production-ops/src/lib.rs",
            "exercises/ex-05-web-db/src/lib.rs",
            "exercises/ex-11-production-ops/src/lib.rs",
            "capstones/mini-cms/src/routes/mod.rs",
        ]
        existing = [rel for rel in sample_rels if (REPO_ROOT / rel).is_file()]
        self.assertTrue(existing)

        scoped_reqs = []
        full_reqs = []
        for idx, rel in enumerate(existing):
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            crate_id = "/".join(rel.split("/")[:2])
            opts = {"require_inline_mod": False, "check_sealed_unit_markers": True, "skip_cfg_test": True}
            scoped_reqs.append(
                {
                    "id": f"s:{idx}",
                    "source": src,
                    "checks": resolve_rs_batch_checks(rel, crate_id, src, _RS_BATCH_CHECKS),
                    "options": opts,
                }
            )
            full_reqs.append(
                {"id": f"f:{idx}", "source": src, "checks": list(_RS_BATCH_CHECKS), "options": opts}
            )

        scoped_res = run_ex_guard_audit_batch(scoped_reqs, repo_root=REPO_ROOT)
        full_res = run_ex_guard_audit_batch(full_reqs, repo_root=REPO_ROOT)
        for idx, rel in enumerate(existing):
            s_findings = [
                {k: v for k, v in f.items() if k != "file"}
                for f in scoped_res.get(f"s:{idx}", {}).get("findings", [])
            ]
            f_findings = [
                {k: v for k, v in f.items() if k != "file"}
                for f in full_res.get(f"f:{idx}", {}).get("findings", [])
            ]
            self.assertEqual(s_findings, f_findings, f"Findings mismatch on {rel}")

    def test_snapshot_rel_posix_caches_repeated_lookups(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "scripts").mkdir()
            snap = RepoSnapshot.build(root)
            target = root / "scripts" / "synthetic_uncached_probe.py"
            with use_snapshot(snap):
                first = snapshot_rel_posix(target, root)
                second = snapshot_rel_posix(target, root)
                self.assertEqual(first, "scripts/synthetic_uncached_probe.py")
                self.assertEqual(first, second)
                self.assertIn(target, snap._rel_posix_cache)

    def test_is_structural_only_rs_file_and_zero_fallback_ipc_misses(self) -> None:
        import tempfile
        from unittest import mock
        from verifier.rust_audit.check_profiles import is_structural_only_rs_file
        from verifier import rust_audit, security_checks
        from verifier.rust_audit import lex_rust2024_via

        self.assertTrue(is_structural_only_rs_file("exercises/ex-guard-audit/src/lib.rs", "exercises/ex-guard-audit"))
        self.assertTrue(is_structural_only_rs_file("exercises/ex-05-web-db/tests/ui/fail.rs", "exercises/ex-05-web-db"))
        self.assertTrue(is_structural_only_rs_file("examples/level-05-web-db/drills/d.rs", "examples/level-05-web-db"))
        self.assertTrue(is_structural_only_rs_file("examples/level-05-web-db/benches/perf.rs", "examples/level-05-web-db"))
        self.assertFalse(is_structural_only_rs_file("exercises/ex-05-web-db/tests/drills.rs", "exercises/ex-05-web-db"))
        self.assertFalse(is_structural_only_rs_file("examples/level-05-web-db/src/lib.rs", "examples/level-05-web-db"))
        self.assertFalse(is_structural_only_rs_file("exercises/ex-05-web-db/src/lib.rs", "exercises/ex-05-web-db"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "tests").mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8"
            )
            prod_rs = root / "examples" / "demo" / "src" / "lib.rs"
            test_rs = root / "examples" / "demo" / "tests" / "int_test.rs"
            prod_rs.write_text("pub fn ok(x: u32) -> u32 { x.saturating_add(1) }\n", encoding="utf-8")
            test_rs.write_text("#[test]\nfn t() { assert_eq!(1, 1); }\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [])
                with mock.patch.object(
                    lex_rust2024_via, "_audit_ast_checks_standalone", wraps=lex_rust2024_via._audit_ast_checks_standalone
                ) as standalone_spy:
                    errs: list[str] = []
                    for rs_file in (prod_rs, test_rs):
                        txt = snap.read_text(rs_file)
                        security_checks.verify_rust_file_typestate_compliance(rs_file, txt, root, errs)
                        security_checks.verify_rust_file_security_drift_guardrails(rs_file, txt, root, errs)
                    self.assertEqual(standalone_spy.call_count, 0)
                    self.assertEqual(errs, [])

    def test_option_sensitive_cache_isolates_blocking_in_async_skip_cfg_test(self) -> None:
        """Querying blocking_in_async with skip_cfg_test=True must not poison skip_cfg_test=False."""
        import tempfile
        from verifier import rust_audit

        code = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    async fn bad_in_test() {\n"
            "        std::thread::sleep(std::time::Duration::from_millis(1));\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "dummy.rs").write_text("fn ok() {}\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                skipped = rust_audit.audit_ast_checks_via_audit(
                    code, ["blocking_in_async"], skip_cfg_test=True, repo_root=root
                )
                self.assertEqual(skipped, [])
                kept = rust_audit.audit_ast_checks_via_audit(
                    code, ["blocking_in_async"], skip_cfg_test=False, repo_root=root
                )
                self.assertTrue(
                    any(f.get("kind") == "blocking_in_async" for f in kept),
                    f"Expected blocking_in_async finding with skip_cfg_test=False, got {kept}",
                )

    def test_cfg_test_stripped_cache_does_not_receive_raw_ast_findings(self) -> None:
        """_populate_cfg_test_stripped_cache must not copy raw-text AST findings under stripped keys."""
        import tempfile
        from verifier.rust_audit import ast_cache, crate_id_for

        code = (
            "pub fn ok() -> u32 { 1 }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn t() { let _ = Some(1).unwrap(); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8"
            )
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.write_text(code, encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                crate_id_for._ensure_snapshot_rs_batch(snap)
                from verifier.rust_audit import strip_cfg_test_via_audit
                stripped = strip_cfg_test_via_audit(code)
                self.assertNotEqual(stripped, code)
                stripped_canon = crate_id_for._canonical_cache_key(stripped)
                sec_cache = crate_id_for._SNAPSHOT_AST_FINDINGS_CACHE.get(snap, {})
                stripped_keys = [k for k in sec_cache if k[0] == stripped_canon]
                self.assertEqual(stripped_keys, [], f"Unexpected AST cache entries under stripped key: {stripped_keys}")

    def test_workspace_rs_batch_uses_path_ipc_while_derived_variants_and_snippets_use_source(self) -> None:
        import tempfile
        from unittest import mock
        from verifier.rust_audit import crate_id_for

        rs_code = (
            "// typestate-lint: allow(demo)\n"
            "pub struct Token(u64);\n"
        )
        snip_code = "pub fn helper() -> u32 { 7 }\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8"
            )
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.write_text(rs_code, encoding="utf-8")

            snap = RepoSnapshot.build(root)
            requests, _seen = _build_rs_batch_requests(snap)
            self.assertEqual(len(requests), 2)
            primary_req, masked_req = requests[0], requests[1]
            self.assertEqual(primary_req.get("path"), str(rs_file))
            self.assertNotIn("source", primary_req)
            self.assertIn("source", masked_req)
            self.assertNotIn("path", masked_req)
            self.assertEqual(masked_req.get("checks"), ["typestate"])

            dispatched: list[dict[str, object]] = []
            real_batch = crate_id_for.run_ex_guard_audit_batch

            def _capture(reqs, **kw):
                dispatched.extend(reqs)
                return real_batch(reqs, **kw)

            with use_snapshot(snap):
                with mock.patch("verifier.rust_audit.run_ex_guard_audit_batch", side_effect=_capture):
                    crate_id_for.prewarm_snapshot_snippets(snap, [snip_code], include_security_checks=True)
            snip_reqs = [r for r in dispatched if str(r.get("id", "")).startswith("snip:")]
            self.assertEqual(len(snip_reqs), 1)
            self.assertEqual(snip_reqs[0].get("source"), snip_code)
            self.assertNotIn("path", snip_reqs[0])
            self.assertNotIn("exercise_inspect", snip_reqs[0].get("checks", ()))

    def test_exercise_inspect_scoped_only_to_non_tooling_exercise_crates(self) -> None:
        sample = "pub fn demo() -> u32 { 1 }\n"
        # Non-tooling exercise crates (src, tests, drills) MUST include exercise_inspect.
        for rel, cid in (
            ("exercises/ex-05-web-db/src/lib.rs", "exercises/ex-05-web-db"),
            ("exercises/ex-05-web-db/tests/drills.rs", "exercises/ex-05-web-db"),
            ("exercises/ex-05-web-db/drills/d1.rs", "exercises/ex-05-web-db"),
        ):
            self.assertTrue(needs_exercise_inspect(rel, cid), rel)
            self.assertIn("exercise_inspect", resolve_rs_batch_checks(rel, cid, sample, _RS_BATCH_CHECKS), rel)

        # Tooling crates, examples, capstones, tools MUST omit exercise_inspect.
        for rel, cid in (
            ("exercises/ex-ast-core/src/lib.rs", "exercises/ex-ast-core"),
            ("exercises/ex-guard-kit/src/lib.rs", "exercises/ex-guard-kit"),
            ("exercises/ex-guard-audit/src/lib.rs", "exercises/ex-guard-audit"),
            ("examples/level-01-foundations/src/lib.rs", "examples/level-01-foundations"),
            ("examples/level-01-foundations/tests/lesson_snippets.rs", "examples/level-01-foundations"),
            ("capstones/mini-cms/src/lib.rs", "capstones/mini-cms"),
            ("tools/rl-snippet-externs/src/lib.rs", "tools/rl-snippet-externs"),
        ):
            self.assertFalse(needs_exercise_inspect(rel, cid), rel)
            self.assertNotIn("exercise_inspect", resolve_rs_batch_checks(rel, cid, sample, _RS_BATCH_CHECKS), rel)

        # Markdown snippets MUST omit exercise_inspect regardless of include_security_checks.
        for inc_sec in (False, True):
            self.assertNotIn(
                "exercise_inspect",
                resolve_snippet_batch_checks(sample, _SNIPPET_SECURITY_CHECKS, include_security_checks=inc_sec),
            )

    def test_absent_exercise_inspect_hits_cache_on_non_exercise_and_falls_back_for_uncached(self) -> None:
        import tempfile
        from unittest import mock
        from verifier import rust_audit
        from verifier.rust_audit import lex_rust2024_via

        non_ex_code = (
            "pub fn ok() -> u32 { 1 }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn t() { assert_eq!(1, 1); }\n"
            "}\n"
        )
        uncached_code = "pub fn uncached_todo() { todo!() }\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8"
            )
            (root / "examples" / "demo" / "src" / "lib.rs").write_text(non_ex_code, encoding="utf-8")
            snap = RepoSnapshot.build(root)
            lex_rust2024_via._inspect_exercise_standalone.cache_clear()
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [])
                with mock.patch.object(
                    lex_rust2024_via,
                    "_inspect_exercise_standalone",
                    wraps=lex_rust2024_via._inspect_exercise_standalone,
                ) as spy:
                    stripped = rust_audit.strip_cfg_test_via_audit(non_ex_code)
                    self.assertNotEqual(stripped, non_ex_code)
                    self.assertEqual(rust_audit.count_inline_cfg_test_lines_via_audit(non_ex_code), 5)
                    self.assertEqual(spy.call_count, 0)

                    # Explicit inspect on an uncached source still falls back cleanly.
                    insp = rust_audit.inspect_exercise_via_audit(uncached_code)
                    self.assertIn("uncached_todo", insp.get("todo_free_fns", []))
                    self.assertEqual(spy.call_count, 1)


if __name__ == "__main__":
    unittest.main()
