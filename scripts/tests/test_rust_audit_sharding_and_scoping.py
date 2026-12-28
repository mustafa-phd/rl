"""Unit tests for Rust audit check scoping, byte-weighted LPT sharding, and parity."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.rust_audit.batch_sharding import _request_weight, _shard_requests_by_crate  # noqa: E402
from verifier.rust_audit.check_profiles import (  # noqa: E402
    needs_slsa_gate_check,
    resolve_rs_batch_checks,
    resolve_snippet_batch_checks,
)
from verifier.rust_audit.crate_id_for import _RS_BATCH_CHECKS, _SNIPPET_SECURITY_CHECKS  # noqa: E402
from verifier.rust_audit import run_ex_guard_audit_batch  # noqa: E402
from verifier.snapshot import RepoSnapshot, snapshot_rel_posix, use_snapshot  # noqa: E402

REPO_ROOT = _SCRIPTS_DIR.parent


class RustAuditScopingAndShardingTests(unittest.TestCase):
    def test_check_profiles_scope_internal_crates_tests_and_slsa_prefilter(self) -> None:
        internal_checks = resolve_rs_batch_checks(
            "exercises/ex-guard-audit/src/lib.rs",
            "exercises/ex-guard-audit",
            "pub fn audit() {}\n",
            _RS_BATCH_CHECKS,
        )
        self.assertEqual(internal_checks, ["lex", "exercise_inspect", "symbol_index"])

        test_file_checks = resolve_rs_batch_checks(
            "exercises/ex-05-web-db/tests/drills.rs",
            "exercises/ex-05-web-db",
            "#[test]\nfn t() { assert_eq!(1, 1); }\n",
            _RS_BATCH_CHECKS,
        )
        self.assertIn("lex", test_file_checks)
        self.assertNotIn("level11_slsa_gate", test_file_checks)
        self.assertLess(len(test_file_checks), len(_RS_BATCH_CHECKS))

        plain_prod = "pub fn add(a: u64, b: u64) -> u64 { a.saturating_add(b) }\n"
        self.assertFalse(needs_slsa_gate_check(plain_prod))
        self.assertTrue(needs_slsa_gate_check("fn verify_provenance(att: &str) -> bool { true }\n"))
        self.assertTrue(needs_slsa_gate_check("fn check(sig_verified: bool) {}\n"))

        plain_prod_checks = resolve_rs_batch_checks(
            "examples/level-01-foundations/src/lib.rs",
            "examples/level-01-foundations",
            plain_prod,
            _RS_BATCH_CHECKS,
        )
        self.assertNotIn("level11_slsa_gate", plain_prod_checks)

        snip_plain = resolve_snippet_batch_checks(
            plain_prod, _SNIPPET_SECURITY_CHECKS, include_security_checks=True
        )
        self.assertNotIn("level11_slsa_gate", snip_plain)
        snip_slsa = resolve_snippet_batch_checks(
            "fn verify_artifact_signature(sig_verified: bool) {}\n",
            _SNIPPET_SECURITY_CHECKS,
            include_security_checks=True,
        )
        self.assertIn("level11_slsa_gate", snip_slsa)

    def test_byte_weighted_lpt_sharding_balances_skewed_workloads(self) -> None:
        requests = [
            {"id": f"heavy:{i}", "source": "x" * 40_000, "checks": ["a", "b", "c", "d"]}
            for i in range(4)
        ] + [
            {"id": f"light:{i}", "source": "y" * 500, "checks": ["a"]}
            for i in range(16)
        ]
        shards = _shard_requests_by_crate(requests, 4)
        self.assertEqual(len(shards), 4)
        self.assertEqual(sum(len(s) for s in shards), len(requests))
        weights = [sum(_request_weight(req) for req in shard) for shard in shards]
        self.assertLessEqual(max(weights) / max(1, min(weights)), 1.25, weights)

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
        snap = RepoSnapshot.build(REPO_ROOT)
        target = REPO_ROOT / "scripts" / "synthetic_uncached_probe.py"
        with use_snapshot(snap):
            first = snapshot_rel_posix(target, REPO_ROOT)
            second = snapshot_rel_posix(target, REPO_ROOT)
            self.assertEqual(first, "scripts/synthetic_uncached_probe.py")
            self.assertEqual(first, second)
            self.assertIn(target, snap._rel_posix_cache)


if __name__ == "__main__":
    unittest.main()
