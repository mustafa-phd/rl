"""Anti-regression tests for single-pass NDJSON IPC, field projection, prewarm contracts, and LPT scheduling."""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

from verifier.cli import guard_registry, lpt_scheduler
from verifier.rust_audit import (
    _decode_lex_result,
    _decode_symbol_index,
    close_snapshot_audit,
    collect_prewarm_contract_requests,
    crate_id_for,
    get_registered_ast_prewarm_contracts,
    lex_rust2024_via,
    resolve_ex_guard_audit_bin,
    run_ex_guard_audit_batch,
)
from verifier.snapshot import RepoSnapshot, use_snapshot

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class SinglePassNdjsonDecodeTests(unittest.TestCase):
    """Verify `_AuditWorker.request(..., parse_json=True)` decodes each NDJSON response exactly once."""

    def test_single_json_loads_per_worker_response(self) -> None:
        real_loads = json.loads
        load_calls: list[str] = []

        def counting_loads(raw: str, *args, **kwargs):
            load_calls.append(raw)
            return real_loads(raw, *args, **kwargs)

        fake_worker = mock.MagicMock()

        def fake_request(payload_str: str, *, expected_request_id: int | None = None, parse_json: bool = False):
            req_obj = real_loads(payload_str)
            resp_str = json.dumps({
                "request_id": req_obj["request_id"],
                "results": [{"id": "req:0", "findings": []}],
            })
            if parse_json:
                parsed = json.loads(resp_str)
                self.assertEqual(parsed["request_id"], expected_request_id)
                return parsed
            return resp_str

        fake_worker.alloc_request_id.return_value = 101
        fake_worker.request.side_effect = fake_request

        with (
            mock.patch.object(close_snapshot_audit, "_get_fallback_worker", return_value=fake_worker),
            mock.patch.object(close_snapshot_audit, "_get_snapshot_worker", return_value=fake_worker),
            mock.patch.object(close_snapshot_audit.json, "loads", side_effect=counting_loads),
        ):
            results = run_ex_guard_audit_batch(
                [{"id": "req:0", "source": "pub fn ok() {}", "checks": ["lex"]}],
                repo_root=REPO_ROOT,
            )

        self.assertIn("req:0", results)
        self.assertEqual(len(load_calls), 1, f"Expected single json.loads pass, got {len(load_calls)}")

    def test_real_worker_single_json_loads_and_str_compat(self) -> None:
        bin_path = resolve_ex_guard_audit_bin(REPO_ROOT)
        worker = close_snapshot_audit._get_fallback_worker(bin_path)
        self.assertIsNotNone(worker)

        # Default parse_json=False preserves raw str return for backward compatibility.
        payload_str = json.dumps({
            "request_id": 990001,
            "requests": [{"id": "c0", "source": "pub fn a() {}", "checks": ["lex"]}],
        })
        raw = worker.request(payload_str, expected_request_id=990001)
        self.assertIsInstance(raw, str)
        self.assertEqual(json.loads(raw)["request_id"], 990001)

        # parse_json=True decodes once and returns the parsed dict directly.
        real_loads = json.loads
        calls = 0

        def count_loads(s: str, *args, **kwargs):
            nonlocal calls
            calls += 1
            return real_loads(s, *args, **kwargs)

        payload_str_2 = json.dumps({
            "request_id": 990002,
            "requests": [{"id": "c1", "source": "pub fn b() {}", "checks": ["lex"]}],
        })
        with mock.patch.object(close_snapshot_audit.json, "loads", side_effect=count_loads):
            parsed = worker.request(payload_str_2, expected_request_id=990002, parse_json=True)
        self.assertIsInstance(parsed, dict)
        self.assertEqual(parsed["request_id"], 990002)
        self.assertEqual(calls, 1)


class FieldProjectionParityTests(unittest.TestCase):
    """Verify per-request projection shrinks wire bytes while preserving decoded object parity."""

    SAMPLE_RS = """//! Module doc comment for projection parity testing.
use std::fmt;

#[derive(Debug)]
pub struct ApiToken {
    raw: String, // inline comment
}

impl ApiToken {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        /* block comment */
        if input.is_empty() {
            return Err("empty");
        }
        Ok(Self { raw: input.to_owned() })
    }
}

pub enum Role {
    Admin,
    Guest,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Role::Admin => f.write_str("admin"),
            Role::Guest => f.write_str("guest"),
        }
    }
}
"""

    def test_projection_reduces_bytes_and_preserves_decoded_parity(self) -> None:
        full_res = run_ex_guard_audit_batch(
            [{
                "id": "full",
                "source": self.SAMPLE_RS,
                "checks": ["lex", "symbol_index"],
                "options": {},
            }],
            repo_root=REPO_ROOT,
        )["full"]
        proj_res = run_ex_guard_audit_batch(
            [{
                "id": "proj",
                "source": self.SAMPLE_RS,
                "checks": ["lex", "symbol_index"],
                "options": {
                    "omit_lex_masked_code": True,
                    "omit_lex_ident_tokens": True,
                    "compact_symbol_index": True,
                },
            }],
            repo_root=REPO_ROOT,
        )["proj"]
        no_sym_res = run_ex_guard_audit_batch(
            [{
                "id": "nosym",
                "source": self.SAMPLE_RS,
                "checks": ["lex", "symbol_index"],
                "options": {
                    "omit_lex_masked_code": True,
                    "omit_lex_ident_tokens": True,
                    "omit_symbol_index": True,
                },
            }],
            repo_root=REPO_ROOT,
        )["nosym"]

        full_bytes = len(json.dumps(full_res, separators=(",", ":")).encode("utf-8"))
        proj_bytes = len(json.dumps(proj_res, separators=(",", ":")).encode("utf-8"))
        no_sym_bytes = len(json.dumps(no_sym_res, separators=(",", ":")).encode("utf-8"))

        self.assertLess(proj_bytes, full_bytes)
        self.assertLess(no_sym_bytes, proj_bytes)
        self.assertNotIn("masked_code", proj_res["lex"])
        self.assertNotIn("ident_tokens", proj_res["lex"])
        self.assertNotIn("symbol_index", no_sym_res)

        full_lex = _decode_lex_result(self.SAMPLE_RS, full_res["lex"])
        proj_lex = _decode_lex_result(self.SAMPLE_RS, proj_res["lex"])
        self.assertEqual(full_lex, proj_lex)
        self.assertEqual(full_lex.masked_code, proj_lex.masked_code)
        self.assertEqual(full_lex.comment_spans, proj_lex.comment_spans)
        self.assertEqual(full_lex.literal_spans, proj_lex.literal_spans)
        self.assertEqual(full_lex.attr_spans, proj_lex.attr_spans)
        self.assertEqual(full_lex.line_ranges, proj_lex.line_ranges)

        full_sym = _decode_symbol_index(full_res["symbol_index"])
        proj_sym = _decode_symbol_index(proj_res["symbol_index"])
        self.assertEqual(full_sym, proj_sym)


class PrewarmContractRegistryTests(unittest.TestCase):
    """Verify declarative prewarm contracts cover required checks and eliminate post-prewarm misses."""

    def test_required_contracts_are_registered(self) -> None:
        # Ensure security check modules have registered their contracts.
        from verifier.security_checks import (  # noqa: F401
            auth_extractor_encapsulation,
            hot_clone_guard,
            policy_alias_helpers,
        )

        contracts = get_registered_ast_prewarm_contracts()
        covered_checks = {chk for c in contracts for chk in c.checks}
        for required in (
            "guard_hygiene_extra",
            "auth_boundary",
            "ctor_safety",
            "plaintext_and_ssrf",
            "parity_and_bounds",
            "level_hygiene",
        ):
            self.assertIn(required, covered_checks, f"Missing prewarm contract for check {required!r}")

    def test_dual_skip_cfg_test_prewarm_produces_zero_misses(self) -> None:
        from verifier.security_checks import hot_clone_guard  # noqa: F401

        src_with_tests = (
            "pub struct SecretToken(u64);\n"
            "pub fn check_token(t: &SecretToken) -> u64 { t.0 }\n"
            "pub fn serialize_label(_t: &SecretToken) -> &'static str { \"[REDACTED]\" }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn smoke() { assert_eq!(check_token(&SecretToken(1)), 1); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-05-web-db" / "src"
            src_dir.mkdir(parents=True)
            (root / "exercises" / "ex-05-web-db" / "Cargo.toml").write_text(
                '[package]\nname = "ex-05-web-db"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (src_dir / "api_keys.rs").write_text(src_with_tests, encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                extra_reqs = collect_prewarm_contract_requests(snap)
                crate_id_for.prewarm_snapshot_snippets(
                    snap,
                    [],
                    include_security_checks=True,
                    include_rs_files=True,
                    extra_ast_requests=extra_reqs,
                )
                with mock.patch.object(
                    lex_rust2024_via,
                    "_audit_ast_checks_standalone",
                    side_effect=AssertionError("Unexpected post-prewarm AST cache miss"),
                ):
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        src_with_tests, ("guard_hygiene_extra",), skip_cfg_test=True
                    )
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        src_with_tests, ("guard_hygiene_extra",), skip_cfg_test=False
                    )
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        src_with_tests, ("plaintext_and_ssrf",), skip_cfg_test=True
                    )
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        src_with_tests, ("plaintext_and_ssrf",), skip_cfg_test=False
                    )
                    lex_rust2024_via.audit_ast_checks_via_audit(
                        src_with_tests, ("ctor_safety",), skip_cfg_test=True
                    )


class LptSchedulerTests(unittest.TestCase):
    """Verify seeded LPT weights, front-of-pool ordering, and atomic EWMA cache persistence."""

    def test_seeded_weights_prioritize_heavy_guards_and_cover_registry(self) -> None:
        self.assertEqual(lpt_scheduler.SEEDED_REPO_TASK_LPT_WEIGHTS["verify_cross_crate_clone_windows"], 2400)
        self.assertEqual(lpt_scheduler.SEEDED_REPO_TASK_LPT_WEIGHTS["verify_guard_stack_hygiene"], 600)

        with tempfile.TemporaryDirectory() as tmp:
            cache_path = pathlib.Path(tmp) / "missing_weights.json"
            names = [
                "verify_light_a",
                "verify_guard_stack_hygiene",
                "verify_light_b",
                "verify_cross_crate_clone_windows",
            ]
            weights = lpt_scheduler.resolve_repo_task_weights(names, cache_path=cache_path)
            order = sorted(range(len(names)), key=lambda i: (-weights[i], i))
            ordered_names = [names[i] for i in order]
            self.assertEqual(ordered_names[0], "verify_cross_crate_clone_windows")
            self.assertEqual(ordered_names[1], "verify_guard_stack_hygiene")

            registry_names = [spec.name for spec in guard_registry.REPO_GUARD_REGISTRY]
            reg_weights = lpt_scheduler.resolve_repo_task_weights(registry_names, cache_path=cache_path)
            self.assertEqual(len(reg_weights), len(registry_names))
            self.assertTrue(all(w >= 1 for w in reg_weights))

    def test_ewma_cache_atomic_roundtrip_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = pathlib.Path(tmp) / "rl_lpt_test.json"
            with mock.patch.dict(os.environ, {lpt_scheduler.LPT_CACHE_PATH_ENV: str(cache_path)}):
                self.assertEqual(lpt_scheduler.get_lpt_cache_path(), cache_path)
                updated = lpt_scheduler.update_calibrated_lpt_weights({
                    "verify_cross_crate_clone_windows": 3000.0,
                    "verify_custom_guard": 420.0,
                })
                # Seeded 2400 blended with 3000 at alpha=0.5 -> 2700
                self.assertEqual(updated["verify_cross_crate_clone_windows"], 2700)
                self.assertEqual(updated["verify_custom_guard"], 420)

                loaded = lpt_scheduler.load_calibrated_lpt_weights()
                self.assertEqual(loaded["verify_cross_crate_clone_windows"], 2700)
                self.assertEqual(loaded["verify_custom_guard"], 420)

                resolved = lpt_scheduler.resolve_repo_task_weights(
                    ["verify_cross_crate_clone_windows", "verify_custom_guard", "verify_unseen_guard"]
                )
                self.assertEqual(resolved, [2700, 420, lpt_scheduler.DEFAULT_REPO_TASK_LPT_WEIGHT])


if __name__ == "__main__":
    unittest.main()
