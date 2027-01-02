"""Wave 29A Seat 97 unit tests for verifier soundness, artifact coherence, and clippy matrix."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verifier.cargo_checks as cargo_checks  # noqa: E402
import verifier.rust_audit as rust_audit  # noqa: E402
from verifier.cargo_checks.classify_external_rust import (  # noqa: E402
    _WORKSPACE_EXTERNS_CACHE,
    _resolve_single_workspace_externs,
)
from verifier.cargo_checks.exercise_clippy_matrix import (  # noqa: E402
    build_exercises_clippy_matrix_commands,
    verify_exercises_clippy_matrix,
)
from verifier.markdown_checks.rust_block_length import (  # noqa: E402
    _detect_anti_golfing_line_violation,
    _detect_unspaced_eq_operator,
)
from verifier.rust_audit.ast_cache import _CRATE_CONTEXT_AST_CHECKS, _AstFindingsCacheEntry  # noqa: E402
from verifier.rust_audit.crate_id_for import (  # noqa: E402
    _SNAPSHOT_AST_FINDINGS_CACHE,
    _build_rs_batch_requests,
    _canonical_cache_key,
)
from verifier.rust_audit.lex_rust2024_via import (  # noqa: E402
    _audit_ast_checks_standalone,
    audit_ast_checks_via_audit,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


def _write_fp_files(
    build_root: pathlib.Path,
    pkg: str,
    crate_name: str,
    dir_hash: str,
    fp_u64: int,
    deps: list[tuple[str, int]],
    ext: str = "rlib",
) -> str:
    unit_dir = build_root / pkg / dir_hash
    out_dir = unit_dir / "out"
    fp_dir = unit_dir / "fingerprint"
    out_dir.mkdir(parents=True, exist_ok=True)
    fp_dir.mkdir(parents=True, exist_ok=True)
    art_path = out_dir / f"lib{crate_name}-{dir_hash}.{ext}"
    art_path.write_bytes(b"")
    (fp_dir / f"lib-{crate_name}").write_text(
        fp_u64.to_bytes(8, "little").hex(), encoding="utf-8"
    )
    (fp_dir / f"lib-{crate_name}.json").write_text(
        json.dumps(
            {
                "deps": [
                    [idx + 1, dep_name, False, dep_fp]
                    for idx, (dep_name, dep_fp) in enumerate(deps)
                ]
            }
        ),
        encoding="utf-8",
    )
    return str(art_path)


class VerifierSoundnessAndCoherenceTests(unittest.TestCase):
    def test_crate_context_registry_includes_all_context_dependent_checks(self) -> None:
        self.assertEqual(
            _CRATE_CONTEXT_AST_CHECKS,
            frozenset({"typestate", "token_issuer_secret", "invariant_zeroize_guard"}),
        )

    def test_build_rs_batch_requests_merges_narrow_drill_and_full_src_checks(self) -> None:
        shared_src = "pub fn risky() -> u32 { Some(1u32).unwrap() }\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-demo"
            (crate_dir / "drills").mkdir(parents=True)
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            # `drills/` sorts lexicographically before `src/`.
            (crate_dir / "drills" / "dup.rs").write_text(shared_src, encoding="utf-8")
            (crate_dir / "src" / "dup.rs").write_text(shared_src, encoding="utf-8")

            snap = RepoSnapshot.build(root)
            requests, seen_entries = _build_rs_batch_requests(snap)
            self.assertEqual(len(requests), 1)
            entry_key = (_canonical_cache_key(shared_src), "exercises/ex-demo")
            self.assertIn(entry_key, seen_entries)
            checks = set(requests[0]["checks"])  # type: ignore[arg-type]
            self.assertIn("prod_panics", checks)
            self.assertIn("invariant_zeroize_guard", checks)
            self.assertIn("token_issuer_secret", checks)

    def test_snapshot_partial_cache_miss_runs_only_missing_checks_and_merges(self) -> None:
        code = "pub fn risky() -> u32 { Some(1u32).unwrap() }\n"
        canon = _canonical_cache_key(code)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-demo"
            (crate_dir / "drills").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "drills" / "only_drill.rs").write_text(code, encoding="utf-8")

            snap = RepoSnapshot.build(root)
            _audit_ast_checks_standalone.cache_clear()
            batch_calls: list[list[dict[str, object]]] = []

            def _fake_batch(requests, repo_root=None):  # type: ignore[no-untyped-def]
                batch_calls.append(list(requests))
                out = {}
                for req in requests:
                    req_id = str(req["id"])
                    req_checks = list(req.get("checks", []))
                    findings = []
                    if "prod_panics" in req_checks:
                        findings.append(
                            {
                                "audit": "prod_panics",
                                "kind": "prod_unwrap",
                                "line": 1,
                                "detail": "unwrap in prod",
                            }
                        )
                    req_src = (
                        str(req["source"])
                        if "source" in req
                        else pathlib.Path(str(req["path"])).read_text(encoding="utf-8")
                    )
                    out[req_id] = {
                        "id": req_id,
                        "lex": {
                            "masked_code": req_src,
                            "comment_spans": [],
                            "literal_spans": [],
                            "attr_spans": [],
                        },
                        "exercise_inspect": {"cfg_test_spans": [], "inline_cfg_test_lines": 0},
                        "findings": findings,
                    }
                return out

            with mock.patch.object(rust_audit, "run_ex_guard_audit_batch", side_effect=_fake_batch):
                with use_snapshot(snap):
                    # First call triggers the initial rs batch (drill-only: 0 security checks),
                    # then detects `prod_panics` is missing and runs only `prod_panics`.
                    res1 = audit_ast_checks_via_audit(
                        code,
                        ["prod_panics"],
                        require_inline_mod=False,
                        skip_cfg_test=True,
                        repo_root=root,
                        crate_id="exercises/ex-demo",
                    )
                    self.assertEqual(len(res1), 1)
                    self.assertEqual(res1[0]["audit"], "prod_panics")
                    self.assertEqual(len(batch_calls), 2)
                    self.assertEqual(batch_calls[1][0]["checks"], ["prod_panics"])

                    from verifier.rust_audit.ast_cache import canonical_ast_cache_key_for_check
                    # Cache entry now records `prod_panics` in `executed_checks`, so a repeat
                    # query hits the cache with zero additional IPC.
                    entry = _SNAPSHOT_AST_FINDINGS_CACHE[snap][
                        canonical_ast_cache_key_for_check(
                            canon, "prod_panics", False, True, True, "exercises/ex-demo"
                        )
                    ]
                    self.assertIsInstance(entry, _AstFindingsCacheEntry)
                    self.assertIn("prod_panics", entry.executed_checks)

                    res2 = audit_ast_checks_via_audit(
                        code,
                        ["prod_panics"],
                        require_inline_mod=False,
                        skip_cfg_test=True,
                        repo_root=root,
                        crate_id="exercises/ex-demo",
                    )
                    self.assertEqual(res2, res1)
                    self.assertEqual(len(batch_calls), 2)

    def test_cross_crate_invariant_zeroize_guard_isolation(self) -> None:
        shared_secret_rs = (
            "use zeroize::Zeroize;\n"
            "use crate::AliasBuf;\n\n"
            "pub struct SecretBox {\n"
            "    inner: AliasBuf,\n"
            "}\n\n"
            "impl Zeroize for SecretBox {\n"
            "    fn zeroize(&mut self) {\n"
            "        self.inner.zeroize();\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for crate_name, alias_rhs in (("ex-crate-a", "String"), ("ex-crate-b", "u64")):
                cdir = root / "exercises" / crate_name
                (cdir / "src").mkdir(parents=True)
                (cdir / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\nedition = "2024"\n',
                    encoding="utf-8",
                )
                (cdir / "src" / "lib.rs").write_text(
                    f"pub type AliasBuf = {alias_rhs};\nmod secret;\n",
                    encoding="utf-8",
                )
                (cdir / "src" / "secret.rs").write_text(shared_secret_rs, encoding="utf-8")

            snap = RepoSnapshot.build(root)
            _audit_ast_checks_standalone.cache_clear()

            def _fake_batch(requests, repo_root=None):  # type: ignore[no-untyped-def]
                out = {}
                for req in requests:
                    req_id = str(req["id"])
                    cid = req.get("crate_id")
                    req_src = (
                        str(req["source"])
                        if "source" in req
                        else pathlib.Path(str(req["path"])).read_text(encoding="utf-8")
                    )
                    findings = []
                    if (
                        "invariant_zeroize_guard" in req.get("checks", [])
                        and cid == "exercises/ex-crate-a"
                        and "struct SecretBox" in req_src
                    ):
                        findings.append(
                            {
                                "audit": "invariant_zeroize_guard",
                                "kind": "invariant_zeroize_impl",
                                "line": 8,
                                "detail": "manual Zeroize on heap String alias",
                            }
                        )
                    out[req_id] = {
                        "id": req_id,
                        "lex": {
                            "masked_code": req_src,
                            "comment_spans": [],
                            "literal_spans": [],
                            "attr_spans": [],
                        },
                        "exercise_inspect": {"cfg_test_spans": [], "inline_cfg_test_lines": 0},
                        "findings": findings,
                    }
                return out

            with mock.patch.object(rust_audit, "run_ex_guard_audit_batch", side_effect=_fake_batch):
                with use_snapshot(snap):
                    res_a = audit_ast_checks_via_audit(
                        shared_secret_rs,
                        ["invariant_zeroize_guard"],
                        require_inline_mod=False,
                        skip_cfg_test=True,
                        repo_root=root,
                        crate_id="exercises/ex-crate-a",
                    )
                    res_b = audit_ast_checks_via_audit(
                        shared_secret_rs,
                        ["invariant_zeroize_guard"],
                        require_inline_mod=False,
                        skip_cfg_test=True,
                        repo_root=root,
                        crate_id="exercises/ex-crate-b",
                    )
                    self.assertEqual(len(res_a), 1)
                    self.assertEqual(res_a[0]["kind"], "invariant_zeroize_impl")
                    self.assertEqual(res_b, [])

    def test_macro_rules_eq_matcher_allowed_while_unspaced_comparison_flagged(self) -> None:
        # Valid `macro_rules!` token matchers before `=>` must pass.
        for ok in (
            "macro_rules! op { (==) => { true }; }",
            "macro_rules! op { [==] => { true }; }",
            "macro_rules! op { {==} => { true }; }",
            "(==) => { true };",
            "    (==) => { true },",
            "macro_rules! cmp { ($a:expr, ==, $b:expr) => { $a == $b }; }",
        ):
            self.assertIsNone(_detect_unspaced_eq_operator(ok), ok)
            self.assertIsNone(_detect_anti_golfing_line_violation(ok), ok)

        # Unspaced comparison expressions (including in macro transcribers and match guards) must fail.
        for bad in (
            "let x = a==b;",
            "macro_rules! op { (==) => { a==b }; }",
            "(==) => { a==b };",
            "x if a==b => true,",
            "(x, y) if x==y => true,",
        ):
            self.assertIsNotNone(_detect_unspaced_eq_operator(bad), bad)

    def test_resolve_single_workspace_externs_selects_quote_linked_into_syn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = root / "Cargo.toml"
            manifest.write_text(
                '[workspace]\nmembers = []\n\n'
                '[workspace.dependencies]\n'
                'syn = "2"\n'
                'quote = "1"\n'
                'proc-macro2 = "1"\n',
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
            build_root = root / "target" / "debug" / "build"

            pm2_host_fp = 0x0121BEEF00000001
            pm2_target_fp = 0x5657459FA70CB861
            quote_wrong_fp = 0x8344000000000001
            quote_right_fp = 0xC474469B4BC64FFA
            syn_target_fp = 0x125C99271BF6EE91
            serde_derive_fp = 0x651C249E5D973A35

            pm2_host_rlib = _write_fp_files(
                build_root, "proc-macro2", "proc_macro2", "410874b93fd2c28b", pm2_host_fp, []
            )
            pm2_target_rlib = _write_fp_files(
                build_root, "proc-macro2", "proc_macro2", "31890c5297257e25", pm2_target_fp, []
            )
            quote_wrong_rlib = _write_fp_files(
                build_root,
                "quote",
                "quote",
                "a49ea4aeab9fab20",
                quote_wrong_fp,
                [("proc_macro2", pm2_host_fp)],
            )
            quote_right_rlib = _write_fp_files(
                build_root,
                "quote",
                "quote",
                "caf23678101d5aa0",
                quote_right_fp,
                [("proc_macro2", pm2_target_fp)],
            )
            syn_target_rlib = _write_fp_files(
                build_root,
                "syn",
                "syn",
                "125c99271bf6ee91",
                syn_target_fp,
                [("quote", quote_right_fp), ("proc_macro2", pm2_target_fp)],
            )
            serde_derive_so = _write_fp_files(
                build_root,
                "serde_derive",
                "serde_derive",
                "651c249e5d973a35",
                serde_derive_fp,
                [("quote", quote_wrong_fp), ("proc_macro2", pm2_host_fp)],
                ext="so",
            )

            # Emit the mismatched quote@1.0.47 BEFORE the matching quote@1.0.47 (identical
            # debuginfo=2 and feature count) to reproduce the exact tie-breaking bug.
            messages = [
                {
                    "reason": "compiler-artifact",
                    "package_id": "registry+https://github.com/rust-lang/crates.io-index#proc-macro2@1.0.107",
                    "target": {"name": "proc-macro2", "kind": ["lib"]},
                    "profile": {"debuginfo": 0},
                    "features": ["default", "proc-macro"],
                    "filenames": [pm2_host_rlib],
                },
                {
                    "reason": "compiler-artifact",
                    "package_id": "registry+https://github.com/rust-lang/crates.io-index#proc-macro2@1.0.107",
                    "target": {"name": "proc-macro2", "kind": ["lib"]},
                    "profile": {"debuginfo": 2},
                    "features": ["default", "proc-macro"],
                    "filenames": [pm2_target_rlib],
                },
                {
                    "reason": "compiler-artifact",
                    "package_id": "registry+https://github.com/rust-lang/crates.io-index#quote@1.0.47",
                    "target": {"name": "quote", "kind": ["lib"]},
                    "profile": {"debuginfo": 2},
                    "features": ["default", "proc-macro"],
                    "filenames": [quote_wrong_rlib],
                },
                {
                    "reason": "compiler-artifact",
                    "package_id": "registry+https://github.com/rust-lang/crates.io-index#quote@1.0.47",
                    "target": {"name": "quote", "kind": ["lib"]},
                    "profile": {"debuginfo": 2},
                    "features": ["default", "proc-macro"],
                    "filenames": [quote_right_rlib],
                },
                {
                    "reason": "compiler-artifact",
                    "package_id": "registry+https://github.com/rust-lang/crates.io-index#syn@2.0.119",
                    "target": {"name": "syn", "kind": ["lib"]},
                    "profile": {"debuginfo": 2},
                    "features": ["default", "full", "printing", "proc-macro"],
                    "filenames": [syn_target_rlib],
                },
                {
                    "reason": "compiler-artifact",
                    "package_id": "registry+https://github.com/rust-lang/crates.io-index#serde_derive@1.0.228",
                    "target": {"name": "serde_derive", "kind": ["proc-macro"]},
                    "profile": {"debuginfo": 0},
                    "features": ["default"],
                    "filenames": [serde_derive_so],
                },
            ]
            fake_proc = subprocess.CompletedProcess(
                args=["cargo", "build"],
                returncode=0,
                stdout="\n".join(json.dumps(m) for m in messages) + "\n",
                stderr="",
            )
            _WORKSPACE_EXTERNS_CACHE.clear()
            with mock.patch.object(cargo_checks.subprocess, "run", return_value=fake_proc):
                extern_map, _ = _resolve_single_workspace_externs(manifest, need_rlib=True)

            self.assertEqual(extern_map["syn"], syn_target_rlib)
            self.assertEqual(extern_map["quote"], quote_right_rlib)
            self.assertEqual(extern_map["proc_macro2"], pm2_target_rlib)

    def test_exercises_clippy_matrix_commands_and_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            ex_dir.mkdir()
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-ast-core", "ex-01-ownership"]\n',
                encoding="utf-8",
            )
            ast_dir = ex_dir / "ex-ast-core"
            ast_dir.mkdir()
            (ast_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-ast-core"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[features]\n'
                'default = ["cfg-normalize"]\n'
                'cfg-normalize = []\n'
                'safety = []\n'
                'taint = []\n',
                encoding="utf-8",
            )
            own_dir = ex_dir / "ex-01-ownership"
            own_dir.mkdir()
            (own_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-ownership"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )

            commands = build_exercises_clippy_matrix_commands(root)
            labels = [lbl for lbl, _ in commands]
            self.assertEqual(
                labels,
                [
                    "ex-01-ownership (default)",
                    "ex-ast-core (default)",
                    "ex-ast-core (--no-default-features)",
                    "ex-ast-core (--no-default-features --features cfg-normalize)",
                    "ex-ast-core (--no-default-features --features safety)",
                    "ex-ast-core (--no-default-features --features taint)",
                    "ex-ast-core (--all-features)",
                ],
            )
            expected_target = str(ex_dir / "target")
            for _, cmd in commands:
                self.assertIn("--locked", cmd)
                self.assertIn("--all-targets", cmd)
                self.assertEqual(cmd[cmd.index("--target-dir") + 1], expected_target)
                self.assertEqual(cmd[-3:], ["--", "-D", "warnings"])

            # Clean pass with mocked subprocess.
            ok_proc = subprocess.CompletedProcess(args=["cargo"], returncode=0, stdout="", stderr="")
            errors: list[str] = []
            with mock.patch.object(cargo_checks.subprocess, "run", return_value=ok_proc) as m_run:
                passed = verify_exercises_clippy_matrix(root, errors)
            self.assertEqual(passed, len(commands))
            self.assertEqual(errors, [])
            self.assertEqual(m_run.call_count, len(commands))

            # Failure diagnostic propagation.
            fail_proc = subprocess.CompletedProcess(
                args=["cargo"],
                returncode=1,
                stdout="",
                stderr="error: unused import: `proc_macro2::Ident`\n",
            )
            fail_errors: list[str] = []
            with mock.patch.object(cargo_checks.subprocess, "run", return_value=fail_proc):
                passed_fail = verify_exercises_clippy_matrix(root, fail_errors)
            self.assertEqual(passed_fail, 0)
            self.assertEqual(len(fail_errors), len(commands))
            self.assertIn("exercise-clippy-matrix lint", fail_errors[0])

    def test_snapshot_cache_isolates_skip_cfg_test_bidirectionally_for_all_checks(self) -> None:
        code = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn t() { panic!(\"ok in test\"); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            snap = RepoSnapshot.build(root)
            _audit_ast_checks_standalone.cache_clear()
            seen_flags: list[bool] = []

            def _fake_batch(requests, repo_root=None):  # type: ignore[no-untyped-def]
                out = {}
                for req in requests:
                    opts = req.get("options") if isinstance(req.get("options"), dict) else {}
                    flag = bool(opts.get("skip_cfg_test", False))
                    seen_flags.append(flag)
                    findings = [] if flag else [{"audit": "prod_panics", "kind": "prod_panic", "line": 4, "detail": "panic"}]
                    out[str(req["id"])] = {"id": str(req["id"]), "findings": findings}
                return out

            with mock.patch.object(rust_audit, "run_ex_guard_audit_batch", side_effect=_fake_batch):
                with use_snapshot(snap):
                    res_prod = audit_ast_checks_via_audit(code, ("prod_panics",), skip_cfg_test=True, repo_root=root)
                    res_all = audit_ast_checks_via_audit(code, ("prod_panics",), skip_cfg_test=False, repo_root=root)
                    res_prod_again = audit_ast_checks_via_audit(code, ("prod_panics",), skip_cfg_test=True, repo_root=root)
            self.assertEqual(res_prod, [])
            self.assertEqual(len(res_all), 1)
            self.assertEqual(res_prod_again, [])
            self.assertEqual(seen_flags, [True, False])

    def test_api_guard_coverage_snapshot_and_fallback_parity_inside_cfg_test(self) -> None:
        from verifier.exercise_checks.exercise_guard_anti import _check_non_exhaustive_enum_guards
        from verifier.exercise_checks.exercise_structural_and import verify_exercise_api_guard_coverage

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cdir = root / "exercises" / "ex-99-demo"
            (cdir / "src").mkdir(parents=True)
            (cdir / "Cargo.toml").write_text('[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8")
            (cdir / "src" / "lib.rs").write_text(
                "#[non_exhaustive]\npub enum DemoErr { A }\n"
                "pub struct DemoId(u64);\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn guards() {\n"
                "        let p = ParsedSource::parse_or_panic(\"\");\n"
                "        p.assert_non_exhaustive(\"lib.rs\", \"DemoErr\");\n"
                "        p.assert_newtype_private(\"lib.rs\", \"DemoId\");\n"
                "    }\n}\n",
                encoding="utf-8",
            )
            err_fallback_cov: list[str] = []
            err_fallback_ne: list[str] = []
            verify_exercise_api_guard_coverage(root, err_fallback_cov)
            _check_non_exhaustive_enum_guards(root / "exercises", root, err_fallback_ne)
            self.assertEqual(err_fallback_cov, [])
            self.assertEqual(err_fallback_ne, [])

            snap = RepoSnapshot.build(root)
            err_snap_cov: list[str] = []
            err_snap_ne: list[str] = []
            with use_snapshot(snap):
                verify_exercise_api_guard_coverage(root, err_snap_cov)
                _check_non_exhaustive_enum_guards(root / "exercises", root, err_snap_ne)
            self.assertEqual(err_snap_cov, [])
            self.assertEqual(err_snap_ne, [])

    def test_jwt_deterministic_clock_check_rejects_comment_only_bypass(self) -> None:
        from verifier.security_checks.typestate_security_drift import _check_jwt_validation_scope

        bypass_code = (
            "let mut v = Validation::new(Algorithm::HS256);\n"
            "v.leeway = 5;\n"
            "v.validate_exp = false;\n"
            "v.validate_nbf = false;\n"
            "// fake: now_unix claims.exp claims.nbf\n"
            "if data.claims.nbf >= data.claims.exp { return Err(()); }\n"
            "if data.claims.exp.saturating_sub(data.claims.iat) > 3600 { return Err(()); }\n"
        )
        errors: list[str] = []
        _check_jwt_validation_scope(bypass_code, "demo.rs:1", errors, fn_name="verify_jwt")
        self.assertTrue(
            any("validate_nbf = true" in e for e in errors),
            f"expected comment-only now_unix/.exp/.nbf bypass to fail, got: {errors}",
        )


if __name__ == "__main__":
    unittest.main()
