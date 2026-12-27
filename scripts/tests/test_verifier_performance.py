#!/usr/bin/env python3
"""Regression tests for verifier fast-paths, resolved_root caching, and single ex-guard-audit run."""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier import cargo_checks, core, markdown_checks, rust_audit, security_checks  # noqa: E402
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    snapshot_resolved_root,
    use_snapshot,
)


class TestResolvedRootAndLinkFastPath(unittest.TestCase):
    def test_snapshot_exposes_immutable_resolved_root_and_caches_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "README.md").write_text("# Course\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            self.assertEqual(snap.resolved_root, root)
            self.assertEqual(snap.resolved_root, snap.repo_root)
            with self.assertRaises(dataclasses.FrozenInstanceError):
                snap.resolved_root = root / "other"  # type: ignore[misc]

            with use_snapshot(snap):
                with mock.patch.object(
                    pathlib.Path,
                    "resolve",
                    side_effect=AssertionError("resolve() should not be called when snapshot matches"),
                ):
                    self.assertEqual(snapshot_resolved_root(root), root)

    def test_link_extractors_fast_path_skips_regex_and_resolve_on_non_link_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            lesson = root / "level-01-foundations" / "01-intro.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text("# Intro\n", encoding="utf-8")

            non_link_line = "Plain prose with `SomeSymbol` and [brackets] and (parens) but no link."
            with mock.patch.object(
                pathlib.Path,
                "resolve",
                side_effect=AssertionError("resolve() must not run when '](' is absent"),
            ):
                self.assertEqual(
                    cargo_checks.extract_linked_exercise_crates(non_link_line, lesson, root),
                    ([], False),
                )
                self.assertEqual(
                    cargo_checks._extract_line_linked_targets(non_link_line, lesson, root)[1],
                    [],
                )
                self.assertEqual(
                    cargo_checks._extract_line_linked_targets(non_link_line, lesson, root)[0],
                    [],
                )

    def test_link_extractors_detect_exercise_example_and_formal_links_with_resolved_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            lesson = root / "level-01-foundations" / "01-intro.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text("# Intro\n", encoding="utf-8")

            (root / "exercises" / "ex-01-demo").mkdir(parents=True)
            (root / "examples" / "level-01-demo" / "formal").mkdir(parents=True)
            formal_file = root / "examples" / "level-01-demo" / "formal" / "proof.rs"
            formal_file.write_text("pub struct Proof;\n", encoding="utf-8")

            ex_line = "See [lab](../exercises/ex-01-demo/src/lib.rs) and [ex](../examples/level-01-demo/src/lib.rs)."
            formal_line = "Proof: [proof.rs](../examples/level-01-demo/formal/proof.rs)."

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                crates, has_examples = cargo_checks.extract_linked_exercise_crates(
                    ex_line, lesson, root, resolved_root=snap.resolved_root
                )
                self.assertEqual(crates, ["ex-01-demo"])
                self.assertTrue(has_examples)

                ex_crates = cargo_checks._extract_line_linked_targets(
                    ex_line, lesson, root, resolved_root=snap.resolved_root
                )[1]
                self.assertEqual(ex_crates, ["level-01-demo"])

                formal_files = cargo_checks._extract_line_linked_targets(
                    formal_line, lesson, root, resolved_root=snap.resolved_root
                )[0]
                self.assertEqual(formal_files, [formal_file])


class TestSecuritySubstringPreFilters(unittest.TestCase):
    def test_webhook_prefilter_skips_lexing_when_absent_and_catches_violation_when_present(self) -> None:
        clean_code = "pub fn handle_request(body: &[u8]) -> bool { !body.is_empty() }\n"
        errors: list[str] = []
        with mock.patch.object(
            security_checks,
            "extract_fn_decl_and_body_spans",
            side_effect=AssertionError("lexer must not run when 'verify_webhook' is absent"),
        ):
            security_checks._verify_webhook_nonce_mac_binding(clean_code, "demo.rs:1", errors)
        self.assertEqual(errors, [])

        bad_webhook = (
            "pub fn verify_webhook(secret: &[u8], body: &[u8], nonce: &[u8], sig: &[u8]) -> bool {\n"
            "    let expected = compute_webhook_hmac(secret, body);\n"
            "    expected == sig\n"
            "}\n"
        )
        bad_errors: list[str] = []
        security_checks._verify_webhook_nonce_mac_binding(bad_webhook, "demo.rs:1", bad_errors)
        self.assertEqual(len(bad_errors), 1, bad_errors)
        self.assertIn("verify_webhook", bad_errors[0])
        self.assertIn("nonce", bad_errors[0])

    def test_constant_time_prefilter_skips_lexing_when_absent(self) -> None:
        clean_code = "pub fn add(a: u64, b: u64) -> u64 { a.wrapping_add(b) }\n"
        errors: list[str] = []
        with mock.patch.object(
            security_checks,
            "collect_rust_literal_ranges",
            side_effect=AssertionError("lexer must not run when no CT helper substring appears"),
        ):
            security_checks.verify_constant_time_helper_guardrails(clean_code, "demo.rs:1", errors)
        self.assertEqual(errors, [])

    def test_constant_time_prefilter_preserves_positive_detection_for_all_helpers(self) -> None:
        cases = [
            ("ct_eq", "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\n"),
            ("constant_time_eq", "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool { a == b }\n"),
            (
                "verify_pinned_fingerprint",
                "pub fn verify_pinned_fingerprint(a: &[u8], b: &[u8]) -> bool { a == b }\n",
            ),
            ("ct_select", "pub fn ct_select(c: bool, a: u8, b: u8) -> u8 { if c { a } else { b } }\n"),
            ("ct_swap", "pub fn ct_swap(c: bool, a: &mut u8, b: &mut u8) { if c { core::mem::swap(a, b); } }\n"),
            ("ct_lookup", "pub fn ct_lookup(tbl: &[u8], idx: usize) -> u8 { tbl[idx] }\n"),
            (
                "array_index_mask_nospec",
                "pub fn array_index_mask_nospec(idx: usize, len: usize) -> usize { if idx < len { !0 } else { 0 } }\n",
            ),
        ]
        for fn_name, snippet in cases:
            with self.subTest(fn_name=fn_name):
                errors: list[str] = []
                security_checks.verify_constant_time_helper_guardrails(snippet, "demo.rs:1", errors)
                self.assertEqual(len(errors), 1, f"Expected violation for {fn_name}, got: {errors}")
                self.assertIn(f"fn {fn_name}", errors[0])


class TestSingleExGuardAuditAndReleaseBinary(unittest.TestCase):
    def _build_fixture_repo(self, root: pathlib.Path) -> None:
        src_dir = root / "examples" / "demo-crate" / "src"
        src_dir.mkdir(parents=True)
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["demo-crate"]\n',
            encoding="utf-8",
        )
        (root / "examples" / "demo-crate" / "Cargo.toml").write_text(
            '[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2024"\n',
            encoding="utf-8",
        )
        (src_dir / "lib.rs").write_text(
            "pub unsafe fn bad_read(p: *const u8) -> u8 {\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub trait OpenAuthVerifier {\n"
            "    fn verify(&self) -> bool;\n"
            "}\n"
            "#[derive(Debug)]\n"
            "pub struct RawSecret {\n"
            "    secret_key: [u8; 32],\n"
            "}\n",
            encoding="utf-8",
        )
        # Integration test file: in safety scope (contains unsafe), EXCLUDED from verifier scope!
        tests_dir = root / "examples" / "demo-crate" / "tests"
        tests_dir.mkdir(parents=True)
        (tests_dir / "int_test.rs").write_text(
            "pub unsafe fn test_unsafe(p: *const u8) -> u8 {\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub trait TestScopeVerifier {\n"
            "    fn ok(&self) -> bool;\n"
            "}\n",
            encoding="utf-8",
        )
        # Drills file: excluded from both safety and verifier scopes!
        drills_dir = root / "examples" / "demo-crate" / "drills"
        drills_dir.mkdir(parents=True)
        (drills_dir / "bad_drill.rs").write_text(
            "pub fn drill(p: *const u8) -> u8 { unsafe { *p } }\n"
            "pub trait DrillVerifier { fn ok(&self) -> bool; }\n",
            encoding="utf-8",
        )

    def test_single_ex_guard_audit_invocation_per_snapshot_and_scope_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            self._build_fixture_repo(root)

            for call_order in (("safety_first", "verifier_first")):
                with self.subTest(call_order=call_order):
                    snap = RepoSnapshot.build(root)
                    safety_errors: list[str] = []
                    verifier_errors: list[str] = []

                    with use_snapshot(snap):
                        with mock.patch.object(
                            rust_audit,
                            "run_ex_guard_audit_batch",
                            wraps=rust_audit.run_ex_guard_audit_batch,
                        ) as audit_spy:
                            if call_order == "safety_first":
                                security_checks.verify_unsafe_code_governance(root, safety_errors)
                                security_checks.verify_verifier_sealing_and_secret_derives(
                                    root, verifier_errors
                                )
                            else:
                                security_checks.verify_verifier_sealing_and_secret_derives(
                                    root, verifier_errors
                                )
                                security_checks.verify_unsafe_code_governance(root, safety_errors)

                            self.assertEqual(
                                audit_spy.call_count,
                                1,
                                f"Expected exactly 1 ex-guard-audit batch invocation, got {audit_spy.call_count}",
                            )

                    # Safety check catches both src/lib.rs and tests/int_test.rs, excludes drills/
                    self.assertTrue(
                        any("examples/demo-crate/src/lib.rs:2" in e and "// SAFETY:" in e for e in safety_errors),
                        safety_errors,
                    )
                    self.assertTrue(
                        any("examples/demo-crate/tests/int_test.rs:2" in e and "// SAFETY:" in e for e in safety_errors),
                        safety_errors,
                    )
                    self.assertFalse(
                        any("bad_drill.rs" in e for e in safety_errors),
                        safety_errors,
                    )
                    self.assertFalse(
                        any("OpenAuthVerifier" in e or "RawSecret" in e for e in safety_errors),
                        safety_errors,
                    )

                    # Verifier check catches src/lib.rs only; excludes tests/int_test.rs and drills/
                    self.assertTrue(
                        any("OpenAuthVerifier" in e for e in verifier_errors),
                        verifier_errors,
                    )
                    self.assertTrue(
                        any("RawSecret" in e for e in verifier_errors),
                        verifier_errors,
                    )
                    self.assertFalse(
                        any("TestScopeVerifier" in e or "int_test.rs" in e for e in verifier_errors),
                        verifier_errors,
                    )
                    self.assertFalse(
                        any("DrillVerifier" in e or "bad_drill.rs" in e for e in verifier_errors),
                        verifier_errors,
                    )
                    self.assertFalse(
                        any("// SAFETY:" in e for e in verifier_errors),
                        verifier_errors,
                    )

    def test_resolve_ex_guard_audit_bin_uses_release_and_honors_fresh_env_override(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        release_bin = security_checks.resolve_ex_guard_audit_bin(repo_root)
        self.assertIn("release", release_bin.parts)
        self.assertTrue(release_bin.is_file())

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = pathlib.Path(tmp) / "prebuilt-ex-guard-audit"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            future_ts = time.time() + 60.0
            os.utime(fake_bin, (future_ts, future_ts))

            with mock.patch.dict(os.environ, {"RL_EX_GUARD_AUDIT_BIN": str(fake_bin)}):
                with mock.patch.object(
                    rust_audit.subprocess,
                    "run",
                    side_effect=AssertionError("cargo build must not run for fresh RL_EX_GUARD_AUDIT_BIN"),
                ):
                    resolved = security_checks.resolve_ex_guard_audit_bin(repo_root)
                    self.assertEqual(resolved, fake_bin)

            # Stale override must be rejected by freshness check and fall back to fresh release binary.
            os.utime(fake_bin, (1.0, 1.0))
            with mock.patch.dict(os.environ, {"RL_EX_GUARD_AUDIT_BIN": str(fake_bin)}):
                resolved = security_checks.resolve_ex_guard_audit_bin(repo_root)
                self.assertEqual(resolved, release_bin)

    def test_resolve_ex_guard_audit_bin_caches_source_walk_outside_snapshot(self) -> None:
        from verifier.rust_audit import rust_comment_span

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        release_bin = rust_audit.resolve_ex_guard_audit_bin(repo_root)
        rust_audit.reset_ex_guard_audit_freshness_cache()

        orig_compute = rust_comment_span._compute_ex_guard_audit_src_max_mtime_ns
        walk_count = 0

        def counting_compute(exercises_dir: pathlib.Path) -> int:
            nonlocal walk_count
            walk_count += 1
            return orig_compute(exercises_dir)

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = pathlib.Path(tmp) / "fake-ex-guard-audit"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            future_ts = time.time() + 60.0
            os.utime(fake_bin, (future_ts, future_ts))

            with mock.patch.object(
                rust_comment_span,
                "_compute_ex_guard_audit_src_max_mtime_ns",
                side_effect=counting_compute,
            ):
                with mock.patch.dict(os.environ, {"RL_EX_GUARD_AUDIT_BIN": str(fake_bin)}):
                    for _ in range(10):
                        self.assertEqual(rust_audit.resolve_ex_guard_audit_bin(repo_root), fake_bin)
                self.assertEqual(walk_count, 1)

                # Mutating override to stale must still be rejected without re-walking sources.
                os.utime(fake_bin, (1.0, 1.0))
                with mock.patch.dict(os.environ, {"RL_EX_GUARD_AUDIT_BIN": str(fake_bin)}):
                    self.assertEqual(rust_audit.resolve_ex_guard_audit_bin(repo_root), release_bin)
                self.assertEqual(walk_count, 1)

                # Resetting cache forces a single fresh walk on the next call.
                rust_audit.reset_ex_guard_audit_freshness_cache(repo_root / "exercises")
                with mock.patch.dict(os.environ, {"RL_EX_GUARD_AUDIT_BIN": ""}, clear=False):
                    self.assertEqual(rust_audit.resolve_ex_guard_audit_bin(repo_root), release_bin)
                self.assertEqual(walk_count, 2)

    def test_ex_guard_audit_release_build_is_fast_and_bounds_ast_walker_symbols(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        manifest_path = repo_root / "exercises" / "Cargo.toml"

        started = time.monotonic()
        build = subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--manifest-path",
                str(manifest_path),
                "-p",
                "ex-guard-audit",
                "--bin",
                "ex-guard-audit",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        elapsed = time.monotonic() - started
        self.assertEqual(
            build.returncode,
            0,
            f"release build failed in {elapsed:.1f}s:\n{build.stderr}",
        )
        self.assertLess(
            elapsed,
            60.0,
            f"release build took {elapsed:.1f}s (expected < 60s)",
        )

        release_bin = repo_root / "exercises" / "target" / "release" / "ex-guard-audit"
        self.assertTrue(release_bin.is_file(), f"missing release binary at {release_bin}")

        nm_bin = shutil.which("nm")
        self.assertIsNotNone(nm_bin, "nm must be available to inspect release binary symbols")
        nm_proc = subprocess.run(
            [nm_bin, "-C", "--defined-only", str(release_bin)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(nm_proc.returncode, 0, nm_proc.stderr)

        symbols = nm_proc.stdout.splitlines()
        ast_walker_visit_file = [
            line for line in symbols if re.search(r"AstWalker.*visit_file", line)
        ]
        self.assertLessEqual(
            len(ast_walker_visit_file),
            1,
            "AstWalker::visit_file must not monomorphize per closure; found:\n"
            + "\n".join(ast_walker_visit_file[:20]),
        )

        prod_item_visit = [
            line for line in symbols if re.search(r"ProdItemVisitor.*visit_item", line)
        ]
        self.assertLessEqual(
            len(prod_item_visit),
            1,
            "ProdItemVisitor::visit_item must not monomorphize per closure; found:\n"
            + "\n".join(prod_item_visit[:20]),
        )

        macro_walker_syms = [
            line
            for line in symbols
            if re.search(
                r"::walk_macro_(tokens_from_depth|tokens_owned|parse_stream)(::<|$)",
                line,
            )
            and "::{closure#" not in line
        ]
        self.assertLessEqual(
            len(macro_walker_syms),
            3,
            "Internal macro walkers must not monomorphize per closure; found:\n"
            + "\n".join(macro_walker_syms[:20]),
        )

    def test_part_a_pass_attribution_isolates_safety_and_verifier_errors_across_modes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            src_dir = root / "examples" / "pass-attr" / "src"
            tests_dir = root / "examples" / "pass-attr" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)

            # Case 1: tests/ has documented unsafe AND #[cfg(not(test))].
            # Safety pass must NOT report verifier's cfg_not_test finding in either mode.
            (src_dir / "lib.rs").write_text(
                "pub fn clean() -> u8 { 1 }\n",
                encoding="utf-8",
            )
            (tests_dir / "doc_unsafe_cfg.rs").write_text(
                "#[cfg(not(test))]\n"
                "pub fn guarded_helper() {}\n"
                "pub fn test_helper(p: *const u8) -> u8 {\n"
                "    // SAFETY: test pointer is valid.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )

            standalone_safety: list[str] = []
            security_checks.verify_unsafe_code_governance(root, standalone_safety)
            self.assertEqual(standalone_safety, [], standalone_safety)

            snap1 = RepoSnapshot.build(root)
            snap_safety: list[str] = []
            snap_verifier: list[str] = []
            with use_snapshot(snap1):
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as audit_spy:
                    security_checks.verify_unsafe_code_governance(root, snap_safety)
                    security_checks.verify_verifier_sealing_and_secret_derives(
                        root, snap_verifier
                    )
                    self.assertEqual(audit_spy.call_count, 1)
            self.assertEqual(snap_safety, [], snap_safety)
            self.assertEqual(snap_verifier, [], snap_verifier)

            # Case 2: syntax error in tests/ containing `unsafe` fails closed in safety
            # in BOTH standalone and snapshot modes, while verifier ignores tests/.
            (tests_dir / "broken_unsafe.rs").write_text(
                "pub fn broken(p: *const u8) -> u8 { unsafe { *p \n",
                encoding="utf-8",
            )
            # And src/ has #[cfg(not(test))] + broken_src.rs syntax error -> caught by verifier.
            (src_dir / "cfg_violation.rs").write_text(
                "#[cfg(not(test))]\n"
                "pub fn bad_cfg() {}\n",
                encoding="utf-8",
            )
            (src_dir / "broken_src.rs").write_text(
                "pub fn unclosed( {\n",
                encoding="utf-8",
            )

            standalone_safety2: list[str] = []
            standalone_verifier2: list[str] = []
            security_checks.verify_unsafe_code_governance(root, standalone_safety2)
            security_checks.verify_verifier_sealing_and_secret_derives(
                root, standalone_verifier2
            )

            snap2 = RepoSnapshot.build(root)
            snap_safety2: list[str] = []
            snap_verifier2: list[str] = []
            with use_snapshot(snap2):
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as audit_spy:
                    security_checks.verify_unsafe_code_governance(root, snap_safety2)
                    security_checks.verify_verifier_sealing_and_secret_derives(
                        root, snap_verifier2
                    )
                    self.assertEqual(audit_spy.call_count, 1)

            for mode_name, s_errs, v_errs in (
                ("standalone", standalone_safety2, standalone_verifier2),
                ("snapshot", snap_safety2, snap_verifier2),
            ):
                with self.subTest(mode=mode_name):
                    # Safety fails closed on broken_unsafe.rs, ignores cfg_violation.rs
                    self.assertTrue(
                        any("broken_unsafe.rs" in e for e in s_errs),
                        s_errs,
                    )
                    self.assertFalse(
                        any("cfg_violation.rs" in e for e in s_errs),
                        s_errs,
                    )
                    # Verifier catches src/ cfg_violation.rs and src/ broken_src.rs, ignores tests/
                    self.assertTrue(
                        any("cfg_violation.rs" in e for e in v_errs),
                        v_errs,
                    )
                    self.assertTrue(
                        any("broken_src.rs" in e for e in v_errs),
                        v_errs,
                    )
                    self.assertFalse(
                        any("tests/" in e for e in v_errs),
                        v_errs,
                    )

    def test_full_snapshot_run_spawns_only_via_rust_audit_batch_and_parses_each_rs_once(
        self,
    ) -> None:
        """Full RepoSnapshot run must spawn ex-guard-audit exclusively through
        rust_audit.run_ex_guard_audit_batch (--batch-stdin) and parse each .rs file at most once."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            src_dir = root / "examples" / "unified-crate" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "unified-crate" / "Cargo.toml").write_text(
                '[package]\nname = "unified-crate"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\n"
                "pub async fn bad_io() { let _ = std::fs::read_to_string(\"a\"); }\n"
                "pub fn issue_session_token() -> String { String::new() }\n"
                "#[derive(Zeroize)]\n"
                "pub struct OutboundNonce([u8; 12]);\n"
                "pub struct ReqBuilder<S> { host: Option<String>, _m: core::marker::PhantomData<fn() -> S> }\n"
                "impl<S> ReqBuilder<S> { pub fn build(self) -> String { self.host.unwrap_or_default() } }\n",
                encoding="utf-8",
            )
            (src_dir / "unsafe_mod.rs").write_text(
                "pub fn read_ptr(p: *const u8) -> u8 {\n"
                "    unsafe { *p }\n"
                "}\n"
                "pub trait OpenAuthVerifier { fn ok(&self) -> bool; }\n",
                encoding="utf-8",
            )

            lesson_dir = root / "level-01-foundations"
            lesson_dir.mkdir(parents=True)
            lesson_md = lesson_dir / "01-demo.md"
            lesson_md.write_text(
                "# Demo\n\n"
                "```rust,no_run\n"
                "fn demo(p: *const u8) -> u8 {\n"
                "    unsafe { *p }\n"
                "}\n"
                "```\n",
                encoding="utf-8",
            )

            # Ensure release binary is already built before spying on subprocess.run.
            rust_audit.resolve_ex_guard_audit_bin(root)

            snap = RepoSnapshot.build(root)
            lesson_text = snap.read_text(lesson_md)
            lesson_blocks = core.extract_fenced_blocks(lesson_md, lesson_text)

            real_subprocess_run = subprocess.run
            audit_invocations: list[tuple[list[str], dict[str, object]]] = []

            def _spying_run(cmd, *args, **kwargs):  # type: ignore[no-untyped-def]
                proc = real_subprocess_run(cmd, *args, **kwargs)
                if isinstance(cmd, (list, tuple)) and cmd and "ex-guard-audit" in str(cmd[0]):
                    payload = json.loads(proc.stdout)
                    audit_invocations.append((list(map(str, cmd)), payload))
                return proc

            with use_snapshot(snap):
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    wraps=rust_audit.run_ex_guard_audit_batch,
                ) as batch_spy, mock.patch.object(
                    subprocess, "run", side_effect=_spying_run
                ):
                    rust_audit.prewarm_snapshot_snippets(
                        snap, [b.body for b in lesson_blocks]
                    )

                    safety_errors: list[str] = []
                    verifier_errors: list[str] = []
                    async_errors: list[str] = []
                    builder_errors: list[str] = []
                    issuer_errors: list[str] = []
                    zeroize_errors: list[str] = []
                    md_errors: list[str] = []

                    security_checks.verify_unsafe_code_governance(root, safety_errors)
                    security_checks.verify_verifier_sealing_and_secret_derives(
                        root, verifier_errors
                    )
                    for rs_file in snap.rs_files:
                        security_checks.verify_blocking_in_async_guardrails(
                            snap.read_text(rs_file),
                            rs_file.relative_to(root).as_posix(),
                            async_errors,
                            skip_cfg_test=True,
                        )
                    security_checks.verify_no_option_unwrap_or_default_in_typestate_builders(
                        root, builder_errors, lesson_files=[lesson_md]
                    )
                    security_checks.verify_token_issuer_secret_string_returns(
                        root, issuer_errors
                    )
                    security_checks.verify_invariant_secret_zeroize_guard(
                        root, zeroize_errors
                    )
                    markdown_checks.verify_lesson_code_block_governance(
                        lesson_md, lesson_text, lesson_blocks, root, md_errors
                    )

                    # Every ex-guard-audit spawn went through run_ex_guard_audit_batch (--batch-stdin).
                    self.assertEqual(len(audit_invocations), batch_spy.call_count)
                    self.assertEqual(
                        batch_spy.call_count,
                        2,
                        f"Expected 1 batch for .rs files + 1 batch for prewarmed snippets, got {batch_spy.call_count}",
                    )
                    for cmd, payload in audit_invocations:
                        self.assertEqual(cmd[1:], ["--batch-stdin"])
                        results = payload.get("results", [])
                        parse_calls = payload.get("parse_calls")
                        self.assertIsInstance(parse_calls, int)
                        self.assertLessEqual(
                            parse_calls,
                            len(results),
                            f"Each source must be parsed at most once: parse_calls={parse_calls}, files={len(results)}",
                        )

            # Confirm all 7 audit passes produced their expected findings from the unified batch.
            self.assertTrue(any("unsafe_mod.rs:2" in e for e in safety_errors), safety_errors)
            self.assertTrue(any("OpenAuthVerifier" in e for e in verifier_errors), verifier_errors)
            self.assertTrue(any("bad_io" in e for e in async_errors), async_errors)
            self.assertTrue(any("ReqBuilder" in e for e in builder_errors), builder_errors)
            self.assertTrue(any("issue_session_token" in e for e in issuer_errors), issuer_errors)
            self.assertTrue(any("OutboundNonce" in e for e in zeroize_errors), zeroize_errors)
            self.assertTrue(any("missing" in e or "// SAFETY:" in e for e in md_errors), md_errors)


if __name__ == "__main__":
    unittest.main()
