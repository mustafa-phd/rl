#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 10)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestWave2B1ExternalExecutionAndCompileFail(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def test_external_test_executes_assertions_and_decrements_skipped(self) -> None:
        pass_block = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=10,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n\n"
                "#[test]\n"
                "fn compact_inline_ok() {\n"
                '    let s = CompactString::new("rust");\n'
                "    assert_eq!(s.len(), 4);\n"
                "}\n"
            ),
        )
        fail_block = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=25,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n\n"
                "#[test]\n"
                "fn compact_assertion_fails() {\n"
                '    let s = CompactString::new("rust");\n'
                "    assert_eq!(s.len(), 999);\n"
                "}\n"
            ),
        )
        stats = verify_course.Stats(skipped=1)
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [pass_block],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                stats,
                errors,
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)
        self.assertEqual(stats.skipped, 0)

        fail_stats = verify_course.Stats(skipped=1)
        fail_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [fail_block],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                fail_stats,
                fail_errors,
            )
        self.assertTrue(
            any("test execution failed" in e for e in fail_errors),
            fail_errors,
        )

    def test_external_compile_fail_enforces_expected_error_code(self) -> None:
        good_cf = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=40,
            fence_len=3,
            info="rust,compile_fail",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "// ❌ E0308\n"
                "use compact_str::CompactString;\n"
                'pub fn bad() -> u32 { CompactString::new("x") }\n'
            ),
        )
        bad_cf = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-08-performance-simd-and-profiling" / "05-demo.md",
            line_no=50,
            fence_len=3,
            info="rust,compile_fail",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "// ❌ E0308\n"
                "use compact_str::CompactString;\n"
                'pub fn actually_ok() -> usize { CompactString::new("x").len() }\n'
            ),
        )
        stats = verify_course.Stats(skipped=1)
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [good_cf],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                stats,
                errors,
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, 1)
        self.assertEqual(stats.skipped, 0)

        bad_stats = verify_course.Stats(skipped=1)
        bad_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [bad_cf],
                self.REPO_ROOT,
                pathlib.Path(tmp),
                bad_stats,
                bad_errors,
            )
        self.assertTrue(
            any("unexpectedly compiled" in e for e in bad_errors),
            bad_errors,
        )

class TestWave2DVerifierHardening(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def _seed_auth_lessons(self, root: pathlib.Path, const_val: int = 30) -> None:
        l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
        l61 = root / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md"
        l92b = (
            root
            / "level-09-networking-crypto-and-pqc"
            / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
        )
        for p in (l53, l61, l92b):
            p.parent.mkdir(parents=True, exist_ok=True)
        l53.write_text(
            f"Cancel-Safety + Single-Flight\nDEFAULT_JWT_MAX_LEEWAY_SECS = {const_val}\n"
            "PAE [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n"
            "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
            encoding="utf-8",
        )
        l61.write_text(
            "| Attack | Mitigation |\n|---|---|\n| alg=none | pin alg |\n| kid | allowlist |\n| jku | https |\n"
            "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
            "[9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n",
            encoding="utf-8",
        )
        l92b.write_text(
            "| Feature | JWT | PASETO |\n|---|---|---|\n| Alg | Header | Versioned |\n"
            "```rust,no_run\nfn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
            "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
            "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
            encoding="utf-8",
        )

    def test_canonical_auth_ownership_scans_jwt_dir_and_fails_loud_when_missing_or_empty(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_auth_lessons(root, const_val=30)

            # 1) Missing examples/token-primitives/src/jwt/ fails loud.
            missing_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, missing_errs)
            self.assertTrue(
                any("missing directory" in e for e in missing_errs),
                missing_errs,
            )

            # 2) Directory exists but zero constants match _TOKEN_PRIM_CONST_RE fails loud.
            jwt_dir = root / "examples" / "token-primitives" / "src" / "jwt"
            jwt_dir.mkdir(parents=True)
            (jwt_dir / "mod.rs").write_text("// no constants here\n", encoding="utf-8")
            empty_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, empty_errs)
            self.assertTrue(
                any("zero constants matched" in e for e in empty_errs),
                empty_errs,
            )

            # 3) Matching constant across split files passes; drifted value fails.
            (jwt_dir / "mod.rs").write_text(
                "pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;\n",
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, ok_errs)
            self.assertFalse(
                any("drifts from" in e or "missing directory" in e or "zero constants" in e for e in ok_errs),
                ok_errs,
            )

            self._seed_auth_lessons(root, const_val=99)
            drift_errs: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, drift_errs)
            self.assertTrue(
                any("drifts from examples/token-primitives/src/jwt/" in e for e in drift_errs),
                drift_errs,
            )

    def test_external_bin_execution_helper_skips_servers_trybuild_and_allowlist(self) -> None:
        from verifier.cargo_checks import (
            _EXT_IDENT_RE,
            _should_execute_external_bin,
        )
        from verifier.rust_audit import lex_rust2024_via_audit

        def _check(body: str) -> bool:
            block = verify_course.CodeBlock(
                file_path=self.REPO_ROOT / "level-09-networking-crypto-and-pqc" / "02-demo.md",
                line_no=10,
                fence_len=3,
                info="rust",
                body=body,
            )
            masked = lex_rust2024_via_audit(body).masked_code
            idents = set(_EXT_IDENT_RE.findall(masked))
            return _should_execute_external_bin(
                block, "level-09-networking-crypto-and-pqc/02-demo.md", masked, idents
            )

        self.assertTrue(_check("use subtle::ConstantTimeEq;\nfn main() { assert!(bool::from(1u8.ct_eq(&1u8))); }\n"))
        self.assertFalse(_check("fn main() { let _ = tokio::net::TcpListener::bind(\"127.0.0.1:0\"); }\n"))
        self.assertFalse(_check("fn main() { axum::serve(listener, app); }\n"))
        self.assertFalse(_check("fn main() { Server::builder().serve(addr); }\n"))
        self.assertFalse(_check("use trybuild::TestCases;\nfn main() { let _ = TestCases::new(); }\n"))

    def test_external_bin_execution_runs_and_catches_runtime_panic(self) -> None:
        ok_bin = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-09-networking-crypto-and-pqc" / "02-demo.md",
            line_no=18,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب subtle]\n"
                "use subtle::ConstantTimeEq;\n"
                "fn main() { assert!(bool::from(b\"ok\".ct_eq(b\"ok\"))); }\n"
            ),
        )
        panic_bin = verify_course.CodeBlock(
            file_path=self.REPO_ROOT / "level-09-networking-crypto-and-pqc" / "02-demo.md",
            line_no=30,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب subtle]\n"
                "use subtle::ConstantTimeEq;\n"
                "fn main() { assert!(bool::from(b\"a\".ct_eq(b\"b\"))); }\n"
            ),
        )
        ok_stats = verify_course.Stats(skipped=1)
        ok_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [ok_bin], self.REPO_ROOT, pathlib.Path(tmp), ok_stats, ok_errors
            )
        self.assertEqual(ok_errors, [])
        self.assertEqual(ok_stats.external_ok, 1)

        bad_stats = verify_course.Stats(skipped=1)
        bad_errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [panic_bin], self.REPO_ROOT, pathlib.Path(tmp), bad_stats, bad_errors
            )
        self.assertTrue(
            any("external-crate bin execution failed" in e for e in bad_errors),
            bad_errors,
        )

class TestWave3BSeat2CargoHardening(unittest.TestCase):
    def test_ast_crate_root_detection_avoids_submodule_and_local_var_false_positives(self) -> None:
        from verifier.cargo_checks import _has_unavailable_external_crate

        # Workspace submodule paths (aead::*, hkdf::Prk) must not be treated as unavailable crates
        ws_submod = (
            "use level_09_crypto_pqc::{aead::*, hkdf::Prk};\n"
            "fn demo() { let _ = 1; }\n"
        )
        self.assertFalse(
            _has_unavailable_external_crate(
                ws_submod, available_externs={"level_09_crypto_pqc"}
            )
        )

        # Local identifier named `cookie` must not trigger external-crate skipping
        local_var = "fn demo() { let cookie = 1; let _ = cookie; }\n"
        self.assertFalse(
            _has_unavailable_external_crate(local_var, available_externs=set())
        )

        # Dynamic `tokio_uring`: skipped when absent, compiled when available
        uring_code = "use tokio_uring::fs::File;\nfn demo() {}\n"
        self.assertTrue(
            _has_unavailable_external_crate(uring_code, available_externs=set())
        )
        self.assertFalse(
            _has_unavailable_external_crate(
                uring_code, available_externs={"tokio_uring"}
            )
        )

        # Host-verified Level 10 `aya_ebpf`: compiled when available in harness, skipped when absent
        ebpf_code = "use aya_ebpf::macros::xdp;\nfn demo() {}\n"
        self.assertFalse(
            _has_unavailable_external_crate(ebpf_code, available_externs={"aya_ebpf"})
        )
        self.assertTrue(
            _has_unavailable_external_crate(ebpf_code, available_externs=set())
        )

        # Host-impossible crates are always skipped
        kani_code = "use kani::any;\nfn demo() {}\n"
        self.assertTrue(
            _has_unavailable_external_crate(kani_code, available_externs={"kani"})
        )

    def test_external_compile_fail_requires_error_code_unless_uncoded_marker_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "01-demo.md"
            md.parent.mkdir(parents=True)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n', encoding="utf-8"
            )
            tmp_dir = root / "build"
            tmp_dir.mkdir()

            uncoded_no_marker = verify_course.CodeBlock(
                file_path=md,
                line_no=10,
                end_line=15,
                fence_len=3,
                info="rust",
                body=(
                    '// [خارجي: يتطلب serde = "1"]\n'
                    "// ❌ يجب أن يفشل في وقت الترجمة\n"
                    "fn demo() { let x: i32 = \"bad\"; }\n"
                ),
            )
            uncoded_with_marker = verify_course.CodeBlock(
                file_path=md,
                line_no=20,
                end_line=26,
                fence_len=3,
                info="rust",
                body=(
                    "<!-- verify: uncoded-compile-fail -->\n"
                    '// [خارجي: يتطلب serde = "1"]\n'
                    "// ❌ يجب أن يفشل في وقت الترجمة\n"
                    "fn demo() { let x: i32 = \"bad\"; }\n"
                ),
            )
            stats = verify_course.Stats(skipped=2)
            errors: list[str] = []
            with mock.patch.object(
                verify_course._cargo_checks,
                "resolve_examples_workspace_externs",
                return_value=({"serde": root / "libserde.rlib"}, []),
            ):
                verify_course.verify_external_rust_blocks(
                    [uncoded_no_marker, uncoded_with_marker],
                    root,
                    tmp_dir,
                    stats,
                    errors,
                )
            self.assertTrue(
                any("01-demo.md:10" in e and "E0xxx" in e for e in errors),
                errors,
            )
            self.assertFalse(any("01-demo.md:20" in e for e in errors), errors)

    def test_level07_miri_pure_stdlib_ub_demo_compiles_positive_norun(self) -> None:
        md = pathlib.Path("level-07-unsafe-ffi-and-memory-model/04-custom-allocators-and-miri.md")
        block = verify_course.CodeBlock(
            file_path=md,
            line_no=12,
            end_line=20,
            fence_len=3,
            info="rust",
            body=(
                "// [أداة: يتطلب Miri (cargo +nightly miri run)]\n"
                "fn main() {\n"
                "    // ❌ UB يكتشفه Miri عند التشغيل\n"
                "    let mut x = 10;\n"
                "    let p: *mut i32 = &mut x;\n"
                "    unsafe { *p = 20; }\n"
                "}\n"
            ),
        )
        self.assertTrue(verify_course.is_miri_compile_only_tool_block(block))
        self.assertFalse(verify_course.should_skip_block(block))
        expectation, crate_kind = verify_course.classify_block(block)
        self.assertEqual(expectation, "positive_norun")
        self.assertEqual(crate_kind, "bin")

    def test_external_rust_blocks_pass1_includes_optional_non_workspace_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            md.parent.mkdir(parents=True)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n', encoding="utf-8"
            )
            tmp_dir = root / "build"
            tmp_dir.mkdir()

            hkdf_block = verify_course.CodeBlock(
                file_path=md,
                line_no=10,
                end_line=15,
                fence_len=3,
                info="rust",
                body=(
                    '// [خارجي: يتطلب hkdf = "0.12"]\n'
                    "use hkdf::Hkdf;\n"
                    "pub fn demo() { let _ = core::mem::size_of::<Hkdf<u8>>(); }\n"
                ),
            )
            stats = verify_course.Stats(skipped=1)
            errors: list[str] = []
            with (
                mock.patch.object(
                    verify_course._cargo_checks,
                    "resolve_examples_workspace_externs",
                    return_value=({"hkdf": str(root / "libhkdf.rlib")}, ()),
                ) as mock_resolve,
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks._compile_one_external_block",
                    return_value=(1, None, None),
                ) as mock_compile,
            ):
                verify_course.verify_external_rust_blocks(
                    [hkdf_block],
                    root,
                    tmp_dir,
                    stats,
                    errors,
                )
            self.assertEqual(errors, [])
            self.assertTrue(mock_resolve.called)
            self.assertTrue(mock_compile.called)
            self.assertEqual(stats.external_ok, 1)

    def test_external_lib_uncalled_assertion_guard_rejects_private_demos_and_allows_exemptions(
        self,
    ) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        md = repo_root / "level-08-performance-profiling-simd" / "03-demo.md"
        uncalled_assert_lib = verify_course.CodeBlock(
            file_path=md, line_no=10, fence_len=3, info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n"
                "fn demo_uncalled() {\n"
                '    assert_eq!(CompactString::new("ok").len(), 2);\n'
                "}\n"
            ),
        )
        comment_and_string_lib = verify_course.CodeBlock(
            file_path=md, line_no=25, fence_len=3, info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n"
                "fn helper() -> CompactString {\n"
                "    // assert_eq!(1, 2);\n"
                '    CompactString::new("assert!(false)")\n'
                "}\n"
            ),
        )
        pub_precondition_lib = verify_course.CodeBlock(
            file_path=md, line_no=40, fence_len=3, info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n"
                "pub fn checked_tag(s: &str) -> CompactString {\n"
                "    assert!(!s.is_empty());\n"
                "    CompactString::new(s)\n"
                "}\n"
            ),
        )
        plain_lib = verify_course.CodeBlock(
            file_path=md, line_no=55, fence_len=3, info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n"
                "pub struct Tag(CompactString);\n"
            ),
        )
        runnable_bin = verify_course.CodeBlock(
            file_path=md, line_no=70, fence_len=3, info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n"
                "fn main() {\n"
                '    assert_eq!(CompactString::new("ok").len(), 2);\n'
                "}\n"
            ),
        )
        runnable_test = verify_course.CodeBlock(
            file_path=md, line_no=85, fence_len=3, info="rust",
            body=(
                "// [خارجي: يتطلب compact_str]\n"
                "use compact_str::CompactString;\n"
                "#[test]\n"
                "fn ok_test() {\n"
                '    assert_ne!(CompactString::new("ok").len(), 0);\n'
                "}\n"
            ),
        )

        fail_stats, fail_errors = verify_course.Stats(skipped=1), []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                [uncalled_assert_lib], repo_root, pathlib.Path(tmp), fail_stats, fail_errors,
            )
        self.assertTrue(
            any(
                "unexecuted assertion(s)" in e
                and "demo_uncalled" in e
                and "fn main()" in e
                and "#[test]" in e
                for e in fail_errors
            ),
            fail_errors,
        )
        self.assertEqual(fail_stats.external_ok, 0)

        pass_blocks = [
            comment_and_string_lib, pub_precondition_lib, plain_lib, runnable_bin, runnable_test,
        ]
        ok_stats, ok_errors = verify_course.Stats(skipped=len(pass_blocks)), []
        with tempfile.TemporaryDirectory() as tmp:
            verify_course.verify_external_rust_blocks(
                pass_blocks, repo_root, pathlib.Path(tmp), ok_stats, ok_errors,
            )
        self.assertEqual(ok_errors, [])
        self.assertEqual(ok_stats.external_ok, len(pass_blocks))


if __name__ == "__main__":
    unittest.main()
