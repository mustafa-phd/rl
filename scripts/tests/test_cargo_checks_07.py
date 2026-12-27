#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 07)."""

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


class AuthorityPrimitivesBoundaryTests(unittest.TestCase):
    def _write(self, root: pathlib.Path, rel: str, content: str) -> pathlib.Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _seed_valid_repo(self, root: pathlib.Path) -> None:
        self._write(
            root,
            "examples/authority-primitives/Cargo.toml",
            '[package]\nname = "authority-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
        )
        self._write(
            root,
            "examples/level-05-web-db/Cargo.toml",
            '[package]\nname = "level-05-web-db"\nversion = "0.1.0"\n'
            '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
        )
        self._write(
            root,
            "examples/level-06-web-security/Cargo.toml",
            '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\n'
            '[dependencies]\nauthority-primitives = { path = "../authority-primitives" }\n',
        )
        self._write(
            root,
            "examples/level-05-web-db/src/grpc_web.rs",
            "use authority_primitives::CorsAllowOrigin;\n"
            "pub fn validate_grpc_web_cors() { let _ = CorsAllowOrigin::Wildcard; }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/modern_auth/webauthn.rs",
            "use authority_primitives::{HttpOrigin, OwnedAuthority};\n"
            "pub struct WebAuthnVerifier { expected_origin: OwnedAuthority<HttpOrigin> }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
            "use authority_primitives::HttpsIssuer;\n"
            "struct PendingOAuthState { expected_issuer: Option<HttpsIssuer> }\n",
        )
        self._write(
            root,
            "examples/level-06-web-security/src/auth/email.rs",
            "pub fn parse(domain: &str) -> bool { authority_primitives::is_valid_dns_name(domain) }\n",
        )
        self._write(
            root,
            "exercises/ex-05-web-db/src/grpc_web.rs",
            'pub enum GrpcWebError { InvalidAllowOrigin(String) }\n'
            '// tests: "null", "javascript:alert(1)"\n',
        )

    def test_passes_when_all_boundaries_use_authority_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, errors)
            self.assertEqual(errors, [])

    def test_ex05_grpc_web_cors_contract_supports_sibling_grpc_web_tests_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            self._write(
                root,
                "exercises/ex-05-web-db/src/grpc_web.rs",
                "pub enum GrpcWebError { InvalidAllowOrigin(String) }\n"
                '#[cfg(test)]\n#[path = "grpc_web_tests.rs"]\nmod tests;\n',
            )
            self._write(
                root,
                "exercises/ex-05-web-db/src/grpc_web_tests.rs",
                '#[test]\nfn rejects_bad_origins() { let _ = ["", "null", "javascript:alert(1)"]; }\n',
            )
            ok_errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Dropping "javascript:alert(1)" from sibling test file must still fail closed.
            self._write(
                root,
                "exercises/ex-05-web-db/src/grpc_web_tests.rs",
                '#[test]\nfn rejects_bad_origins() { let _ = ["", "null"]; }\n',
            )
            bad_errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("exercises/ex-05-web-db/src/grpc_web.rs", bad_errors[0])

        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_authority_primitives_boundaries(real_root, real_errors)
        self.assertEqual(real_errors, [])

    def test_detects_missing_dep_and_raw_string_origin_issuer_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_valid_repo(root)
            # 1. Missing authority-primitives dependency in level-05-web-db
            self._write(
                root,
                "examples/level-05-web-db/Cargo.toml",
                '[package]\nname = "level-05-web-db"\nversion = "0.1.0"\n[dependencies]\n',
            )
            # 2. Raw-string CORS check regression
            self._write(
                root,
                "examples/level-05-web-db/src/grpc_web.rs",
                'pub fn validate_grpc_web_cors(origin: &str) -> bool { origin.trim() != "*" }\n',
            )
            # 3. Raw-string WebAuthn expected_origin regression
            self._write(
                root,
                "examples/level-06-web-security/src/modern_auth/webauthn.rs",
                "pub struct WebAuthnVerifier { expected_origin: String }\n",
            )
            # 4. Raw-string OAuth expected_issuer regression
            self._write(
                root,
                "examples/level-06-web-security/src/modern_auth/oauth_mixup.rs",
                "struct PendingOAuthState { expected_issuer: String }\n",
            )
            # 5. Hand-rolled DNS check regression in email.rs
            self._write(
                root,
                "examples/level-06-web-security/src/auth/email.rs",
                "pub fn parse(domain: &str) -> bool { domain.split('.').all(|l| !l.is_empty()) }\n",
            )
            # 6. Weak ex-05 CORS contract regression
            self._write(
                root,
                "exercises/ex-05-web-db/src/grpc_web.rs",
                "pub enum GrpcWebError { WildcardWithCredentials }\n",
            )

            errors: list[str] = []
            verify_course.verify_authority_primitives_boundaries(root, errors)
            joined = "\n".join(errors)
            self.assertIn("examples/level-05-web-db/Cargo.toml", joined)
            self.assertIn("examples/level-05-web-db/src/grpc_web.rs", joined)
            self.assertIn("examples/level-06-web-security/src/modern_auth/webauthn.rs", joined)
            self.assertIn("examples/level-06-web-security/src/modern_auth/oauth_mixup.rs", joined)
            self.assertIn("examples/level-06-web-security/src/auth/email.rs", joined)
            self.assertIn("exercises/ex-05-web-db/src/grpc_web.rs", joined)
            self.assertGreaterEqual(len(errors), 6, errors)

class TestBlockingInAsyncAndParallelRustc(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, info: str, body: str, line_no: int = 10) -> verify_course.CodeBlock:
        return verify_course.CodeBlock(
            file_path=root / "level-03-tooling-errors-testing-macros" / "02-error-engineering.md",
            line_no=line_no,
            info=info,
            body=body,
            fence_len=3,
        )

    def test_blocking_in_async_guardrails_rejects_blocking_and_allows_exemptions(self) -> None:
        root = pathlib.Path("/tmp")

        # 1. Positive external async fn calling std::fs::read_to_string must fail
        bad_fs = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn load_policy() -> std::io::Result<String> {\n"
            '    std::fs::read_to_string("policy.toml")\n'
            "}\n",
        )
        errors: list[str] = []
        verify_course.verify_security_drift_guardrails(bad_fs, root, errors)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("std::fs::*", errors[0])

        # 2. Positive async fn calling std::thread::sleep and std::net::TcpListener must fail
        bad_sleep_tcp = self._make_block(
            root,
            "rust",
            "pub async fn bad_worker() {\n"
            "    std::thread::sleep(std::time::Duration::from_millis(5));\n"
            '    let _ = std::net::TcpListener::bind("127.0.0.1:0");\n'
            "}\n",
        )
        errors_multi: list[str] = []
        verify_course.verify_security_drift_guardrails(bad_sleep_tcp, root, errors_multi)
        self.assertEqual(len(errors_multi), 2, errors_multi)
        self.assertTrue(any("std::thread::sleep" in e for e in errors_multi), errors_multi)
        self.assertTrue(any("std::net::Tcp*" in e for e in errors_multi), errors_multi)

        # 3. Async Tokio equivalents (tokio::fs / tokio::net::TcpListener) must pass
        good_tokio = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn serve_with_drain() -> std::io::Result<()> {\n"
            '    let _cfg = tokio::fs::read_to_string("policy.toml").await?;\n'
            '    let _listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;\n'
            "    Ok(())\n"
            "}\n",
        )
        errors_good: list[str] = []
        verify_course.verify_security_drift_guardrails(good_tokio, root, errors_good)
        self.assertEqual(errors_good, [])

        # 4. Blocking calls inside spawn_blocking closures must pass
        good_spawn_blocking = self._make_block(
            root,
            "rust",
            "// [خارجي: يتطلب حزم tokio]\n"
            "async fn load_in_pool() -> std::io::Result<String> {\n"
            "    tokio::task::spawn_blocking(|| {\n"
            "        std::thread::sleep(std::time::Duration::from_millis(1));\n"
            '        std::fs::read_to_string("policy.toml")\n'
            "    }).await.unwrap()\n"
            "}\n",
        )
        errors_pool: list[str] = []
        verify_course.verify_security_drift_guardrails(good_spawn_blocking, root, errors_pool)
        self.assertEqual(errors_pool, [])

        # 5. Intentional negative demos (// ❌ and compile_fail) must remain exempt
        neg_comment = self._make_block(
            root,
            "rust",
            "// ❌ حظر الخيط داخل async fn\n"
            "async fn bad_demo() {\n"
            "    std::thread::sleep(std::time::Duration::from_secs(1));\n"
            "}\n",
        )
        neg_compile_fail = self._make_block(
            root,
            "rust,compile_fail,E0308",
            "async fn bad_compile_fail() {\n"
            '    let _ = std::fs::read_to_string("policy.toml");\n'
            "}\n",
        )
        errors_exempt: list[str] = []
        verify_course.verify_security_drift_guardrails(neg_comment, root, errors_exempt)
        verify_course.verify_security_drift_guardrails(neg_compile_fail, root, errors_exempt)
        self.assertEqual(errors_exempt, [])

    def test_skip_compile_invokes_zero_rustc_subprocesses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Minimal valid layout with an exercise crate that has a drill and a string literal
            drills_dir = root / "exercises" / "ex-01-demo" / "drills"
            src_dir = root / "exercises" / "ex-01-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_demo.rs").write_text(
                "//! E0382\nfn demo_drill_fn() { let s = String::new(); drop(s); println!(\"{s}\"); }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                'pub const FIXTURE: &str = "fn demo_drill_fn() {} fn main() { demo_drill_fn(); }";\n',
                encoding="utf-8",
            )

            real_run = verify_course.subprocess.run
            invoked_bins: list[str] = []

            def spy_run(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd:
                    invoked_bins.append(pathlib.Path(str(cmd[0])).name)
                return real_run(cmd, *args, **kwargs)

            with unittest.mock.patch.object(
                verify_course.subprocess, "run", side_effect=spy_run
            ):
                errors: list[str] = []
                verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(
                    root, errors, skip_compile=True
                )
                rustc_calls = [b for b in invoked_bins if b in ("rustc", "cargo")]
                self.assertEqual(rustc_calls, [], invoked_bins)
                self.assertEqual(errors, [])

    def test_parallel_exercise_drills_preserve_deterministic_error_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            work = root / "work"
            work.mkdir()
            drills_dir = root / "exercises" / "ex-01-demo" / "drills"
            drills_dir.mkdir(parents=True)
            # Three drills that all unexpectedly compile cleanly so each produces an error
            for idx in (1, 2, 3):
                (drills_dir / f"0{idx}_clean.rs").write_text(
                    "//! E0382\nfn main() {}\n",
                    encoding="utf-8",
                )

            stats = verify_course.Stats()
            errors: list[str] = []
            verify_course.verify_exercise_drills(root, work, stats, errors, verbose=False)
            self.assertEqual(len(errors), 3, errors)
            self.assertIn("01_clean.rs:1:", errors[0])
            self.assertIn("02_clean.rs:1:", errors[1])
            self.assertIn("03_clean.rs:1:", errors[2])

class TestWave3CargoGuardrails(unittest.TestCase):
    def test_bincode_ban_manifests_rejects_direct_and_renamed_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ok_manifest = root / "examples" / "demo-ok" / "Cargo.toml"
            ok_manifest.parent.mkdir(parents=True)
            ok_manifest.write_text(
                '[package]\nname = "demo-ok"\nversion = "0.1.0"\n\n'
                '[dependencies]\npostcard = "1"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bincode_ban_manifests(root, errors)
            self.assertEqual(errors, [])

            bad_ex = root / "examples" / "demo-bad" / "Cargo.toml"
            bad_ex.parent.mkdir(parents=True)
            bad_ex.write_text(
                '[package]\nname = "demo-bad"\nversion = "0.1.0"\n\n'
                '[dependencies]\nbincode = "1.3"\n',
                encoding="utf-8",
            )
            bad_exercise = root / "exercises" / "ex-demo" / "Cargo.toml"
            bad_exercise.parent.mkdir(parents=True)
            bad_exercise.write_text(
                '[package]\nname = "ex-demo"\nversion = "0.1.0"\n\n'
                '[dev-dependencies]\nlegacy = { package = "bincode", version = "2" }\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_bincode_ban_manifests(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("examples/demo-bad/Cargo.toml" in e for e in errors))
            self.assertTrue(any("exercises/ex-demo/Cargo.toml" in e for e in errors))

    def test_split_debuginfo_requires_debug_in_toml_blocks_and_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Positive: debug = true + split-debuginfo = "packed", plus commented alternative and anti-pattern
            good_md = (
                "```toml\n"
                "[profile.release]\n"
                "debug = true\n"
                'split-debuginfo = "packed"\n'
                "```\n\n"
                "```toml\n"
                "[profile.release]\n"
                '# split-debuginfo = "packed"\n'
                "```\n\n"
                "```toml\n"
                "# ❌ مثال خاطئ مقصود\n"
                "[profile.release]\n"
                'split-debuginfo = "packed"\n'
                "```\n"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, good_md)
            errors: list[str] = []
            verify_course.verify_toml_block_split_debuginfo(lesson, blocks, root, errors)
            self.assertEqual(errors, [])

            # Negative: packed without debug, and unpacked with debug = false
            bad_md = (
                "```toml\n"
                "[profile.release]\n"
                'lto = "thin"\n'
                'split-debuginfo = "packed"\n'
                "```\n\n"
                "```toml\n"
                "[profile.release]\n"
                "debug = false\n"
                'split-debuginfo = "unpacked"\n'
                "```\n"
            )
            bad_blocks = verify_course.extract_fenced_blocks(lesson, bad_md)
            errors = []
            verify_course.verify_toml_block_split_debuginfo(lesson, bad_blocks, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("split-debuginfo" in e for e in errors))

            # Manifest check: missing debug fails, adding debug = "line-tables-only" passes
            ws_manifest = root / "examples" / "Cargo.toml"
            ws_manifest.parent.mkdir(parents=True)
            ws_manifest.write_text(
                "[workspace]\nmembers = []\n\n"
                "[profile.release]\n"
                'split-debuginfo = "packed"\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_manifest_split_debuginfo(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("examples/Cargo.toml", errors[0])

            ws_manifest.write_text(
                "[workspace]\nmembers = []\n\n"
                "[profile.release]\n"
                'debug = "line-tables-only"\n'
                'split-debuginfo = "packed"\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_manifest_split_debuginfo(root, errors)
            self.assertEqual(errors, [])

    def test_protocol_struct_encapsulation_passes_real_repo_and_catches_regressions(
        self,
    ) -> None:
        # Positive: real repo passes for EntityTag, EntityTagRef, JwkEntry, StoredPasskey, GrpcWebCorsPolicy
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_protocol_struct_encapsulation(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rest = root / "examples" / "level-05-web-db" / "src" / "rest_patterns.rs"
            jwks = root / "examples" / "level-05-web-db" / "src" / "auth" / "jwks.rs"
            grpc = root / "examples" / "level-05-web-db" / "src" / "grpc_web.rs"
            webauthn = (
                root / "examples" / "level-06-web-security" / "src" / "modern_auth" / "webauthn.rs"
            )
            for p in (rest, jwks, grpc, webauthn):
                p.parent.mkdir(parents=True, exist_ok=True)

            # Positive synthetic structs with private fields + compile_fail,E0451 doctests
            rest.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = EntityTag { weak: false, tag: String::new() };\n"
                "/// ```\n"
                "#[derive(Debug)]\n"
                "pub struct EntityTag { weak: bool, tag: String }\n\n"
                "/// ```compile_fail,E0451\n"
                '/// let _ = EntityTagRef { weak: false, tag: "" };\n'
                "/// ```\n"
                "#[derive(Debug)]\n"
                "pub struct EntityTagRef<'a> { weak: bool, tag: &'a str }\n",
                encoding="utf-8",
            )
            jwks.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = JwkEntry { kid: String::new() };\n"
                "/// ```\n"
                "pub struct JwkEntry { kid: String }\n",
                encoding="utf-8",
            )
            grpc.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = GrpcWebCorsPolicy { allow_credentials: false };\n"
                "/// ```\n"
                "pub struct GrpcWebCorsPolicy { allow_credentials: bool }\n",
                encoding="utf-8",
            )
            webauthn.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = StoredPasskey { owner_user_id: 1 };\n"
                "/// ```\n"
                "pub struct StoredPasskey { owner_user_id: u64 }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_protocol_struct_encapsulation(root, errors)
            self.assertEqual(errors, [])

            # Negative: expose `pub` field on JwkEntry and drop compile_fail,E0451 doctest on StoredPasskey
            jwks.write_text(
                "/// ```compile_fail,E0451\n"
                "/// let _ = JwkEntry { kid: String::new() };\n"
                "/// ```\n"
                "pub struct JwkEntry { pub kid: String }\n",
                encoding="utf-8",
            )
            webauthn.write_text(
                "/// Plain doc without E0451 doctest.\n"
                "pub struct StoredPasskey { owner_user_id: u64 }\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_protocol_struct_encapsulation(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("JwkEntry" in e and "fields private" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("StoredPasskey" in e and "compile_fail,E0451" in e for e in errors),
                errors,
            )

if __name__ == "__main__":
    unittest.main()
