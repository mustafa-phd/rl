#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 04)."""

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


class TestConsolidatedStdlibParserGuardrailsPart1(unittest.TestCase):
    """Regression tests for all 6 consolidated stdlib-parser guardrail subsystems."""

    def test_safety_comment_on_assignment_line_passes_without_false_positive(self) -> None:
        src = (
            "pub fn ok(p: *const u8) -> u8 {\n"
            "    let a = // SAFETY: pointer is aligned and valid for read.\n"
            "        unsafe { *p };\n"
            "    let b = /* SAFETY: pointer is non-null and initialized. */\n"
            "        unsafe { *p };\n"
            "    a.wrapping_add(b)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text("mod oneshot;\n", encoding="utf-8")
            (loom_src / "oneshot.rs").write_text(src, encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_safety_comment_rejects_same_line_piggybacking_and_prior_literals(self) -> None:
        bypass_cases = {
            "two_unsafe_same_line_semicolon": (
                "pub fn f(p: *const u8, q: *const u8) -> u8 {\n"
                "    // SAFETY: first dereference is sound.\n"
                "    let a = unsafe { *p }; let b = unsafe { *q };\n"
                "    a.wrapping_add(b)\n"
                "}\n"
            ),
            "two_unsafe_same_line_tuple": (
                "pub fn f(p: *const u8, q: *const u8) -> (u8, u8) {\n"
                "    // SAFETY: first dereference is sound.\n"
                "    (unsafe { *p }, unsafe { *q })\n"
                "}\n"
            ),
            "prior_statement_same_line": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    // SAFETY: supposedly covers next line.\n"
                "    let _ = 1u8; unsafe { *p }\n"
                "}\n"
            ),
            "prior_string_literal_same_line": (
                "pub fn f(p: *const u8) -> usize {\n"
                "    // SAFETY: supposedly covers next line.\n"
                '    let _ = "abc".len() + unsafe { *p as usize };\n'
                "    0\n"
                "}\n"
            ),
        }
        for name, src in bypass_cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    loom_src = root / "examples" / "level-04-loom" / "src"
                    loom_src.mkdir(parents=True)
                    (loom_src / "lib.rs").write_text("mod oneshot;\n", encoding="utf-8")
                    (loom_src / "oneshot.rs").write_text(src, encoding="utf-8")
                    (root / "examples" / "Cargo.toml").write_text(
                        '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    verify_course.verify_unsafe_code_governance(root, errors)
                    self.assertEqual(
                        len(errors),
                        1,
                        f"Expected piggybacking case {name!r} to report 1 error, got {errors}",
                    )
                    self.assertIn("// SAFETY:", errors[0])

    def test_typestate_where_clause_catches_bypass_and_accepts_sealed(self) -> None:
        bad_where_code = (
            "use core::marker::PhantomData;\n"
            "pub struct Draft;\n"
            "pub struct Session<S>\n"
            "where\n"
            "    S: Copy,\n"
            "{\n"
            "    pub secret: u32,\n"
            "    _state: PhantomData<S>,\n"
            "}\n"
            "impl Session<Draft> where Draft: Copy {\n"
            "    pub fn new() -> Self { Self { secret: 1, _state: PhantomData } }\n"
            "}\n"
        )
        bad_errors: list[str] = []
        verify_course._security_checks._verify_typestate_code(
            bad_where_code,
            "level-02/demo.md:1",
            bad_errors,
            require_inline_mod=True,
            check_sealed_unit_markers=True,
        )
        self.assertTrue(any("`mod` boundary" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("`pub` fields" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("PhantomData<fn() ->" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("`mod sealed`" in e for e in bad_errors), bad_errors)

        good_where_code = (
            "mod session {\n"
            "    use core::marker::PhantomData;\n"
            "    mod sealed {\n"
            "        pub trait Sealed {}\n"
            "        impl Sealed for super::Active {}\n"
            "    }\n"
            "    pub struct Active(());\n"
            "    pub struct Session<S>\n"
            "    where\n"
            "        S: sealed::Sealed,\n"
            "    {\n"
            "        secret: u32,\n"
            "        _state: PhantomData<fn() -> S>,\n"
            "    }\n"
            "    impl Session<Active> where Active: sealed::Sealed {\n"
            "        pub fn new() -> Self { Self { secret: 1, _state: PhantomData } }\n"
            "    }\n"
            "}\n"
        )
        good_errors: list[str] = []
        verify_course._security_checks._verify_typestate_code(
            good_where_code,
            "level-02/demo.md:1",
            good_errors,
            require_inline_mod=True,
            check_sealed_unit_markers=True,
        )
        self.assertEqual(good_errors, [])

    def test_collect_exercise_public_types_scans_masked_rust2024_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-01-demo" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "// pub struct CommentGhost;\n"
                "/* outer /* pub enum NestedCommentGhost {} */ pub struct BlockGhost; */\n"
                'const S1: &str = "pub struct StringGhost;";\n'
                'const S2: &str = r#"pub enum RawStringGhost {}"#;\n'
                'const S3: &[u8] = b"pub struct ByteStringGhost;";\n'
                'const S4: &core::ffi::CStr = c"pub struct CStringGhost;";\n'
                "pub struct RealPublicStruct;\n"
                "pub enum RealPublicEnum { A }\n",
                encoding="utf-8",
            )
            found = verify_course._exercise_checks._collect_exercise_public_types(src_dir, repo_root=root)
            self.assertEqual(set(found.keys()), {"RealPublicStruct", "RealPublicEnum"})

    def test_comma_tagged_rust_fences_and_multi_column_tables_and_l61_walkthroughs(self) -> None:
        md_with_tagged_fences = (
            "```rust,no_run\n"
            "fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
            "```\n"
            "```rust,ignore\n"
            "fn ignored_block() {}\n"
            "```\n"
        )
        blocks = verify_course._cargo_checks._extract_rust_block_bodies_with_lines(md_with_tagged_fences)
        self.assertEqual(len(blocks), 2)
        self.assertIn("pae_encode", blocks[0][1])
        self.assertIn("ignored_block", blocks[1][1])

        jwt_matrix_non_first_col = (
            "| # | Attack Vector | Mitigation |\n"
            "|---|---|---|\n"
            "| 1 | `alg: none` bypass | Pin algorithm |\n"
            "| 2 | `kid` path traversal | Strict allowlist |\n"
            "| 3 | `jku` / `x5u` SSRF | Disable header URLs |\n"
        )
        self.assertTrue(verify_course._cargo_checks._has_jwt_attack_matrix_table(jwt_matrix_non_first_col))

        transport_non_first_col = (
            "| # | Protocol | Handshake |\n"
            "|---|---|---|\n"
            "| 1 | TLS 1.3 | 1-RTT |\n"
            "| 2 | QUIC | 0/1-RTT UDP |\n"
            "| 3 | Noise | XX / IK |\n"
        )
        self.assertTrue(verify_course._cargo_checks._has_transport_comparison_table(transport_non_first_col))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l61 = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            l92b = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            )
            for p in (l53, l61, l92b):
                p.parent.mkdir(parents=True, exist_ok=True)

            l53.write_text(
                "Cancel-Safety + Single-Flight\n"
                "PAE [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n"
                "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
                encoding="utf-8",
            )
            l61.write_text(
                jwt_matrix_non_first_col
                + "\n```rust,no_run\n"
                + "fn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                + "```\n"
                + "JWKS rotation: Publish -> Wait Cache TTL -> Switch Signing -> Retire\n"
                + "OAuth2 state vs nonce prevents CSRF and Login Mixing.\n"
                + "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
                + "[9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)\n",
                encoding="utf-8",
            )
            l92b.write_text(
                "| Feature | JWT | PASETO |\n|---|---|---|\n| Alg | Header | Versioned |\n"
                "```rust,no_run\nfn encode_pae(pieces: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
                "[5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)\n"
                "[6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, errors)
            self.assertTrue(
                any("01-authentication-identity-and-ato.md" in e and "PAE" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(
                    "01-authentication-identity-and-ato.md" in e
                    and "4-stage JWKS rotation walkthrough" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "01-authentication-identity-and-ato.md" in e
                    and "OAuth2 state/nonce walkthrough" in e
                    for e in errors
                ),
                errors,
            )

    def test_cargo_resolver_default_features_override_dep_feat_cross_workspace_and_sibling_ws(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Workspace 1: examples/
            ex_ws = root / "examples"
            ex_ws.mkdir(parents=True)
            (ex_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["shared-lib", "consumer", "leaf-opt"]\n\n'
                "[workspace.dependencies]\n"
                'shared-lib = { path = "shared-lib", default-features = false }\n'
                'leaf-opt = { path = "leaf-opt", default-features = false }\n'
                'serde = "1.0"\n'
                'tokio = "1.0"\n'
                'weak-ext = "1.0"\n',
                encoding="utf-8",
            )

            # leaf-opt has optional `tokio` enabled by feature `rt`, and optional `weak-ext` enabled by `w`
            leaf_dir = ex_ws / "leaf-opt"
            leaf_dir.mkdir()
            (leaf_dir / "Cargo.toml").write_text(
                '[package]\nname = "leaf-opt"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'tokio = { workspace = true, optional = true }\n'
                'weak-ext = { workspace = true, optional = true }\n\n'
                "[features]\n"
                'default = ["dep:tokio"]\n'
                'rt = ["tokio/full"]\n'
                'w = ["dep:weak-ext"]\n',
                encoding="utf-8",
            )

            # shared-lib has:
            # - default feature enabling `serde/derive` (dep/feat activates optional serde)
            # - feature `with-leaf-rt` activating `leaf-opt/rt` (strong dep/feat into path dep)
            # - feature `weak-only` activating `leaf-opt?/w` (weak dep?/feat does NOT enable optional leaf-opt)
            shared_dir = ex_ws / "shared-lib"
            shared_dir.mkdir()
            (shared_dir / "Cargo.toml").write_text(
                '[package]\nname = "shared-lib"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'serde = { workspace = true, optional = true }\n'
                'leaf-opt = { workspace = true, optional = true }\n\n'
                "[features]\n"
                'default = ["serde/derive"]\n'
                'with-leaf-rt = ["leaf-opt/rt"]\n'
                'weak-only = ["leaf-opt?/w"]\n',
                encoding="utf-8",
            )

            # consumer in examples/ uses `workspace = true` sibling dep
            consumer_dir = ex_ws / "consumer"
            consumer_dir.mkdir()
            (consumer_dir / "Cargo.toml").write_text(
                '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                "shared_alias = { package = \"shared-lib\", workspace = true, default-features = true }\n",
                encoding="utf-8",
            )

            # Workspace 2: exercises/ (cross-workspace boundary!)
            drill_ws = root / "exercises"
            drill_ws.mkdir(parents=True)
            (drill_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-default-override", "ex-dep-feat", "ex-weak-only"]\n\n'
                "[workspace.dependencies]\n"
                'shared-lib = { path = "../examples/shared-lib", default-features = false }\n',
                encoding="utf-8",
            )

            # Case A: member `default-features = true` overrides workspace `default-features = false`
            # AND crosses into examples/ workspace where `serde.workspace = true` is defined!
            ex_a = drill_ws / "ex-default-override"
            ex_a.mkdir()
            (ex_a / "Cargo.toml").write_text(
                '[package]\nname = "ex-default-override"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                "shared-lib = { workspace = true, default-features = true }\n",
                encoding="utf-8",
            )

            # Case B: `with-leaf-rt` triggers `leaf-opt/rt` -> `tokio/full` across workspace boundary
            ex_b = drill_ws / "ex-dep-feat"
            ex_b.mkdir()
            (ex_b / "Cargo.toml").write_text(
                '[package]\nname = "ex-dep-feat"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'shared-lib = { workspace = true, features = ["with-leaf-rt"] }\n',
                encoding="utf-8",
            )

            # Case C: `weak-only` triggers `leaf-opt?/w`, which must NOT enable optional `leaf-opt`
            ex_c = drill_ws / "ex-weak-only"
            ex_c.mkdir()
            (ex_c / "Cargo.toml").write_text(
                '[package]\nname = "ex-weak-only"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\n"
                'shared-lib = { workspace = true, features = ["weak-only"] }\n',
                encoding="utf-8",
            )

            # 1. Member `default-features = true` + `dep/feat` (`serde/derive`) + cross-workspace resolution
            ext_a = verify_course._exercise_checks._crate_external_dependency_names(
                ex_a / "Cargo.toml", {"ex-default-override"}, root
            )
            self.assertEqual(ext_a, {"serde"})

            # 2. Transitive `dep/feat` forwarding (`leaf-opt/rt` -> `tokio/full`)
            ext_b = verify_course._exercise_checks._crate_external_dependency_names(
                ex_b / "Cargo.toml", {"ex-dep-feat"}, root
            )
            self.assertEqual(ext_b, {"tokio"})

            # 3. Weak `dep?/feat` does NOT activate unenabled optional dep
            ext_c = verify_course._exercise_checks._crate_external_dependency_names(
                ex_c / "Cargo.toml", {"ex-weak-only"}, root
            )
            self.assertEqual(ext_c, set())

            # 4. `_iter_local_workspace_path_deps` includes `workspace = true` sibling path deps
            sibling_deps = verify_course._cargo_checks._iter_local_workspace_path_deps(consumer_dir, root)
            self.assertEqual(sibling_deps, [shared_dir.resolve()])

    def test_miri_test_matcher_rejects_no_run_and_doc_flags(self) -> None:
        base_cmd = [
            "cargo",
            "+nightly",
            "miri",
            "test",
            "--locked",
            "--manifest-path",
            "examples/Cargo.toml",
            "-p",
            "level-07-unsafe-miri",
        ]
        tb_env = {"MIRIFLAGS": "-Zmiri-tree-borrows -Zmiri-strict-provenance"}
        self.assertTrue(
            verify_course._cargo_checks._cargo_command_matches_miri_test({}, base_cmd, "level-07-unsafe-miri", False)
        )
        self.assertTrue(
            verify_course._cargo_checks._cargo_command_matches_miri_test(tb_env, base_cmd, "level-07-unsafe-miri", True)
        )
        for bad_flag in ("--no-run", "--doc"):
            self.assertFalse(
                verify_course._cargo_checks._cargo_command_matches_miri_test(
                    {}, [*base_cmd, bad_flag], "level-07-unsafe-miri", False
                )
            )
            self.assertFalse(
                verify_course._cargo_checks._cargo_command_matches_miri_test(
                    tb_env, [*base_cmd, bad_flag], "level-07-unsafe-miri", True
                )
            )

    def test_commonmark_bibliography_links_fqdn_dots_and_post_pipe_citations(self) -> None:
        self.assertEqual(
            verify_course._markdown_checks._untrusted_mirror_domain("https://practice-rust.beatai.org./ch1.html"),
            "practice-rust.beatai.org",
        )
        self.assertEqual(
            verify_course.normalize_source_url("https://Doc.Rust-Lang.org./book/#intro"),
            "https://doc.rust-lang.org/book",
        )

        self.assertEqual(
            verify_course.extract_markdown_http_link_urls(
                "[Wiki](https://en.wikipedia.org/wiki/Rust_(programming_language) 'Wiki')"
            ),
            ["https://en.wikipedia.org/wiki/Rust_(programming_language)"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "- Official Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                '**المصادر:** [Titled](https://practice-rust.beatai.org/ch1.html "Rust Mirror")، '
                "[Angle](<https://practice-rust.beatai.org./ch2.html>)، "
                "[Book](https://doc.rust-lang.org./book/ 'Official Book') | "
                "[PostPipe](https://unlisted.example.org/spec)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertTrue(any("ch1.html" in e and "untrusted mirror" in e for e in errors), errors)
            self.assertTrue(any("ch2.html" in e and "untrusted mirror" in e for e in errors), errors)
            self.assertTrue(
                any("unlisted.example.org/spec" in e and "missing from مصادر.txt" in e for e in errors),
                errors,
            )
            # Valid titled link with trailing FQDN dot normalized against مصادر.txt must NOT fail
            self.assertFalse(any("doc.rust-lang.org" in e for e in errors), errors)

if __name__ == "__main__":
    unittest.main()
