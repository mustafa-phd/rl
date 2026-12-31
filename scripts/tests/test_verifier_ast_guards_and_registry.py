"""Fast-tier unit tests for AST-backed security guards, shared level-tagged guard registry, and workspace error enum checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.example_error_enums import verify_example_error_enums_non_exhaustive
from verifier.cli import guard_registry, scoped_level_phase
from verifier.core import CodeBlock
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
from verifier.security_checks.no_hardcoded_past import (
    verify_concurrency_limit_per_route_guardrail,
    verify_rust_file_concurrency_limit_per_route,
)
from verifier.security_checks.plaintext_secret_guard import (
    verify_plaintext_secret_and_forgeable_fingerprint_guardrails,
)


class ConcurrencyLimitAstGuardTests(unittest.TestCase):
    def test_sibling_service_builder_and_string_literal_cannot_suppress_vulnerable_router(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_path = root / "examples" / "level-05-web" / "src" / "server.rs"
            rs_path.parent.mkdir(parents=True)
            src = (
                "fn decoy_literal() -> &'static str {\n"
                '    "ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(8)).service(router)"\n'
                "}\n"
                "fn safe_sibling(r: Router) {\n"
                "    let _svc = ServiceBuilder::new()\n"
                "        .layer(ConcurrencyLimitLayer::new(8))\n"
                "        .service(r);\n"
                "}\n"
                "fn vulnerable_router() -> Router {\n"
                "    Router::new()\n"
                '        .route("/a", get(a))\n'
                '        .route("/b", get(b))\n'
                "        .layer(ConcurrencyLimitLayer::new(8))\n"
                "}\n"
            )
            rs_path.write_text(src, encoding="utf-8")
            errors: list[str] = []
            verify_rust_file_concurrency_limit_per_route(rs_path, src, root, errors)
            self.assertEqual(len(errors), 1, f"Expected 1 error, got: {errors}")
            self.assertIn("concurrency-limit-per-route lint", errors[0])

    def test_genuine_server_wide_service_builder_wrapping_multi_route_router_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_path = root / "examples" / "level-05-web" / "src" / "safe_server.rs"
            rs_path.parent.mkdir(parents=True)
            src = (
                "fn safe_server() {\n"
                "    let _svc = ServiceBuilder::new()\n"
                "        .layer(ConcurrencyLimitLayer::new(16))\n"
                "        .service(\n"
                "            Router::new()\n"
                '                .route("/a", get(a))\n'
                '                .route("/b", get(b)),\n'
                "        );\n"
                "}\n"
            )
            rs_path.write_text(src, encoding="utf-8")
            errors: list[str] = []
            verify_rust_file_concurrency_limit_per_route(rs_path, src, root, errors)
            self.assertEqual(errors, [])

    def test_lesson_block_flags_bypass_and_ignores_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-05-web-and-databases" / "01b-grpc.md"
            md_path.parent.mkdir(parents=True)
            bad_body = (
                'let _note = "ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(4)).service(r)";\n'
                "let app = Router::new()\n"
                '    .route("/a", get(a))\n'
                '    .route("/b", get(b))\n'
                "    .layer(ConcurrencyLimitLayer::new(4));\n"
            )
            bad_block = CodeBlock(
                file_path=md_path,
                line_no=10,
                fence_len=3,
                info="rust",
                body=bad_body,
                rel_posix="level-05-web-and-databases/01b-grpc.md",
            )
            errors: list[str] = []
            verify_concurrency_limit_per_route_guardrail(bad_block, root, errors)
            self.assertEqual(len(errors), 1, f"Expected 1 error, got: {errors}")

            comment_only = (
                "/* Router::new().route(\"/a\", a).route(\"/b\", b).layer(ConcurrencyLimitLayer::new(4)); */\n"
                "let x = 1;\n"
            )
            ok_block = CodeBlock(
                file_path=md_path,
                line_no=25,
                fence_len=3,
                info="rust",
                body=comment_only,
                rel_posix="level-05-web-and-databases/01b-grpc.md",
            )
            ok_errors: list[str] = []
            verify_concurrency_limit_per_route_guardrail(ok_block, root, ok_errors)
            self.assertEqual(ok_errors, [])


class PlaintextSecretAstGuardTests(unittest.TestCase):
    def test_flags_manual_impl_clone_with_zeroize_on_drop(self) -> None:
        src = (
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct SessionKey { bytes: [u8; 32] }\n"
            "impl Clone for SessionKey {\n"
            "    fn clone(&self) -> Self { Self { bytes: self.bytes } }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "manual.rs", errors)
        self.assertTrue(
            any("non-clone-secret lint" in e and "SessionKey" in e for e in errors),
            f"Expected SessionKey manual impl Clone error, got: {errors}",
        )

    def test_flags_cfg_attr_derive_clone_and_bracketed_doc_attribute(self) -> None:
        src = (
            "#[derive(ZeroizeOnDrop)]\n"
            '#[doc = "stores keys[0] safely"]\n'
            '#[cfg_attr(feature = "extra", derive(Clone))]\n'
            "pub struct BracketedSecret { bytes: [u8; 32] }\n"
        )
        errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "cfg_attr.rs", errors)
        self.assertTrue(
            any("non-clone-secret lint" in e and "BracketedSecret" in e for e in errors),
            f"Expected BracketedSecret cfg_attr derive(Clone) error, got: {errors}",
        )

    def test_flags_enum_derive_clone_with_zeroize_on_drop_and_ignores_doc_string_clone(self) -> None:
        bad_src = (
            "#[derive(Clone, ZeroizeOnDrop)]\n"
            "pub enum SecretVariant { Key([u8; 32]) }\n"
        )
        bad_errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(bad_src, "enum.rs", bad_errors)
        self.assertTrue(
            any("non-clone-secret lint" in e and "SecretVariant" in e for e in bad_errors),
            f"Expected SecretVariant error, got: {bad_errors}",
        )

        safe_src = (
            "#[derive(ZeroizeOnDrop)]\n"
            '#[doc = "stores keys[0]; never derive(Clone)"]\n'
            "pub struct SafeDocSecret { bytes: [u8; 32] }\n"
        )
        safe_errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(safe_src, "safe_doc.rs", safe_errors)
        self.assertEqual(safe_errors, [])


class GuardStackHygieneAstTests(unittest.TestCase):
    def test_ignores_leave_scope_in_comments_and_flags_multiline_ident_to_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_file = root / "exercises" / "ex-guard-audit" / "src" / "check_demo.rs"
            src_file.parent.mkdir(parents=True)
            src_file.write_text(
                "// RAII guards replace manual leave_scope() and enter_scope() calls.\n"
                "/* Also never write item.ident.to_string() in comments. */\n"
                "pub fn bad_ident(field: &Field) -> String {\n"
                "    field\n"
                "        .ident\n"
                "        .to_string()\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 1, f"Expected only multiline .ident.to_string() error, got: {errors}")
            self.assertIn(".ident.to_string()", errors[0])
            self.assertNotIn("leave_scope", errors[0])
            self.assertNotIn("enter_scope", errors[0])

    def test_repo_path_check_inspects_string_literals_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            test_file = root / "exercises" / "ex-guard-audit" / "tests" / "paths_test.rs"
            test_file.parent.mkdir(parents=True)
            test_file.write_text(
                '// "examples/nonexistent/src/comment_only.rs"\n'
                'const STALE: &str = "examples/nonexistent/src/real_literal.rs";\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 1, f"Expected 1 stale path error, got: {errors}")
            self.assertIn("real_literal.rs", errors[0])
            self.assertNotIn("comment_only.rs", errors[0])


class SharedGuardRegistryAndScopedFilteringTests(unittest.TestCase):
    def test_level_tagged_registry_dispatches_level_and_global_guards(self) -> None:
        l05_names = {s.name for s in guard_registry.iter_guards_for_levels({"level-05"}, set())}
        l06_names = {s.name for s in guard_registry.iter_guards_for_levels({"level-06"}, set())}
        l08_names = {s.name for s in guard_registry.iter_guards_for_levels({"level-08"}, set())}

        self.assertIn("verify_level05_pedagogical_security_parity", l05_names)
        self.assertNotIn("verify_level05_pedagogical_security_parity", l06_names)
        self.assertIn("verify_level06_crate_hygiene", l06_names)
        self.assertNotIn("verify_level06_crate_hygiene", l05_names)
        self.assertIn("verify_level08_level12_repo_regression_guards", l08_names)
        self.assertNotIn("verify_level08_level12_repo_regression_guards", l06_names)

        # Global guards previously omitted from scoped_level_phase.py are now included for all levels.
        for global_guard in (
            "verify_durable_persistent_honesty",
            "verify_bft_no_hardcoded_safety_preserved",
            "verify_safe_raw_ptr_write_repo_guard",
            "verify_manifest_split_debuginfo",
            "verify_canonical_transport_hsm_ownership",
            "verify_example_error_enums_non_exhaustive",
        ):
            self.assertIn(global_guard, l05_names)
            self.assertIn(global_guard, l06_names)
            self.assertIn(global_guard, l08_names)

    def test_scoped_exercise_static_guards_skips_structural_only_rs_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-06-web-security"
            tests_dir = crate_dir / "tests"
            tests_dir.mkdir(parents=True)
            rs_file = tests_dir / "structural_only.rs"
            rs_file.write_text("pub fn helper() {}\n", encoding="utf-8")

            errors: list[str] = []
            with (
                mock.patch.object(scoped_level_phase, "is_structural_only_rs_file", return_value=True) as mock_struct,
                mock.patch.object(scoped_level_phase, "verify_rust_file_typestate_compliance") as mock_ts,
                mock.patch.object(scoped_level_phase, "verify_rust_file_security_drift_guardrails") as mock_sd,
                mock.patch.object(scoped_level_phase, "verify_policy_struct_encapsulation_guardrails") as mock_enc,
                mock.patch.object(scoped_level_phase, "verify_rust_file_concurrency_limit_per_route") as mock_cl,
            ):
                scoped_level_phase._run_scoped_exercise_static_guards(root, [crate_dir], errors)
            mock_struct.assert_called_once()
            mock_ts.assert_not_called()
            mock_sd.assert_not_called()
            mock_enc.assert_not_called()
            mock_cl.assert_called_once()


class WorkspaceErrorEnumsNonExhaustiveTests(unittest.TestCase):
    def test_flags_missing_non_exhaustive_across_examples_exercises_and_capstones(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = (
                ("examples/demo-ex/src/lib.rs", "pub enum DemoError { A }\n", "DemoError"),
                ("exercises/ex-demo/src/lib.rs", "pub enum StreamViolation { B }\n", "StreamViolation"),
                ("capstones/mini-demo/src/lib.rs", "pub enum CapstoneError { C }\n", "CapstoneError"),
                (
                    "exercises/ex-ok/src/lib.rs",
                    "#[non_exhaustive]\npub enum OkViolation { D }\n",
                    None,
                ),
            )
            for rel, content, _expected in cases:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            errors: list[str] = []
            verify_example_error_enums_non_exhaustive(root, errors)
            self.assertEqual(len(errors), 3, f"Expected 3 errors, got: {errors}")
            self.assertTrue(any("DemoError" in e and "examples/" in e for e in errors))
            self.assertTrue(any("StreamViolation" in e and "exercises/" in e for e in errors))
            self.assertTrue(any("CapstoneError" in e and "capstones/" in e for e in errors))
            self.assertFalse(any("OkViolation" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
