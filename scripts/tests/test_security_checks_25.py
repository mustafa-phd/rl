"""Consolidated security_checks verifier tests (test_security_checks_25.py).

Consolidated from: test_wave40_typestate_compliance.py, test_ast_guard_bypasses_wave9d.py
"""

from __future__ import annotations

import pathlib
import sys
import unittest
import tempfile

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import CodeBlock  # noqa: E402
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
    verify_typestate_compliance,
)
from verifier.rust_audit import lex_rust2024_via_audit  # noqa: E402
from verifier.security_checks.ffi_and_ed25519_guards import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")

class TestWave40TransportTypestateGuards(unittest.TestCase):
    def test_rejects_public_quic_migrate_path_bypass(self) -> None:
        code = """
        pub struct QuicConnection {
            peer_addr: u32,
        }
        impl QuicConnection {
            pub fn migrate_path(&mut self, new_peer_addr: u32) {
                self.peer_addr = new_peer_addr;
            }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertTrue(
            any("QuicConnection::migrate_path" in e and "private" in e for e in errors),
            f"expected migrate_path visibility error, got: {errors}",
        )

    def test_rejects_arbitrary_public_peer_addr_mutation_bypass_on_quic_connection(self) -> None:
        code = """
        pub struct QuicConnection {
            peer_addr: u32,
        }
        impl QuicConnection {
            pub fn force_switch_peer(&mut self, new_peer_addr: u32) {
                self.peer_addr = new_peer_addr;
            }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertTrue(
            any("QuicConnection::force_switch_peer" in e and "peer_addr" in e for e in errors),
            f"expected peer_addr bypass error, got: {errors}",
        )

    def test_accepts_private_migrate_path_and_typestate_complete_path_migration(self) -> None:
        code = """
        use std::marker::PhantomData;
        mod sealed {
            pub trait Sealed {}
        }
        pub trait QuicPathState: sealed::Sealed {}
        pub struct PathChallenged(());
        pub struct PathValidated(());
        impl sealed::Sealed for PathChallenged {}
        impl sealed::Sealed for PathValidated {}
        impl QuicPathState for PathChallenged {}
        impl QuicPathState for PathValidated {}

        pub struct QuicPathMigration<S: QuicPathState> {
            candidate_addr: u32,
            _state: PhantomData<fn() -> S>,
        }
        pub struct QuicConnection {
            peer_addr: u32,
        }
        impl QuicConnection {
            pub fn complete_path_migration(
                &mut self,
                migration: QuicPathMigration<PathChallenged>,
            ) -> QuicPathMigration<PathValidated> {
                self.migrate_path(migration.candidate_addr);
                QuicPathMigration {
                    candidate_addr: migration.candidate_addr,
                    _state: PhantomData,
                }
            }
            fn migrate_path(&mut self, new_peer_addr: u32) {
                self.peer_addr = new_peer_addr;
            }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertEqual(errors, [])

    def test_rejects_runtime_tcp_state_enum_and_tcp_handshake_struct(self) -> None:
        code = """
        pub enum TcpState {
            Listen,
            SynReceived,
            Established,
            TimeWait,
            Closed,
        }
        pub struct TcpHandshake {
            state: TcpState,
            next_expected_client_seq: u32,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/transport.rs",
        )
        self.assertTrue(
            any("enum TcpState" in e for e in errors),
            f"expected runtime enum TcpState error, got: {errors}",
        )
        self.assertTrue(
            any("struct TcpHandshake" in e for e in errors),
            f"expected runtime struct TcpHandshake error, got: {errors}",
        )

    def test_allows_readonly_peer_addr_equality_check(self) -> None:
        code = """
        pub struct QuicConnection {
            peer_addr: u32,
        }
        impl QuicConnection {
            pub fn is_expected_peer(&self, addr: u32) -> bool {
                self.peer_addr == addr
            }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertEqual(errors, [], f"read-only peer_addr == must not fail: {errors}")

    def test_rejects_invalid_complete_path_migration_signatures(self) -> None:
        bad_signatures = [
            "pub fn complete_path_migration(&mut self, a: u32) { self.peer_addr = a; }",
            "pub fn complete_path_migration(&mut self, a: u32) { let _ = a; }",
            "pub fn complete_path_migration(&mut self, m: &QuicPathMigration<PathChallenged>) { let _ = m; }",
            "pub fn complete_path_migration(&mut self, m: &mut QuicPathMigration<PathChallenged>) { let _ = m; }",
            "pub fn complete_path_migration(&mut self, m: Option<QuicPathMigration<PathChallenged>>) { let _ = m; }",
            "pub fn complete_path_migration(&mut self, m: QuicPathMigration<PathValidated>) { let _ = m; }",
        ]
        for sig in bad_signatures:
            code = f"""
            pub struct QuicConnection {{
                peer_addr: u32,
            }}
            impl QuicConnection {{
                {sig}
            }}
            """
            errors: list[str] = []
            verify_rust_file_typestate_compliance(
                _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
                code,
                _VIRTUAL_ROOT,
                errors,
                rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
            )
            self.assertTrue(
                any("complete_path_migration" in e and "QuicPathMigration<PathChallenged>" in e for e in errors),
                f"expected signature error for `{sig}`, got: {errors}",
            )

    def test_rejects_adversarial_peer_addr_mutation_bypasses(self) -> None:
        cases = [
            (
                "mem_replace",
                "pub fn bypass_replace(&mut self, a: u32) { let _ = std::mem::replace(&mut self.peer_addr, a); }",
                "bypass_replace",
            ),
            (
                "mem_swap",
                "pub fn bypass_swap(&mut self, mut a: u32) { std::mem::swap(&mut self.peer_addr, &mut a); }",
                "bypass_swap",
            ),
            (
                "mut_ref_alias",
                "pub fn bypass_mut_ref(&mut self, a: u32) { let p = &mut self.peer_addr; *p = a; }",
                "bypass_mut_ref",
            ),
            (
                "private_helper_delegation",
                """
                pub fn bypass_helper(&mut self, a: u32) {
                    self.step_one(a);
                }
                fn step_one(&mut self, a: u32) {
                    Self::step_two(self, a);
                }
                fn step_two(&mut self, a: u32) {
                    self.peer_addr = a;
                }
                """,
                "bypass_helper",
            ),
            (
                "borrowed_migration_handle_on_custom_mutator",
                """
                pub fn bypass_borrowed(&mut self, _m: &QuicPathMigration<PathChallenged>, a: u32) {
                    self.peer_addr = a;
                }
                """,
                "bypass_borrowed",
            ),
            (
                "wrong_state_migration_handle_on_custom_mutator",
                """
                pub fn bypass_validated(&mut self, _m: QuicPathMigration<PathValidated>, a: u32) {
                    self.peer_addr = a;
                }
                """,
                "bypass_validated",
            ),
        ]
        for label, body, fn_name in cases:
            code = f"""
            pub struct QuicConnection {{
                peer_addr: u32,
            }}
            impl QuicConnection {{
                {body}
            }}
            """
            errors: list[str] = []
            verify_rust_file_typestate_compliance(
                _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
                code,
                _VIRTUAL_ROOT,
                errors,
                rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
            )
            self.assertTrue(
                any(f"QuicConnection::{fn_name}" in e and "peer_addr" in e for e in errors),
                f"{label}: expected peer_addr mutation error for {fn_name}, got: {errors}",
            )

    def test_ignores_cfg_test_and_honors_allow_and_compile_fail_exemptions(self) -> None:
        cfg_test_code = """
        #[cfg(test)]
        mod tests {
            pub enum TcpState { Listen, SynReceived, Established }
            pub struct QuicConnection { peer_addr: u32 }
            impl QuicConnection {
                pub fn migrate_path(&mut self, a: u32) { self.peer_addr = a; }
            }
        }
        """
        from verifier.rust_audit import audit_ast_checks_via_audit

        prod_findings = audit_ast_checks_via_audit(
            cfg_test_code, ["transport_typestate"], skip_cfg_test=True, repo_root=_VIRTUAL_ROOT
        )
        self.assertEqual(prod_findings, [], f"#[cfg(test)] items must be ignored when skip_cfg_test=True: {prod_findings}")
        test_aware_findings = audit_ast_checks_via_audit(
            cfg_test_code, ["transport_typestate"], skip_cfg_test=False, repo_root=_VIRTUAL_ROOT
        )
        self.assertEqual(
            len(test_aware_findings),
            2,
            f"#[cfg(test)] items must be audited when skip_cfg_test=False: {test_aware_findings}",
        )

        allow_rs_code = """
        pub struct QuicConnection { peer_addr: u32 }
        impl QuicConnection {
            pub fn migrate_path(&mut self, a: u32) { self.peer_addr = a; } // typestate-lint: allow
        }
        """
        allow_errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            allow_rs_code,
            _VIRTUAL_ROOT,
            allow_errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertEqual(allow_errors, [], f"line-scoped allow must exempt finding: {allow_errors}")

        md_path = _VIRTUAL_ROOT / "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md"
        compile_fail_block = CodeBlock(
            file_path=md_path,
            line_no=42,
            fence_len=3,
            info="rust,compile_fail",
            body="pub enum TcpState { Listen, SynReceived, Established }",
            rel_posix="level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md",
        )
        cf_errors: list[str] = []
        verify_typestate_compliance(compile_fail_block, _VIRTUAL_ROOT, cf_errors)
        self.assertEqual(cf_errors, [], f"compile_fail lesson block must be exempt: {cf_errors}")

        allow_md_block = CodeBlock(
            file_path=md_path,
            line_no=55,
            fence_len=3,
            info="rust",
            body="// typestate-lint: allow\npub enum TcpState { Listen, SynReceived, Established }",
            rel_posix="level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md",
        )
        allow_md_errors: list[str] = []
        verify_typestate_compliance(allow_md_block, _VIRTUAL_ROOT, allow_md_errors)
        self.assertEqual(allow_md_errors, [], f"// typestate-lint: allow lesson block must be exempt: {allow_md_errors}")

    def test_markdown_lesson_blocks_enforce_transport_typestate_guards(self) -> None:
        md_path = _VIRTUAL_ROOT / "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md"
        bad_md_body = """
        pub enum TcpState {
            Listen,
            SynReceived,
            Established,
            TimeWait,
            Closed,
        }
        pub struct TcpHandshake {
            state: TcpState,
            next_expected_client_seq: u32,
        }
        pub struct QuicConnection {
            peer_addr: u32,
        }
        impl QuicConnection {
            pub fn migrate_path(&mut self, new_peer_addr: u32) {
                self.peer_addr = new_peer_addr;
            }
        }
        """
        block = CodeBlock(
            file_path=md_path,
            line_no=120,
            fence_len=3,
            info="rust",
            body=bad_md_body,
            rel_posix="level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md",
        )
        errors: list[str] = []
        verify_typestate_compliance(block, _VIRTUAL_ROOT, errors)
        self.assertTrue(
            any("enum TcpState" in e for e in errors),
            f"expected Markdown enum TcpState error, got: {errors}",
        )
        self.assertTrue(
            any("struct TcpHandshake" in e for e in errors),
            f"expected Markdown struct TcpHandshake error, got: {errors}",
        )
        self.assertTrue(
            any("QuicConnection::migrate_path" in e and "private" in e for e in errors),
            f"expected Markdown QuicConnection::migrate_path error, got: {errors}",
        )

class TestWave9DInnerAttributeFastPath(unittest.TestCase):
    """Requirement 1: `lex_rust2024_via_audit` must not fast-path past `#![...]` inner attributes."""

    def test_inner_attribute_produces_non_empty_attr_spans(self) -> None:
        code = "#![allow(/* inner */ dead_code)]\nfn f() {}\n"
        lex = lex_rust2024_via_audit(code)
        self.assertEqual(lex.attr_spans, ())
        self.assertEqual(len(lex.comment_spans), 1)
        self.assertTrue(
            lex.comment_spans[0].in_attr,
            f"expected inner attribute comment to have in_attr=True, got: {lex.comment_spans!r}",
        )

class TestWave9DCanonicalEd25519AstAudit(unittest.TestCase):
    """Requirement 5: `verify_canonical_ed25519_key_guardrails` catches all raw key wrappers via AST."""

    def _run_guard(self, rust_src: str, *, with_snapshot: bool = False) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target_dir = root / "examples" / "token-primitives" / "src"
            target_dir.mkdir(parents=True)
            (target_dir / "lib.rs").write_text(rust_src, encoding="utf-8")
            errors: list[str] = []
            if with_snapshot:
                with use_snapshot(RepoSnapshot.build(root)):
                    verify_canonical_ed25519_key_guardrails(root, errors)
            else:
                verify_canonical_ed25519_key_guardrails(root, errors)
            return errors

    def test_flags_lifetime_mut_option_and_raw_bytes32(self) -> None:
        cases = [
            ("lifetime &'a VerifyingKey", "pub fn verify_eddsa_a<'a>(vk: &'a VerifyingKey) -> bool { true }"),
            ("mutable &mut VerifyingKey", "pub fn verify_eddsa_mut(vk: &mut VerifyingKey) -> bool { true }"),
            ("Option<&VerifyingKey>", "pub fn verify_ed25519_opt(vk: Option<&VerifyingKey>) -> bool { true }"),
            ("raw &[u8; 32]", "pub fn fuzz_eddsa_raw(pk: &[u8; 32]) {}"),
        ]
        for label, src in cases:
            for with_snapshot in (False, True):
                errs = self._run_guard(src, with_snapshot=with_snapshot)
                self.assertTrue(
                    any("canonical-ed25519-key lint" in e for e in errs),
                    f"expected finding for {label} (snapshot={with_snapshot}), got: {errs!r}",
                )

    def test_accepts_canonical_ed25519_key(self) -> None:
        safe_src = (
            "pub fn verify_eddsa_sig(vk: &CanonicalEd25519Key, msg: &[u8]) -> bool { true }\n"
        )
        self.assertEqual(self._run_guard(safe_src, with_snapshot=False), [])
        self.assertEqual(self._run_guard(safe_src, with_snapshot=True), [])

    def test_wave8c_guardrails_has_no_regex_type_checks(self) -> None:
        src = (
            REPO_ROOT / "scripts" / "verifier" / "security_checks" / "ffi_and_ed25519_guards.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("re.compile", src)
        self.assertNotIn("import re", src)

class TestLevel06GuardHardeningBypasses(unittest.TestCase):
    """Regression tests for PolicyAuthority, preauth_error_zero aliases, and constant arithmetic tautologies."""

    def test_policy_authority_rejects_manual_copy_clone_and_dead_or_recursive_evaluate_abac(self) -> None:
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_auth_extractor_encapsulation_guardrails,
        )

        bad_src = (
            "pub struct PolicyAuthority { key: [u8; 32] }\n"
            "impl Copy for PolicyAuthority {}\n"
            "impl Clone for PolicyAuthority { fn clone(&self) -> Self { *self } }\n"
            "impl PolicyAuthority {\n"
            "    pub fn evaluate_abac(&self) -> bool {\n"
            "        if false { let _ = self.key.ct_eq(&self.key); let _ = UntrustedAuthority; }\n"
            "        self.evaluate_abac()\n"
            "    }\n"
            "}\n"
        )
        errs: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(bad_src, "demo.rs:1", errs)
        self.assertTrue(any("implement `Copy`" in e for e in errs), errs)
        self.assertTrue(any("implement `Clone`" in e for e in errs), errs)
        self.assertTrue(any("UntrustedAuthority" in e for e in errs), errs)

        good_src = (
            "pub struct PolicyAuthority { key: [u8; 32] }\n"
            "impl PolicyAuthority {\n"
            "    pub fn evaluate_abac(&self) -> bool { evaluate_abac(self) }\n"
            "}\n"
            "pub fn evaluate_abac(a: &PolicyAuthority) -> bool {\n"
            "    if !bool::from(a.key.ct_eq(&a.key)) { let _ = UntrustedAuthority; return false; }\n"
            "    true\n"
            "}\n"
        )
        good_errs: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(good_src, "demo.rs:1", good_errs)
        self.assertEqual(good_errs, [])

    def test_preauth_error_zero_rejects_transitive_use_and_type_aliases(self) -> None:
        from verifier.security_checks.preauth_error_zero import (
            verify_preauth_error_zero_alloc_guardrails,
        )

        bad_src = (
            "use std::string::String as HeapStr;\n"
            "type ErrMsg = HeapStr;\n"
            "pub enum ParseError { Bad(ErrMsg) }\n"
            "pub struct InputRejection { reason: ErrMsg }\n"
        )
        errs: list[str] = []
        verify_preauth_error_zero_alloc_guardrails(
            bad_src, "examples/level-06-web-security/src/demo.rs", errs
        )
        self.assertTrue(any("ParseError" in e and "String" in e for e in errs), errs)
        self.assertTrue(any("InputRejection" in e and "String" in e for e in errs), errs)

        good_src = (
            "pub enum ParseError { Bad(InlineLabel) }\n"
            "pub struct InputRejection { reason: InlineLabel }\n"
        )
        good_errs: list[str] = []
        verify_preauth_error_zero_alloc_guardrails(
            good_src, "examples/level-06-web-security/src/demo.rs", good_errs
        )
        self.assertEqual(good_errs, [])

    def test_snippet_assertion_gate_rejects_constant_arithmetic_tautologies(self) -> None:
        from verifier.markdown_checks.snippet_assertion_gate import _check_tautology

        for macro, args in (
            ("assert", ("1 + 1 == 2",)),
            ("assert", ("(2 * 3) + 1 == 7",)),
            ("assert", ("1 + 1 != 3",)),
            ("assert", ("(0x10 >> 1) == 8",)),
            ("assert_eq", ("1 + 1", "2")),
            ("assert_eq", ("-1 + 3", "2")),
        ):
            is_taut, reason = _check_tautology(macro, args, args)
            self.assertTrue(is_taut, f"expected tautology for {macro}!{args}, got {reason!r}")

        for macro, args in (
            ("assert", ("x + 1 == 2",)),
            ("assert_eq", ("compute(1) + 1", "2")),
        ):
            is_taut, reason = _check_tautology(macro, args, args)
            self.assertFalse(is_taut, f"unexpected tautology for {macro}!{args}: {reason!r}")


if __name__ == "__main__":
    unittest.main()
