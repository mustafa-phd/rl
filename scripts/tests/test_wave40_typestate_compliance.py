"""Unit tests for Wave 40 QUIC migration bypass & runtime TCP state enum typestate guards."""

from __future__ import annotations

import pathlib
import sys
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.core import CodeBlock  # noqa: E402
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
    verify_typestate_compliance,
)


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
            _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _REPO_ROOT,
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
            _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _REPO_ROOT,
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
            _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _REPO_ROOT,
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
            _REPO_ROOT / "examples/level-20-network-edge/src/transport.rs",
            code,
            _REPO_ROOT,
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

    def test_real_level20_transport_files_pass(self) -> None:
        for rel in (
            "examples/level-20-network-edge/src/transport.rs",
            "examples/level-20-network-edge/src/transport/tcp.rs",
            "examples/level-20-network-edge/src/transport/quic.rs",
            "examples/level-20-network-edge/src/zero_trust_security.rs",
        ):
            path = _REPO_ROOT / rel
            errors: list[str] = []
            verify_rust_file_typestate_compliance(
                path,
                path.read_text(encoding="utf-8"),
                _REPO_ROOT,
                errors,
                rel_posix=rel,
            )
            self.assertEqual(errors, [], f"unexpected errors in {rel}: {errors}")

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
            _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            code,
            _REPO_ROOT,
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
                _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
                code,
                _REPO_ROOT,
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
                _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
                code,
                _REPO_ROOT,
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
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            cfg_test_code,
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertEqual(errors, [], f"#[cfg(test)] items must be ignored: {errors}")

        allow_rs_code = """
        pub struct QuicConnection { peer_addr: u32 }
        impl QuicConnection {
            pub fn migrate_path(&mut self, a: u32) { self.peer_addr = a; } // typestate-lint: allow
        }
        """
        allow_errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _REPO_ROOT / "examples/level-20-network-edge/src/transport/quic.rs",
            allow_rs_code,
            _REPO_ROOT,
            allow_errors,
            rel_posix="examples/level-20-network-edge/src/transport/quic.rs",
        )
        self.assertEqual(allow_errors, [], f"line-scoped allow must exempt finding: {allow_errors}")

        md_path = _REPO_ROOT / "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md"
        compile_fail_block = CodeBlock(
            file_path=md_path,
            line_no=42,
            fence_len=3,
            info="rust,compile_fail",
            body="pub enum TcpState { Listen, SynReceived, Established }",
            rel_posix="level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md",
        )
        cf_errors: list[str] = []
        verify_typestate_compliance(compile_fail_block, _REPO_ROOT, cf_errors)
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
        verify_typestate_compliance(allow_md_block, _REPO_ROOT, allow_md_errors)
        self.assertEqual(allow_md_errors, [], f"// typestate-lint: allow lesson block must be exempt: {allow_md_errors}")

    def test_markdown_lesson_blocks_enforce_transport_typestate_guards(self) -> None:
        md_path = _REPO_ROOT / "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md"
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
        verify_typestate_compliance(block, _REPO_ROOT, errors)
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


if __name__ == "__main__":
    unittest.main()
