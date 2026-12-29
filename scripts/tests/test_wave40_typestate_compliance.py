"""Unit tests for Wave 40 QUIC migration bypass & runtime TCP state enum typestate guards."""

from __future__ import annotations

import pathlib
import sys
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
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


if __name__ == "__main__":
    unittest.main()
