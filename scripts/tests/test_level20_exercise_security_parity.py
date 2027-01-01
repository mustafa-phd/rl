#!/usr/bin/env python3
"""Isolated fast-tier unit tests for Level 20 exercise security parity gates:
- Rejects raw `bool` firewall rule/function signatures in `zero_trust_security.rs`
- Rejects raw `bool` TLS downgrade signatures, missing `constant_time_eq`, public/Copy witness in `tls_pqc_tunnels.rs`
- Rejects unauthenticated `Result<(), ...>` S3 drill contracts, missing `MAX_SIGV4_EXPIRES_SECS`/`content_sha256`,
  and public/Clone witness in `cloud_primitives.rs`
- Rejects raw `negotiated_tls13: bool` in `milestone.rs`.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.level20_exercise_parity import (  # noqa: E402
    verify_level20_exercise_security_parity,
)

_CLEAN_ZERO_TRUST = """
pub enum FirewallAction { Allow, Deny }
pub enum ConntrackPresence { Tracked, Untracked }
pub enum TcpHandshakeFlags { BareSyn, SynAck, Ack, FinOrRst, None }
pub struct EgressRule { pub action: FirewallAction }
pub fn evaluate_stateful_egress(
    _rules: &[EgressRule],
    _conntrack: ConntrackPresence,
    _flags: TcpHandshakeFlags,
) -> FirewallAction { todo!() }
"""

_CLEAN_TLS = """
use secret_primitives::constant_time_eq;
pub enum TlsVersion { Tls11OrOlder, Tls12, Tls13 }
mod sealed { pub trait Sealed {} }
pub trait TlsHandshakeState: sealed::Sealed {}
pub struct DowngradeCheckedHandshake(());
pub struct TlsHandshakeWitness<S: TlsHandshakeState> { negotiated: TlsVersion, _s: core::marker::PhantomData<S> }
pub fn check_tls13_downgrade_sentinel(
    _negotiated: TlsVersion,
    _server_random: &[u8; 32],
) -> Result<TlsHandshakeWitness<DowngradeCheckedHandshake>, ()> {
    let _ = constant_time_eq;
    todo!()
}
"""

_CLEAN_CLOUD = """
use secret_primitives::hmac_framing::DomainHmacVerifier;
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;
mod sealed { pub trait Sealed {} }
pub trait S3PresignedState: sealed::Sealed {}
pub struct VerifiedS3Scope(());
pub struct S3PresignedWitness<'a, S: S3PresignedState> {
    content_sha256: &'a str,
    _s: core::marker::PhantomData<S>,
}
pub struct S3PresignSigner { verifier: DomainHmacVerifier }
pub fn check_s3_presigned_scope<'a>(
    _signer: &S3PresignSigner,
    _target_content_sha256: &str,
) -> Result<S3PresignedWitness<'a, VerifiedS3Scope>, ()> {
    todo!()
}
"""

_CLEAN_MILESTONE = """
pub struct EdgeIngressRequest { pub negotiated_tls: TlsVersion }
"""


class TestLevel20ExerciseSecurityParity(unittest.TestCase):
    def _write_clean_ex20(self, root: pathlib.Path) -> pathlib.Path:
        src = root / "exercises" / "ex-20-network-edge" / "src"
        src.mkdir(parents=True, exist_ok=True)
        (src / "zero_trust_security.rs").write_text(_CLEAN_ZERO_TRUST, encoding="utf-8")
        (src / "tls_pqc_tunnels.rs").write_text(_CLEAN_TLS, encoding="utf-8")
        (src / "cloud_primitives.rs").write_text(_CLEAN_CLOUD, encoding="utf-8")
        (src / "milestone.rs").write_text(_CLEAN_MILESTONE, encoding="utf-8")
        return src

    def test_clean_hardened_ex20_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_clean_ex20(root)
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs, scoped_crates={"ex-20-network-edge"})
            self.assertEqual(errs, [])

    def test_rejects_raw_bool_firewall_rule_and_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "zero_trust_security.rs").write_text(
                "pub struct EgressRule { pub allow: bool }\n"
                "pub fn evaluate_stateful_egress(_in_conntrack: bool, _syn: bool, _ack: bool) -> bool { todo!() }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("allow: bool" in e for e in errs), errs)
            self.assertTrue(any("evaluate_stateful_egress" in e and "raw `bool`" in e for e in errs), errs)

    def test_rejects_raw_bool_tls_and_copy_or_public_witness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "tls_pqc_tunnels.rs").write_text(
                "#[derive(Copy, Clone)]\n"
                "pub struct TlsHandshakeWitness { pub negotiated: bool }\n"
                "pub fn check_tls13_downgrade_sentinel(_negotiated_tls13: bool, _r: &[u8; 32]) -> Result<(), ()> { todo!() }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("TlsVersion" in e for e in errs), errs)
            self.assertTrue(any("constant_time_eq" in e for e in errs), errs)
            self.assertTrue(any("TlsHandshakeWitness" in e and "private" in e for e in errs), errs)
            self.assertTrue(any("TlsHandshakeWitness" in e and "Copy" in e for e in errs), errs)
            self.assertTrue(any("check_tls13_downgrade_sentinel" in e and "raw `bool`" in e for e in errs), errs)

    def test_rejects_unauthenticated_s3_contract_and_forgeable_witness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "cloud_primitives.rs").write_text(
                "#[derive(Clone)]\n"
                "pub struct S3PresignedWitness { pub key: &'static str }\n"
                "pub fn check_s3_presigned_scope(_bucket: &str) -> Result<(), ()> { todo!() }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("MAX_SIGV4_EXPIRES_SECS" in e for e in errs), errs)
            self.assertTrue(any("DomainHmacVerifier" in e for e in errs), errs)
            self.assertTrue(any("content_sha256" in e for e in errs), errs)
            self.assertTrue(any("S3PresignedWitness" in e and "private" in e for e in errs), errs)
            self.assertTrue(any("S3PresignedWitness" in e and "Copy" in e for e in errs), errs)
            self.assertTrue(any("unauthenticated `Result<(), ...>`" in e for e in errs), errs)

    def test_rejects_milestone_bool_tls_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "milestone.rs").write_text(
                "pub struct EdgeIngressRequest { pub negotiated_tls13: bool }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("negotiated_tls13: bool" in e for e in errs), errs)

    def test_fails_closed_when_required_functions_or_structs_are_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "zero_trust_security.rs").write_text(
                "pub enum FirewallAction { Allow, Deny }\n"
                "pub enum ConntrackPresence { Tracked, Untracked }\n"
                "pub enum TcpHandshakeFlags { BareSyn }\n",
                encoding="utf-8",
            )
            (src / "tls_pqc_tunnels.rs").write_text(
                "use secret_primitives::constant_time_eq;\n"
                "pub enum TlsVersion { Tls13 }\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait TlsHandshakeState: sealed::Sealed {}\n"
                "pub fn helper() { let _ = constant_time_eq; }\n",
                encoding="utf-8",
            )
            (src / "cloud_primitives.rs").write_text(
                "use secret_primitives::hmac_framing::DomainHmacVerifier;\n"
                "pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait S3PresignedState: sealed::Sealed {}\n"
                "pub struct S3PresignSigner { verifier: DomainHmacVerifier, content_sha256: &'static str }\n",
                encoding="utf-8",
            )
            (src / "milestone.rs").write_text("pub struct OtherRequest;\n", encoding="utf-8")

            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            for expected in (
                "missing required struct `EgressRule`",
                "missing required function `evaluate_stateful_egress`",
                "missing required witness struct `TlsHandshakeWitness`",
                "missing required function `check_tls13_downgrade_sentinel`",
                "missing required witness struct `S3PresignedWitness`",
                "missing required function `check_s3_presigned_scope`",
                "missing required struct `EdgeIngressRequest`",
            ):
                self.assertTrue(
                    any(expected in e for e in errs),
                    f"expected {expected!r} in {errs}",
                )

    def test_rejects_renamed_bool_fields_on_egress_rule_and_edge_ingress_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "zero_trust_security.rs").write_text(
                _CLEAN_ZERO_TRUST.replace(
                    "pub struct EgressRule { pub action: FirewallAction }",
                    "pub struct EgressRule { pub action: FirewallAction, pub is_allowed: bool }",
                ),
                encoding="utf-8",
            )
            (src / "milestone.rs").write_text(
                "pub struct EdgeIngressRequest { pub negotiated_tls: TlsVersion, pub use_tls13: bool }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("is_allowed: bool" in e for e in errs), errs)
            self.assertTrue(any("use_tls13: bool" in e for e in errs), errs)

    def test_rejects_unsealed_tls_and_s3_state_traits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "tls_pqc_tunnels.rs").write_text(
                _CLEAN_TLS.replace(
                    "pub trait TlsHandshakeState: sealed::Sealed {}",
                    "pub trait TlsHandshakeState {}",
                ),
                encoding="utf-8",
            )
            (src / "cloud_primitives.rs").write_text(
                _CLEAN_CLOUD.replace(
                    "pub trait S3PresignedState: sealed::Sealed {}",
                    "pub trait S3PresignedState {}",
                ),
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("TlsHandshakeState: sealed::Sealed" in e for e in errs), errs)
            self.assertTrue(any("S3PresignedState: sealed::Sealed" in e for e in errs), errs)

    def test_rejects_string_literal_decoys_in_tls_and_s3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = self._write_clean_ex20(root)
            (src / "tls_pqc_tunnels.rs").write_text(
                "pub enum TlsVersion { Tls11OrOlder, Tls12, Tls13 }\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait TlsHandshakeState: sealed::Sealed {}\n"
                "pub struct DowngradeCheckedHandshake(());\n"
                "pub struct TlsHandshakeWitness<S: TlsHandshakeState> { negotiated: TlsVersion, _s: core::marker::PhantomData<S> }\n"
                "pub fn check_tls13_downgrade_sentinel(_negotiated: TlsVersion, _r: &[u8; 32]) -> Result<TlsHandshakeWitness<DowngradeCheckedHandshake>, ()> {\n"
                '    let _decoy = "constant_time_eq";\n'
                "    todo!()\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "cloud_primitives.rs").write_text(
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait S3PresignedState: sealed::Sealed {}\n"
                "pub struct VerifiedS3Scope(());\n"
                "pub struct S3PresignedWitness<'a, S: S3PresignedState> { _s: core::marker::PhantomData<&'a S> }\n"
                "pub struct S3PresignSigner { key: [u8; 32] }\n"
                "pub fn check_s3_presigned_scope<'a>(_signer: &S3PresignSigner) -> Result<S3PresignedWitness<'a, VerifiedS3Scope>, ()> {\n"
                '    let _decoy = "MAX_SIGV4_EXPIRES_SECS DomainHmacVerifier content_sha256";\n'
                "    todo!()\n"
                "}\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level20_exercise_security_parity(root, errs)
            self.assertTrue(any("constant_time_eq" in e for e in errs), errs)
            self.assertTrue(any("MAX_SIGV4_EXPIRES_SECS" in e for e in errs), errs)
            self.assertTrue(any("DomainHmacVerifier" in e for e in errs), errs)
            self.assertTrue(any("content_sha256" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
