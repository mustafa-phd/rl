"""Isolated fast-tier unit tests for Level 20 security guards (Http2ResetGuard, Http2StreamGuard, DhcpLease, BackendNode)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.core import CodeBlock  # noqa: E402
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_exercise_security_parity,
)
from verifier.security_checks.from_request_parts import (  # noqa: E402
    _CANONICAL_NO_PANIC_CRATE_SRC_DIRS,
    _UTF8_NO_PANIC_CRATES,
    verify_stack_buf_and_zeroization_guardrails,
)
from verifier.security_checks.monotonic_replay_guard import (  # noqa: E402
    _REQUIRED_MONOTONIC_CONSUMERS,
    _REQUIRED_MONOTONIC_STRUCTS,
    _file_uses_required_type,
    _sanitize_production_rust,
    _struct_embeds_field_type,
)
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
    verify_typestate_compliance,
)

_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")

_VALID_H2_RESET = """
use std::cell::Cell;
use ttl_store::MonotonicWatermark;

#[derive(Debug, PartialEq, Eq)]
pub struct Http2ResetGuard {
    clock: Cell<MonotonicWatermark>,
    active_streams: Cell<u32>,
}

#[derive(Debug)]
pub struct Http2StreamGuard<'a> {
    guard: &'a Http2ResetGuard,
    released: bool,
}

impl Drop for Http2StreamGuard<'_> {
    fn drop(&mut self) {}
}
"""

_VALID_IP_LINK = """
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug)]
pub struct DhcpLease {
    client_id: Arc<str>,
    ip: IpAddr,
    expires_at: u64,
    generation: u64,
}
"""

_VALID_HTTP_EDGE = """
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendNode {
    id: Arc<str>,
    inflight: u32,
}
"""

_VALID_CLOUD_PRIMITIVES = """
#[derive(Debug, PartialEq, Eq)]
pub struct QueueLease {
    msg_id: u64,
    lease_token: u64,
}

pub struct EdgeQueue;
impl EdgeQueue {
    pub fn ack(&mut self, _lease: QueueLease, _now: u64) -> Result<(), ()> { Ok(()) }
    pub fn nack(&mut self, _lease: QueueLease, _now: u64) -> Result<bool, ()> { Ok(false) }
}
"""

_VALID_MULTIPART = """
use std::num::NonZeroU16;

pub struct S3BucketStore;
#[derive(Debug)]
pub struct MultipartUploadGuard<'a> {
    store: Option<&'a mut S3BucketStore>,
    upload_id: u64,
}

impl S3BucketStore {
    pub fn begin_multipart(&mut self) -> Result<MultipartUploadGuard<'_>, ()> {
        Ok(MultipartUploadGuard { store: Some(self), upload_id: 1 })
    }
}

impl MultipartUploadGuard<'_> {
    pub fn upload_part(&mut self, _part: NonZeroU16, _bytes: Vec<u8>) -> Result<(), ()> { Ok(()) }
}

impl Drop for MultipartUploadGuard<'_> {
    fn drop(&mut self) {}
}
"""

_VALID_SIGV4 = """
use std::marker::PhantomData;

#[derive(Debug, PartialEq, Eq)]
pub struct S3PresignedEnvelope<'a, S> {
    method: &'a str,
    key: &'a str,
    _state: PhantomData<fn() -> S>,
}
"""

_VALID_GATEWAY = """
use std::marker::PhantomData;

#[derive(Debug, PartialEq, Eq)]
pub struct ZeroTrustAccessToken<'a, S> {
    principal: &'a str,
    role: &'a str,
    _state: PhantomData<fn() -> S>,
}
"""


def _write_l20_files(
    root: pathlib.Path,
    *,
    h2_reset: str = _VALID_H2_RESET,
    ip_link: str = _VALID_IP_LINK,
    http_edge: str = _VALID_HTTP_EDGE,
    cloud_primitives: str = _VALID_CLOUD_PRIMITIVES,
    multipart: str = _VALID_MULTIPART,
    sigv4: str = _VALID_SIGV4,
    gateway: str = _VALID_GATEWAY,
) -> None:
    l20_src = root / "examples" / "level-20-network-edge" / "src"
    (l20_src / "http_edge").mkdir(parents=True, exist_ok=True)
    (l20_src / "cloud_primitives").mkdir(parents=True, exist_ok=True)
    (l20_src / "zero_trust_security").mkdir(parents=True, exist_ok=True)
    (l20_src / "http_edge" / "h2_reset.rs").write_text(h2_reset, encoding="utf-8")
    (l20_src / "ip_link.rs").write_text(ip_link, encoding="utf-8")
    (l20_src / "http_edge.rs").write_text(http_edge, encoding="utf-8")
    (l20_src / "cloud_primitives.rs").write_text(cloud_primitives, encoding="utf-8")
    (l20_src / "cloud_primitives" / "multipart.rs").write_text(multipart, encoding="utf-8")
    (l20_src / "cloud_primitives" / "sigv4.rs").write_text(sigv4, encoding="utf-8")
    (l20_src / "zero_trust_security" / "gateway.rs").write_text(gateway, encoding="utf-8")


class Level20SecurityGuardsTests(unittest.TestCase):
    def test_monotonic_replay_guard_registers_h2_reset_and_flags_missing_watermark(self) -> None:
        h2_rel = "examples/level-20-network-edge/src/http_edge/h2_reset.rs"
        self.assertIn((h2_rel, "MonotonicWatermark"), _REQUIRED_MONOTONIC_CONSUMERS)
        self.assertIn((h2_rel, "Http2ResetGuard", "MonotonicWatermark"), _REQUIRED_MONOTONIC_STRUCTS)

        valid_prod = _sanitize_production_rust(_VALID_H2_RESET)
        self.assertTrue(_file_uses_required_type(_VALID_H2_RESET, valid_prod, "MonotonicWatermark"))
        self.assertTrue(_struct_embeds_field_type(_VALID_H2_RESET, valid_prod, "Http2ResetGuard", "MonotonicWatermark"))

        regressed = _VALID_H2_RESET.replace("clock: Cell<MonotonicWatermark>,", "clock: Cell<u64>,")
        regressed_prod = _sanitize_production_rust(regressed)
        self.assertFalse(_file_uses_required_type(regressed, regressed_prod, "MonotonicWatermark"))
        self.assertFalse(_struct_embeds_field_type(regressed, regressed_prod, "Http2ResetGuard", "MonotonicWatermark"))

    def test_exercise_security_parity_valid_definitions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l20_files(root)
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            self.assertEqual(errors, [])

    def test_exercise_security_parity_flags_all_four_type_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l20_files(
                root,
                h2_reset="""
                use std::cell::Cell;
                use ttl_store::MonotonicWatermark;
                #[derive(Debug, Clone)]
                pub struct Http2ResetGuard { clock: Cell<MonotonicWatermark> }
                #[derive(Debug, Copy, Clone)]
                pub struct Http2StreamGuard<'a> { guard: &'a Http2ResetGuard }
                """,
                ip_link="""
                use std::net::IpAddr;
                #[derive(Debug, Clone)]
                pub struct DhcpLease { pub ip: IpAddr, expires_at: u64 }
                """,
                http_edge="""
                #[derive(Debug, Clone)]
                pub struct BackendNode { pub inflight: u32 }
                """,
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            self.assertTrue(any("Http2StreamGuard" in e and "Drop" in e for e in errors), errors)
            self.assertTrue(any("Http2StreamGuard" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("Http2ResetGuard" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("DhcpLease" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("DhcpLease" in e and "private" in e for e in errors), errors)
            self.assertTrue(any("BackendNode" in e and "private" in e for e in errors), errors)

    def test_exercise_security_parity_rejects_borrowed_queue_lease_and_cfg_attr_derives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l20_files(
                root,
                cloud_primitives="""
                #[cfg_attr(all(), derive(Copy, Clone))]
                pub struct QueueLease { msg_id: u64, lease_token: u64 }
                pub struct EdgeQueue;
                impl EdgeQueue {
                    pub fn ack(&mut self, _lease: &QueueLease, _now: u64) -> Result<(), ()> { Ok(()) }
                    pub fn nack(&mut self, _lease: &mut QueueLease, _now: u64) -> Result<bool, ()> { Ok(false) }
                }
                """,
                h2_reset="""
                use std::cell::Cell;
                use ttl_store::MonotonicWatermark;
                #[cfg_attr(all(), derive(Clone))]
                pub struct Http2ResetGuard { clock: Cell<MonotonicWatermark> }
                #[cfg_attr(not(test), derive(Copy))]
                pub struct Http2StreamGuard<'a> { guard: &'a Http2ResetGuard }
                impl Drop for Http2StreamGuard<'_> { fn drop(&mut self) {} }
                """,
                ip_link="""
                #[cfg_attr(feature = "extra", derive(Clone))]
                pub struct DhcpLease { expires_at: u64 }
                """,
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            self.assertTrue(any("QueueLease" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("EdgeQueue::ack" in e for e in errors), errors)
            self.assertTrue(any("EdgeQueue::nack" in e for e in errors), errors)
            self.assertTrue(any("Http2ResetGuard" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("Http2StreamGuard" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("DhcpLease" in e and "Copy" in e for e in errors), errors)

    def test_exercise_security_parity_flags_public_fields_on_five_capability_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l20_files(
                root,
                cloud_primitives=_VALID_CLOUD_PRIMITIVES.replace("msg_id: u64,", "pub msg_id: u64,"),
                multipart=_VALID_MULTIPART.replace("upload_id: u64,", "pub upload_id: u64,"),
                h2_reset=_VALID_H2_RESET.replace("released: bool,", "pub released: bool,"),
                sigv4=_VALID_SIGV4.replace("key: &'a str,", "pub key: &'a str,"),
                gateway=_VALID_GATEWAY.replace("principal: &'a str,", "pub principal: &'a str,"),
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            for ty in (
                "QueueLease",
                "MultipartUploadGuard",
                "Http2StreamGuard",
                "ZeroTrustAccessToken",
                "S3PresignedEnvelope",
            ):
                self.assertTrue(
                    any(ty in e and "private" in e for e in errors),
                    f"expected private-field error for {ty}, got {errors}",
                )

    def test_typestate_compliance_valid_definitions_pass(self) -> None:
        for rel, code in (
            ("examples/level-20-network-edge/src/http_edge/h2_reset.rs", _VALID_H2_RESET),
            ("examples/level-20-network-edge/src/ip_link.rs", _VALID_IP_LINK),
            ("examples/level-20-network-edge/src/http_edge.rs", _VALID_HTTP_EDGE),
            ("examples/level-20-network-edge/src/cloud_primitives.rs", _VALID_CLOUD_PRIMITIVES),
            ("examples/level-20-network-edge/src/cloud_primitives/multipart.rs", _VALID_MULTIPART),
            ("examples/level-20-network-edge/src/cloud_primitives/sigv4.rs", _VALID_SIGV4),
            ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", _VALID_GATEWAY),
        ):
            errors: list[str] = []
            verify_rust_file_typestate_compliance(_VIRTUAL_ROOT / rel, code, _VIRTUAL_ROOT, errors, rel_posix=rel)
            self.assertEqual(errors, [], f"unexpected errors for {rel}: {errors}")

    def test_typestate_compliance_flags_affine_and_private_field_regressions(self) -> None:
        cases = (
            (
                "examples/level-20-network-edge/src/http_edge/h2_reset.rs",
                "#[cfg_attr(all(), derive(Debug, Clone))]\npub struct Http2ResetGuard { active: u32 }\n"
                "#[cfg_attr(all(), derive(Copy, Clone))]\npub struct Http2StreamGuard<'a> { pub guard: &'a Http2ResetGuard }\n",
                ("Http2ResetGuard", "Http2StreamGuard", "private"),
            ),
            (
                "examples/level-20-network-edge/src/ip_link.rs",
                "#[derive(Debug, Clone)]\npub struct DhcpLease { pub expires_at: u64 }\n",
                ("DhcpLease", "private"),
            ),
            (
                "examples/level-20-network-edge/src/http_edge.rs",
                "#[derive(Debug, Clone)]\npub struct BackendNode { pub state: u8 }\n",
                ("BackendNode", "private"),
            ),
            (
                "examples/level-20-network-edge/src/cloud_primitives.rs",
                "#[cfg_attr(all(), derive(Copy, Clone))]\npub struct QueueLease { pub msg_id: u64 }\n",
                ("QueueLease", "Copy", "Clone", "private"),
            ),
            (
                "examples/level-20-network-edge/src/cloud_primitives/multipart.rs",
                "pub struct MultipartUploadGuard { pub upload_id: u64 }\n",
                ("MultipartUploadGuard", "private"),
            ),
            (
                "examples/level-20-network-edge/src/zero_trust_security/gateway.rs",
                "pub struct ZeroTrustAccessToken<'a> { pub principal: &'a str }\n",
                ("ZeroTrustAccessToken", "private"),
            ),
            (
                "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
                "pub struct S3PresignedEnvelope<'a> { pub key: &'a str }\n",
                ("S3PresignedEnvelope", "private"),
            ),
        )
        for rel, code, expected_tokens in cases:
            errors: list[str] = []
            verify_rust_file_typestate_compliance(_VIRTUAL_ROOT / rel, code, _VIRTUAL_ROOT, errors, rel_posix=rel)
            for tok in expected_tokens:
                self.assertTrue(any(tok in e for e in errors), f"missing {tok!r} in {errors}")

    def test_typestate_compliance_flags_markdown_queue_lease_and_cfg_attr_derives(self) -> None:
        md_path = _VIRTUAL_ROOT / "20-network-protocols-edge-security" / "07-cloud-primitives.md"
        for body, expected in (
            (
                "#[derive(Debug, Clone)]\npub struct QueueLease { msg_id: u64 }\n",
                ("QueueLease", "Clone"),
            ),
            (
                "#[cfg_attr(all(), derive(Copy))]\npub struct QueueLease { pub msg_id: u64 }\n",
                ("QueueLease", "Copy", "private"),
            ),
            (
                "pub struct QueueLease { msg_id: u64 }\nimpl Clone for QueueLease { fn clone(&self) -> Self { Self { msg_id: self.msg_id } } }\n",
                ("QueueLease", "Clone"),
            ),
        ):
            block = CodeBlock(
                file_path=md_path,
                line_no=10,
                fence_len=3,
                info="rust",
                body=body,
                rel_posix="20-network-protocols-edge-security/07-cloud-primitives.md",
            )
            errors: list[str] = []
            verify_typestate_compliance(block, _VIRTUAL_ROOT, errors)
            for tok in expected:
                self.assertTrue(any(tok in e for e in errors), f"missing {tok!r} in {errors}")

    def test_multipart_and_quic_path_migration_reject_copy_and_clone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_l20_files(
                root,
                multipart=_VALID_MULTIPART.replace(
                    "#[derive(Debug)]", "#[derive(Debug, Clone)]"
                ),
            )
            quic_dir = root / "examples" / "level-20-network-edge" / "src" / "transport"
            quic_dir.mkdir(parents=True, exist_ok=True)
            (quic_dir / "quic.rs").write_text(
                "#[derive(Debug, Copy, Clone)]\npub struct QuicPathMigration<S> { _s: core::marker::PhantomData<S> }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            self.assertTrue(any("MultipartUploadGuard" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("QuicPathMigration" in e and "Copy" in e for e in errors), errors)

        for rel, code, ty in (
            (
                "examples/level-20-network-edge/src/cloud_primitives/multipart.rs",
                "#[derive(Debug, Clone)]\npub struct MultipartUploadGuard<'a> { upload_id: &'a u64 }\n",
                "MultipartUploadGuard",
            ),
            (
                "examples/level-20-network-edge/src/transport/quic.rs",
                "#[derive(Copy, Clone)]\npub struct QuicPathMigration<S> { _s: core::marker::PhantomData<S> }\n",
                "QuicPathMigration",
            ),
        ):
            ts_errors: list[str] = []
            verify_rust_file_typestate_compliance(_VIRTUAL_ROOT / rel, code, _VIRTUAL_ROOT, ts_errors, rel_posix=rel)
            self.assertTrue(any(ty in e and "Clone" in e for e in ts_errors), ts_errors)

    def test_ex20_registered_in_monotonic_and_utf8_no_panic_guards(self) -> None:
        self.assertIn(
            ("exercises/ex-20-network-edge/src/transport.rs", "MonotonicReplayStore"),
            _REQUIRED_MONOTONIC_CONSUMERS,
        )
        self.assertIn("ex-20-network-edge", _UTF8_NO_PANIC_CRATES)
        self.assertIn("exercises/ex-20-network-edge/src", _CANONICAL_NO_PANIC_CRATE_SRC_DIRS)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex20_src = root / "exercises" / "ex-20-network-edge" / "src"
            ex20_src.mkdir(parents=True)
            (ex20_src / "lib.rs").write_text("#![forbid(unsafe_code)]\npub mod http_edge;\n", encoding="utf-8")
            (ex20_src / "http_edge.rs").write_text(
                "pub fn bad(b: &[u8]) -> &str { std::str::from_utf8(b).unwrap() }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertTrue(
                any("nostd-utf8-panic lint" in e and "exercises/ex-20-network-edge/src/" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
