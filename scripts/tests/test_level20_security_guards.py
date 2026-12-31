"""Isolated fast-tier unit tests for Level 20 security guards (Http2ResetGuard, Http2StreamGuard, DhcpLease, BackendNode)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_exercise_security_parity,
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


def _write_l20_files(
    root: pathlib.Path,
    *,
    h2_reset: str = _VALID_H2_RESET,
    ip_link: str = _VALID_IP_LINK,
    http_edge: str = _VALID_HTTP_EDGE,
) -> None:
    l20_src = root / "examples" / "level-20-network-edge" / "src"
    (l20_src / "http_edge").mkdir(parents=True, exist_ok=True)
    (l20_src / "http_edge" / "h2_reset.rs").write_text(h2_reset, encoding="utf-8")
    (l20_src / "ip_link.rs").write_text(ip_link, encoding="utf-8")
    (l20_src / "http_edge.rs").write_text(http_edge, encoding="utf-8")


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

    def test_typestate_compliance_valid_definitions_pass(self) -> None:
        for rel, code in (
            ("examples/level-20-network-edge/src/http_edge/h2_reset.rs", _VALID_H2_RESET),
            ("examples/level-20-network-edge/src/ip_link.rs", _VALID_IP_LINK),
            ("examples/level-20-network-edge/src/http_edge.rs", _VALID_HTTP_EDGE),
        ):
            errors: list[str] = []
            verify_rust_file_typestate_compliance(_VIRTUAL_ROOT / rel, code, _VIRTUAL_ROOT, errors, rel_posix=rel)
            self.assertEqual(errors, [], f"unexpected errors for {rel}: {errors}")

    def test_typestate_compliance_flags_affine_and_private_field_regressions(self) -> None:
        cases = (
            (
                "examples/level-20-network-edge/src/http_edge/h2_reset.rs",
                "#[derive(Debug, Clone)]\npub struct Http2ResetGuard { active: u32 }\n"
                "#[derive(Debug, Copy, Clone)]\npub struct Http2StreamGuard<'a> { guard: &'a Http2ResetGuard }\n",
                ("Http2ResetGuard", "Http2StreamGuard"),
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
        )
        for rel, code, expected_tokens in cases:
            errors: list[str] = []
            verify_rust_file_typestate_compliance(_VIRTUAL_ROOT / rel, code, _VIRTUAL_ROOT, errors, rel_posix=rel)
            for tok in expected_tokens:
                self.assertTrue(any(tok in e for e in errors), f"missing {tok!r} in {errors}")


if __name__ == "__main__":
    unittest.main()
