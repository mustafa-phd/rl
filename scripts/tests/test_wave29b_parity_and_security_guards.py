"""Unit tests for Wave 29B security and systems anti-regression guards (L5.3, L10.2b, L10.4, L12.5)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks.level05_wave2_guards import (  # noqa: E402
    verify_level05_03_refresh_token_rotation_guard,
)
from verifier.markdown_checks.level08_level12_regression_guards import (  # noqa: E402
    verify_level08_level12_markdown_regression_guards,
)
from verifier.markdown_checks.level10_extra_guardrails import (  # noqa: E402
    verify_level10_02b_real_hal_mocks,
)
from verifier.markdown_checks.level10_xdp_mmio_guardrails import (  # noqa: E402
    verify_level10_04_xdp_operational_safety,
)
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_typestate_compliance,
)


class Wave29bSecurityAntiRegressionTests(unittest.TestCase):
    def _run_md_guard(self, rel_path: str, content: str, fn) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            errors: list[str] = []
            fn(target, content, root, errors)
            return errors

    def test_l05_03_refresh_token_rotation_rejects_missing_forged_token_check(self) -> None:
        bad = (
            "```rust\n"
            "let mut cur = \"rt_1\";\n"
            "let mut used = std::collections::HashSet::new();\n"
            "let mut revoked = false;\n"
            "let mut rotate = |p, next| if revoked {\n"
            "    \"family_revoked\"\n"
            "} else if used.contains(p) {\n"
            "    revoked = true;\n"
            "    \"reuse_detected_revoked_all\"\n"
            "} else {\n"
            "    used.insert(std::mem::replace(&mut cur, next));\n"
            "    \"rotated\"\n"
            "};\n"
            "```\n"
        )
        errors = self._run_md_guard(
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            bad,
            verify_level05_03_refresh_token_rotation_guard,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("level05-refresh-rotation lint", errors[0])

        good = bad.replace(
            "} else {",
            "} else if p != cur {\n    \"invalid_token\"\n} else {",
        )
        self.assertEqual(
            self._run_md_guard(
                "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
                good,
                verify_level05_03_refresh_token_rotation_guard,
            ),
            [],
        )

    def test_l12_05_rejects_unsealed_order_missing_zeroize_and_tautological_invariants(self) -> None:
        rel = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
        valid_details = (
            "<details><summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n"
            "mod capstone_gate {\n"
            "    mod sealed { pub trait Sealed {} }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    pub struct Order<S: State> { seq: u64, _s: core::marker::PhantomData<fn() -> S> }\n"
            "    pub struct SettlementCore;\n"
            "    impl SettlementCore { pub fn settle(&mut self, _o: Order<Authorized>) {} }\n"
            "}\n"
            "```\n</details>\n"
        )
        bad = (
            valid_details
            + "```rust\n"
            "pub struct Order<S>(pub S);\n"
            "pub struct ServerGate([u8; 32]);\n"
            "#[test]\n"
            "fn verify_capstone_invariants() {\n"
            "    let s = |x: u32| x + 1;\n"
            "    assert_eq!(s(1), 2);\n"
            "}\n"
            "```\n"
        )
        errors = self._run_md_guard(rel, bad, verify_level08_level12_markdown_regression_guards)
        joined = "\n".join(errors)
        self.assertIn("level12-capstone-typestate lint", joined)
        self.assertIn("level12-capstone-zeroize lint", joined)
        self.assertIn("level12-capstone-invariants lint", joined)

        unsealed_private = (
            valid_details
            + "```rust\n"
            "pub struct Order<S> { seq: u64, amt: u32, _s: core::marker::PhantomData<fn() -> S> }\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct ServerGate { key: [u8; 32] }\n"
            "#[test]\n"
            "fn verify_capstone_invariants() {\n"
            "    let gate = ServerGate::new([7u8; 32]);\n"
            "    let auth = gate.verify(Order::new(1, 60), &[0u8; 32]).unwrap();\n"
            "    let mut core = SettlementCore::new(100, 1);\n"
            "    assert_eq!(core.settle(auth), Ok(60));\n"
            "}\n"
            "```\n"
        )
        unsealed_errors = self._run_md_guard(
            rel, unsealed_private, verify_level08_level12_markdown_regression_guards
        )
        self.assertTrue(
            any("level12-capstone-typestate lint" in e for e in unsealed_errors),
            unsealed_errors,
        )

        good = (
            valid_details
            + "```rust\n"
            "mod sealed { pub trait Sealed {} }\n"
            "pub trait State: sealed::Sealed {}\n"
            "pub struct Order<S: State> { seq: u64, amt: u32, _s: core::marker::PhantomData<fn() -> S> }\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct ServerGate { key: [u8; 32] }\n"
            "#[test]\n"
            "fn verify_capstone_invariants() {\n"
            "    let gate = ServerGate::new([7u8; 32]);\n"
            "    let auth = gate.verify(Order::new(1, 60), &[0u8; 32]).unwrap();\n"
            "    let mut core = SettlementCore::new(100, 1);\n"
            "    assert_eq!(core.settle(auth), Ok(60));\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_md_guard(rel, good, verify_level08_level12_markdown_regression_guards),
            [],
        )

    def test_typestate_compliance_rejects_public_field_order_struct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-12-formal-verification-and-capstone" / "05-demo.md"
            md_path.parent.mkdir(parents=True)
            body = "pub struct Order<S> { pub seq: u64, _s: core::marker::PhantomData<S> }\n"
            block = CodeBlock(
                file_path=md_path, line_no=1, end_line=3, info="rust", body=body, fence_len=3,
            )
            errors: list[str] = []
            verify_typestate_compliance(block, root, errors)
            self.assertTrue(any("sealed-typestate lint" in e for e in errors), errors)

    def test_l10_04_rejects_ringbuf_tuple_and_shadowing_xdp_closure(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md"
        bad = (
            "```rust\n"
            "pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {\n"
            "    if let Some(mut entry) = DROP_EVENTS.reserve::<(u16, u8, u8)>(0) {\n"
            "        entry.write((dst_port, proto, 0));\n"
            "        entry.submit(0);\n"
            "    }\n"
            "    XDP_DROP\n"
            "}\n"
            "#[xdp]\n"
            "pub fn xdp_firewall(ctx: XdpContext) -> u32 {\n"
            "    let try_xdp_firewall = |_c: &XdpContext| Ok::<u32, ()>(log_if_blocked(23, 6));\n"
            "    try_xdp_firewall(&ctx).unwrap_or(XDP_DROP)\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(bad, encoding="utf-8")
            errors: list[str] = []
            verify_level10_04_xdp_operational_safety(target, bad, rel, errors, repo_root=root)
        joined = "\n".join(errors)
        self.assertIn("RingBuf::reserve", joined)
        self.assertIn("shadow `try_xdp_firewall`", joined)

        good = (
            "```rust\n"
            "pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {\n"
            "    if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {\n"
            "        entry.write(DropEvent { dst_port, proto, _pad: 0 });\n"
            "        entry.submit(0);\n"
            "    }\n"
            "    XDP_DROP\n"
            "}\n"
            "#[xdp]\n"
            "pub fn xdp_firewall(ctx: XdpContext) -> u32 {\n"
            "    try_xdp_firewall(&ctx, read_be_u16, read_at, log_if_blocked).unwrap_or(XDP_DROP)\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(good, encoding="utf-8")
            errors_good: list[str] = []
            verify_level10_04_xdp_operational_safety(target, good, rel, errors_good, repo_root=root)
        self.assertEqual(errors_good, [])

    def test_l10_02b_rejects_concrete_pressure_gauge_and_hardcoded_mock(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md"
        bad = (
            "```rust\n"
            "struct PressureGauge(MockSpi, MockValve);\n"
            "impl PressureGauge {\n"
            "    fn sample_and_flag(&mut self, _limit: u8) -> Result<u8, GaugeError<u8, u8>> {\n"
            "        Err(GaugeError::Pin(2))\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(bad, encoding="utf-8")
            errors: list[str] = []
            verify_level10_02b_real_hal_mocks(target, bad, rel, errors)
        joined = "\n".join(errors)
        self.assertIn("must remain generic `PressureGauge<S: SpiDevice, P: OutputPin>`", joined)
        self.assertIn("instead of returning a hardcoded `GaugeError`", joined)

        good = (
            "```rust\n"
            "pub struct PressureGauge<S, P>(pub S, pub P);\n"
            "impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {\n"
            "    fn sample_and_flag(&mut self, limit: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {\n"
            "        let mut rx = [0u8; 2];\n"
            "        self.0.transfer(&mut rx, &[0x01, 0]).map_err(GaugeError::Spi)?;\n"
            "        if rx[1] > limit { self.1.set_high().map_err(GaugeError::Pin)?; }\n"
            "        Ok(rx[1])\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(good, encoding="utf-8")
            errors_good: list[str] = []
            verify_level10_02b_real_hal_mocks(target, good, rel, errors_good)
        self.assertEqual(errors_good, [])


if __name__ == "__main__":
    unittest.main()
