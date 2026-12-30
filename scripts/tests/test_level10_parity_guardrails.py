#!/usr/bin/env python3
"""Unit tests for permanent Level 10 anti-regression guards (PR #1087 & PR #1090)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks.ex10_nostd_mmio import (  # noqa: E402
    _EX10_XDP_TRUNC_ARP_RE,
    _body_has_pattern_with_drop,
    verify_ex10_nostd_mmio_parity,
)
from verifier.exercise_checks.exercise_structural_and import (  # noqa: E402
    _extract_braced_fn_body,
    _extract_ex10_reachable_test_fns,
)
from verifier.markdown_checks.level10_extra_guardrails import (  # noqa: E402
    _has_unsafe_get_ptr,
)
from verifier.rust_audit import extract_fn_body as _extract_fn_body  # noqa: E402
from verifier.markdown_checks.level10_parity_guardrails import (  # noqa: E402
    verify_level10_parity_guardrails,
)


class TestLevel10ParityGuardrails(unittest.TestCase):
    def _run_l10(
        self,
        lesson_name: str,
        content: str,
        extra_files: dict[str, str] | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / lesson_name
            md.parent.mkdir(parents=True, exist_ok=True)
            md.write_text(content, encoding="utf-8")
            for rel, body in (extra_files or {}).items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            errors: list[str] = []
            verify_level10_parity_guardrails(md, content, root, errors)
            return errors

    # 1. XDP Operational Safety (04-ebpf-kernel-observability-aya.md)
    def test_xdp_safety_rejects_fail_closed_non_ipv4_and_icmp_and_missing_veth_workflow(self) -> None:
        bad = (
            "# 10.4\n\n"
            "ICMP_MIN_HLEN = 8 و seen_fragment و is_more_fragments\n\n"
            "## 5. XDP\n\n"
            "```rust\n"
            "fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {\n"
            "    if et != 0x0800 { return Ok(xdp_action::XDP_DROP); }\n"
            "    let min_l4 = match proto { 6 => 20, 17 => 8, _ => return Err(()) };\n"
            "    Ok(xdp_action::XDP_PASS)\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "fn parse_l2_l3(ctx: &XdpContext) -> Result<Option<(u8, usize, usize, bool)>, ()> {\n"
            "    if et != 0x0800 { return Err(()); }\n"
            "    if mf && (rem == 0 || !rem.is_multiple_of(8)) { return Err(()); }\n"
            "    Ok(Some((6, 34, rem, mf)))\n"
            "}\n"
            "fn parse_l4_port(proto: u8) -> Result<Option<u16>, ()> {\n"
            "    match proto { 6 => Ok(Some(80)), 17 => Ok(Some(53)), _ => Err(()) }\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("04-ebpf-kernel-observability-aya.md", bad)
        self.assertTrue(any("try_xdp_firewall" in e and "non-IPv4" in e for e in errs), errs)
        self.assertTrue(any("try_xdp_firewall" in e and "non-TCP/UDP" in e for e in errs), errs)
        self.assertTrue(any("try_xdp_firewall" in e and "IPv4 version" in e for e in errs), errs)
        self.assertTrue(any("try_xdp_firewall" in e and "hl < 20" in e for e in errs), errs)
        self.assertTrue(any("parse_l2_l3" in e and "non-IPv4" in e for e in errs), errs)
        self.assertTrue(any("parse_l4_port" in e and "non-TCP/UDP" in e for e in errs), errs)
        self.assertTrue(any("parse_l4_port" in e and "ptr_at::<[u8; 20]>" in e for e in errs), errs)
        self.assertTrue(any("veth" in e and "ip netns" in e for e in errs), errs)
        self.assertTrue(any("bpf-linker" in e for e in errs), errs)

    def test_xdp_safety_accepts_fail_open_handlers_and_isolated_veth_workflow(self) -> None:
        good = (
            "# 10.4\n\n"
            "## 5. XDP\n\n"
            "```rust\n"
            "const ICMP_MIN_HLEN: usize = 8;\n"
            "fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {\n"
            "    if et != 0x0800 {\n"
            "        return Ok(xdp_action::XDP_PASS);\n"
            "    }\n"
            "    if (ip[0] >> 4) != 4 || hl < 20 || tot < hl || ctx.data() + 14 + tot > ctx.data_end() { return Err(()); }\n"
            "    let min_l4 = match proto { 6 => 20, 17 => 8, _ => return Ok(xdp_action::XDP_PASS) };\n"
            "    let _ = (seen_fragment, is_more_fragments);\n"
            "    Ok(if blocked { xdp_action::XDP_DROP } else { xdp_action::XDP_PASS })\n"
            "}\n"
            "```\n\n"
            "```bash\n"
            "cargo install bpf-linker cargo-generate\n"
            "cargo generate https://github.com/aya-rs/aya-template --name xdp-fw\n"
            "sudo ip netns add xdp-lab\n"
            "sudo ip link add veth-host type veth peer name veth-ns\n"
            "```\n\n"
            "```rust\n"
            "fn parse_l2_l3(ctx: &XdpContext) -> Result<Option<(u8, usize, usize, bool)>, ()> {\n"
            "    if et != 0x0800 { return Ok(None); }\n"
            "    if mf && (rem == 0 || !rem.is_multiple_of(8)) { return Err(()); }\n"
            "    Ok(Some((6, 34, rem, mf)))\n"
            "}\n"
            "fn parse_l4_port(ctx: &XdpContext, proto: u8, off: usize) -> Result<Option<u16>, ()> {\n"
            "    let _ = ptr_at::<[u8; 20]>(ctx, off)?;\n"
            "    match proto { 6 => Ok(Some(80)), 17 => Ok(Some(53)), _ => Ok(None) }\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("04-ebpf-kernel-observability-aya.md", good)
        self.assertEqual(errs, [])

    # 2. DelayNs Overflow Guard (02b + examples/exercises hal.rs + hal_tests.rs)
    def _minimal_valid_sec3_02b(self) -> str:
        return (
            "# 10.2b\n\n"
            "## 3. مشغّل `PressureGauge`\n\n"
            "### ب) محاكاة\n\n"
            "```rust\n"
            "trait OutputPin { type Error; fn set_high(&mut self) -> Result<(), Self::Error>; }\n"
            "trait SpiDevice { type Error; fn transfer(&mut self, r: &mut [u8], w: &[u8]) -> Result<(), Self::Error>; }\n"
            "enum GaugeError<S, P> { Spi(S), Pin(P) }\n"
            "struct PressureGauge<S, P> { spi: S, valve: P }\n"
            "impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {\n"
            "    fn sample_and_flag(&mut self, _m: u8) -> Result<u8, GaugeError<S::Error, P::Error>> { Ok(0) }\n"
            "}\n"
            "struct MockSpi; struct MockValve;\n"
            "impl SpiDevice for MockSpi { type Error = (); fn transfer(&mut self, _r: &mut [u8], _w: &[u8]) -> Result<(), ()> { Ok(()) } }\n"
            "impl OutputPin for MockValve { type Error = (); fn set_high(&mut self) -> Result<(), ()> { Ok(()) } }\n"
            "```\n\n"
            "### ج) حقن الأعطال\n\n"
            "```rust\n"
            "impl SpiDevice for MockSpi { type Error = (); fn transfer(&mut self, _r: &mut [u8], _w: &[u8]) -> Result<(), ()> { Ok(()) } }\n"
            "impl OutputPin for MockValve { type Error = (); fn set_high(&mut self) -> Result<(), ()> { Ok(()) } }\n"
            "let _ = (GaugeError::Spi(()), GaugeError::Pin(()));\n"
            "```\n\n"
        )

    def test_delay_ns_guard_rejects_saturating_mul_and_missing_10_000_ms_tests(self) -> None:
        bad_md = (
            self._minimal_valid_sec3_02b()
            + "## 7. سمة `DelayNs`\n\n"
            "```rust\n"
            "trait DelayNs {\n"
            "    fn delay_ns(&mut self, ns: u32);\n"
            "    fn delay_us(&mut self, us: u32) { self.delay_ns(us.saturating_mul(1_000)); }\n"
            "    fn delay_ms(&mut self, ms: u32) { self.delay_us(ms.saturating_mul(1_000)); }\n"
            "}\n"
            "```\n"
        )
        bad_hal_rs = (
            "pub trait DelayNs {\n"
            "    fn delay_ns(&mut self, ns: u32);\n"
            "    fn delay_us(&mut self, us: u32) { self.delay_ns(us.saturating_mul(1_000)); }\n"
            "    fn delay_ms(&mut self, ms: u32) { self.delay_ns(ms.saturating_mul(1_000_000)); }\n"
            "}\n"
        )
        errs = self._run_l10(
            "02b-embedded-hal-drivers.md",
            bad_md,
            extra_files={
                "examples/level-10-nostd/src/hal.rs": bad_hal_rs,
                "exercises/ex-10-nostd-mmio/src/hal.rs": bad_hal_rs,
                "examples/level-10-nostd/tests/hal_tests.rs": "fn t() { d.delay_ms(5); }\n",
            },
        )
        self.assertTrue(any("02b-embedded-hal-drivers.md" in e and "saturating_mul" in e for e in errs), errs)
        self.assertTrue(any("02b-embedded-hal-drivers.md" in e and "delay_ms(10_000)" in e for e in errs), errs)
        self.assertTrue(any("examples/level-10-nostd/src/hal.rs" in e and "saturating_mul" in e for e in errs), errs)
        self.assertTrue(any("exercises/ex-10-nostd-mmio/src/hal.rs" in e and "saturating_mul" in e for e in errs), errs)
        self.assertTrue(any("examples/level-10-nostd/tests/hal_tests.rs" in e and "delay_ms(10_000)" in e for e in errs), errs)

        # Wave 11 negative: fn delay_ms outside trait DelayNs and missing 10_000 ms in ex-10 hal_tests.rs
        split_hal = (
            "pub trait DelayNs { fn delay_ns(&mut self, ns: u32); }\n"
            "struct Fake;\n"
            "impl Fake {\n"
            "    fn delay_us(&mut self, mut us: u32) { while us > 0 { self.delay_ns(1); us -= 1; } }\n"
            "    fn delay_ms(&mut self, mut ms: u32) { while ms > 0 { self.delay_ns(1); ms -= 1; } }\n"
            "}\n"
        )
        w11_errs = self._run_l10(
            "02b-embedded-hal-drivers.md",
            bad_md,
            extra_files={
                "examples/level-10-nostd/src/hal.rs": split_hal,
                "exercises/ex-10-nostd-mmio/tests/hal_tests.rs": "fn t() { delay.delay_ms(5); }\n",
            },
        )
        self.assertTrue(any("examples/level-10-nostd/src/hal.rs" in e and "missing `delay_us`" in e for e in w11_errs), w11_errs)
        self.assertTrue(any("exercises/ex-10-nostd-mmio/tests/hal_tests.rs" in e and "10_000" in e for e in w11_errs), w11_errs)

    def test_wave11_multiline_wildcard_ipv4_return_and_fenced_scoping(self) -> None:
        bad_xdp = (
            "# 10.4\n\n"
            "ICMP_MIN_HLEN = 8 seen_fragment is_more_fragments ip netns veth bpf-linker aya-template\n\n"
            "## 5. XDP\n\n"
            "```rust\n"
            "fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {\n"
            "    if et != 0x0800 { return Ok(xdp_action::XDP_PASS); }\n"
            "    if (ip[0] >> 4) != 4 || hl < 20 || tot < hl { let _ = 1; }\n"
            "    let _ = match proto {\n"
            "        6 => 20,\n"
            "        _ => {\n"
            "            return Err(());\n"
            "        }\n"
            "    };\n"
            "    Ok(xdp_action::XDP_PASS)\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("04-ebpf-kernel-observability-aya.md", bad_xdp)
        self.assertTrue(any("non-TCP/UDP" in e for e in errs), errs)
        self.assertTrue(any("IPv4 version" in e for e in errs), errs)
        self.assertTrue(any("hl < 20" in e for e in errs), errs)
        self.assertTrue(any("ICMP_MIN_HLEN = 8" in e for e in errs), errs)
        self.assertTrue(any("veth" in e and "ip netns" in e for e in errs), errs)

        prose_only_qemu = (
            "# 10.1\n\n"
            "## 1. QEMU\n\n"
            "استخدم qemu-system-arm و thumbv7m-none-eabi و lm3s6965evb و cargo run في الشرح.\n"
        )
        q_errs = self._run_l10("01-no-std-and-alloc.md", prose_only_qemu)
        self.assertTrue(any("qemu-system-arm" in e for e in q_errs), q_errs)

    def test_delay_ns_guard_accepts_chunked_loops_and_10_000_ms_tests(self) -> None:
        good_trait = (
            "pub trait DelayNs {\n"
            "    fn delay_ns(&mut self, ns: u32);\n"
            "    fn delay_us(&mut self, mut us: u32) {\n"
            "        while us > 1_000_000 { self.delay_ns(1_000_000_000); us -= 1_000_000; }\n"
            "        self.delay_ns(us * 1_000);\n"
            "    }\n"
            "    fn delay_ms(&mut self, mut ms: u32) {\n"
            "        while ms > 1_000 { self.delay_ns(1_000_000_000); ms -= 1_000; }\n"
            "        self.delay_ns(ms * 1_000_000);\n"
            "    }\n"
            "}\n"
        )
        good_md = (
            self._minimal_valid_sec3_02b()
            + "## 7. سمة `DelayNs`\n\n"
            f"```rust\n{good_trait}long_timer.delay_ms(10_000);\n```\n"
        )
        errs = self._run_l10(
            "02b-embedded-hal-drivers.md",
            good_md,
            extra_files={
                "examples/level-10-nostd/src/hal.rs": f"// avoids saturating_mul\n{good_trait}",
                "exercises/ex-10-nostd-mmio/src/hal.rs": f"/// no saturating_mul\n{good_trait}",
                "examples/level-10-nostd/tests/hal_tests.rs": "fn t() { delay.delay_ms(10_000); }\n",
            },
        )
        self.assertEqual(errs, [])

    # 3. Real-Driver Invocation in Mock Driver Tests (02b-embedded-hal-drivers.md)
    def test_mock_driver_guard_rejects_parallel_helpers_and_direct_mock_calls(self) -> None:
        bad = (
            self._minimal_valid_sec3_02b()
            + "## 5. سمة `SpiDevice`\n\n"
            "### ب) اختبار المشغّل بمحاكيات\n\n"
            "```rust\n"
            "fn run_tx(ops: &mut [Operation<'_>]) {\n"
            "    for op in ops { match op { Operation::Write(_) => {} Operation::DelayNs(_) => {} Operation::Read(_) => {} } }\n"
            "}\n"
            "```\n\n"
            "## 6. ناقل `I2c`\n\n"
            "### ب) اختبار المشغّل بمحاكيات\n\n"
            "```rust\n"
            "fn fake_i2c_test() {}\n"
            "```\n\n"
            "## ملحق: التحصين\n\n"
            "### 4. الاختبار الحتمي في CI عبر `embedded-hal-mock`\n\n"
            "```rust\n"
            "use embedded_hal_mock::eh1::spi::{Mock as SpiMock, Transaction as SpiTx};\n"
            "#[test]\n"
            "fn direct_mock_only() {\n"
            "    let mut spi = SpiMock::new(&[]);\n"
            "    spi.done();\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("02b-embedded-hal-drivers.md", bad)
        self.assertTrue(any("impl SpiDeviceTx for" in e for e in errs), errs)
        self.assertTrue(any("read_sensor_reg" in e for e in errs), errs)
        self.assertTrue(any("fn run_tx(" in e for e in errs), errs)
        self.assertTrue(any("impl I2c for" in e for e in errs), errs)
        self.assertTrue(any("read_temp_raw" in e for e in errs), errs)
        self.assertTrue(any("read_chip_id" in e for e in errs), errs)

    def test_mock_driver_guard_accepts_real_driver_invocations(self) -> None:
        good = (
            self._minimal_valid_sec3_02b()
            + "## 5. سمة `SpiDevice`\n\n"
            "### ب) اختبار المشغّل `read_sensor_reg` بمحاكٍ حقيقي\n\n"
            "```rust\n"
            "fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, reg: u8) -> Result<[u8; 2], S::Error> { Ok([0, reg]) }\n"
            "impl SpiDeviceTx for MockSpiTx {\n"
            "    type Error = ();\n"
            "    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), ()> {\n"
            "        for op in ops {\n"
            "            match op {\n"
            "                Operation::Write(_) => {}\n"
            "                Operation::DelayNs(_) => {}\n"
            "                Operation::Read(_) => {}\n"
            "            }\n"
            "        }\n"
            "        Ok(())\n"
            "    }\n"
            "}\n"
            "assert_eq!(read_sensor_reg(&mut spi, 0x0F), Ok([0, 0x0F]));\n"
            "```\n\n"
            "## 6. ناقل `I2c`\n\n"
            "### ب) اختبار المشغّل `read_temp_raw` بمحاكٍ حقيقي\n\n"
            "```rust\n"
            "fn read_temp_raw<B: I2c>(bus: &mut B) -> Result<u16, B::Error> { Ok(400) }\n"
            "impl I2c for MockI2c { type Error = (); fn write_read(&mut self, _: u8, _: &[u8], _: &mut [u8]) -> Result<(), ()> { Ok(()) } }\n"
            "assert_eq!(read_temp_raw(&mut bus), Err(\"nack\"));\n"
            "```\n\n"
            "## ملحق: التحصين\n\n"
            "### 4. الاختبار الحتمي في CI عبر `embedded-hal-mock`\n\n"
            "```rust\n"
            "use embedded_hal_mock::eh1::spi::{Mock as SpiMock, Transaction as SpiTx};\n"
            "fn read_chip_id<S: SpiDevice>(spi: &mut S) -> Result<u8, S::Error> { Ok(82) }\n"
            "#[test]\n"
            "fn reads_sensor_over_mock_spi() {\n"
            "    let mut spi = SpiMock::new(&[]);\n"
            "    assert_eq!(read_chip_id(&mut spi).unwrap(), 82);\n"
            "    spi.done();\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("02b-embedded-hal-drivers.md", good)
        self.assertEqual(errs, [])

    # 4. Hands-On QEMU Execution Workflow (01-no-std-and-alloc.md)
    def test_qemu_workflow_guard_rejects_missing_instructions_and_accepts_reproducible_steps(self) -> None:
        base_01 = (
            "# 10.1\n\n"
            "```rust\n"
            "struct FixedVec<const N: usize> { items: [u16; N] }\n"
            "impl<const N: usize> FixedVec<N> { fn push(&mut self, _v: u16) -> Result<(), u16> { Ok(()) } }\n"
            "```\n\n"
            "تفرض `level-10-nostd` سمة `#[forbid(unsafe_code)]` على fixed_buf و frame و hal و sandbox و xdp وتستثني mmio.\n\n"
            "## 4. هيكل الملف التنفيذي المجرد\n\n"
        )
        errs_bad = self._run_l10("01-no-std-and-alloc.md", base_01)
        self.assertTrue(any("qemu-system-arm" in e for e in errs_bad), errs_bad)
        self.assertTrue(any("thumbv7m-none-eabi" in e for e in errs_bad), errs_bad)
        self.assertTrue(any("lm3s6965evb" in e for e in errs_bad), errs_bad)
        self.assertTrue(any("cargo run" in e for e in errs_bad), errs_bad)

        good_01 = (
            base_01
            + "```bash\n"
            "rustup target add thumbv7m-none-eabi\n"
            "qemu-system-arm -machine lm3s6965evb -kernel app\n"
            "cargo run --release\n"
            "```\n"
        )
        errs_good = self._run_l10("01-no-std-and-alloc.md", good_01)
        self.assertEqual(errs_good, [])

    # 5. Wave 16 Seat 6 Regression Guards (L10.4 stubs/inlining/VLAN, L10.2b concrete sample_and_flag/ops/NACK, L10.1 fixed_buf/macro/513)
    def test_wave16_xdp_stub_inlining_bounds_and_vlan_guardrails(self) -> None:
        bad = (
            "# 10.4\n\n"
            "## 5. XDP\n\n"
            "```rust\n"
            "const ICMP_MIN_HLEN: usize = 8;\n"
            "fn ptr_at<T>(ctx: &XdpContext, off: usize) -> Result<*const T, ()> { Err(()) }\n"
            "fn read_at<const N: usize>(ctx: &XdpContext, off: usize) -> Result<[u8; N], ()> { Err(()) }\n"
            "fn try_xdp_firewall(_: &XdpContext, f: impl Fn(u16, u8) -> u32) -> Result<u32, ()> { Ok(f(23, 6)) }\n"
            "```\n\n"
            "```rust\n"
            "pub fn inspect_l2_l4(pkt: &[u8]) -> Option<()> {\n"
            "    for _ in 0..2 { if !matches!(et, 0x8100) { break; } }\n"
            "    Some(())\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("04-ebpf-kernel-observability-aya.md", bad)
        self.assertTrue(any("fn ptr_at" in e and "#[inline(always)]" in e for e in errs), errs)
        self.assertTrue(any("fn read_at" in e and "#[inline(always)]" in e for e in errs), errs)
        self.assertTrue(any("try_xdp_firewall" in e and "hardcoded stub" in e for e in errs), errs)
        self.assertTrue(any("inspect_l2_l4" in e and "third stacked VLAN" in e for e in errs), errs)

        missing_14_tot = (
            "# 10.4\n\n## 5. XDP\n\n```rust\n"
            "const ICMP_MIN_HLEN: usize = 8;\n"
            "#[inline(always)] fn read_at<const N: usize>(ctx: &XdpContext, off: usize) -> Result<[u8; N], ()> { Err(()) }\n"
            "fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {\n"
            "    if et != 0x0800 { return Ok(xdp_action::XDP_PASS); }\n"
            "    if (ip[0] >> 4) != 4 || hl < 20 || tot < hl { return Err(()); }\n"
            "    let _ = match proto { 6 => 20, _ => return Ok(xdp_action::XDP_PASS) };\n"
            "    let _ = (ctx, seen_fragment, is_more_fragments);\n"
            "    Ok(xdp_action::XDP_PASS)\n"
            "}\n```\n"
        )
        errs_tot = self._run_l10("04-ebpf-kernel-observability-aya.md", missing_14_tot)
        self.assertTrue(any("14 + tot" in e for e in errs_tot), errs_tot)

    def test_wave16_hal_concrete_sample_and_flag_fake_spi_log_and_missing_nack(self) -> None:
        bad = (
            "# 10.2b\n\n"
            "## 3. مشغّل\n\n"
            "### ب) محاكاة\n\n"
            "```rust\n"
            "struct PressureGauge<S, P>(S, P);\n"
            "enum GaugeError { Spi(u8), Pin(u8) }\n"
            "fn sample_and_flag(g: &mut PressureGauge<MockSpi, MockValve>, m: u8) -> Result<u8, GaugeError> { Ok(m) }\n"
            "impl SpiDevice for MockSpi { fn transfer(&mut self, _: &mut [u8], _: &[u8]) -> Result<(), u8> { Ok(()) } }\n"
            "impl OutputPin for MockValve { fn set_high(&mut self) -> Result<(), u8> { Ok(()) } }\n"
            "```\n\n"
            "### ج) حقن الأعطال\n\n"
            "```rust\n"
            "impl SpiDevice for MockSpi { type Error = u8; fn transfer(&mut self, _: &mut [u8], _: &[u8]) -> Result<(), u8> { Ok(()) } }\n"
            "impl OutputPin for MockValve { type Error = u8; fn set_high(&mut self) -> Result<(), u8> { Ok(()) } }\n"
            "let _ = (GaugeError::Spi(1), GaugeError::Pin(2));\n"
            "```\n\n"
            "## 5. سمة `SpiDevice`\n\n"
            "### ب) محاكاة\n\n"
            "```rust\n"
            "impl SpiDeviceTx for MockSpiTx {\n"
            "    fn transaction(&mut self, _: &mut [Operation<'_>]) {\n"
            "        self.0.extend([\"cs_low\", \"write\", \"delay\", \"read\", \"cs_high\"]);\n"
            "    }\n"
            "}\n"
            "let _ = read_sensor_reg(&mut spi, 0x0F);\n"
            "```\n\n"
            "## 6. ناقل `I2c`\n\n"
            "### ب) محاكاة\n\n"
            "```rust\n"
            "impl I2c for MockI2c { type Error = &'static str; fn write_read(&mut self, _: u8, _: &[u8], _: &mut [u8]) -> Result<(), &'static str> { Ok(()) } }\n"
            "assert_eq!(read_temp_raw(&mut bus), Ok(400));\n"
            "```\n"
        )
        errs = self._run_l10("02b-embedded-hal-drivers.md", bad)
        self.assertTrue(any("concrete-type free function" in e for e in errs), errs)
        self.assertTrue(any("iterate over `ops`" in e for e in errs), errs)
        self.assertTrue(any("NACK" in e for e in errs), errs)

    def test_wave16_l10_01_fixed_buf_unsafe_link_and_golf_regressions(self) -> None:
        bad = (
            "# 10.1\n\n"
            "```rust\n"
            "struct FixedVec<const N: usize> { items: [u16; N] }\n"
            "impl<const N: usize> FixedVec<N> { fn push(&mut self, _v: u16) -> Result<(), u16> { Ok(()) } }\n"
            "macro_rules! s { ($t:ty) => {}; }\n"
            "fn cap_ok(n: usize) -> bool { n < 513 }\n"
            "```\n\n"
            "تُعيد `level-10-nostd` تصدير مخازنها من [`fixed_buf.rs`](../examples/stack-buf-primitives/src/fixed_buf.rs) (5 كتل `unsafe`)، وتفرض `#[forbid(unsafe_code)]` على fixed_buf و frame و hal و sandbox و xdp وتستثني mmio.\n"
        )
        errs = self._run_l10("01-no-std-and-alloc.md", bad)
        self.assertTrue(any("lib.rs" in e and "fixed_buf.rs" in e for e in errs), errs)
        self.assertTrue(any("n < 513" in e for e in errs), errs)
        from verifier.markdown_checks.parity_rules import verify_global_binding_clarity
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-10-os-nostd-and-ebpf" / "01-no-std-and-alloc.md"
            p.parent.mkdir(parents=True)
            p.write_text(bad, encoding="utf-8")
            b_errs: list[str] = []
            verify_global_binding_clarity(p, bad, root, b_errs)
            self.assertTrue(any("binding-clarity" in e and "`s`" in e for e in b_errs), b_errs)

    # 6. Hardened Level 10 Verifier Regressions (#[ignore], assert_ne!, nested unsafe get_ptr, comment/trait hijacks)
    def test_ignored_tests_and_bodyless_declarations_are_excluded_from_ex10_coverage(self) -> None:
        masked = (
            "trait Runner { fn helper(&self, buf: [u8; 4]); }\n"
            "#[test]\n"
            "#[ignore]\n"
            "fn ignored_plain() { let _ = ARP_MIN_HLEN - 1; assert_eq!(res, XdpAction::Drop); }\n"
            "#[ignore =         ]\n"
            "#[test]\n"
            "fn ignored_with_reason() { let _ = TCP_MIN_HLEN - 1; assert_eq!(res, XdpAction::Drop); }\n"
            "#[test] #[ignore] fn ignored_same_line() { let _ = UDP_MIN_HLEN - 1; assert_eq!(res, XdpAction::Drop); }\n"
            "#[test]\n"
            "fn active_test(buf: [u8; 16]) {\n"
            "    helper_called();\n"
            "}\n"
            "fn helper_called() { assert_eq!(res, XdpAction::Drop); }\n"
            "fn unused_helper() { assert_eq!(res, XdpAction::Drop); }\n"
        )
        direct_count, reachable = _extract_ex10_reachable_test_fns(masked)
        self.assertEqual(direct_count, 1)
        reachable_names = [name for name, _ in reachable]
        self.assertEqual(reachable_names, ["active_test", "helper_called"])

        # Bodyless declaration with ';' before '{' must return None, while array type '[u8; 16]' in signature must succeed.
        decl_idx = masked.index("fn helper(")
        self.assertIsNone(_extract_braced_fn_body(masked, decl_idx))
        active_idx = masked.index("fn active_test(")
        active_body = _extract_braced_fn_body(masked, active_idx)
        self.assertIsNotNone(active_body)
        self.assertIn("helper_called()", active_body or "")

    def test_verify_ex10_nostd_mmio_parity_rejects_ignored_xdp_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10 = root / "exercises" / "ex-10-nostd-mmio"
            src = ex10 / "src"
            cases = ex10 / "tests" / "xdp_cases"
            src.mkdir(parents=True)
            cases.mkdir(parents=True)
            (src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n",
                encoding="utf-8",
            )
            (cases / "ipv4_and_vlan.rs").write_text(
                "#[test]\n"
                "#[ignore]\n"
                "fn t_all_ignored() {\n"
                "    assert_eq!(xdp_filter_packet(&arp[..14 + ARP_MIN_HLEN - 1]), XdpAction::Drop);\n"
                "    let p = 443; let f = 0x2000u16; assert_eq!(res, XdpAction::Drop);\n"
                "    let h = IPPROTO_FRAGMENT; let p2 = 443; assert_eq!(res, XdpAction::Drop);\n"
                "    let rh = [0u8, 0, 2, 1]; let next = IPPROTO_ROUTING; assert_eq!(res, XdpAction::Drop);\n"
                "    let rh2 = [0u8, 0, 2, 0]; let next2 = IPPROTO_ROUTING; assert_eq!(res, XdpAction::Pass);\n"
                "    let _ = [(IPPROTO_DSTOPTS, 0), (IPPROTO_HOPOPTS, 0)];\n"
                "}\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_ex10_nostd_mmio_parity(root, errs)
            self.assertTrue(
                any("missing `#[test]` functions in `tests/xdp_cases/`" in e for e in errs),
                errs,
            )

            # Even with one unrelated active #[test], RFC checks must NOT match code inside #[ignore] tests.
            (cases / "ipv6_extensions.rs").write_text(
                "#[test]\n"
                "fn unrelated_active_test() { assert_eq!(1, 1); }\n",
                encoding="utf-8",
            )
            errs2: list[str] = []
            verify_ex10_nostd_mmio_parity(root, errs2)
            self.assertTrue(any("RFC 791" in e for e in errs2), errs2)
            self.assertTrue(any("RFC 8200 §4.5" in e for e in errs2), errs2)
            self.assertTrue(any("RFC 8200 §4.4 active" in e for e in errs2), errs2)
            self.assertTrue(any("RFC 8200 §4.4 inactive" in e for e in errs2), errs2)
            self.assertTrue(any("IPPROTO_HOPOPTS" in e for e in errs2), errs2)

    def test_body_has_pattern_with_drop_rejects_negated_assertions(self) -> None:
        self.assertFalse(
            _body_has_pattern_with_drop(
                "{ assert_ne!(xdp_filter_packet(&arp[..14 + ARP_MIN_HLEN - 1]), XdpAction::Drop); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )
        self.assertFalse(
            _body_has_pattern_with_drop(
                "{ let n = ARP_MIN_HLEN - 1; assert_ne!(res, XdpAction::Drop); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )
        self.assertFalse(
            _body_has_pattern_with_drop(
                "{ let n = ARP_MIN_HLEN - 1; assert!(res != XdpAction::Drop); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )
        self.assertTrue(
            _body_has_pattern_with_drop(
                "{ assert_eq!(xdp_filter_packet(&arp[..14 + ARP_MIN_HLEN - 1]), XdpAction::Drop); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )
        self.assertTrue(
            _body_has_pattern_with_drop(
                "{ let n = ARP_MIN_HLEN - 1; assert!(res == XdpAction::Drop); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )

    def test_nested_unsafe_get_ptr_and_fn_body_comment_trait_hijacks(self) -> None:
        nested_unsafe_md = (
            "# 10.4\n\n"
            "## 5. XDP\n\n"
            "```rust\n"
            "fn demo(map: &HashMap<u32, u32>, key: u32) {\n"
            "    unsafe {\n"
            "        if true { let _ = 1; }\n"
            "        let _ = map.get_ptr(&key);\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10("04-ebpf-kernel-observability-aya.md", nested_unsafe_md)
        self.assertTrue(any("level10-xdp-safety lint" in e and "get_ptr" in e for e in errs), errs)
        self.assertTrue(
            _has_unsafe_get_ptr("unsafe { if true { let _ = 1; } let _ = map.get_ptr(&key); }")
        )
        self.assertFalse(
            _has_unsafe_get_ptr("unsafe { let _ = 1; } let _ = map.get_ptr(&key);")
        )

        hijack_code = (
            "// fn parse_ipv4_tcp_udp(pkt: &[u8]) { return fake_comment_body; }\n"
            "const S: &str = \"fn parse_ipv4_tcp_udp() { return fake_str_body; }\";\n"
            "trait Parser { fn parse_ipv4_tcp_udp(&self, buf: [u8; 4]) -> Option<u16>; }\n"
            "fn parse_ipv4_tcp_udp(buf: &[u8; 20]) -> Option<u16> {\n"
            "    Some(real_body_marker(buf))\n"
            "}\n"
        )
        body = _extract_fn_body(hijack_code, "parse_ipv4_tcp_udp")
        self.assertIsNotNone(body)
        self.assertIn("real_body_marker", body or "")
        self.assertNotIn("fake_comment_body", body or "")
        self.assertNotIn("fake_str_body", body or "")

    def test_hardened_xdp_assertions_disabled_tests_and_span_unique_ids(self) -> None:
        from verifier.exercise_checks.ex10_nostd_mmio import (
            _EX10_XDP_INACTIVE_NON_RH0_RE,
            _body_has_pattern_with_action,
        )
        from verifier.exercise_checks.exercise_structural_and import (
            _extract_ex10_reachable_test_fns,
        )

        # Reject unary negation and bare `==` without an assertion macro
        self.assertFalse(
            _body_has_pattern_with_drop(
                "{ let n = ARP_MIN_HLEN - 1; assert!(!(res == XdpAction::Drop)); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )
        self.assertFalse(
            _body_has_pattern_with_drop(
                "{ let n = ARP_MIN_HLEN - 1; let _ = (res == XdpAction::Drop); }",
                _EX10_XDP_TRUNC_ARP_RE,
            )
        )
        self.assertTrue(
            _body_has_pattern_with_action(
                "{ let hdr = [0u8, 0, 2, 0]; let pkt = build(IPPROTO_ROUTING, hdr); assert_eq!(inspect(&pkt), XdpAction::Pass); }",
                _EX10_XDP_INACTIVE_NON_RH0_RE,
                "Pass",
            )
        )
        self.assertFalse(
            _body_has_pattern_with_action(
                "{ let hdr = [0u8, 0, 2, 0]; let pkt = build(IPPROTO_ROUTING, hdr); assert_ne!(inspect(&pkt), XdpAction::Pass); }",
                _EX10_XDP_INACTIVE_NON_RH0_RE,
                "Pass",
            )
        )

        # Reject #[cfg(false)], #[cfg(any())], #[cfg_attr(test, ignore)] and duplicate-name merging
        src = (
            "#[test]\n#[cfg(false)]\nfn t_false() { let _ = SECRET_A; }\n"
            "#[test]\n#[cfg(any())]\nfn t_any() { let _ = SECRET_B; }\n"
            "#[test]\n#[cfg_attr(test, ignore = \"skip\")]\nfn t_cfg_ignore() { let _ = SECRET_C; }\n"
            "mod a { #[test] fn dup() { let _ = ACTIVE_OK; } }\n"
            "mod b { #[test] #[ignore] fn dup() { let _ = IGNORED_LEAK; } }\n"
        )
        direct_count, reachable = _extract_ex10_reachable_test_fns(src)
        self.assertEqual(direct_count, 1)
        joined = "\n".join(body for _, body in reachable)
        self.assertIn("ACTIVE_OK", joined)
        for leak in ("SECRET_A", "SECRET_B", "SECRET_C", "IGNORED_LEAK"):
            self.assertNotIn(leak, joined)

    def test_hardened_level10_extra_guardrails_edge_cases(self) -> None:
        from verifier.markdown_checks.level10_extra_guardrails import (
            _check_delay_ns_chunked_impl,
            _has_function_call,
            _has_i2c_nack_assert,
        )

        # Bodyless delay_us; must not borrow delay_ms's chunked body
        delay_errs: list[str] = []
        _check_delay_ns_chunked_impl(
            "trait DelayNs { fn delay_us(&mut self, us: u32); fn delay_ms(&mut self, mut ms: u32) { while ms > 0 { self.delay_ns(1); ms -= 1; } } }",
            "test.rs",
            1,
            delay_errs,
        )
        self.assertTrue(any("delay_us" in e for e in delay_errs), delay_errs)

        # Nested angle brackets in _extract_fn_body
        nested_gen = "fn demo<T: Into<Option<u8>>>(x: T) -> Option<u8> { x.into() }\n"
        self.assertIn("x.into()", _extract_fn_body(nested_gen, "demo") or "")

        # _has_function_call ignores comments, strings, and pub(crate) async fn defs
        self.assertFalse(_has_function_call("pub(crate) async fn foo() { /* foo() */ let _ = \"foo()\"; }", "foo"))
        self.assertTrue(_has_function_call("pub(crate) async fn foo() {} fn bar() { foo(); }", "foo"))

        # _has_i2c_nack_assert ignores format-message-only "nack"
        self.assertFalse(_has_i2c_nack_assert('assert!(true, "expected nack");'))
        self.assertTrue(_has_i2c_nack_assert('assert_eq!(read_temp_raw(&mut i2c, 0x50), Err("nack"));'))

        # Jammed two-brace line, scoped #[inline(always)], and fail-closed post-loop checks
        bad_xdp = (
            "# 10.4\n\n## 5. XDP\n\n```rust\n"
            "#[inline(always)]\nfn unrelated() {}\n"
            "fn ptr_at<T>(ctx: &XdpContext, off: usize) -> Result<*const T, ()> {\n"
            "    if true {\n"
            "        Err(())\n"
            "    } }\n"
            "fn inspect_l2_l4(pkt: &[u8]) -> XdpAction {\n"
            "    for _ in 0..2 { let _ = pkt; }\n"
            "    if et == 0x8100 { return XdpAction::Pass; }\n"
            "    XdpAction::Pass\n"
            "}\n"
            "fn parse_ipv6(body: &[u8]) -> Option<u8> {\n"
            "    let mut seen_fragment = false;\n"
            "    for _ in 0..4 { let _ = parse_ipv6_frag(body, 0, &mut seen_fragment); }\n"
            "    if matches!(nh, 0 | 43 | 44 | 60) { return Some(0); }\n"
            "    Some(1)\n"
            "}\n```\n\n## ملحق: التحصين\n"
        )
        errs_104 = self._run_l10("04-ebpf-kernel-observability-aya.md", bad_xdp)
        self.assertTrue(any("level10-jammed-braces" in e for e in errs_104), errs_104)
        self.assertTrue(any("inline(always)" in e for e in errs_104), errs_104)
        self.assertTrue(any("inspect_l2_l4" in e for e in errs_104), errs_104)
        self.assertTrue(any("parse_ipv6" in e and "None" in e for e in errs_104), errs_104)
        self.assertTrue(any("xdp_firewall" in e for e in errs_104), errs_104)

        # strobe_latch challenge must invoke strobe_latch and assert [true, false, true]
        bad_strobe = self._minimal_valid_sec3_02b() + (
            "```rust\nfn strobe_latch<P>(_: &mut P) {}\nassert_eq!([true], [true]);\n```\n"
        )
        errs_strobe = self._run_l10("02b-embedded-hal-drivers.md", bad_strobe)
        self.assertTrue(any("strobe_latch" in e for e in errs_strobe), errs_strobe)

    def test_level10_hardened_fail_open_guardrails_and_block_comment_masking(self) -> None:
        # 1. `try_xdp_firewall` returning `Ok(1)` must NOT skip checks
        bad_ok1 = (
            "# 10.4\n\n## 5. XDP\n\n```rust\n"
            "fn try_xdp_firewall(_ctx: &XdpContext) -> Result<u32, ()> { Ok(1) }\n"
            "```\n"
        )
        errs_ok1 = self._run_l10("04-ebpf-kernel-observability-aya.md", bad_ok1)
        self.assertTrue(any("try_xdp_firewall" in e for e in errs_ok1), errs_ok1)

        # 2. MMIO bitmask `+` with local `let` binding & trailing `// ❌` must still fail
        from verifier.markdown_checks.level10_xdp_mmio_guardrails import verify_level10_mmio_bitmask_add_guard

        bad_mmio = (
            "# 10.2\n\n## 2. MMIO\n\n```rust\n"
            "fn set_bits(reg: *mut u32) {\n"
            "    let flags = BIT_ENABLE + BIT_READY;\n"
            "    unsafe { core::ptr::write_volatile(reg, flags); }\n"
            "}\n```\n"
        )
        with tempfile.TemporaryDirectory() as tmp_mmio:
            root_mmio = pathlib.Path(tmp_mmio)
            md_mmio = root_mmio / "level-10-os-nostd-and-ebpf" / "02-mmio-volatile-and-interrupts.md"
            md_mmio.parent.mkdir(parents=True)
            md_mmio.write_text(bad_mmio, encoding="utf-8")
            errs_mmio: list[str] = []
            verify_level10_mmio_bitmask_add_guard(md_mmio, bad_mmio, root_mmio, errs_mmio)
        self.assertTrue(any("level10-mmio-bitmask-add" in e for e in errs_mmio), errs_mmio)

        # 3. `#[repr(align(N))]` without `C` on multi-field struct must be flagged
        bad_align = (
            "# 10.2\n\n## 2. MMIO\n\n```rust\n"
            "#[repr(align(8))]\n"
            "struct BadDesc { a: u8, b: u32 }\n"
            "```\n"
        )
        errs_align = self._run_l10("02-mmio-volatile-and-interrupts.md", bad_align)
        self.assertTrue(any("repr(C, align" in e or "level10-repr-align-layout" in e for e in errs_align), errs_align)

        # 4. Lesson 10.1 multi-section lesson missing `struct BumpSlab` must fail
        missing_bump = (
            "# 10.1\n\n## 1. المقدمة\n\n## 2. المخصص\n\n"
            "```rust\nstruct FixedVec<const N: usize> { items: [u16; N] }\n"
            "impl<const N: usize> FixedVec<N> { fn push(&mut self, _v: u16) -> Result<(), u16> { Ok(()) } }\n```\n"
        )
        errs_bump = self._run_l10("01-no-std-and-alloc.md", missing_bump)
        self.assertTrue(any("BumpSlab" in e for e in errs_bump), errs_bump)

        # 5. Lesson 10.3 `compile_fail` block must NOT satisfy `SandboxPolicy::WORKER_STRICT.check(...)`
        cf_only_103 = (
            "# 10.3\n\n## 1. السياسة\n\n"
            "```rust,compile_fail\n"
            "let _ = SandboxPolicy::WORKER_STRICT.check(0);\n"
            "```\n"
        )
        errs_103 = self._run_l10("03-syscalls-and-sandboxing.md", cf_only_103)
        self.assertTrue(any("WORKER_STRICT" in e for e in errs_103), errs_103)

        # 6. Block-commented `/* fn read_sensor_reg ... */` must not satisfy real-driver invocation
        commented_mock = (
            self._minimal_valid_sec3_02b()
            + "## 5. سمة `SpiDevice`\n\n### ب) اختبار المشغّل بمحاكٍ\n\n"
            "```rust\n"
            "/* fn read_sensor_reg<S>(s: &mut S) { let _ = s; } read_sensor_reg(&mut spi); */\n"
            "fn dummy() {}\n"
            "```\n"
        )
        errs_mock = self._run_l10("02b-embedded-hal-drivers.md", commented_mock)
        self.assertTrue(any("read_sensor_reg" in e or "5.ب" in e or "SpiDevice" in e for e in errs_mock), errs_mock)

        # 7. `ex10_nostd_mmio` rejects commented-out `v6_telnet[18..20]` inside doc-comment doctest
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True)
            ex_lib = root / "examples" / "level-10-nostd" / "src" / "lib.rs"
            ex_lib.parent.mkdir(parents=True)
            ex_lib.write_text(
                "//! ```rust\n"
                "//! let mut v6_telnet = [0u8; 74];\n"
                "//! // v6_telnet[18..20].copy_from_slice(&23u16.to_be_bytes());\n"
                "//! ```\n",
                encoding="utf-8",
            )
            errs_v6: list[str] = []
            verify_ex10_nostd_mmio_parity(root, errs_v6)
            self.assertTrue(any("v6_telnet" in e for e in errs_v6), errs_v6)

    def test_level10_02_mmio_word_bounds_and_hwcell_repr_transparent(self) -> None:
        # 1. Rejects MmioReg<T: Copy>
        bad_mmio_reg = (
            "# 10.2\n\n```rust,lib\n"
            "#[repr(transparent)]\n"
            "pub struct MmioReg<T: Copy>(*mut T);\n"
            "impl<T: Copy> MmioReg<T> {\n"
            "    pub fn read(&self) -> T { unsafe { core::ptr::read_volatile(self.0) } }\n"
            "}\n```\n"
        )
        errs_mmio_reg = self._run_l10("02-mmio-volatile-and-interrupts.md", bad_mmio_reg)
        self.assertTrue(
            any("level10-mmio-bound" in e and "MmioReg" in e and "MmioWord" in e for e in errs_mmio_reg),
            errs_mmio_reg,
        )

        # 2. Rejects HwCell with T: Copy and missing #[repr(transparent)]
        bad_hwcell = (
            "# 10.2\n\n```rust,lib\n"
            "pub struct HwCell<T, M>(core::cell::UnsafeCell<T>, core::marker::PhantomData<fn() -> M>);\n"
            "impl<T: Copy, M> HwCell<T, M> {\n"
            "    pub fn load(&self) -> T { unsafe { core::ptr::read_volatile(self.0.get()) } }\n"
            "}\n```\n"
        )
        errs_hwcell = self._run_l10("02-mmio-volatile-and-interrupts.md", bad_hwcell)
        self.assertTrue(
            any("level10-mmio-bound" in e and "HwCell" in e and "MmioWord" in e for e in errs_hwcell),
            errs_hwcell,
        )
        self.assertTrue(
            any("level10-mmio-bound" in e and "HwCell" in e and "repr(transparent)" in e for e in errs_hwcell),
            errs_hwcell,
        )

        # 3. Rejects HwCell missing #[repr(transparent)] even when T: MmioWord is present
        bad_hwcell_no_repr = (
            "# 10.2\n\n```rust,lib\n"
            "pub struct HwCell<T: MmioWord, M>(core::cell::UnsafeCell<T>, core::marker::PhantomData<fn() -> M>);\n"
            "impl<T: MmioWord, M> HwCell<T, M> {}\n```\n"
        )
        errs_no_repr = self._run_l10("02-mmio-volatile-and-interrupts.md", bad_hwcell_no_repr)
        self.assertTrue(
            any("level10-mmio-bound" in e and "repr(transparent)" in e for e in errs_no_repr),
            errs_no_repr,
        )
        self.assertFalse(
            any("level10-mmio-bound" in e and "T: Copy" in e for e in errs_no_repr),
            errs_no_repr,
        )

        # 4. Accepts MmioReg<T: MmioWord> and #[repr(transparent)] HwCell<T: MmioWord, M>
        good = (
            "# 10.2\n\n```rust,lib\n"
            "#[repr(transparent)]\n"
            "pub struct MmioReg<T: MmioWord>(*mut T);\n"
            "impl<T: MmioWord> MmioReg<T> {\n"
            "    pub fn read(&self) -> T { unsafe { core::ptr::read_volatile(self.0) } }\n"
            "}\n```\n\n```rust,lib\n"
            "#[repr(transparent)]\n"
            "pub struct HwCell<T: MmioWord, M>(core::cell::UnsafeCell<T>, core::marker::PhantomData<fn() -> M>);\n"
            "impl<T: MmioWord, M> HwCell<T, M> {\n"
            "    pub fn load(&self) -> T { unsafe { core::ptr::read_volatile(self.0.get()) } }\n"
            "}\n```\n"
        )
        errs_good = self._run_l10("02-mmio-volatile-and-interrupts.md", good)
        self.assertFalse(any("level10-mmio-bound" in e for e in errs_good), errs_good)

        # 5. Skips compile_fail blocks
        cf_block = (
            "# 10.2\n\n```rust,compile_fail\n"
            "pub struct MmioReg<T: Copy>(*mut T);\n"
            "pub struct HwCell<T: Copy, M>(core::cell::UnsafeCell<T>, core::marker::PhantomData<fn() -> M>);\n"
            "```\n"
        )
        errs_cf = self._run_l10("02-mmio-volatile-and-interrupts.md", cf_block)
        self.assertFalse(any("level10-mmio-bound" in e for e in errs_cf), errs_cf)


if __name__ == "__main__":
    unittest.main()
