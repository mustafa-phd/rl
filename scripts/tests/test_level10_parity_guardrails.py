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
            "let _ = read_sensor_reg(&mut spi, 0x0F);\n"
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
        self.assertTrue(any("macro_rules! s" in e for e in errs), errs)
        self.assertTrue(any("n < 513" in e for e in errs), errs)

    def test_real_repo_level10_files_pass_all_parity_guardrails(self) -> None:
        l10_dir = REPO_ROOT / "level-10-os-nostd-and-ebpf"
        for md_file in sorted(l10_dir.glob("*.md")):
            errors: list[str] = []
            verify_level10_parity_guardrails(
                md_file, md_file.read_text(encoding="utf-8"), REPO_ROOT, errors
            )
            self.assertEqual(errors, [], f"Unexpected errors in {md_file.name}: {errors}")


if __name__ == "__main__":
    unittest.main()
