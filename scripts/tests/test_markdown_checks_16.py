#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 16)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestWave5Seat1Level10GuardrailsAndOptionalCratesSync(unittest.TestCase):
    def test_level10_02_hwreg_sec7_and_appendix_numbering_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02-mmio-volatile-and-interrupts.md"
            md.parent.mkdir(parents=True)

            bad = (
                "# 10.2\n\n"
                "```rust\n"
                "use core::{cell::UnsafeCell, ptr};\n"
                "struct HwReg<T>(UnsafeCell<T>);\n"
                "impl<T: Copy> HwReg<T> {\n"
                "    fn update<F: FnOnce(T) -> T>(&mut self, f: F) {\n"
                "        let cur = unsafe { ptr::read_volatile(self.0.get()) };\n"
                "        unsafe { ptr::write_volatile(self.0.get(), f(cur)) };\n"
                "    }\n"
                "}\n"
                "let mut ctrl = HwReg(UnsafeCell::new(1u32));\n"
                'println!("{}", ctrl.0.into_inner());\n'
                "```\n\n"
                "## 7. مقارنة: `volatile` مقابل `Atomic`\n\n"
                "فقرة بدون مشكلة في جملة واحدة ولا تشبيه.\n\n"
                "## ملحق: التحصين المتقدّم\n\n"
                "### 0. بداية خاطئة\n\n"
                "### 1. عنوان ثانٍ\n"
            )
            errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, bad, root, errs)
            self.assertTrue(any("level10-hwreg-parity lint" in e and ".into_inner()" in e for e in errs), errs)
            self.assertTrue(any("level10-hwreg-parity lint" in e and "fn load(" in e for e in errs), errs)
            self.assertTrue(any("level10-hwreg-parity lint" in e and "fn store(" in e for e in errs), errs)
            self.assertTrue(any("level10-sec7-structure lint" in e and "المشكلة في جملة واحدة" in e for e in errs), errs)
            self.assertTrue(any("level10-sec7-structure lint" in e and "تشبيه ملموس وحدوده" in e for e in errs), errs)
            self.assertTrue(any("level10-appendix-numbering lint" in e and "### 0." in e for e in errs), errs)

            good = (
                "# 10.2\n\n"
                "```rust\n"
                "use core::{cell::UnsafeCell, ptr};\n"
                "struct HwReg<T>(UnsafeCell<T>);\n"
                "impl<T: Copy> HwReg<T> {\n"
                "    fn load(&self) -> T { unsafe { ptr::read_volatile(self.0.get()) } }\n"
                "    fn store(&mut self, v: T) { unsafe { ptr::write_volatile(self.0.get(), v) } }\n"
                "    fn update<F: FnOnce(T) -> T>(&mut self, f: F) { let n = f(self.load()); self.store(n); }\n"
                "}\n"
                "let mut ctrl = HwReg(UnsafeCell::new(1u32));\n"
                'println!("{}", ctrl.load());\n'
                "```\n\n"
                "## 7. مقارنة: `volatile` مقابل `Atomic`\n\n"
                "المشكلة في جملة واحدة: كيف تختار الآلية الصحيحة؟\n\n"
                "**تشبيه ملموس وحدوده:** تشبيه واضح. **أين ينكسر التشبيه؟** حدوده.\n\n"
                "## ملحق: التحصين المتقدّم\n\n"
                "### 1. عنوان أول\n\n"
                "### 2. عنوان ثانٍ\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, good, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_level10_02b_hal_mock_continuity_and_run_tx_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02b-embedded-hal-drivers.md"
            md.parent.mkdir(parents=True)

            bad = (
                "# 10.2b\n\n"
                "## 3. مشغّل `PressureGauge`\n\n"
                "### ب) حقن الأعطال\n\n"
                "```rust\n"
                "trait SpiDevice { fn read(&mut self) -> Result<u8, &'static str>; }\n"
                "fn probe() {}\n"
                "```\n\n"
                "## 5. سمة `SpiDevice`\n\n"
                "```rust\n"
                "enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }\n"
                "fn run_tx(ops: &mut [Operation<'_>]) -> Vec<&'static str> {\n"
                "    let mut ev = vec![];\n"
                "    for op in ops {\n"
                "        ev.push(match op { Operation::Write(w) if !w.is_empty() => \"write\", _ => \"read\" });\n"
                "    }\n"
                "    ev\n"
                "}\n"
                "```\n"
            )
            errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, bad, root, errs)
            self.assertTrue(any("level10-hal-mock-parity lint" in e and "PressureGauge" in e for e in errs), errs)
            self.assertTrue(any("level10-hal-mock-parity lint" in e and "fn probe(" in e for e in errs), errs)
            self.assertTrue(any("level10-hal-run-tx lint" in e and '_ => "read"' in e for e in errs), errs)
            self.assertTrue(any("level10-hal-run-tx lint" in e and "Operation::DelayNs(" in e for e in errs), errs)

            good = (
                "# 10.2b\n\n"
                "## 3. مشغّل `PressureGauge`\n\n"
                "### ب) حقن الأعطال\n\n"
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
                "## 5. سمة `SpiDevice`\n\n"
                "```rust\n"
                "enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }\n"
                "fn run_tx(ops: &mut [Operation<'_>]) -> Vec<&'static str> {\n"
                "    let mut ev = vec![];\n"
                "    for op in ops {\n"
                '        ev.push(match op { Operation::Write(_) => "write", Operation::DelayNs(_) => "delay", Operation::Read(_) => "read" });\n'
                "    }\n"
                "    ev\n"
                "}\n"
                "```\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(md, good, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_level10_03_mod_sandbox_and_04_parse_l2_l3_mf_alignment_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md3 = root / "level-10-os-nostd-and-ebpf" / "03-syscalls-and-sandboxing.md"
            md3.parent.mkdir(parents=True)

            bad_l3_no_mod = (
                "```rust\n"
                "struct BootstrapPolicy(&'static [u8]);\n"
                "struct WorkerPolicy(&'static [u8]);\n"
                "```\n"
            )
            errs3a: list[str] = []
            verify_course.verify_level10_parity_guardrails(md3, bad_l3_no_mod, root, errs3a)
            self.assertTrue(any("level10-sandbox-typestate lint" in e and "mod sandbox" in e for e in errs3a), errs3a)

            bad_l3_pub_field = (
                "```rust\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy(&'static [u8]);\n"
                "    pub struct WorkerPolicy(pub &'static [u8]);\n"
                "}\n"
                "```\n"
            )
            errs3b: list[str] = []
            verify_course.verify_level10_parity_guardrails(md3, bad_l3_pub_field, root, errs3b)
            self.assertTrue(any("level10-sandbox-typestate lint" in e and "private" in e for e in errs3b), errs3b)

            good_l3 = (
                "```rust\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy(&'static [u8]);\n"
                "    pub struct WorkerPolicy(&'static [u8]);\n"
                "}\n"
                "```\n"
            )
            ok_errs3: list[str] = []
            verify_course.verify_level10_parity_guardrails(md3, good_l3, root, ok_errs3)
            self.assertEqual(ok_errs3, [])

            md4 = root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
            bad_l4 = (
                "ICMP_MIN_HLEN = 8 و seen_fragment و is_more_fragments\n\n"
                "```rust,ignore\n"
                "fn parse_l2_l3(ctx: &XdpContext) -> Result<(u8, u16), ()> {\n"
                "    let rem = 12usize;\n"
                "    Ok((6, rem as u16))\n"
                "}\n"
                "```\n"
            )
            errs4: list[str] = []
            verify_course.verify_level10_parity_guardrails(md4, bad_l4, root, errs4)
            self.assertTrue(any("level10-xdp-parity lint" in e and "rem % 8 != 0" in e for e in errs4), errs4)

            good_l4 = (
                "ICMP_MIN_HLEN = 8 و seen_fragment و is_more_fragments\n\n"
                "```rust,ignore\n"
                "fn parse_l2_l3(ctx: &XdpContext) -> Result<(u8, u16), ()> {\n"
                "    let (mf, rem) = (true, 16usize);\n"
                "    if mf && (rem == 0 || rem % 8 != 0) { return Err(()); }\n"
                "    Ok((6, rem as u16))\n"
                "}\n"
                "```\n"
            )
            ok_errs4: list[str] = []
            verify_course.verify_level10_parity_guardrails(md4, good_l4, root, ok_errs4)
            self.assertEqual(ok_errs4, [])

    def test_core_snippet_line_syncs_optional_non_workspace_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01-demo.md"
            md.parent.mkdir(parents=True)

            # Positive: opening block using the sole optional non-workspace crate (`tokio_uring`)
            # is recognized via `_OPTIONAL_NON_WORKSPACE_CRATES` without `working-opening lint`.
            good_opt = (
                "# 5.1\n\n"
                "يشرح هذا المثال تشغيل حلقة إدخال/إخراج غير متزامنة عبر حزمة `tokio_uring`.\n\n"
                "```rust\n"
                "// [خارجي: يتطلب حزمة tokio_uring]\n"
                "use tokio_uring::buf::BoundedBuf;\n"
                'let msg = "ok";\n'
                'println!("{msg}");\n'
                "```\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "تفاصيل.\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, good_opt, root, ok_errs)
            self.assertFalse(any("working-opening lint" in e for e in ok_errs), ok_errs)

            # Negative: opening block using a host-impossible crate (`kani`) is still flagged.
            bad_opt = (
                "# 5.1\n\n"
                "يشرح هذا المثال أداة تحقق رسمي لا تُبنى على المضيف القياسي.\n\n"
                "```rust\n"
                "// [خارجي: يتطلب حزمة kani]\n"
                "use kani::any;\n"
                "let x: u8 = any();\n"
                'println!("{x}");\n'
                "```\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "تفاصيل.\n"
            )
            bad_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, bad_opt, root, bad_errs)
            self.assertTrue(any("working-opening lint" in e for e in bad_errs), bad_errs)

if __name__ == "__main__":
    unittest.main()
