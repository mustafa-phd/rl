"""Unit tests for AST-backed external snippet header import & derive parity lint."""

from __future__ import annotations

import pathlib
import sys
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.typestate_security_drift import _verify_security_drift_code


def _run_drift_check(snippet: str) -> list[str]:
    errors: list[str] = []
    _verify_security_drift_code(
        snippet,
        snippet,
        "test-lesson.md:10",
        errors,
        check_external_serde=True,
    )
    return errors


class TestExternalHeaderImportParity(unittest.TestCase):
    def test_omitted_use_crate_root_in_external_header_is_rejected(self) -> None:
        snippet = (
            "// [خارجي: تنفيذ parse_l2_l3 في xdp-fw-ebpf/src/l2_l3.rs]\n"
            "use aya_ebpf::programs::XdpContext;\n"
            "pub fn touch(_ctx: &XdpContext) {}\n"
        )
        errors = _run_drift_check(snippet)
        self.assertTrue(
            any("aya_ebpf" in err or "aya-ebpf" in err for err in errors),
            f"Expected omitted aya-ebpf error, got: {errors}",
        )

    def test_hyphen_to_underscore_matching_accepts_declared_crates(self) -> None:
        snippet = (
            "// [خارجي: يتطلب هدف thumbv7m-none-eabi وحزم cortex-m-rt و cortex-m-semihosting و panic-halt]\n"
            "#![no_std]\n"
            "#![no_main]\n"
            "use cortex_m_rt::entry;\n"
            "use cortex_m_semihosting::{debug, hprintln};\n"
            "use panic_halt as _;\n"
            "#[entry]\n"
            "fn main() -> ! {\n"
            "    hprintln!(\"boot\");\n"
            "    debug::exit(debug::EXIT_SUCCESS);\n"
            "    loop {}\n"
            "}\n"
        )
        errors = _run_drift_check(snippet)
        self.assertEqual(errors, [])

    def test_tool_header_rejects_omitted_crate_and_accepts_declared_crate(self) -> None:
        bad_snippet = (
            "// [أداة: يتطلب cargo-fuzz (libFuzzer) على nightly]\n"
            "#![no_main]\n"
            "use libfuzzer_sys::fuzz_target;\n"
            "fuzz_target!(|_data: &[u8]| {});\n"
        )
        bad_errors = _run_drift_check(bad_snippet)
        self.assertTrue(
            any("libfuzzer_sys" in err or "libfuzzer-sys" in err for err in bad_errors),
            f"Expected omitted libfuzzer-sys error, got: {bad_errors}",
        )

        good_snippet = (
            "// [أداة: يتطلب cargo-fuzz وحزمة libfuzzer-sys على nightly]\n"
            "#![no_main]\n"
            "use libfuzzer_sys::fuzz_target;\n"
            "fuzz_target!(|_data: &[u8]| {});\n"
        )
        self.assertEqual(_run_drift_check(good_snippet), [])

    def test_verus_tool_header_accepts_vstd_stdlib(self) -> None:
        snippet = (
            "// [أداة: يتطلب مدقّق Verus (verus-lang) فوق محرك Z3]\n"
            "use vstd::prelude::*;\n"
            "pub fn ok() {}\n"
        )
        self.assertEqual(_run_drift_check(snippet), [])

    def test_zeroize_on_drop_derive_requires_zeroize_in_header(self) -> None:
        bad_snippet = (
            "// [خارجي: يتطلب secret-primitives بميزة hmac-framing]\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct KeyMaterial { bytes: [u8; 32] }\n"
        )
        bad_errors = _run_drift_check(bad_snippet)
        self.assertTrue(
            any("ZeroizeOnDrop" in err and "zeroize" in err for err in bad_errors),
            f"Expected ZeroizeOnDrop derive error, got: {bad_errors}",
        )

        good_snippet = (
            "// [خارجي: يتطلب secret-primitives بميزة hmac-framing وحزمة zeroize بميزة derive]\n"
            "use zeroize::ZeroizeOnDrop;\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct KeyMaterial { bytes: [u8; 32] }\n"
        )
        self.assertEqual(_run_drift_check(good_snippet), [])

    def test_serde_derive_check_preserved(self) -> None:
        bad_snippet = (
            "// [خارجي: يتطلب حزمة tokio]\n"
            "#[derive(Serialize, Deserialize)]\n"
            "pub struct Payload { id: u64 }\n"
        )
        bad_errors = _run_drift_check(bad_snippet)
        self.assertTrue(
            any("serde" in err for err in bad_errors),
            f"Expected omitted serde derive error, got: {bad_errors}",
        )

    def test_builtin_local_mod_and_placeholder_roots_are_exempt(self) -> None:
        snippet = (
            "// [خارجي: يتطلب حزمة tokio]\n"
            "use std::collections::HashMap;\n"
            "use core::fmt;\n"
            "use alloc::vec::Vec;\n"
            "use crate::local_item;\n"
            "use self::helper::Value;\n"
            "use super::Parent;\n"
            "use my_crate::parse_tlv;\n"
            "mod helper {\n"
            "    pub struct Value;\n"
            "}\n"
            "use helper::Value as LocalValue;\n"
            "pub fn touch(_m: HashMap<u8, Vec<u8>>, _v: LocalValue, _p: Parent) -> fmt::Result {\n"
            "    let _ = (local_item, Value, parse_tlv);\n"
            "    Ok(())\n"
            "}\n"
        )
        self.assertEqual(_run_drift_check(snippet), [])

    def test_unparseable_partial_fragment_skips_use_import_check(self) -> None:
        from verifier.rust_audit import symbol_index_via_audit
        from verifier.security_checks.typestate_security_drift import _verify_external_header_imports

        snippet = (
            "// [خارجي: يتطلب حزمة tokio]\n"
            "use some_undeclared_crate::Thing;\n"
            "fn incomplete(x: ) {}\n"
        )
        self.assertFalse(symbol_index_via_audit(snippet).parse_ok)
        header_errors: list[str] = []
        _verify_external_header_imports(snippet, snippet, "test-lesson.md:10", header_errors)
        self.assertEqual(header_errors, [])
        drift_errors = _run_drift_check(snippet)
        self.assertFalse(
            any("some_undeclared_crate" in err or "some-undeclared-crate" in err for err in drift_errors),
            f"Unexpected crate-import error on unparseable fragment: {drift_errors}",
        )


if __name__ == "__main__":
    unittest.main()
