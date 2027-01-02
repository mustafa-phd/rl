"""Regression tests for course verification gate fixes (Cortex-M skipping & shared-primitive-dedup)."""

from __future__ import annotations

import pathlib
import sys
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks import rust_block as cargo_rust_block  # noqa: E402
from verifier.cargo_checks.classify_external_rust import (  # noqa: E402
    classify_external_rust_block,
)
from verifier.core import CodeBlock  # noqa: E402
from verifier.security_checks.shared_primitive_deduplication import (  # noqa: E402
    _check_rust_fn_length_budget,
)


class TestCourseGateRegressions(unittest.TestCase):
    """Focused unit tests for Cortex-M host skipping and ex-guard-audit dedup precision."""

    def test_cortex_m_bare_metal_crates_allowlisted_and_skipped(self) -> None:
        for crate in ("cortex_m_rt", "cortex_m_semihosting", "panic_halt"):
            self.assertIn(crate, cargo_rust_block.HOST_IMPOSSIBLE_EXTERNAL_CRATES)

        snippet = (
            "// [خارجي: يتطلب هدف thumbv7m-none-eabi]\n"
            "#![no_std]\n"
            "#![no_main]\n"
            "use panic_halt as _;\n"
            "use cortex_m_rt::entry;\n"
            "use cortex_m_semihosting::{debug, hprintln};\n"
            "#[entry]\n"
            "fn main() -> ! {\n"
            "    hprintln!(\"boot: cpu=0\");\n"
            "    debug::exit(debug::EXIT_SUCCESS);\n"
            "    loop {}\n"
            "}\n"
        )
        block = CodeBlock(
            file_path=pathlib.Path("level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"),
            line_no=260,
            info="rust",
            body=snippet,
            fence_len=3,
            rel_posix="level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
        )
        classification = classify_external_rust_block(
            block, available_externs={"cortex_m_rt", "cortex_m_semihosting", "panic_halt"}
        )
        self.assertIsNone(
            classification,
            f"Expected None (skip) for Cortex-M bare-metal block, got {classification!r}",
        )

    def test_finding_sink_param_allowed_while_raw_struct_literal_rejected(self) -> None:
        rel = "exercises/ex-guard-audit/src/security_audit/sample_guard.rs"

        safe_src = (
            "pub(super) fn record_finding(\n"
            "    findings: &mut Vec<SecurityAuditFinding>,\n"
            "    kind: &'static str,\n"
            "    line: usize,\n"
            ") {\n"
            "    FindingSink::new(\"sample\", findings).push(kind, line, \"item\", \"detail\");\n"
            "}\n"
        )
        safe_errors: list[str] = []
        _check_rust_fn_length_budget(safe_src, rel, safe_errors)
        self.assertEqual(safe_errors, [])

        bad_src = (
            "fn push_custom(findings: &mut Vec<SecurityAuditFinding>, line: usize) {\n"
            "    findings.push(SecurityAuditFinding {\n"
            "        line,\n"
            "        kind: \"bad\",\n"
            "        item_name: String::new(),\n"
            "        detail: String::new(),\n"
            "        audit: \"sample\",\n"
            "    });\n"
            "}\n"
        )
        bad_errors: list[str] = []
        _check_rust_fn_length_budget(bad_src, rel, bad_errors)
        self.assertTrue(
            any("local finding-builder `fn push_custom`" in e for e in bad_errors),
            f"Expected finding-builder error, got: {bad_errors}",
        )

    def test_doc_comments_and_strings_mentioning_to_token_stream_are_masked(self) -> None:
        rel = "exercises/ex-guard-audit/src/typestate_audit/checks/sample_scan.rs"

        doc_and_str_src = (
            "//! Audit without calling `to_token_stream().to_string()`.\n"
            "/// Rejects `.to_token_stream().to_string()` in production code.\n"
            "pub fn describe() -> &'static str {\n"
            "    \"never call .to_token_stream().to_string()\"\n"
            "}\n"
        )
        safe_errors: list[str] = []
        _check_rust_fn_length_budget(doc_and_str_src, rel, safe_errors)
        self.assertEqual(safe_errors, [])

        bad_src = (
            "pub fn stringify_tokens(expr: &syn::Expr) -> String {\n"
            "    expr.to_token_stream().to_string()\n"
            "}\n"
        )
        bad_errors: list[str] = []
        _check_rust_fn_length_budget(bad_src, rel, bad_errors)
        self.assertTrue(
            any("`.to_token_stream().to_string()` is forbidden" in e for e in bad_errors),
            f"Expected forbidden to_token_stream error, got: {bad_errors}",
        )


if __name__ == "__main__":
    unittest.main()
