#!/usr/bin/env python3
"""Regression tests for Wave 30 verifier hardening: cross-block mod imports, sealed Order<S: State>,
predict spoiler block/non-Rust comments, async/Result fn main wrappers, typestate allow-file ban,
and ex-20-network-edge preauth zero-alloc registration."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.external_rust_blocks import verify_no_cross_block_local_mod_imports  # noqa: E402
from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks.predict_spoiler_guard import verify_predict_section_no_comment_spoilers  # noqa: E402
from verifier.markdown_checks.short_fn_main import verify_short_fn_main_wrappers  # noqa: E402
from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
)
from verifier.security_checks.preauth_error_zero import (  # noqa: E402
    verify_preauth_error_zero_alloc_guardrails,
)
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    _check_typestate_builder_option_antipattern,
)
from verifier.security_checks.typestate_compliance import verify_typestate_compliance  # noqa: E402


class TestCrossBlockLocalModImports(unittest.TestCase):
    def test_catches_phantom_sibling_mod_import_and_allows_local_or_std(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02b-demo.md"
            md.parent.mkdir(parents=True)
            b1 = CodeBlock(
                file_path=md,
                line_no=10,
                end_line=15,
                info="rust",
                body="pub mod pressure_gauge { pub struct Gauge; }\n",
                fence_len=3,
            )
            b2 = CodeBlock(
                file_path=md,
                line_no=20,
                end_line=25,
                info="rust",
                body="use pressure_gauge::Gauge;\nfn demo() { let _ = Gauge; }\n",
                fence_len=3,
            )
            errors: list[str] = []
            verify_no_cross_block_local_mod_imports([b1, b2], root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cross-block-local-mod-import lint", errors[0])
            self.assertIn("pressure_gauge", errors[0])

            # Same-block mod declaration + std/external crate imports pass cleanly.
            b_ok = CodeBlock(
                file_path=md,
                line_no=30,
                end_line=36,
                info="rust",
                body=(
                    "use std::collections::HashMap;\n"
                    "pub mod local_m { pub struct S; }\n"
                    "use local_m::S;\n"
                ),
                fence_len=3,
            )
            ok_errors: list[str] = []
            verify_no_cross_block_local_mod_imports([b_ok], root, ok_errors)
            self.assertEqual(ok_errors, [])


class TestSealedOrderTypestateRules(unittest.TestCase):
    def test_typestate_sealed_rules_reject_unsealed_order_and_accept_sealed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-12-formal-verification-and-capstone" / "05-demo.md"
            md.parent.mkdir(parents=True)

            unsealed = CodeBlock(
                file_path=md,
                line_no=10,
                end_line=14,
                info="rust",
                body="pub struct Order<S> { seq: u64, _s: core::marker::PhantomData<fn() -> S> }\n",
                fence_len=3,
            )
            errs: list[str] = []
            verify_typestate_compliance(unsealed, root, errs)
            self.assertTrue(any("sealed-typestate lint" in e for e in errs), errs)

            sealed_ok = CodeBlock(
                file_path=md,
                line_no=20,
                end_line=28,
                info="rust",
                body=(
                    "pub mod orders {\n"
                    "    mod sealed { pub trait Sealed {} }\n"
                    "    pub trait State: sealed::Sealed {}\n"
                    "    pub struct Order<S: State> { seq: u64, _s: core::marker::PhantomData<fn() -> S> }\n"
                    "}\n"
                ),
                fence_len=3,
            )
            ok_errs: list[str] = []
            verify_typestate_compliance(sealed_ok, root, ok_errs)
            self.assertEqual(ok_errs, [])


class TestPredictSpoilerAndMainWrapperHardening(unittest.TestCase):
    def test_predict_spoiler_catches_block_comment_and_non_rust_fence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-foundations" / "02-demo.md"
            md.parent.mkdir(parents=True)

            rust_block_comment = (
                "### توقّع النتيجة\n\n"
                "```rust\n"
                "let x = 40 + 2; /* يطبع: 42 */\n"
                "println!(\"{x}\");\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n42\n</details>\n"
            )
            errs1: list[str] = []
            verify_predict_section_no_comment_spoilers(md, rust_block_comment, root, errs1)
            self.assertTrue(any("predict-spoiler lint" in e for e in errs1), errs1)

            non_rust_fence = (
                "### توقّع النتيجة\n\n"
                "```bash\n"
                "# Output: 42\n"
                "echo 42\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n42\n</details>\n"
            )
            errs2: list[str] = []
            verify_predict_section_no_comment_spoilers(md, non_rust_fence, root, errs2)
            self.assertTrue(any("predict-spoiler lint" in e for e in errs2), errs2)

    def test_short_fn_main_catches_async_fn_main_and_allows_fallible_result_with_qmark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-async" / "03-demo.md"
            md.parent.mkdir(parents=True)

            bad_async = (
                "# 4.3\n\n"
                "```rust\n"
                "async fn main() {\n"
                "    let x = 1 + 2;\n"
                "    println!(\"{x}\");\n"
                "}\n"
                "```\n"
            )
            errs_async: list[str] = []
            verify_short_fn_main_wrappers(md, bad_async, root, errs_async)
            self.assertTrue(any("short-fn-main lint" in e for e in errs_async), errs_async)

            ok_fallible = (
                "# 4.3\n\n"
                "```rust\n"
                "async fn main() -> std::io::Result<()> {\n"
                "    let _ = std::fs::metadata(\".\")?;\n"
                "    Ok(())\n"
                "}\n"
                "```\n"
            )
            errs_fallible: list[str] = []
            verify_short_fn_main_wrappers(md, ok_fallible, root, errs_fallible)
            self.assertEqual(errs_fallible, [])


class TestTypestateAllowFileBanAndEx20Preauth(unittest.TestCase):
    def test_typestate_allow_file_banned_in_markdown_and_exercise_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-02-domain-and-abstractions" / "05-demo.md"
            md.parent.mkdir(parents=True)
            blk = CodeBlock(
                file_path=md,
                line_no=5,
                end_line=8,
                info="rust",
                body="// typestate-lint: allow-file\npub fn ok() {}\n",
                fence_len=3,
            )
            md_errs: list[str] = []
            verify_typestate_compliance(blk, root, md_errs)
            self.assertTrue(any("typestate-lint: allow-file" in e and "forbidden" in e for e in md_errs), md_errs)

            ex_errs: list[str] = []
            _check_typestate_builder_option_antipattern(
                "// typestate-lint: allow-file\npub fn ok() {}\n",
                "exercises/ex-02-typestate/src/lib.rs",
                ex_errs,
            )
            self.assertTrue(any("typestate-lint: allow-file" in e and "forbidden" in e for e in ex_errs), ex_errs)

    def test_ex20_network_edge_registered_in_preauth_zero_alloc_guard(self) -> None:
        self.assertIn("exercises/ex-20-network-edge/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)
        bad = "pub enum EdgeProtocolError { BadInput(String) }\n"
        errs: list[str] = []
        verify_preauth_error_zero_alloc_guardrails(
            bad, "exercises/ex-20-network-edge/src/edge.rs", errs
        )
        self.assertTrue(any("EdgeProtocolError" in e and "String" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
