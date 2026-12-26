"""Unit tests for stdout parity, per-`println!` output comments, walkthrough identifier parity,
and Rust 2024 inline `const` compile-time proof for `SpscRing::<N>::new()`."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks import classify_external_rust, rust_block  # noqa: E402
from verifier.core import CodeBlock, Stats  # noqa: E402
from verifier.markdown_checks.short_fn_main import _has_println_output_comment  # noqa: E402
from verifier.markdown_checks.walkthrough_identifiers import (  # noqa: E402
    verify_walkthrough_identifier_parity,
)


class PureStdStdoutVerificationTests(unittest.TestCase):
    def _run_block(self, md_text: str, body: str, line_no: int = 2) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-01-foundations" / "99-demo.md"
            md_path.parent.mkdir(parents=True)
            md_path.write_text(md_text, encoding="utf-8")
            block = CodeBlock(
                file_path=md_path,
                line_no=line_no,
                end_line=line_no + len(body.splitlines()) + 1,
                info="rust",
                body=body,
                fence_len=3,
            )
            stats = Stats()
            errors: list[str] = []
            compile_tmp = root / "tmp"
            compile_tmp.mkdir()
            rust_block.verify_rust_block(block, root, compile_tmp, stats, errors, False)
            return errors

    def test_verify_rust_block_fails_on_stdout_mismatch(self) -> None:
        body = 'println!("actual=42");\n// actual=99\n'
        errors = self._run_block(f"```rust\n{body}```\n", body, line_no=1)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("stdout mismatch", errors[0])
        self.assertIn("'actual=99'", errors[0])
        self.assertIn("'actual=42'", errors[0])

    def test_verify_rust_block_passes_on_matching_stdout(self) -> None:
        body = 'println!("alpha=1");\n// alpha=1\nprintln!("beta=2");\n// beta=2\n'
        errors = self._run_block(f"```rust\n{body}```\n", body, line_no=1)
        self.assertEqual(errors, [])

    def test_verify_rust_block_respects_nondeterministic_html_marker(self) -> None:
        body = 'println!("elapsed=12us");\n// elapsed=...\n'
        md_text = f"<!-- verify: nondeterministic-stdout -->\n```rust\n{body}```\n"
        errors = self._run_block(md_text, body, line_no=2)
        self.assertEqual(errors, [])

    def test_verify_rust_block_respects_nondeterministic_inline_marker(self) -> None:
        body = '// verify: nondeterministic-stdout\nprintln!("id=999");\n// id=...\n'
        errors = self._run_block(f"```rust\n{body}```\n", body, line_no=1)
        self.assertEqual(errors, [])


class ExternalCrateStdoutVerificationTests(unittest.TestCase):
    def _run_external_block(self, body: str, actual_stdout: str) -> tuple[int, str | None]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-05-web-and-databases" / "99-demo.md"
            md_path.parent.mkdir(parents=True)
            md_path.write_text(f"```rust\n{body}```\n", encoding="utf-8")
            block = CodeBlock(
                file_path=md_path,
                line_no=1,
                end_line=len(body.splitlines()) + 2,
                info="rust",
                body=body,
                fence_len=3,
            )
            fake_comp = subprocess.CompletedProcess(args=["rustc"], returncode=0, stdout="", stderr="")
            fake_run = subprocess.CompletedProcess(
                args=["ext_bin"], returncode=0, stdout=actual_stdout, stderr=""
            )
            real_run = subprocess.run

            def _fake_subprocess_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd and str(cmd[0]) == "rustc":
                    return fake_comp
                if cmd and str(cmd[0]).startswith(str(root / "tmp")):
                    return fake_run
                return real_run(cmd, *args, **kwargs)  # type: ignore[arg-type]

            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=_fake_subprocess_run):
                ok_count, err, _note = classify_external_rust._compile_one_external_block(
                    idx=0,
                    block=block,
                    crate_type="bin",
                    repo_root=root,
                    tmp_dir=root / "tmp",
                    dep_flags=[],
                    extern_map={"token_primitives": "/tmp/libtoken_primitives.rlib"},
                    base_env={},
                    verbose=False,
                    harness_ctx=None,
                )
            return ok_count, err

    def test_external_block_fails_on_stdout_mismatch(self) -> None:
        body = (
            "// [خارجي: يتطلب token-primitives]\n"
            "use token_primitives as tp;\n"
            "fn main() {\n"
            '    println!("verified=true");\n'
            "    // verified=false\n"
            "}\n"
        )
        ok_count, err = self._run_external_block(body, "verified=true\n")
        self.assertEqual(ok_count, 0)
        self.assertIsNotNone(err)
        self.assertIn("stdout mismatch", err or "")

    def test_external_block_passes_on_matching_stdout(self) -> None:
        body = (
            "// [خارجي: يتطلب token-primitives]\n"
            "use token_primitives as tp;\n"
            "fn main() {\n"
            '    println!("verified=true");\n'
            "    // verified=true\n"
            "}\n"
        )
        ok_count, err = self._run_external_block(body, "verified=true\n")
        self.assertEqual(ok_count, 1)
        self.assertIsNone(err)


class PerPrintlnCommentCoverageTests(unittest.TestCase):
    def test_rejects_missing_comment_on_first_of_two_printlns(self) -> None:
        body = (
            'println!("first=1");\n'
            'println!("second=2");\n'
            "// second=2\n"
        )
        self.assertFalse(_has_println_output_comment(body))

    def test_accepts_adjacent_comments_on_all_printlns_including_multiline(self) -> None:
        body = (
            'println!("first=1");\n'
            "// first=1\n"
            "println!(\n"
            '    "second={}",\n'
            "    2\n"
            ");\n"
            "// second=2\n"
        )
        self.assertTrue(_has_println_output_comment(body))


class WalkthroughIdentifierParityTests(unittest.TestCase):
    def _check(self, md_text: str, companion: tuple[str, str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            if companion is not None:
                c_rel, c_src = companion
                c_path = root / c_rel
                c_path.parent.mkdir(parents=True, exist_ok=True)
                c_path.write_text(c_src, encoding="utf-8")
            md_path = root / "level-06-web-and-application-security" / "99-demo.md"
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_walkthrough_identifier_parity(md_path, md_text, root, errors)
            return errors

    def test_detects_all_four_drifting_symbols(self) -> None:
        cases = [
            (
                "KeyErr::InvalidKey",
                "enum MacErr { InvalidKey }\nfn verify_mac() -> Result<(), MacErr> { Err(MacErr::InvalidKey) }\n",
                "1. تعيد `verify_mac` الخطأ `KeyErr::InvalidKey` عند الفشل.\n",
            ),
            (
                "ct_eq",
                "fn eq_b(a: &[u8], b: &[u8]) -> bool { a == b }\n",
                "1. تستدعي الدالة `ct_eq` للمقارنة ثابتة الزمن.\n",
            ),
            (
                "is_http_token",
                "fn validate(s: &str) -> bool { let is_t = |b: u8| b.is_ascii(); s.bytes().all(is_t) }\n",
                "1. ترفض `validate` الأسماء خارج `is_http_token`.\n",
            ),
            (
                "has_issue_policy",
                "fn is_ca_authorized() -> bool { let has_issue = false; !has_issue }\n",
                "1. ترفع `is_ca_authorized` العلم `has_issue_policy` عند وجود سجل.\n",
            ),
        ]
        for expected_sym, code, step in cases:
            md_text = f"## مثال\n\n```rust\n{code}```\n\n**ما يحدث خطوة خطوة:**\n{step}"
            errors = self._check(md_text)
            self.assertTrue(
                any(expected_sym in e for e in errors),
                f"Expected `{expected_sym}` to be flagged, got: {errors}",
            )

    def test_passes_when_symbols_exist_in_snippet_or_companion_file(self) -> None:
        md_text = (
            "## مثال\n\n"
            "انظر `examples/level-12-verification/src/tx.rs`.\n\n"
            "```rust\n"
            "fn is_ca_authorized() -> bool { let has_issue = false; !has_issue }\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. ترفع `is_ca_authorized` العلم `has_issue` وتعتمد على `DomainHmacVerifier::new`.\n"
        )
        errors = self._check(
            md_text,
            companion=(
                "examples/level-12-verification/src/tx.rs",
                "pub struct DomainHmacVerifier;\nimpl DomainHmacVerifier { pub fn new() -> Self { Self } }\n",
            ),
        )
        self.assertEqual(errors, [])


class InlineConstSpscRingCompileFailTests(unittest.TestCase):
    def test_spsc_ring_non_power_of_two_fails_at_compile_time_in_rust_2024(self) -> None:
        src = (
            "use core::sync::atomic::{AtomicU8, AtomicUsize};\n"
            "pub struct SpscRing<const N: usize> {\n"
            "    buf: [AtomicU8; N], head: AtomicUsize, tail: AtomicUsize,\n"
            "}\n"
            "impl<const N: usize> SpscRing<N> {\n"
            "    pub const fn new() -> Self {\n"
            "        const { assert!(N.is_power_of_two()); }\n"
            "        let (head, tail) = (AtomicUsize::new(0), AtomicUsize::new(0));\n"
            "        Self { buf: [const { AtomicU8::new(0) }; N], head, tail }\n"
            "    }\n"
            "}\n"
            "fn main() {\n"
            "    let _ring = SpscRing::<3>::new();\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "ring.rs"
            p.write_text(src, encoding="utf-8")
            res = subprocess.run(
                ["rustc", "--edition", "2024", str(p), "-o", str(pathlib.Path(tmp) / "ring")],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("E0080", res.stderr)


if __name__ == "__main__":
    unittest.main()
