#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 09)."""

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


class TestLevelQualityGuardrails(unittest.TestCase):
    def _run(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_level_quality_guardrails(md_file, md_body, root, errors)
            return errors

    def test_println_output_comment_rejects_missing_and_accepts_inline_trailing_and_exempt(
        self,
    ) -> None:
        rel = "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
        bad_md = (
            "# 10.1\n\n"
            "## مثال عملي\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "let x = 7;\n"
            "println!(\"x={x}\");\n"
            "```\n"
        )
        errors = self._run(rel, bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("println-output-comment lint", errors[0])

        good_md = (
            "# 10.1\n\n"
            "## مثال عملي\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "let x = 7;\n"
            "println!(\"x={x}\"); // x=7\n"
            "```\n\n"
            "```rust\n"
            "let y = 9;\n"
            "println!(\"y={y}\");\n"
            "// y=9\n"
            "```\n\n"
            "```rust,ignore\n"
            "// [خارجي: يتطلب Linux]\n"
            "eprintln!(\"warn\");\n"
            "println!(\"external\");\n"
            "```\n\n"
            "## توقّع النتيجة\n\n"
            "ماذا يطبع؟\n\n"
            "```rust\n"
            "let z = 3;\n"
            "println!(\"z={z}\");\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

    def test_empty_nearmiss_fn_main_stub_rejected_and_unwrapped_accepted(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md"
        bad_md = (
            "# 10.2ب\n\n"
            "### خطأ قريب (Near-Miss)\n\n"
            "```rust\n"
            "// ❌ نسيان قيد السمة\n"
            "fn activate<P>(pin: &mut P) {\n"
            "    pin.set_high();\n"
            "}\n"
            "fn main() {}\n"
            "```\n"
        )
        errors = self._run(rel, bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("empty-nearmiss-stub lint", errors[0])

        good_md = (
            "# 10.2ب\n\n"
            "### خطأ قريب (Near-Miss)\n\n"
            "```rust\n"
            "// ❌ نسيان قيد السمة\n"
            "fn activate<P>(pin: &mut P) {\n"
            "    pin.set_high();\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

    def test_jammed_multi_statement_lines_rejected_and_idiomatic_rust_accepted(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md"
        bad_md = (
            "# 10.4\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "const A: u8 = 1; const B: u8 = 2;\n"
            "trait T { type E; fn run(&mut self); }\n"
            "fn step() -> Result<(), ()> { let x = 1; Ok(()) }\n"
            "struct S;\n"
            "impl S { fn a(&self) {} fn b(&self) {} }\n"
            "```\n"
        )
        errors = self._run(rel, bad_md)
        self.assertEqual(len(errors), 4, errors)
        for err in errors:
            self.assertIn("jammed-line lint", err)

        good_md = (
            "# 10.4\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "let buf = [0u8; 46];\n"
            "let Some(first) = buf.first() else { return; };\n"
            "if *first == 0 { return; }\n"
            "let s = \"a; b; c\";\n"
            "assert_eq!(s.len(), 7);\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

    def test_enforced_across_all_12_levels_and_balanced_nested_array_types(self) -> None:
        l8_rel = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"
        noisy_md = (
            "# 8.2\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "let a = 1; let b = 2;\n"
            "println!(\"{a} {b}\");\n"
            "```\n"
        )
        errors = self._run(l8_rel, noisy_md)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("jammed-line lint" in e for e in errors), errors)
        self.assertTrue(any("println-output-comment lint" in e for e in errors), errors)

        # Nested array types like `[&[u16]; 5]` and `[[0u8; 4]; 2]` must never false-positive.
        l12_rel = "level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md"
        nested_ok_md = (
            "# 12.1\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "let samples: [&[u16]; 5] = [&[], &[1], &[1, 2], &[3, 4], &[5]];\n"
            "let matrix: [[u8; 4]; 2] = [[0u8; 4]; 2];\n"
            "assert_eq!(samples.len() + matrix.len(), 7);\n"
            "```\n"
        )
        self.assertEqual(self._run(l12_rel, nested_ok_md), [])

    def test_numbered_breakdown_heading_mid_lesson_zero_prose_and_short_main_45(self) -> None:
        self.assertEqual(verify_course.DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES, 45)
        rel = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
        bad_md = (
            "# 12.5\n\n"
            "## تمهيد\n\n"
            "**المشكلة:** كيف نتحقّق من التواقيع في المثال؟\n\n"
            "**التشبيه:** مثل مطابقة الختم قبل اعتماد المستند.\n\n"
            "شرح أولي واضح.\n\n"
            "```rust\n"
            "let x = 1;\n"
            "```\n\n"
            "### 5. تفكيك التواقيع (`Kani`)\n\n"
            "```rust,ignore\n"
            "// [أداة: يتطلب cargo-kani]\n"
            "let y = 2;\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel
            md_file.parent.mkdir(parents=True)
            md_file.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_concept_first_opening(md_file, bad_md, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("post-code syntax breakdown" in e for e in errors), errors)
            self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)

            # A mid-lesson 25-line fn main() wrapper is flagged under 45,
            # while an opening fn main() and a 46-line mid-lesson fn main() are allowed.
            body_25 = "\n".join(f"    let v{i} = {i};" for i in range(23))
            body_46 = "\n".join(f"    let w{i} = {i};" for i in range(44))
            main_md = (
                "# 12.5\n\n"
                "## مثال افتتاحي\n\n"
                "شرح.\n\n"
                "```rust\n"
                "fn main() {\n"
                f"{body_25}\n"
                "}\n"
                "```\n\n"
                "## مثال لاحق\n\n"
                "شرح إضافي.\n\n"
                "```rust\n"
                "fn main() {\n"
                f"{body_25}\n"
                "}\n"
                "```\n\n"
                "شرح ثالث.\n\n"
                "```rust\n"
                "fn main() {\n"
                f"{body_46}\n"
                "}\n"
                "```\n"
            )
            md_file.write_text(main_md, encoding="utf-8")
            main_errors: list[str] = []
            verify_course.verify_short_fn_main_wrappers(md_file, main_md, root, main_errors)
            self.assertEqual(len(main_errors), 1, main_errors)
            self.assertIn("short-fn-main lint", main_errors[0])
            self.assertIn("25 non-empty lines <= 45", main_errors[0])

    def test_verify_pedagogical_ordering_enforced_on_level_01_readme(self) -> None:
        rel = "level-01-foundations/README.md"
        bad_readme = (
            "# المستوى 1\n\n"
            "راجع مفاتيح الصياغة في الدرس الأول.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / rel
            readme.parent.mkdir(parents=True)
            readme.write_text(bad_readme, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(readme, bad_readme, root, errors)
            self.assertTrue(
                any("pedagogical-ordering lint" in e for e in errors),
                errors,
            )

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(
                    ["--root", str(root), "--skip-compile", "--no-check-starter-fail"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("pedagogical-ordering lint", stderr_buf.getvalue())

class TestCrossLevelDuplicateRustBlocks(unittest.TestCase):
    def _make_rust_engine(self, line_count: int, comment: str = "// engine", tweak_last: bool = False) -> str:
        body = [comment, "fn guard_engine(input: &[u64], limit: u64) -> Result<u64, &'static str> {"]
        inner = line_count - 4
        for idx in range(inner):
            if tweak_last and idx == inner - 1:
                body.append(f"    let acc_{idx} = input.get({idx}).copied().unwrap_or(99).saturating_add(7);")
            else:
                body.append(f"    let acc_{idx} = input.get({idx}).copied().unwrap_or({idx});")
        body.append(f"    let total = acc_{inner - 1}.saturating_add(limit);")
        body.append("    if total > 10_000 { Err(\"budget exceeded\") } else { Ok(total) }")
        body.append("}")
        return "\n".join(body)

    def test_catches_synthetic_40_line_exact_and_external_cross_level_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases" / "01c-demo.md"
            l6 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l5.parent.mkdir(parents=True)
            l6.parent.mkdir(parents=True)

            code_l5 = self._make_rust_engine(40, comment="// [خارجي: يتطلب async-graphql = \"7\"]")
            code_l6 = self._make_rust_engine(40, comment="// different comment with extra   spaces")
            l5.write_text(f"# L5\n\n```rust\n{code_l5}\n```\n", encoding="utf-8")
            l6.write_text(f"# L6\n\n```rust\n\n{code_l6}\n\n```\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_no_cross_level_duplicate_rust_blocks(
                root, errors, lesson_files=[l5, l6]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cross-level-duplicate-rust lint", errors[0])
            self.assertIn("level-06-web-and-application-security/05c-demo.md", errors[0])
            self.assertIn("level-05-web-and-databases/01c-demo.md", errors[0])

    def test_catches_synthetic_40_line_near_duplicate_across_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases" / "03b-demo.md"
            l6 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l5.parent.mkdir(parents=True)
            l6.parent.mkdir(parents=True)

            code_a = self._make_rust_engine(40, tweak_last=False)
            code_b = self._make_rust_engine(40, tweak_last=True)
            l5.write_text(f"# L5\n\n```rust\n{code_a}\n```\n", encoding="utf-8")
            l6.write_text(f"# L6\n\n```rust\n{code_b}\n```\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_no_cross_level_duplicate_rust_blocks(
                root, errors, lesson_files=[l5, l6]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cross-level-duplicate-rust lint", errors[0])

    def test_allows_short_idiomatic_snippets_under_25_lines_and_same_level_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5_a = root / "level-05-web-and-databases" / "01c-demo.md"
            l5_b = root / "level-05-web-and-databases" / "03b-demo.md"
            l6 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l5_a.parent.mkdir(parents=True)
            l6.parent.mkdir(parents=True)

            short_code = self._make_rust_engine(18)
            long_code = self._make_rust_engine(40)
            l5_a.write_text(
                f"# L5A\n\n```rust\n{short_code}\n```\n\n```rust\n{long_code}\n```\n",
                encoding="utf-8",
            )
            l5_b.write_text(f"# L5B\n\n```rust\n{long_code}\n```\n", encoding="utf-8")
            l6.write_text(f"# L6\n\n```rust\n{short_code}\n```\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_no_cross_level_duplicate_rust_blocks(
                root, errors, lesson_files=[l5_a, l5_b, l6]
            )
            self.assertEqual(errors, [])

    def test_real_repository_has_zero_cross_level_duplicate_rust_blocks(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_no_cross_level_duplicate_rust_blocks(repo_root, errors)
        self.assertEqual(errors, [])

class TestRustLineLengthAndJammedImplGuardrail(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, body: str) -> verify_course.CodeBlock:
        md = root / "level-04-concurrency-and-tokio" / "99-demo.md"
        md.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=md,
            line_no=10,
            info="rust",
            body=body,
            fence_len=3,
            end_line=10 + len(body.splitlines()) + 1,
        )

    def test_catches_150_char_jammed_rust_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jammed = "let dst = " + "a" * 140 + ";"
            self.assertGreaterEqual(len(jammed), 150)
            block = self._make_block(root, f"{jammed}\n")
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("jammed-rust-line lint", errors[0])
            self.assertIn("guardrail limit", errors[0])

    def test_catches_jammed_single_line_impl_and_struct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            body = (
                "pub struct HwCell<T, M: CellMode = RwCell> { inner: UnsafeCell<T>, _mode: PhantomData<fn() -> M> }\n"
                "impl<T: Copy> HwCell<T, RoCell> { pub const fn new_ro(init: T) -> Self { Self::with_mode(init) } }\n"
            )
            block = self._make_block(root, body)
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertIn("single-line multi-field `struct`", errors[0])
            self.assertIn("single-line `impl`", errors[1])

    def test_allows_clean_multiline_code_empty_marker_impls_and_trailing_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            body = (
                "impl sealed::Sealed for RoCell {}\n"
                'let url = "https://example.com/ok"; // تعليق عربي مختصر\n'
                "struct Clean {\n"
                "    value: u32,\n"
                "}\n"
            )
            block = self._make_block(root, body)
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(errors, [])

    def test_catches_multi_impl_and_multi_pub_fields_without_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_body = (
                "impl A {} impl B {}\n"
                "unsafe impl Send for A {} unsafe impl Sync for A {}\n"
                "pub a: u8, pub b: u8,\n"
                "pub struct Packet { pub port: u16, pub(crate) proto: u8 }\n"
            )
            bad_block = self._make_block(root, bad_body)
            bad_errors: list[str] = []
            verify_course.verify_rust_block_line_length(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 4, bad_errors)
            self.assertIn("`impl` declarations", bad_errors[0])
            self.assertIn("`impl` declarations", bad_errors[1])
            self.assertIn("`pub` struct fields", bad_errors[2])
            self.assertIn("`pub` struct fields", bad_errors[3])

            ok_body = (
                "fn render(a: impl Display, b: impl Debug) -> impl Clone {\n"
                "    a\n"
                "}\n"
                'let msg = "impl A {} impl B {} pub a: u8, pub b: u8";\n'
                "// impl A {} impl B {} pub a: u8, pub b: u8\n"
                "/* impl A {} impl B {} */ impl Single {}\n"
                "pub struct Clean {\n"
                "    pub port: u16,\n"
                "    pub(crate) proto: u8,\n"
                "}\n"
                "pub use crate::foo::bar;\n"
            )
            ok_block = self._make_block(root, ok_body)
            ok_errors: list[str] = []
            verify_course.verify_rust_block_line_length(ok_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_catches_jammed_single_line_return_guards_globally_and_in_level09(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            long_guard = (
                "if self.last_sync.is_some_and(|t| now.saturating_sub(t) < self.cooldown) "
                '{ return Err("cooldown"); }\n'
            )
            self.assertGreater(len(long_guard.strip()), 95)
            global_block = self._make_block(root, long_guard)
            global_errors: list[str] = []
            verify_course.verify_rust_block_line_length(global_block, root, global_errors)
            self.assertEqual(len(global_errors), 1, global_errors)
            self.assertIn("single-line `if ... { return ... }`", global_errors[0])

            short_guard = "if x == 0 { return None; }\n"
            other_block = self._make_block(root, short_guard)
            other_errors: list[str] = []
            verify_course.verify_rust_block_line_length(other_block, root, other_errors)
            self.assertEqual(len(other_errors), 1, other_errors)
            self.assertIn("single-line `if ... { return ... }`", other_errors[0])

            multiline_guard = "if x == 0 {\n    return None;\n}\n"
            ok_block = self._make_block(root, multiline_guard)
            ok_errors: list[str] = []
            verify_course.verify_rust_block_line_length(ok_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            for rel_str in (
                "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            ):
                l9_path = root / rel_str
                l9_path.parent.mkdir(parents=True, exist_ok=True)
                l9_block = verify_course.CodeBlock(
                    file_path=l9_path,
                    line_no=10,
                    info="rust",
                    body=short_guard,
                    fence_len=3,
                    end_line=12,
                )
                l9_errors: list[str] = []
                verify_course.verify_rust_block_line_length(l9_block, root, l9_errors)
                self.assertEqual(len(l9_errors), 1, (rel_str, l9_errors))
                self.assertIn("single-line `if ... { return ... }`", l9_errors[0])

                clean_multiline = (
                    "if x == 0 {\n"
                    "    return None;\n"
                    "}\n"
                    'let s = "if x == 0 { return None; }";\n'
                )
                clean_block = verify_course.CodeBlock(
                    file_path=l9_path,
                    line_no=20,
                    info="rust",
                    body=clean_multiline,
                    fence_len=3,
                    end_line=25,
                )
                clean_errors: list[str] = []
                verify_course.verify_rust_block_line_length(clean_block, root, clean_errors)
                self.assertEqual(clean_errors, [], (rel_str, clean_errors))

            self.assertFalse(
                hasattr(verify_course, "TEMP_SKIP_SINGLE_LINE_RETURN_GUARD_FILES"),
                "TEMP_SKIP_SINGLE_LINE_RETURN_GUARD_FILES must be removed after Level 5 rebuild",
            )
            l5_path = root / "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
            l5_path.parent.mkdir(parents=True, exist_ok=True)
            l5_block = verify_course.CodeBlock(
                file_path=l5_path,
                line_no=30,
                info="rust",
                body=long_guard,
                fence_len=3,
                end_line=32,
            )
            l5_errors: list[str] = []
            verify_course.verify_rust_block_line_length(l5_block, root, l5_errors)
            self.assertEqual(len(l5_errors), 1, l5_errors)
            self.assertIn("single-line `if ... { return ... }`", l5_errors[0])

    def test_real_repository_passes_jammed_line_guardrail_and_level10_is_clean(self) -> None:
        from verifier import rust_audit
        from verifier.snapshot import RepoSnapshot, use_snapshot

        self.assertFalse(
            hasattr(verify_course, "JAMMED_RUST_LINE_RATCHET"),
            "JAMMED_RUST_LINE_RATCHET must be deleted once all 77 lessons have zero jammed lines",
        )
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        snap = RepoSnapshot.build(repo_root)
        with use_snapshot(snap):
            lesson_blocks: list[tuple[pathlib.Path, list[verify_course.CodeBlock]]] = []
            all_bodies: list[str] = []
            for md in sorted(repo_root.glob("level-*/*.md")):
                if md.name == "README.md":
                    continue
                text = snap.read_text(md)
                rust_blocks = [
                    b
                    for b in verify_course.extract_fenced_blocks(md, text)
                    if b.info_tokens and b.info_tokens[0] == "rust"
                ]
                lesson_blocks.append((md, rust_blocks))
                all_bodies.extend(b.body for b in rust_blocks)
            rust_audit.prewarm_snapshot_snippets(
                snap, all_bodies, include_security_checks=True, include_rs_files=False
            )
            for md, rust_blocks in lesson_blocks:
                verify_course.verify_lesson_rust_line_lengths(md, rust_blocks, repo_root, errors)
        self.assertEqual(errors, [])

    def test_prewarm_snapshot_snippets_normalizes_trailing_newlines_and_preserves_lex_len(
        self,
    ) -> None:
        from unittest import mock
        from verifier import rust_audit
        from verifier.snapshot import RepoSnapshot, use_snapshot

        body = 'fn sample() -> &\'static str { // note\n    "ok"\n}'
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                rust_audit.prewarm_snapshot_snippets(snap, [body], include_security_checks=True)
                with mock.patch.object(
                    rust_audit,
                    "run_ex_guard_audit_batch",
                    side_effect=AssertionError("unexpected subprocess spawn on cache hit"),
                ):
                    lex_nl = rust_audit.lex_rust2024_via_audit(body + "\n")
                    self.assertEqual(lex_nl.source, body + "\n")
                    self.assertEqual(len(lex_nl.masked_code), len(body + "\n"))
                    self.assertTrue(lex_nl.masked_code.endswith("\n"))
                    insp_nl = rust_audit.inspect_exercise_via_audit(body + "\n")
                    self.assertIsInstance(insp_nl, dict)
                    findings_nl = rust_audit.audit_ast_checks_via_audit(
                        body + "\n",
                        ["typestate"],
                        require_inline_mod=True,
                        check_sealed_unit_markers=True,
                        skip_cfg_test=False,
                    )
                    self.assertEqual(findings_nl, [])

if __name__ == "__main__":
    unittest.main()
