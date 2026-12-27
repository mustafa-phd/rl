#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 12)."""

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


class TestRust2024LexerAndSafetyComments(unittest.TestCase):
    def test_scan_rust2024_source_handles_comments_literals_and_lifetimes_in_single_pass(
        self,
    ) -> None:
        code = (
            "fn demo<'a, 'static_like>(s: &'a str) {\n"
            "    // don't panic: \"unterminated quote in comment\n"
            '    let s1 = "// SAFETY: normal";\n'
            '    let s2 = r#"// SAFETY: raw /* nested */"#;\n'
            '    let s3 = b"// SAFETY: byte";\n'
            '    let s4 = br#"// SAFETY: raw byte"#;\n'
            '    let s5 = c"// SAFETY: cstr";\n'
            '    let s6 = cr#"// SAFETY: raw cstr"#;\n'
            "    let chars = ('a', '\\n', '\\x7f', '\\u{10FFFF}', b'x', b'\\'');\n"
            "    /* outer /* inner */ still comment */\n"
            "    let _ = s;\n"
            "}\n"
        )
        lex = verify_course.lex_rust2024_via_audit(code)

        # Synchronized length and line count
        self.assertEqual(len(lex.masked_code), len(code))
        self.assertEqual(lex.masked_code.count("\n"), code.count("\n"))

        # Lifetimes preserved in masked_code; literals and comments masked out
        self.assertIn("<'a, 'static_like>", lex.masked_code)
        self.assertIn("&'a str", lex.masked_code)
        self.assertNotIn("SAFETY:", lex.masked_code)
        self.assertNotIn("don't panic", lex.masked_code)
        self.assertNotIn("still comment", lex.masked_code)
        self.assertNotIn("\\u{10FFFF}", lex.masked_code)

        # Only the 2 authentic comments exist in comment_spans (none from string literals)
        self.assertEqual(len(lex.comment_spans), 2)
        c1, c2 = lex.comment_spans
        self.assertEqual((c1.line_no, c1.col_start, c1.end_line_no), (2, 4, 2))
        self.assertIn("don't panic", c1.text)
        self.assertFalse(c1.is_block)
        self.assertEqual((c2.line_no, c2.col_start, c2.end_line_no), (10, 4, 10))
        self.assertEqual(c2.text, "/* outer /* inner */ still comment */")
        self.assertTrue(c2.is_block)

        # Quotes inside comments must not corrupt mask_rust_literals
        literals_masked = verify_course.mask_rust_literals(code)
        self.assertIn("don't panic", literals_masked)
        self.assertNotIn("// SAFETY: raw cstr", literals_masked)
        self.assertIn("&'a str", literals_masked)

    def test_scan_rust2024_source_exact_offsets_line_col_nested_comments_and_multiline_attrs(
        self,
    ) -> None:
        code = (
            "#![allow(dead_code)]\n"
            "#[cfg(\n"
            '    all(feature = "a]b", /* attr /* nested */ comment */\n'
            "        items = [1, 2])\n"
            ")]\n"
            "fn demo<'a, 'static_ref>(s: &'a str) -> usize {\n"
            '    let r0 = r"raw0";\n'
            '    let r1 = r##"raw "# still"##;\n'
            '    let br1 = br#"byte\nraw"#;\n'
            '    let cr1 = cr#"cstr\nraw"#;\n'
            '    let esc = "a\\"b\\\\c";\n'
            '    let bstr = b"bytes";\n'
            '    let cstr = c"cstr";\n'
            '    let ident_pref = foo_br"after_ident";\n'
            "    let ident_char = foo_b'z';\n"
            "    let chs = ('a', '\\'', '\\\\', '\\u{10FFFF}', b'x', b'\\n');\n"
            "    /* outer\n"
            "       /* inner */\n"
            "       tail */ let _ = s;\n"
            "    // eof line comment without newline"
        )
        lex = verify_course.lex_rust2024_via_audit(code)

        # Synchronized length, line count, and line_ranges
        self.assertEqual(lex.source, code)
        self.assertEqual(len(lex.masked_code), len(code))
        self.assertEqual(lex.masked_code.count("\n"), code.count("\n"))
        from verifier.rust_audit import compute_line_ranges
        self.assertEqual(lex.line_ranges, compute_line_ranges(code))

        # Exact outer attribute span (inner #![...] must NOT be in attr_spans)
        self.assertEqual(len(lex.attr_spans), 1)
        attr_s, attr_e = lex.attr_spans[0]
        self.assertEqual(
            code[attr_s:attr_e],
            "#[cfg(\n"
            '    all(feature = "a]b", /* attr /* nested */ comment */\n'
            "        items = [1, 2])\n"
            ")]",
        )

        # Exact comments: (1) nested block inside multiline attr, (2) multiline nested block, (3) EOF line comment
        self.assertEqual(len(lex.comment_spans), 3)
        c_attr, c_multi, c_eof = lex.comment_spans

        self.assertEqual(c_attr.text, "/* attr /* nested */ comment */")
        self.assertEqual(code[c_attr.start : c_attr.end], c_attr.text)
        self.assertEqual(
            (c_attr.line_no, c_attr.col_start, c_attr.end_line_no, c_attr.col_end),
            (3, 25, 3, 56),
        )
        self.assertTrue(c_attr.is_block)
        self.assertTrue(c_attr.in_attr)

        self.assertEqual(c_multi.text, "/* outer\n       /* inner */\n       tail */")
        self.assertEqual(code[c_multi.start : c_multi.end], c_multi.text)
        self.assertEqual(
            (c_multi.line_no, c_multi.col_start, c_multi.end_line_no, c_multi.col_end),
            (19, 4, 21, 14),
        )
        self.assertTrue(c_multi.is_block)
        self.assertFalse(c_multi.in_attr)

        self.assertEqual(c_eof.text, "// eof line comment without newline")
        self.assertEqual(code[c_eof.start : c_eof.end], c_eof.text)
        self.assertEqual(
            (c_eof.line_no, c_eof.col_start, c_eof.end_line_no, c_eof.col_end),
            (22, 4, 22, 39),
        )
        self.assertFalse(c_eof.is_block)
        self.assertFalse(c_eof.in_attr)

        # Exact literal texts extracted via literal_spans (ident-preceded foo_br/foo_b must NOT swallow prefix)
        literals = [code[s:e] for s, e in lex.literal_spans]
        self.assertEqual(
            literals,
            [
                '"a]b"',
                'r"raw0"',
                'r##"raw "# still"##',
                'br#"byte\nraw"#',
                'cr#"cstr\nraw"#',
                '"a\\"b\\\\c"',
                'b"bytes"',
                'c"cstr"',
                '"after_ident"',
                "'z'",
                "'a'",
                "'\\''",
                "'\\\\'",
                "'\\u{10FFFF}'",
                "b'x'",
                "b'\\n'",
            ],
        )

        # Lifetimes and identifier prefixes preserved in masked_code
        self.assertIn("fn demo<'a, 'static_ref>(s: &'a str)", lex.masked_code)
        self.assertIn("foo_br", lex.masked_code)
        self.assertIn("foo_b", lex.masked_code)
        self.assertNotIn("after_ident", lex.masked_code)
        self.assertNotIn("attr /* nested */ comment", lex.masked_code)

        # Unterminated literal and nested block comment edge cases
        unterm_str = 'let s = "unterminated\\';
        lex_u1 = verify_course.lex_rust2024_via_audit(unterm_str)
        self.assertEqual(lex_u1.literal_spans, ((8, len(unterm_str)),))

        unterm_blk = "/*/*/"
        lex_u2 = verify_course.lex_rust2024_via_audit(unterm_blk)
        self.assertEqual(len(lex_u2.comment_spans), 1)
        self.assertEqual(
            (lex_u2.comment_spans[0].start, lex_u2.comment_spans[0].end),
            (0, len(unterm_blk)),
        )

    def test_scan_rust2024_source_and_fn_span_cache_immutability_and_hits(self) -> None:
        from verifier import rust_audit

        sample = (
            "pub fn alpha(x: &str) -> usize {\n"
            '    let _ = r#"{"}"#;\n'
            "    x.len()\n"
            "}\n"
        )
        rust_audit._lex_rust2024_standalone.cache_clear()
        info0 = rust_audit._lex_rust2024_standalone.cache_info()
        self.assertEqual(info0.maxsize, 2048)

        lex1 = verify_course.lex_rust2024_via_audit(sample)
        lex2 = verify_course.lex_rust2024_via_audit(sample)
        info1 = rust_audit._lex_rust2024_standalone.cache_info()
        self.assertIs(lex1, lex2)
        self.assertEqual(info1.misses, 1)
        self.assertEqual(info1.hits, 1)

        # RustLexResult and its sequence fields must be immutable
        self.assertIsInstance(lex1.comment_spans, tuple)
        self.assertIsInstance(lex1.literal_spans, tuple)
        self.assertIsInstance(lex1.attr_spans, tuple)
        self.assertIsInstance(lex1.line_ranges, tuple)
        with self.assertRaises(AttributeError):
            lex1.masked_code = "mutated"  # type: ignore[misc]

        # extract_fn_decl_and_body_spans must return a fresh list so caller mutation cannot corrupt cache
        spans1 = verify_course.extract_fn_decl_and_body_spans(sample)
        self.assertEqual(len(spans1), 1)
        self.assertEqual(spans1[0][0], "alpha")
        spans1.clear()
        spans2 = verify_course.extract_fn_decl_and_body_spans(sample)
        self.assertEqual(len(spans2), 1)
        self.assertEqual(spans2[0][0], "alpha")

        # find_matching_brace skips braces inside raw/byte/C/char literals and caches hits
        brace_idx = sample.index("{")
        close1 = verify_course.find_matching_brace(sample, brace_idx)
        close2 = verify_course.find_matching_brace(sample, brace_idx)
        self.assertEqual(close1, len(sample) - 2)
        self.assertEqual(close1, close2)

    def test_rejects_safety_comment_decoys_in_string_literals_and_attributes(self) -> None:
        decoy_cases = {
            "same_line_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "// SAFETY: decoy"; unsafe { *p }\n'
                "}\n"
            ),
            "same_line_block_in_string": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "/* SAFETY: decoy */"; unsafe { *p }\n'
                "}\n"
            ),
            "preceding_line_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = r#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = b"// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = br#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = c"// SAFETY: decoy";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "preceding_line_raw_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = cr#"// SAFETY: decoy"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_normal": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = "\n'
                "// SAFETY: decoy\n"
                '";\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = r#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw_byte": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = br#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "multiline_raw_cstr": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    let _ = cr#"\n'
                "// SAFETY: decoy\n"
                '"#;\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "doc_attr_decoy": (
                "pub fn f(p: *const u8) -> u8 {\n"
                '    #[doc = "// SAFETY: decoy"]\n'
                "    unsafe { *p }\n"
                "}\n"
            ),
            "comment_inside_attr_decoy": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    #[allow(/* SAFETY: decoy */ unused_unsafe)]\n"
                "    unsafe { *p }\n"
                "}\n"
            ),
            "trailing_code_after_same_line_block_comment": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    /* SAFETY: decoy */ let _ = 1; unsafe { *p }\n"
                "}\n"
            ),
            "blank_line_breaks_safety_comment": (
                "pub fn f(p: *const u8) -> u8 {\n"
                "    // SAFETY: separated by blank line\n"
                "\n"
                "    unsafe { *p }\n"
                "}\n"
            ),
        }

        for name, src in decoy_cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    loom_src = root / "examples" / "level-04-loom" / "src"
                    loom_src.mkdir(parents=True)
                    (loom_src / "lib.rs").write_text(src, encoding="utf-8")
                    (root / "examples" / "Cargo.toml").write_text(
                        '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                        encoding="utf-8",
                    )
                    errors: list[str] = []
                    verify_course.verify_unsafe_code_governance(root, errors)
                    self.assertEqual(
                        len(errors),
                        1,
                        f"Expected decoy case {name!r} to be rejected, got errors={errors}",
                    )
                    self.assertIn("// SAFETY:", errors[0])

    def test_accepts_legitimate_safety_comments_nested_blocks_and_attributes(self) -> None:
        valid_src = (
            "pub fn f(p: *const u8) -> u8 {\n"
            "    // SAFETY: pointer is valid.\n"
            "    let a = unsafe { *p };\n"
            "    /* SAFETY: single-line block comment */ let _b = 0u8;\n"
            "    /* SAFETY: same-line block comment */ unsafe { *p };\n"
            "    let c = /* SAFETY: inline block comment */ unsafe { *p };\n"
            "    /*\n"
            "     * SAFETY: multiline block with /* nested */ comment.\n"
            "     */\n"
            "    #[cfg(target_arch = \"x86_64\")]\n"
            "    #[allow(unused_unsafe)]\n"
            "    let d = unsafe { *p };\n"
            "    // SAFETY: preceding assignment line.\n"
            "    let e =\n"
            "        unsafe { *p };\n"
            "    a.wrapping_add(c).wrapping_add(d).wrapping_add(e)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            loom_src = root / "examples" / "level-04-loom" / "src"
            loom_src.mkdir(parents=True)
            (loom_src / "lib.rs").write_text(valid_src, encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["level-04-loom"]\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            self.assertEqual(errors, [])

    def test_typestate_compliance_ignores_negative_test_strings_and_passes_ex02(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        ex02 = repo_root / "exercises" / "ex-02-typestate" / "src" / "lib.rs"
        ex02_errors: list[str] = []
        verify_course.verify_rust_file_typestate_compliance(
            ex02,
            ex02.read_text(encoding="utf-8"),
            repo_root,
            ex02_errors,
        )
        self.assertEqual(ex02_errors, [])

        # Synthetic negative-test strings in normal, raw, byte, and C-string literals must not trigger false positives
        clean_code = (
            "mod auth {\n"
            "    use core::marker::PhantomData;\n"
            "    mod sealed {\n"
            "        pub trait Sealed {}\n"
            "        impl Sealed for super::Active {}\n"
            "    }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    pub struct Active(());\n"
            "    impl State for Active {}\n"
            "    pub struct Session<S: State> {\n"
            "        _state: PhantomData<fn() -> S>,\n"
            "    }\n"
            "    impl Session<Active> {\n"
            "        pub fn neg_fixtures(&self) {\n"
            '            let _a = "pub struct Active;";\n'
            '            let _b = r#"pub struct Active {}"#;\n'
            '            let _c = br#"pub struct Active();"#;\n'
            '            let _d = cr#"pub struct Active(pub ());"#;\n'
            '            let _e = c"pub struct Active;";\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=1,
                info="rust",
                body=clean_code,
                fence_len=3,
            )
            block_errors: list[str] = []
            verify_course.verify_typestate_compliance(block, root, block_errors)
            self.assertEqual(block_errors, [])

            rs_file = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, clean_code, root, rs_errors)
            self.assertEqual(rs_errors, [])

class TokenIssuerSecretStringTests(unittest.TestCase):
    def _write_example_src(
        self, root: pathlib.Path, crate: str, rel_src: str, content: str
    ) -> pathlib.Path:
        path = root / "examples" / crate / "src" / rel_src
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_rejects_public_token_cookie_and_csrf_issuers_returning_raw_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-auth",
                "lib.rs",
                "pub fn sign_jws_compact<const SIG_LEN: usize>() -> Result<String, JwtError> {\n"
                "    Ok(String::new())\n"
                "}\n\n"
                "pub fn sign_jwt_eddsa() -> Result<std::string::String, JwtError> {\n"
                "    Ok(String::new())\n"
                "}\n\n"
                "pub struct RememberMeStore;\n"
                "impl RememberMeStore {\n"
                "    pub fn issue(&mut self) -> Result<String, Err> { Ok(String::new()) }\n"
                "    pub fn verify_and_rotate(&mut self) -> Result<(u64, String), Err> {\n"
                "        Ok((1, String::new()))\n"
                "    }\n"
                "}\n\n"
                "pub struct CsrfTokenManager;\n"
                "impl CsrfTokenManager {\n"
                "    pub fn issue_token(&self) -> Result<String, Err> { Ok(String::new()) }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, errors)
            self.assertEqual(len(errors), 5, errors)
            joined = "\n".join(errors)
            self.assertIn("`sign_jws_compact`", joined)
            self.assertIn("`sign_jwt_eddsa`", joined)
            self.assertIn("`RememberMeStore::issue`", joined)
            self.assertIn("`RememberMeStore::verify_and_rotate`", joined)
            self.assertIn("`CsrfTokenManager::issue_token`", joined)

    def test_allows_secret_string_and_explicit_newtypes_like_issued_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write_example_src(
                root,
                "demo-auth",
                "lib.rs",
                "pub struct IssuedApiKey(SecretString);\n\n"
                "pub fn sign_jws_compact<const SIG_LEN: usize>() -> Result<SecretString, JwtError> {\n"
                "    todo!()\n"
                "}\n\n"
                "pub fn sign_jwt_eddsa() -> Result<SecretString, String> {\n"
                "    todo!()\n"
                "}\n\n"
                "pub struct RememberMeStore;\n"
                "impl RememberMeStore {\n"
                "    pub fn issue(&mut self) -> Result<SecretString, Err> { todo!() }\n"
                "    pub fn verify_and_rotate(&mut self) -> Result<(u64, SecretString), Err> {\n"
                "        todo!()\n"
                "    }\n"
                "}\n\n"
                "pub struct CsrfTokenManager;\n"
                "impl CsrfTokenManager {\n"
                "    pub fn issue_token(&self) -> Result<SecretString, Err> { todo!() }\n"
                "}\n\n"
                "pub struct ApiKeyStore;\n"
                "impl ApiKeyStore {\n"
                "    pub fn issue(&mut self) -> Result<IssuedApiKey, Err> { todo!() }\n"
                "    pub fn rotate_with_grace(&mut self) -> Result<IssuedApiKey, Err> { todo!() }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, errors)
            self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
