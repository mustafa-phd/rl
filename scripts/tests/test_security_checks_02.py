#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 02)."""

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


class TestTypestateComplianceLintPart2(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, code: str, line_no: int = 10) -> verify_course.CodeBlock:
        lesson = root / "level-02-domain-and-abstractions" / "02-typestate-and-invariants.md"
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=line_no,
            fence_len=3,
            info="rust",
            body=code,
        )

    def test_private_sealed_and_scoped_paths_typestate_markers_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_code = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod private { pub trait Sealed {} }\n"
                "    pub trait SessionState: private::Sealed {}\n"
                "    pub struct Unauthenticated;\n"
                "    pub struct PasswordVerified {}\n"
                "    pub struct MfaVerified(pub ());\n"
                "    pub struct HardenedState(());\n"
                "    impl private::Sealed for Unauthenticated {}\n"
                "    impl super::private::Sealed for super::PasswordVerified {}\n"
                "    impl self::private::Sealed for self::MfaVerified {}\n"
                "    impl private::Sealed for HardenedState {}\n"
                "    pub struct AuthSession<S: SessionState> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, lesson_code), root, errors
            )
            for name in ("Unauthenticated", "PasswordVerified", "MfaVerified"):
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertEqual(len(errors), 3)
            self.assertFalse(any("HardenedState" in e for e in errors))

            rs_file = root / "exercises" / "ex-06-web-security" / "src" / "auth_access.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod private { pub trait Sealed {} }\n"
                "pub trait SessionState: private::Sealed {}\n"
                "pub struct MfaVerified();\n"
                "impl private::Sealed for MfaVerified {}\n"
                "impl SessionState for MfaVerified {}\n"
                "pub struct AuthSession<S: SessionState> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(len(rs_errors), 1)
            self.assertTrue(
                any("MfaVerified" in e and "pub struct MfaVerified(());" in e for e in rs_errors)
            )

    def test_non_sealed_private_trait_unit_struct_does_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            code = (
                "mod crypto_api {\n"
                "    mod private { pub trait Sealed {} }\n"
                "    pub trait HashAlg: private::Sealed { fn name(&self) -> &'static str; }\n"
                "    pub struct Sha256;\n"
                "    impl private::Sealed for Sha256 {}\n"
                "    impl HashAlg for Sha256 { fn name(&self) -> &'static str { \"SHA-256\" } }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(self._make_block(root, code), root, errors)
            self.assertEqual(errors, [])

            rs_file = root / "examples" / "level-03-crypto" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "mod private { pub trait Sealed {} }\n"
                "pub trait HashAlg: private::Sealed { fn name(&self) -> &'static str; }\n"
                "pub struct Sha256;\n"
                "impl private::Sealed for Sha256 {}\n"
                "impl HashAlg for Sha256 { fn name(&self) -> &'static str { \"SHA-256\" } }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(rs_errors, [])

    def test_unqualified_sealed_impl_inside_sealed_and_private_mods_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_code = (
                "mod workflow {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Draft {}\n"
                "        impl Sealed for super::Hardened {}\n"
                "    }\n"
                "    mod private {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Active {}\n"
                "    }\n"
                "    mod other {\n"
                "        pub trait Sealed {}\n"
                "        impl Sealed for super::Unrelated {}\n"
                "    }\n"
                "    pub trait State: sealed::Sealed {}\n"
                "    pub struct Draft;\n"
                "    pub struct Active {}\n"
                "    pub struct Hardened(());\n"
                "    pub struct Unrelated;\n"
                "    pub struct Job<S: State> { _s: PhantomData<fn() -> S> }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, lesson_code), root, errors
            )
            self.assertEqual(len(errors), 2, f"Expected 2 errors, got: {errors}")
            for name in ("Draft", "Active"):
                self.assertTrue(
                    any(name in e and f"pub struct {name}(());" in e for e in errors),
                    f"Expected error for {name}, got: {errors}",
                )
            self.assertFalse(any("Hardened" in e for e in errors))
            self.assertFalse(any("Unrelated" in e for e in errors))

            # typestate-lint: allow opt-out stays intact
            allow_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, "// typestate-lint: allow\n" + lesson_code),
                root,
                allow_errors,
            )
            self.assertEqual(allow_errors, [])

            # Workspace .rs file coverage
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_code = (
                "use std::marker::PhantomData;\n"
                "mod sealed {\n"
                "    pub trait Sealed {}\n"
                "    impl Sealed for super::Draft {}\n"
                "}\n"
                "pub trait State: sealed::Sealed {}\n"
                "pub struct Draft;\n"
                "pub struct Job<S: State> { _s: PhantomData<fn() -> S> }\n"
            )
            rs_errors: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(rs_file, rs_code, root, rs_errors)
            self.assertEqual(len(rs_errors), 1)
            self.assertTrue(any("Draft" in e and "pub struct Draft(());" in e for e in rs_errors))

    def test_external_skipped_block_typestate_compliance_enforced_by_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "99-ext-typestate.md"
            lesson.parent.mkdir(parents=True)

            def write_lesson(rust_body: str) -> None:
                lesson.write_text(
                    "# 6.99\n\n"
                    "> **خريطة الدرس:** خريطة موجزة.\n\n"
                    "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                    "## مثال عملي\n\n"
                    "كيف نمنع استخدام جلسة غير مصادَقة عند وقت الترجمة؟\n\n"
                    "يشبه نمط الحالة النوعية قفلًا لا يفتح إلا بعد عبور مرحلة التحقق السابقة.\n\n"
                    "```rust\n"
                    "fn main() {\n"
                    "    let mut total = 0u64;\n"
                    "    for step in 1..=5 {\n"
                    "        total += step;\n"
                    "    }\n"
                    "    let role = \"viewer\";\n"
                    "    let allowed = role == \"viewer\" && total == 15;\n"
                    "    let status = if allowed { 200 } else { 403 };\n"
                    "    let summary = format!(\"status={status} role={role}\");\n"
                    "    assert_eq!(status, 200);\n"
                    "    println!(\"{summary}\");\n"
                    "    // status=200 role=viewer\n"
                    "}\n"
                    "```\n\n"
                    "نبدأ بقيمة مبدئية بسيطة قبل تقديم البنية المحصّنة ثم ننتقل بعدها إلى مثال الحالة النوعية المغلقة.\n\n"
                    "```rust\n"
                    "// [خارجي: يتطلب axum]\n"
                    f"{rust_body}"
                    "```\n\n"
                    "يضمن تغليف الحالات داخل وحدة `mod` مع `mod sealed` منع تزوير الحالة من الخارج.\n\n"
                    "### خطأ قريب\n\n"
                    "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                    "## خطأ شائع\n\n"
                    "## توقّع النتيجة\n\n"
                    "## تحدي\n\n"
                    "<details><summary>الحل</summary>ok</details>\n\n"
                    "## ملحق: تحصين\n\n"
                    "تفاصيل إضافية حول حماية حدود الوحدات.\n\n"
                    "---\n\n"
                    "- نقطة أولى.\n"
                    "- نقطة ثانية.\n\n"
                    "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                    encoding="utf-8",
                )

            non_compliant_body = (
                "use std::marker::PhantomData;\n"
                "struct Unauthenticated;\n"
                "struct Authenticated;\n"
                "struct Session<S> { user: String, _s: PhantomData<fn() -> S> }\n"
                "impl Session<Authenticated> { fn secret(&self) -> &str { &self.user } }\n"
            )
            write_lesson(non_compliant_body)
            stdout_fail, stderr_fail = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_fail), contextlib.redirect_stderr(stderr_fail):
                rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("`mod` boundary", stderr_fail.getvalue())
            self.assertIn("`mod sealed`", stderr_fail.getvalue())

            write_lesson("// typestate-lint: allow (intentional demo)\n" + non_compliant_body)
            stdout_ban, stderr_ban = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ban), contextlib.redirect_stderr(stderr_ban):
                rc_ban = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_ban, 1)
            self.assertIn("typestate-pragma lint", stderr_ban.getvalue())

            compliant_body = (
                "mod auth {\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait State: sealed::Sealed {}\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl State for Authenticated {}\n"
                "    pub struct Session<S: State> { _s: std::marker::PhantomData<fn() -> S> }\n"
                "    impl Session<Authenticated> {\n"
                "        pub fn ok(&self) -> bool {\n"
                "            true\n"
                "        }\n"
                "    }\n"
                "}\n"
            )
            write_lesson(compliant_body)
            stdout_ok, stderr_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ok), contextlib.redirect_stderr(stderr_ok):
                rc_ok = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_ok, 0, stderr_ok.getvalue())

    def test_masks_rust_literals_preserves_lifetimes_and_rejects_block_comment_sealed_decoy(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Compliant typestate block with string, raw-string, byte-string, C-string,
            # char-literal braces, and lifetimes ('a, 'static) — must pass with 0 errors.
            compliant = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait SessionState: sealed::Sealed {}\n"
                "    pub struct Unauthenticated(());\n"
                "    pub struct Authenticated(());\n"
                "    impl sealed::Sealed for Unauthenticated {}\n"
                "    impl sealed::Sealed for Authenticated {}\n"
                "    impl SessionState for Unauthenticated {}\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<'a, S: SessionState> {\n"
                "        user: &'a str,\n"
                "        tag: &'static str,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl<'a> Session<'a, Unauthenticated> {\n"
                "        pub fn new(user: &'a str) -> Self {\n"
                "            let _s1 = \"pub struct Authenticated(pub ());\";\n"
                "            let _s2 = r#\"pub struct Unauthenticated; pub struct Session<S> { pub user: u8, _s: PhantomData<S> }\"#;\n"
                "            let _b1 = b\"pub struct Authenticated {}\";\n"
                "            let _b2 = br#\"pub struct Unauthenticated();\"#;\n"
                "            let _c1 = c\"pub struct Authenticated;\";\n"
                "            let _c2 = cr#\"pub struct Authenticated(pub ());\"#;\n"
                "            let _ch_open = '{';\n"
                "            let _ch_close = '}';\n"
                "            let _bch = b'{';\n"
                "            Self { user, tag: \"ok\", _s: PhantomData }\n"
                "        }\n"
                "    }\n"
                "}\n"
                "fn main() {}\n"
            )
            errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, compliant), root, errors
            )
            self.assertEqual(errors, [])

            # Block-comment `/* mod sealed { pub trait Sealed {} } */` decoy must NOT satisfy mod sealed.
            decoy_sealed = (
                "mod auth {\n"
                "    use std::marker::PhantomData;\n"
                "    /* mod sealed { pub trait Sealed {} } */\n"
                "    pub trait SessionState {}\n"
                "    pub struct Authenticated(());\n"
                "    impl SessionState for Authenticated {}\n"
                "    pub struct Session<S: SessionState> {\n"
                "        user: String,\n"
                "        _s: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl Session<Authenticated> { pub fn user(&self) -> &str { &self.user } }\n"
                "}\n"
            )
            decoy_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, decoy_sealed), root, decoy_errors
            )
            self.assertTrue(
                any("`mod sealed`" in e and "Session" in e for e in decoy_errors),
                decoy_errors,
            )

            # Real publicly constructible marker outside literals is still caught.
            real_regression = compliant.replace(
                "pub struct Authenticated(());", "pub struct Authenticated(pub ());", 1
            )
            reg_errors: list[str] = []
            verify_course.verify_typestate_compliance(
                self._make_block(root, real_regression), root, reg_errors
            )
            self.assertEqual(len(reg_errors), 1)
            self.assertIn("Authenticated", reg_errors[0])

if __name__ == "__main__":
    unittest.main()
