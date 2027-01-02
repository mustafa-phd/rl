"""Unit tests for Level 7 technical-accuracy and FFI C-interop anti-regression guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks import verify_ffi_c_interop_crates  # noqa: E402
from verifier.markdown_checks import verify_level07_regression_guards  # noqa: E402


class TestLevel07RegressionGuards(unittest.TestCase):
    def test_ffi_c_interop_crates_requires_build_rs_and_c_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate = root / "examples" / "demo-ffi"
            (crate / "examples").mkdir(parents=True)
            (crate / "examples" / "c_ffi_boundary.rs").write_text("fn main() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_ffi_c_interop_crates(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("build.rs" in e for e in errors))
            self.assertTrue(any(".c" in e for e in errors))

            (crate / "build.rs").write_text(
                'fn main() { cc::Build::new().file("csrc/demo.c").warnings_into_errors(true).compile("demo"); }\n',
                encoding="utf-8",
            )
            (crate / "csrc").mkdir()
            (crate / "csrc" / "demo.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
            (crate / "src").mkdir()
            (crate / "src" / "lib.rs").write_text(
                'unsafe extern "C" { fn f() -> i32; }\n',
                encoding="utf-8",
            )
            errors.clear()
            verify_ffi_c_interop_crates(root, errors)
            self.assertEqual(errors, [])

    def test_l07_02_rejects_fabricated_stacked_borrows_claim(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        path = root / "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md"
        bad_md = "```rust\nlet _v = x;\n*p = 20;\n```\n"
        errors: list[str] = []
        verify_level07_regression_guards(path, bad_md, root, errors)
        self.assertTrue(any("fabricated Stacked Borrows UB" in e for e in errors))
        self.assertTrue(any("missing real verbatim Miri" in e for e in errors))

    def test_l07_05_requires_real_tracing_and_sanitizer_reports(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        path = root / "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md"
        bad_md = "```rust\nstruct Span { id: u64 }\n```\n"
        errors: list[str] = []
        verify_level07_regression_guards(path, bad_md, root, errors)
        self.assertTrue(any("tracing_subscriber::" in e for e in errors))
        self.assertTrue(any("struct Span" in e for e in errors))
        self.assertTrue(any("AddressSanitizer: heap-buffer-overflow" in e for e in errors))
        self.assertTrue(any("ThreadSanitizer: data race" in e for e in errors))

    def test_l07_06_requires_never_diverging_signature(self) -> None:
        root = pathlib.Path("/tmp/fake-repo")
        path = root / "level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md"
        bad_md = "```rust\nfn ok() -> u16 { 42 }\n```\n"
        errors: list[str] = []
        verify_level07_regression_guards(path, bad_md, root, errors)
        self.assertEqual(len(errors), 1)
        self.assertIn("-> !", errors[0])

        good_md = "```rust\nfn abort_protocol(code: i32) -> ! { panic!(\"{code}\") }\n```\n"
        errors.clear()
        verify_level07_regression_guards(path, good_md, root, errors)
        self.assertEqual(errors, [])

    def test_l07_02_checks_miri_source_line_parity_and_stale_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md"
            drifted_md = (
                "| **`Unique`** | `&mut T` أو المالك `x` | مسموحة | مسموحة | تطردها |\n\n"
                "```rust\n"
                "let mut target: i32 = 10;\n"
                "let raw_ptr: *mut i32 = &raw mut target; // (1)\n"
                "target = 20; // (2)\n"
                "unsafe {\n"
                "    *raw_ptr = 30; // (3)\n"
                "}\n"
                "```\n\n"
                "```text\n"
                "error: Undefined Behavior: attempting a write access using <519> at alloc212[0x0],\n"
                "       but that tag does not exist in the borrow stack for this location\n"
                " --> src/main.rs:8:9\n"
                "  |\n"
                "8 |         *p = 30;\n"
                "  |         ^^^^^^^ Undefined Behavior occurred here\n"
                "help: <519> was created by a SharedReadWrite retag at offsets [0x0..0x4]\n"
                "3 |     let p: *mut i32 = &raw mut x;\n"
                "  |                       ^^^^^^^^^^\n"
                "help: <519> was later invalidated at offsets [0x0..0x4] by a write access\n"
                "4 |     x = 20;\n"
                "  |     ^^^^^^\n"
                "```\n"
            )
            errors: list[str] = []
            verify_level07_regression_guards(path, drifted_md, root, errors)
            self.assertTrue(any("*p = 30;" in e for e in errors))
            self.assertTrue(any("let p: *mut i32 = &raw mut x;" in e for e in errors))
            self.assertTrue(any("x = 20;" in e for e in errors))
            self.assertTrue(any("stale Lesson 7.2 identifier reference" in e for e in errors))

            aligned_md = (
                "| **`Unique`** | `&mut T` أو المالك `x` | مسموحة | مسموحة | تطردها |\n\n"
                "```rust\n"
                "let mut target: i32 = 10;\n"
                "let raw_ptr: *mut i32 = &raw mut target; // (1)\n"
                "target = 20; // (2)\n"
                "unsafe {\n"
                "    *raw_ptr = 30; // (3)\n"
                "}\n"
                "```\n\n"
                "```text\n"
                "error: Undefined Behavior: attempting a write access using <519> at alloc212[0x0],\n"
                "       but that tag does not exist in the borrow stack for this location\n"
                " --> src/main.rs:8:9\n"
                "  |\n"
                "8 |         *raw_ptr = 30;\n"
                "  |         ^^^^^^^^^^^^^ Undefined Behavior occurred here\n"
                "help: <519> was created by a SharedReadWrite retag at offsets [0x0..0x4]\n"
                "3 |     let raw_ptr: *mut i32 = &raw mut target;\n"
                "  |                             ^^^^^^^^^^^^^^^\n"
                "help: <519> was later invalidated at offsets [0x0..0x4] by a write access\n"
                "4 |     target = 20;\n"
                "  |     ^^^^^^^^^^^\n"
                "```\n"
            )
            errors.clear()
            verify_level07_regression_guards(path, aligned_md, root, errors)
            self.assertEqual(errors, [])

    def test_l07_05_rejects_stale_l07_02_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md"
            stale_md = (
                "tracing_subscriber::fmt().init();\n"
                "AddressSanitizer: heap-buffer-overflow\n"
                "ThreadSanitizer: data race\n"
                "الكتابة المباشرة `x = 20;` بعد اشتقاق `p: *mut i32`\n"
            )
            errors: list[str] = []
            verify_level07_regression_guards(path, stale_md, root, errors)
            self.assertTrue(any("stale Lesson 7.2 identifier reference" in e for e in errors))

            clean_md = stale_md.replace("x = 20;", "target = 20;").replace("p: *mut i32", "raw_ptr: *mut i32")
            errors.clear()
            verify_level07_regression_guards(path, clean_md, root, errors)
            self.assertEqual(errors, [])

    def test_l07_05_rejects_renamed_checked_ffi_slice_spoiler_in_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md"
            header = (
                "tracing_subscriber::fmt().init();\n"
                "AddressSanitizer: heap-buffer-overflow\n"
                "ThreadSanitizer: data race\n"
            )
            spoiler_md = (
                header
                + "<details>\n<summary>الحل المقترح</summary>\n\n"
                + "```rust\n"
                + "fn checked_slice<'a>(buf: &'a [u8], offset: usize, len: usize) -> Option<&'a [u8]> {\n"
                + "    let end = offset.checked_add(len)?;\n"
                + "    buf.get(offset..end)\n"
                + "}\n"
                + "```\n\n</details>\n"
            )
            errors: list[str] = []
            verify_level07_regression_guards(path, spoiler_md, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("anti-spoiler", errors[0])
            self.assertIn("checked_ffi_slice", errors[0])

            distinct_md = (
                header
                + "<details>\n<summary>الحل المقترح</summary>\n\n"
                + "```rust\n"
                + "fn parse_tagged_frame<'a>(frame: &'a [u8]) -> Option<(u8, &'a [u8])> {\n"
                + "    let (&tag, after_tag) = frame.split_first()?;\n"
                + "    let (len_bytes, body) = after_tag.split_at_checked(2)?;\n"
                + "    let payload_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));\n"
                + "    let payload = body.get(..payload_len)?;\n"
                + "    Some((tag, payload))\n"
                + "}\n"
                + "```\n\n</details>\n"
            )
            errors.clear()
            verify_level07_regression_guards(path, distinct_md, root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
