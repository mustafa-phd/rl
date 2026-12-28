"""Unit tests for Level 8 & Level 12 anti-regression guards, safe raw-pointer write guard,
and runnable opening `fn main()` permission."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks import (  # noqa: E402
    verify_level08_level12_markdown_regression_guards,
    verify_level08_level12_repo_regression_guards,
    verify_level12_capstone_solution_guard,
    verify_level12_sealed_handshake_markdown_guard,
    verify_logical_blindness_code_guard,
    verify_normalize_path_code_guard,
    verify_short_fn_main_wrappers,
    verify_vfmadd231ps_accuracy_guard,
)
from verifier.security_checks import (  # noqa: E402
    verify_safe_raw_ptr_write_code,
    verify_safe_raw_ptr_write_markdown_guard,
)


class TestSafeRawPtrWriteGuard(unittest.TestCase):
    """Tests for banning safe functions that dereference/write caller-supplied raw pointers."""

    def test_rejects_safe_alloc_from_with_nonnull_raw_write(self) -> None:
        bad_code = (
            "use std::ptr::NonNull;\n"
            "pub fn alloc_from(ptr: NonNull<u8>, val: u8) {\n"
            "    // SAFETY: caller promised ptr is valid\n"
            "    unsafe { ptr.as_ptr().write(val); }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_safe_raw_ptr_write_code(bad_code, "examples/demo/src/arena.rs", errors)
        self.assertEqual(len(errors), 1, f"expected 1 error, got {errors}")
        self.assertIn("safe-raw-ptr-write lint", errors[0])
        self.assertIn("alloc_from", errors[0])

    def test_rejects_safe_fns_with_mut_and_const_raw_pointer_ops(self) -> None:
        snippets = (
            "use std::ptr;\n"
            "pub fn write_raw(dst: *mut u8, val: u8) {\n"
            "    unsafe { ptr::write(dst, val); }\n"
            "}\n",
            "use std::slice;\n"
            "pub fn view_raw<'a>(src: *const u8, len: usize) -> &'a [u8] {\n"
            "    unsafe { slice::from_raw_parts(src, len) }\n"
            "}\n",
            "pub fn deref_raw(p: *mut u32) {\n"
            "    unsafe { *p = 42; }\n"
            "}\n",
        )
        for idx, snippet in enumerate(snippets):
            errors: list[str] = []
            verify_safe_raw_ptr_write_code(snippet, f"test_{idx}.rs", errors)
            self.assertEqual(len(errors), 1, f"snippet {idx} should fail, got {errors}")
            self.assertIn("safe-raw-ptr-write lint", errors[0])

    def test_allows_unsafe_fn_and_safe_maybe_uninit_slice(self) -> None:
        unsafe_fn_code = (
            "use std::ptr::NonNull;\n"
            "pub unsafe fn alloc_from(ptr: NonNull<u8>, val: u8) {\n"
            "    unsafe { ptr.as_ptr().write(val); }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_safe_raw_ptr_write_code(unsafe_fn_code, "examples/demo/src/arena.rs", errors)
        self.assertEqual(errors, [])

        safe_slice_code = (
            "use std::mem::{MaybeUninit, align_of, size_of};\n"
            "pub fn alloc_from<T: Copy>(\n"
            "    buf: &mut [MaybeUninit<u8>],\n"
            "    val: T,\n"
            ") -> Option<(&mut T, &mut [MaybeUninit<u8>])> {\n"
            "    let pad = buf.as_ptr().align_offset(align_of::<T>());\n"
            "    let end = pad.checked_add(size_of::<T>()).filter(|&e| e <= buf.len())?;\n"
            "    let (head, rest) = buf.split_at_mut(end);\n"
            "    let slot = head[pad..].as_mut_ptr().cast::<MaybeUninit<T>>();\n"
            "    Some((unsafe { (*slot).write(val) }, rest))\n"
            "}\n"
        )
        errors.clear()
        verify_safe_raw_ptr_write_code(safe_slice_code, "examples/demo/src/arena.rs", errors)
        self.assertEqual(errors, [])

    def test_exempts_cfg_test_and_vulnerable_or_compile_fail_markdown_blocks(self) -> None:
        cfg_test_code = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use std::ptr::NonNull;\n"
            "    fn alloc_from(ptr: NonNull<u8>, val: u8) {\n"
            "        unsafe { ptr.as_ptr().write(val); }\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_safe_raw_ptr_write_code(cfg_test_code, "examples/demo/src/arena.rs", errors)
        self.assertEqual(errors, [])

        md_path = (
            REPO_ROOT
            / "level-08-performance-profiling-simd"
            / "03-zero-allocation-and-hot-paths.md"
        )
        exempt_md = (
            "```rust,compile_fail\n"
            "use std::ptr::NonNull;\n"
            "fn alloc_from(ptr: NonNull<u8>, val: u8) {\n"
            "    unsafe { ptr.as_ptr().write(val); }\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "// [vulnerable]\n"
            "use std::ptr::NonNull;\n"
            "fn alloc_from(ptr: NonNull<u8>, val: u8) {\n"
            "    unsafe { ptr.as_ptr().write(val); }\n"
            "}\n"
            "```\n"
        )
        errors.clear()
        verify_safe_raw_ptr_write_markdown_guard(md_path, exempt_md, REPO_ROOT, errors)
        self.assertEqual(errors, [])

        bad_md = (
            "```rust\n"
            "use std::ptr::NonNull;\n"
            "fn alloc_from(ptr: NonNull<u8>, val: u8) {\n"
            "    unsafe { ptr.as_ptr().write(val); }\n"
            "}\n"
            "```\n"
        )
        errors.clear()
        verify_safe_raw_ptr_write_markdown_guard(md_path, bad_md, REPO_ROOT, errors)
        self.assertEqual(len(errors), 1, f"expected 1 error, got {errors}")
        self.assertIn("safe-raw-ptr-write lint", errors[0])

    def test_rejects_aliased_raw_ptr_imported_write_paren_deref_and_replace_swap(self) -> None:
        bypass_snippets = (
            "type RawBuf = *mut u8;\n"
            "pub fn write_alias(dst: RawBuf, val: u8) {\n"
            "    unsafe { *dst = val; }\n"
            "}\n",
            "use core::ptr::write;\n"
            "pub fn write_imported(dst: *mut u8, val: u8) {\n"
            "    unsafe { write(dst, val); }\n"
            "}\n",
            "pub fn write_paren(p: *mut u32) {\n"
            "    unsafe { *(p) = 1; }\n"
            "}\n",
            "pub fn write_replace(p: *mut u32, v: u32) -> u32 {\n"
            "    unsafe { core::ptr::replace(p, v) }\n"
            "}\n",
            "pub fn write_swap(a: *mut u32, b: *mut u32) {\n"
            "    unsafe { core::ptr::swap(a, b); }\n"
            "}\n",
        )
        for idx, snippet in enumerate(bypass_snippets):
            errors: list[str] = []
            verify_safe_raw_ptr_write_code(snippet, f"bypass_{idx}.rs", errors)
            self.assertEqual(len(errors), 1, f"bypass {idx} should fail, got {errors}")
            self.assertIn("safe-raw-ptr-write lint", errors[0])


class TestLevel08NormalizePathAndVfmaddGuards(unittest.TestCase):
    """Tests for Level 8 `normalize_path("//")` and `vfmadd231ps` accuracy guards."""

    def test_rejects_buggy_normalize_path_and_allows_fixed_version(self) -> None:
        buggy = (
            "use std::borrow::Cow;\n"
            "pub fn normalize_path(path: &str) -> Cow<'_, str> {\n"
            '    if !path.contains("//") { return Cow::Borrowed(path); }\n'
            "    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();\n"
            '    Cow::Owned(parts.join("/"))\n'
            "}\n"
        )
        errors: list[str] = []
        verify_normalize_path_code_guard(buggy, "examples/level-08-performance/src/lib.rs", errors)
        self.assertEqual(len(errors), 1, f"expected 1 error, got {errors}")
        self.assertIn("level08-normalize-path lint", errors[0])

        fixed = (
            "use std::borrow::Cow;\n"
            "pub fn normalize_path(path: &str) -> Cow<'_, str> {\n"
            '    if !path.contains("//") { return Cow::Borrowed(path); }\n'
            "    let mut out = String::with_capacity(path.len());\n"
            "    let mut prev_slash = false;\n"
            "    for ch in path.chars() {\n"
            "        if ch == '/' && prev_slash { continue; }\n"
            "        prev_slash = ch == '/';\n"
            "        out.push(ch);\n"
            "    }\n"
            "    Cow::Owned(out)\n"
            "}\n"
        )
        errors.clear()
        verify_normalize_path_code_guard(fixed, "examples/level-08-performance/src/lib.rs", errors)
        self.assertEqual(errors, [])

    def test_rejects_inaccurate_vfmadd231ps_claim_and_passes_real_lesson(self) -> None:
        l08_04 = (
            REPO_ROOT
            / "level-08-performance-profiling-simd"
            / "04-simd-vectorization-and-intrinsics.md"
        )
        bad_md = (
            "# 8.4 SIMD\n\n"
            "| التعبير | النتيجة |\n"
            "| --- | --- |\n"
            "| `acc[i] += x[i] * y[i]` | يولّد تلقائيًا `vfmadd231ps` |\n"
        )
        errors: list[str] = []
        verify_vfmadd231ps_accuracy_guard(l08_04, bad_md, REPO_ROOT, errors)
        self.assertTrue(
            any("level08-vfmadd231ps lint" in e for e in errors),
            f"expected level08-vfmadd231ps lint error, got {errors}",
        )

        real_text = l08_04.read_text(encoding="utf-8")
        real_errors: list[str] = []
        verify_vfmadd231ps_accuracy_guard(l08_04, real_text, REPO_ROOT, real_errors)
        self.assertEqual(real_errors, [])


class TestLevel12LogicalBlindnessAndHandshakeGuards(unittest.TestCase):
    """Tests for Level 12 Logical Blindness and Sealed Handshake regression guards."""

    def test_rejects_logical_blindness_and_allows_server_owned_verifier(self) -> None:
        bad_code = (
            "pub fn verify(tag: &[u8; 32], expected_tag: &[u8; 32]) -> bool {\n"
            "    tag == expected_tag\n"
            "}\n"
        )
        errors: list[str] = []
        verify_logical_blindness_code_guard(
            bad_code, "examples/level-12-verification/src/handshake.rs", errors
        )
        self.assertEqual(len(errors), 1, f"expected 1 error, got {errors}")
        self.assertIn("level12-logical-blindness lint", errors[0])

        good_code = (
            "pub struct ServerGate([u8; 32]);\n"
            "impl ServerGate {\n"
            "    pub fn verify(&self, tag: &[u8; 32]) -> bool {\n"
            "        self.0 == *tag\n"
            "    }\n"
            "}\n"
        )
        errors.clear()
        verify_logical_blindness_code_guard(
            good_code, "examples/level-12-verification/src/handshake.rs", errors
        )
        self.assertEqual(errors, [])

    def test_rejects_missing_authenticated_and_try_authenticate_and_passes_real_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l12_04 = (
                root
                / "level-12-formal-verification-and-capstone"
                / "04-proof-oriented-invariant-design.md"
            )
            l12_04.parent.mkdir(parents=True)
            bad_md = "# 12.4\n\nNo handshake state machine here.\n"
            errors: list[str] = []
            verify_level12_sealed_handshake_markdown_guard(l12_04, bad_md, root, errors)
            self.assertEqual(len(errors), 2, f"expected 2 errors, got {errors}")
            self.assertTrue(any("Authenticated" in e for e in errors))
            self.assertTrue(any("try_authenticate" in e for e in errors))

            hs_rs = root / "examples" / "level-12-verification" / "src" / "handshake.rs"
            hs_rs.parent.mkdir(parents=True)
            hs_rs.write_text("pub struct Disconnected(());\n", encoding="utf-8")
            repo_errors: list[str] = []
            verify_level08_level12_repo_regression_guards(root, repo_errors)
            self.assertEqual(len(repo_errors), 2, f"expected 2 errors, got {repo_errors}")

        real_l12_04 = (
            REPO_ROOT
            / "level-12-formal-verification-and-capstone"
            / "04-proof-oriented-invariant-design.md"
        )
        real_md_errors: list[str] = []
        verify_level08_level12_markdown_regression_guards(
            real_l12_04, real_l12_04.read_text(encoding="utf-8"), REPO_ROOT, real_md_errors
        )
        self.assertEqual(real_md_errors, [])

    def test_capstone_solution_guard_rejects_drifted_blocks_and_passes_real_l12_05(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l12_05 = (
                root
                / "level-12-formal-verification-and-capstone"
                / "05-capstone-principal-systems-architecture.md"
            )
            l12_05.parent.mkdir(parents=True)

            missing_details_errors: list[str] = []
            verify_level12_capstone_solution_guard(l12_05, "# 12.5\n", root, missing_details_errors)
            self.assertEqual(len(missing_details_errors), 1)
            self.assertIn("level12-capstone-solution lint", missing_details_errors[0])

            drifted_md = (
                "<details>\n"
                "<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "mod gate {\n"
                "    pub struct Pending(());\n"
                "    pub struct Authorized(());\n"
                "}\n"
                "struct SettlementCore;\n"
                "impl SettlementCore {\n"
                "    fn settle(&mut self, seq: u64, cost: u32) -> Result<u32, &'static str> {\n"
                "        Ok(cost + seq as u32)\n"
                "    }\n"
                "}\n"
                "```\n"
                "</details>\n"
            )
            drifted_errors: list[str] = []
            verify_level12_capstone_solution_guard(l12_05, drifted_md, root, drifted_errors)
            self.assertEqual(len(drifted_errors), 5, f"expected 5 errors, got {drifted_errors}")
            self.assertTrue(any("mod capstone_gate" in e for e in drifted_errors))
            self.assertTrue(any("#![forbid(unsafe_code)]" in e for e in drifted_errors))
            self.assertTrue(any("mod sealed" in e for e in drifted_errors))
            self.assertTrue(any("PhantomData" in e for e in drifted_errors))
            self.assertTrue(any("Order<Authorized>" in e for e in drifted_errors))

            valid_md = (
                "<details>\n"
                "<summary>الحل المقترح</summary>\n\n"
                "```rust\n"
                "#![forbid(unsafe_code)]\n"
                "pub mod capstone_gate {\n"
                "    use core::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    pub trait State: sealed::Sealed {}\n"
                "    pub struct Authorized(());\n"
                "    pub struct Order<S: State>(PhantomData<fn() -> S>);\n"
                "}\n"
                "struct SettlementCore;\n"
                "impl SettlementCore {\n"
                "    fn settle(&mut self, _o: Order<Authorized>) -> Result<u32, &'static str> {\n"
                "        Ok(0)\n"
                "    }\n"
                "}\n"
                "```\n"
                "</details>\n"
            )
            valid_errors: list[str] = []
            verify_level12_capstone_solution_guard(l12_05, valid_md, root, valid_errors)
            self.assertEqual(valid_errors, [])

        real_l12_05 = (
            REPO_ROOT
            / "level-12-formal-verification-and-capstone"
            / "05-capstone-principal-systems-architecture.md"
        )
        real_l12_05_text = real_l12_05.read_text(encoding="utf-8")
        real_l12_05_errors: list[str] = []
        verify_level08_level12_markdown_regression_guards(
            real_l12_05, real_l12_05_text, REPO_ROOT, real_l12_05_errors
        )
        self.assertEqual(real_l12_05_errors, [])


class TestOpeningFnMainPermission(unittest.TestCase):
    """Tests that opening runnable `fn main()` programs (5..=15 lines) are allowed in Levels 2-12."""

    def _run_short_fn_main(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_short_fn_main_wrappers(md_file, md_body, root, errors)
            return errors

    def test_allows_opening_fn_main_in_level08_and_level12_and_flags_mid_lesson(self) -> None:
        opening_md = (
            "# 8.3\n\n"
            "## نظرة أولى عملية\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let mut buf = String::with_capacity(32);\n"
            '    buf.push_str("ok");\n'
            "    assert_eq!(buf.len(), 2);\n"
            '    println!("{buf}");\n'
            "    // ok\n"
            "}\n"
            "```\n"
        )
        for rel in (
            "level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md",
            "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md",
        ):
            self.assertEqual(self._run_short_fn_main(rel, opening_md), [])

        with_mid_lesson = (
            opening_md
            + "\n## 1. مفهوم\n\n"
            + "```rust\n"
            + "fn main() {\n"
            + "    let x = 1 + 2;\n"
            + "    let y = x * 3;\n"
            + "    assert_eq!(y, 9);\n"
            + '    println!("{y}");\n'
            + "    // 9\n"
            + "}\n"
            + "```\n"
        )
        mid_errors = self._run_short_fn_main(
            "level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md",
            with_mid_lesson,
        )
        self.assertEqual(len(mid_errors), 1, f"expected 1 mid-lesson error, got {mid_errors}")
        self.assertIn("short-fn-main lint", mid_errors[0])

    def test_allows_level01_and_level02_opening_fn_main_and_rejects_mid_lesson(self) -> None:
        l1_opening_md = (
            "# 1.2\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let a = 1;\n"
            "    let b = 2;\n"
            "    let c = a + b;\n"
            '    println!("{c}");\n'
            "    // 3\n"
            "}\n"
            "```\n"
        )
        l1_1_errors = self._run_short_fn_main(
            "level-01-foundations/01-cargo-variables-and-types.md", l1_opening_md
        )
        self.assertEqual(len(l1_1_errors), 1, f"Lesson 1.1 must reject opening fn main(), got {l1_1_errors}")
        self.assertIn("short-fn-main lint", l1_1_errors[0])

        for rel in (
            "level-01-foundations/02-functions-and-control-flow.md",
            "level-02-domain-and-abstractions/01-structs-enums-and-adts.md",
        ):
            opening_errors = self._run_short_fn_main(rel, l1_opening_md)
            self.assertEqual(
                len(opening_errors), 1, f"{rel}: Level 1-4 must reject opening fn main(), got {opening_errors}"
            )
            self.assertIn("short-fn-main lint", opening_errors[0])

            with_mid = (
                "# L1/L2\n\n```rust\nlet a = 1;\nprintln!(\"{a}\");\n// 1\n```\n"
                + "\n## مفهوم\n\n"
                + "```rust\n"
                + "fn main() {\n"
                + "    let x = 10;\n"
                + "    let y = x + 1;\n"
                + '    println!("{y}");\n'
                + "    // 11\n"
                + "}\n"
                + "```\n"
            )
            mid_errors = self._run_short_fn_main(rel, with_mid)
            self.assertEqual(len(mid_errors), 1, f"{rel}: expected 1 mid-lesson error, got {mid_errors}")
            self.assertIn("short-fn-main lint", mid_errors[0])

        for rel in (
            "level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md",
            "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md",
        ):
            p = REPO_ROOT / rel
            errs: list[str] = []
            verify_short_fn_main_wrappers(p, p.read_text(encoding="utf-8"), REPO_ROOT, errs)
            self.assertEqual(errs, [], f"{rel} should pass short-fn-main, got {errs}")


if __name__ == "__main__":
    unittest.main()
