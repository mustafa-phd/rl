#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 05)."""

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


class TestExerciseAntiSpoilerGuardrail(unittest.TestCase):
    def _seed_level_and_exercise(
        self,
        root: pathlib.Path,
        level_dir: str,
        exercise_src: str,
        exercise_rs: str,
        lesson_md: str,
        lesson_name: str = "01-lesson.md",
    ) -> None:
        ex_path = root / exercise_src / "lib.rs"
        ex_path.parent.mkdir(parents=True, exist_ok=True)
        ex_path.write_text(exercise_rs, encoding="utf-8")
        md_path = root / level_dir / lesson_name
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(lesson_md, encoding="utf-8")

    def test_detects_positive_spoilers_in_level4_and_level6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-04-concurrency-and-tokio",
                "exercises/ex-04-atomics/src",
                "pub fn block_on_reactor<F: std::future::Future>(_f: F) -> F::Output {\n"
                '    todo!("implement")\n'
                "}\n",
                "# Lesson 4.4\n\n```rust\nfn block_on_reactor() {}\nfn main() {}\n```\n",
                lesson_name="04-async.md",
            )
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                "pub fn escape_html(_s: &str) -> String {\n"
                '    todo!("implement")\n'
                "}\n",
                "# Lesson 6.4\n\n```rust\nfn escape_html(s: &str) -> String { s.into() }\nfn main() {}\n```\n",
                lesson_name="04-xss.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(
                any("level-04-concurrency-and-tokio/04-async.md:3:" in e and "block_on_reactor" in e for e in errors)
            )
            self.assertTrue(
                any("level-06-web-and-application-security/04-xss.md:3:" in e and "escape_html" in e for e in errors)
            )

    def test_exempts_near_miss_blocks_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                'pub fn is_admin_path(_p: &str) -> bool { todo!("implement") }\n',
                "# Lesson 6.6\n\n"
                "```rust\n// ❌ compile-fail near-miss\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust\n// ❌ [runtime] runtime near-miss\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust,compile_fail\nfn is_admin_path(p: &str) -> bool { p == \"/admin\" }\nfn main() {}\n```\n\n"
                "```rust\n// fn is_admin_path is only mentioned in a comment and string\n"
                "fn main() { let _s = \"fn is_admin_path() {}\"; }\n```\n",
                lesson_name="06-dos.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_ignores_impl_methods_and_non_todo_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_level_and_exercise(
                root,
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                "pub struct Parser;\n"
                "impl Parser {\n"
                '    pub fn parse(_raw: &str) -> bool { todo!("method stub") }\n'
                "}\n\n"
                "pub fn helper_ready(x: usize) -> usize {\n"
                "    x + 1\n"
                "}\n\n"
                'pub fn sanitize_csv_cell(_cell: &str) -> String { todo!("free stub") }\n',
                "# Lesson 6.2\n\n"
                "```rust\n"
                "fn parse(raw: &str) -> bool { !raw.is_empty() }\n"
                "fn helper_ready(x: usize) -> usize { x + 1 }\n"
                "struct Demo;\n"
                "impl Demo {\n"
                "    fn sanitize_csv_cell(&self, s: &str) -> String { s.to_string() }\n"
                "}\n"
                "fn main() { let _ = (parse(\"ok\"), helper_ready(1), Demo.sanitize_csv_cell(\"x\")); }\n"
                "```\n",
                lesson_name="02-auth.md",
            )
            stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-06-web-security" / "src",
                repo_root=root,
            )
            self.assertEqual(set(stubs.keys()), {"sanitize_csv_cell"})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_auto_discovers_all_12_levels_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            expected: list[tuple[str, str]] = []
            for idx in range(1, 13):
                lvl = f"level-{idx:02d}-topic-{idx:02d}"
                ex = f"exercises/ex-{idx:02d}-crate-{idx:02d}/src"
                (root / lvl).mkdir(parents=True)
                (root / ex).mkdir(parents=True)
                expected.append((lvl, ex))
            errors: list[str] = []
            discovered = verify_course.discover_anti_spoiler_level_mappings(root, errors)
            self.assertEqual(errors, [])
            self.assertEqual(discovered, expected)

    def test_reports_orphan_level_and_orphan_exercise_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Paired level 01
            (root / "level-01-foundations").mkdir(parents=True)
            (root / "exercises" / "ex-01-ownership" / "src").mkdir(parents=True)
            # Orphan level 02 (no matching ex-02-*)
            (root / "level-02-orphan").mkdir(parents=True)
            # Orphan exercise crate 03 (no matching level-03-*)
            (root / "exercises" / "ex-03-orphan" / "src").mkdir(parents=True)
            # Paired level 04 missing src/
            (root / "level-04-missing-src").mkdir(parents=True)
            (root / "exercises" / "ex-04-missing-src").mkdir(parents=True)

            errors: list[str] = []
            discovered = verify_course.discover_anti_spoiler_level_mappings(root, errors)
            self.assertEqual(discovered, [("level-01-foundations", "exercises/ex-01-ownership/src")])
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("level-02-orphan" in e and "ex-02-*" in e for e in errors))
            self.assertTrue(any("exercises/ex-03-orphan" in e and "level-03-*" in e for e in errors))
            self.assertTrue(any("exercises/ex-04-missing-src" in e and "src/" in e for e in errors))

    def test_detects_free_fn_spoilers_in_levels_9_to_12(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "level-09-networking-crypto-and-pqc",
                    "exercises/ex-09-constant-time/src",
                    "02-crypto.md",
                    "ct_eq",
                    'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n',
                    "# L9\n\n```rust\nfn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\nfn main() {}\n```\n",
                ),
                (
                    "level-10-os-nostd-and-ebpf",
                    "exercises/ex-10-nostd-mmio/src",
                    "03-seccomp.md",
                    "eval_seccomp_filter",
                    'pub fn eval_seccomp_filter(_arch: u32, _nr: u32) -> bool { todo!("implement") }\n',
                    "# L10\n\n```rust\nfn eval_seccomp_filter(a: u32, n: u32) -> bool { a == n }\nfn main() {}\n```\n",
                ),
                (
                    "level-11-reverse-engineering-and-hardening",
                    "exercises/ex-11-hardening/src",
                    "01-re.md",
                    "rotl32",
                    'pub fn rotl32(_x: u32, _n: u32) -> u32 { todo!("implement") }\n',
                    "# L11\n\n```rust\nfn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\nfn main() {}\n```\n",
                ),
                (
                    "level-12-formal-verification-and-capstone",
                    "exercises/ex-12-invariants/src",
                    "02-kani.md",
                    "safe_midpoint",
                    'pub fn safe_midpoint(_a: u32, _b: u32) -> u32 { todo!("implement") }\n',
                    "# L12\n\n```rust\nfn safe_midpoint(a: u32, b: u32) -> u32 { a + (b - a) / 2 }\nfn main() {}\n```\n",
                ),
            ]
            for lvl, ex_src, lesson_name, _, ex_rs, lesson_md in cases:
                self._seed_level_and_exercise(root, lvl, ex_src, ex_rs, lesson_md, lesson_name=lesson_name)

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 4)
            for lvl, _, lesson_name, fn_name, _, _ in cases:
                self.assertTrue(
                    any(f"{lvl}/{lesson_name}:3:" in e and f"fn {fn_name}" in e for e in errors),
                    f"missing spoiler error for {fn_name} in {errors}",
                )

    def test_detects_type_qualified_impl_method_spoilers_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub struct FixedBuf<const N: usize> { buf: [u8; N], len: usize }\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    pub const fn new() -> Self { Self { buf: [0; N], len: 0 } }\n"
                '    pub fn push_byte(&mut self, _b: u8) -> bool { todo!("implement") }\n'
                "}\n"
                "impl<const N: usize> core::fmt::Write for FixedBuf<N> {\n"
                '    fn write_str(&mut self, _s: &str) -> core::fmt::Result { todo!("implement") }\n'
                "}\n"
            )
            lesson_md = (
                "# Level 10.1\n\n"
                "```rust\n"
                "struct FixedBuf<const N: usize> { buf: [u8; N], len: usize }\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn new() -> Self { Self { buf: [0; N], len: 0 } }\n"
                "    fn push_byte(&mut self, b: u8) -> bool { self.buf[0] = b; true }\n"
                "}\n"
                "impl<const N: usize> core::fmt::Write for FixedBuf<N> {\n"
                "    fn write_str(&mut self, _s: &str) -> core::fmt::Result { Ok(()) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated type sharing the same method names is allowed\n"
                "struct RingLog<const N: usize> { len: usize }\n"
                "impl<const N: usize> RingLog<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { self.len += 1; true }\n"
                "}\n"
                "impl<const N: usize> core::fmt::Write for RingLog<N> {\n"
                "    fn write_str(&mut self, _s: &str) -> core::fmt::Result { Ok(()) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss is exempt\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { true }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss is exempt\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push_byte(&mut self, _b: u8) -> bool { panic!() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-10-os-nostd-and-ebpf",
                "exercises/ex-10-nostd-mmio/src",
                exercise_rs,
                lesson_md,
                lesson_name="01-no-std.md",
            )
            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-10-nostd-mmio" / "src",
                repo_root=root,
            )
            self.assertEqual(
                set(impl_stubs.keys()),
                {("FixedBuf", "push_byte"), ("FixedBuf", "write_str")},
            )

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("impl FixedBuf::push_byte" in e and "01-no-std.md:3:" in e for e in errors))
            self.assertTrue(any("impl FixedBuf::write_str" in e and "01-no-std.md:3:" in e for e in errors))

    def test_detects_array_typed_todo_stubs_with_semicolon_in_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub fn ct_digest_eq(_a: &[u8; 32], _b: &[u8; 32]) -> bool {\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub fn read_slot<T: Copy, const N: usize>(_table: &[T; N], _idx: usize) -> T {\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub fn hash_block<const N: usize>(_input: &[u8])\n"
                "where\n"
                "    [u8; N]: Sized,\n"
                "{\n"
                '    todo!("implement")\n'
                "}\n\n"
                "pub struct CtDigest32([u8; 32]);\n"
                "impl CtDigest32 {\n"
                "    pub fn from_raw(_bytes: [u8; 32]) -> Self {\n"
                '        todo!("implement")\n'
                "    }\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 9.2\n\n"
                "```rust\n"
                "fn ct_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
                "fn read_slot<T: Copy, const N: usize>(table: &[T; N], idx: usize) -> T { table[idx] }\n"
                "fn hash_block<const N: usize>(_input: &[u8]) {}\n"
                "struct CtDigest32([u8; 32]);\n"
                "impl CtDigest32 {\n"
                "    fn from_raw(bytes: [u8; 32]) -> Self { Self(bytes) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-09-networking-crypto-and-pqc",
                "exercises/ex-09-constant-time/src",
                exercise_rs,
                lesson_md,
                lesson_name="02-crypto.md",
            )
            free_stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-09-constant-time" / "src",
                repo_root=root,
            )
            self.assertEqual(set(free_stubs.keys()), {"ct_digest_eq", "read_slot", "hash_block"})

            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-09-constant-time" / "src",
                repo_root=root,
            )
            self.assertEqual(set(impl_stubs.keys()), {("CtDigest32", "from_raw")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 4)
            for needle in ("fn ct_digest_eq", "fn read_slot", "fn hash_block", "impl CtDigest32::from_raw"):
                self.assertTrue(any(needle in e for e in errors), f"missing {needle} in {errors}")

    def test_impl_trait_signatures_and_comparisons_do_not_hide_nested_fn_spoilers(self) -> None:
        code = (
            "fn wrapper<T>(x: impl AsRef<[u8; 32]>, _y: T) -> impl Iterator<Item = [u8; 4]>\n"
            "where\n"
            "    T: Clone,\n"
            "{\n"
            "    let a = 1;\n"
            "    let b = 2;\n"
            "    if a < b {\n"
            "        fn leaked_nested_fn(_z: &[u8; 32]) -> bool { true }\n"
            "        let _ = leaked_nested_fn(x.as_ref());\n"
            "    }\n"
            "    struct LocalHelper;\n"
            "    impl LocalHelper {\n"
            "        fn ignored_method(&self) -> usize { 0 }\n"
            "    }\n"
            "    std::iter::empty()\n"
            "}\n"
        )
        extracted = verify_course.extract_free_fn_definitions(code)
        self.assertIn("wrapper", extracted)
        self.assertIn("leaked_nested_fn", extracted)
        self.assertNotIn("ignored_method", extracted)

    def test_detects_trait_method_todo_stubs_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub trait Metric {\n"
                "    fn name(&self) -> &str;\n"
                "    fn label(&self) -> String { self.name().to_string() }\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, _unit: U) -> String\n"
                "    where\n"
                "        Self: Sized,\n"
                "    {\n"
                '        todo!("implement tagged_label")\n'
                "    }\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 2.4\n\n"
                "```rust\n"
                "trait Metric {\n"
                "    fn name(&self) -> &str;\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, unit: U) -> String { format!(\"{}{}\", self.name(), unit) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "struct Counter;\n"
                "impl Metric for Counter {\n"
                "    fn tagged_label<U: std::fmt::Display>(&self, unit: U) -> String { format!(\"{unit}\") }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated trait with same method name is allowed\n"
                "trait Gauge {\n"
                "    fn tagged_label(&self) -> String { String::new() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// ❌ compile-fail near-miss is exempt\n"
                "trait Metric {\n"
                "    fn tagged_label(&self) -> String { String::new() }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-02-domain-and-abstractions",
                "exercises/ex-02-typestate/src",
                exercise_rs,
                lesson_md,
                lesson_name="04-traits.md",
            )
            trait_stubs = verify_course.collect_exercise_todo_trait_methods(
                root / "exercises" / "ex-02-typestate" / "src",
                repo_root=root,
            )
            self.assertEqual(set(trait_stubs.keys()), {("Metric", "tagged_label")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("trait Metric::tagged_label" in e for e in errors))

    def test_detects_non_todo_broken_stubs_without_common_name_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            exercise_rs = (
                "pub struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    pub fn from_non_empty(raw: &str) -> Option<Self> {\n"
                "        // ثابت مكسور عمدًا: يقبل الأسرار الفارغة أو المليئة بالمسافات دون تحقق! أصلحه.\n"
                "        Some(Self(raw.to_string()))\n"
                "    }\n"
                "    pub fn new(raw: &str) -> Self {\n"
                "        // intentionally broken stub\n"
                "        Self(raw.to_string())\n"
                "    }\n"
                "    pub fn len(&self) -> usize { self.0.len() }\n"
                "}\n\n"
                "pub fn zeroize_bytes(buf: &mut [u8]) {\n"
                "    // ثابت مكسور عمدًا: لا يصفّر البايتات!\n"
                "    let _ = buf;\n"
                "}\n"
            )
            lesson_md = (
                "# Lesson 5.1\n\n"
                "```rust\n"
                "struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    fn from_non_empty(raw: &str) -> Option<Self> { (!raw.trim().is_empty()).then(|| Self(raw.to_string())) }\n"
                "    fn len(&self) -> usize { self.0.len() }\n"
                "}\n"
                "fn zeroize_bytes(buf: &mut [u8]) { buf.fill(0); }\n"
                "fn main() {}\n"
                "```\n\n"
                "```rust\n"
                "// Unrelated type using common names `new` and `len` must NOT trigger false positives\n"
                "struct LocalToken(String);\n"
                "impl LocalToken {\n"
                "    fn new(raw: &str) -> Self { Self(raw.to_string()) }\n"
                "    fn len(&self) -> usize { self.0.len() }\n"
                "}\n"
                "fn main() { let t = LocalToken::new(\"ok\"); assert_eq!(t.len(), 2); }\n"
                "```\n\n"
                "```rust\n"
                "// ❌ [runtime] runtime near-miss is exempt\n"
                "struct EnvSecret(String);\n"
                "impl EnvSecret {\n"
                "    fn from_non_empty(raw: &str) -> Option<Self> { Some(Self(raw.to_string())) }\n"
                "}\n"
                "fn main() {}\n"
                "```\n"
            )
            self._seed_level_and_exercise(
                root,
                "level-05-web-and-databases",
                "exercises/ex-05-web-db/src",
                exercise_rs,
                lesson_md,
                lesson_name="01-cloud.md",
            )
            free_stubs = verify_course.collect_exercise_todo_free_fns(
                root / "exercises" / "ex-05-web-db" / "src",
                repo_root=root,
            )
            self.assertEqual(set(free_stubs.keys()), {"zeroize_bytes"})

            impl_stubs = verify_course.collect_exercise_todo_impl_methods(
                root / "exercises" / "ex-05-web-db" / "src",
                repo_root=root,
            )
            self.assertEqual(set(impl_stubs.keys()), {("EnvSecret", "from_non_empty"), ("EnvSecret", "new")})

            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("impl EnvSecret::from_non_empty" in e for e in errors))
            self.assertTrue(any("fn zeroize_bytes" in e for e in errors))

    def test_cross_level_anti_spoiler_flags_other_level_stubs_and_exempts_std_traits_and_nearmiss(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Level 2 lesson leaks a free fn and impl method from Level 9 exercise
            self._seed_level_and_exercise(
                root,
                "level-02-domain-and-abstractions",
                "exercises/ex-02-typestate/src",
                "pub fn level2_helper() -> bool { true }\n",
                "# Lesson 2.6b\n\n"
                "```rust\n"
                "fn ct_select(cond: bool, a: u32, b: u32) -> u32 { if cond { a } else { b } }\n"
                "struct FixedBuf;\n"
                "impl FixedBuf {\n"
                "    fn push_byte(&mut self, _b: u8) {}\n"
                "}\n"
                "impl std::fmt::Display for FixedBuf {\n"
                "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(\"ok\") }\n"
                "}\n"
                "```\n\n"
                "```rust,compile_fail\n"
                "fn ct_select(cond: bool, a: u32, b: u32) -> u32 { a }\n"
                "```\n",
                lesson_name="06b-typestate.md",
            )
            self._seed_level_and_exercise(
                root,
                "level-09-networking-crypto-and-pqc",
                "exercises/ex-09-constant-time/src",
                'pub fn ct_select(_c: bool, _a: u32, _b: u32) -> u32 { todo!("implement") }\n'
                "pub struct FixedBuf;\n"
                "impl FixedBuf {\n"
                '    pub fn push_byte(&mut self, _b: u8) { todo!("implement") }\n'
                "}\n"
                "impl std::fmt::Display for FixedBuf {\n"
                '    fn fmt(&self, _f: &mut std::fmt::Formatter<\'_>) -> std::fmt::Result { todo!("implement") }\n'
                "}\n",
                "# Lesson 9.2\n\n```rust\nfn safe_demo() -> u32 { 7 }\n```\n",
                lesson_name="02-ct.md",
            )
            errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("06b-typestate.md:3:" in e and "fn ct_select" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("06b-typestate.md:3:" in e and "impl FixedBuf::push_byte" in e for e in errors),
                errors,
            )
            self.assertFalse(any("fmt" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
