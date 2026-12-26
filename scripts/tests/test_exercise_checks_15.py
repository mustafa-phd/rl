#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 15)."""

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


class TestLevel04Guardrails(unittest.TestCase):
    """Regression tests for Level 4 verifier guardrails:
    1) Runtime-dependency crates reject zero-dependency claims even when default/loom-scoped.
    2) Challenge blocks reject exercise impl-method stubs and owned-permit drill spoilers.
    """

    def test_runtime_dependency_crate_rejects_default_or_loom_scoped_zero_dep_claims(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-04-atomics"
            crate_dir.mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\ntokio = { version = "1", features = ["rt", "sync"] }\n\n'
                '[target.\'cfg(loom)\'.dependencies]\nloom = "0.7"\n',
                encoding="utf-8",
            )
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            lesson = l4_dir / "02-atomics-and-memory-ordering.md"

            # Negative: default-scoped / cfg(loom)-scoped zero-dependency claim must fail
            # because `tokio` is an unconditional runtime dependency in `[dependencies]`.
            lesson.write_text(
                "# 4.2 الذرّيات\n\n"
                "تعمل الحزمة `ex-04-atomics` بدون تبعيات في الوضع الافتراضي (وتفعّل `loom` فقط تحت `cfg(loom)`).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("exercise-deps lint", bad_errors[0])
            self.assertIn("ex-04-atomics", bad_errors[0])

            # Positive: accurate runtime dependency description passes cleanly.
            lesson.write_text(
                "# 4.2 الذرّيات\n\n"
                "تعتمد الحزمة `ex-04-atomics` على `tokio` في الوضع الافتراضي وتفعّل `loom = \"0.7\"` تحت `cfg(loom)`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_challenge_block_rejects_exercise_method_and_owned_permit_drill_spoilers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises" / "ex-04-atomics"
            (ex_dir / "src").mkdir(parents=True)
            (ex_dir / "drills").mkdir(parents=True)
            (ex_dir / "src" / "tokio_patterns.rs").write_text(
                "pub struct BoundedBlockingExecutor;\n"
                "impl BoundedBlockingExecutor {\n"
                "    pub async fn spawn_with_permit(&self) -> usize {\n"
                '        todo!("implement")\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex_dir / "drills" / "06_borrowed_permit_across_spawn.rs").write_text(
                "struct Permit;\n"
                "pub fn spawn_with_owned_permit() {}\n",
                encoding="utf-8",
            )

            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            lesson = l4_dir / "05-tokio-runtime-patterns-and-pitfalls.md"

            # Negative 1: challenge block defines `fn spawn_with_permit` matching impl stub
            # AND defines `OwnedPermit` + `Drop` + `thread::spawn` mirroring drill 06.
            lesson.write_text(
                "# 4.5 Tokio\n\n"
                "## تحدي تطبيقي\n\n"
                "طبّق ناقل التصريح المملوك.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "use std::sync::Arc;\n"
                "use std::thread;\n"
                "struct OwnedPermit(Arc<()>);\n"
                "impl Drop for OwnedPermit {\n"
                "    fn drop(&mut self) {}\n"
                "}\n"
                "fn spawn_with_permit(p: OwnedPermit) {\n"
                "    thread::spawn(move || { let _ = p; }).join().unwrap();\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, bad_errors)
            self.assertTrue(
                any("spawn_with_permit" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("owned-permit `Drop` + `thread::spawn`" in e for e in bad_errors),
                bad_errors,
            )

            # Positive: unrelated challenge (`RingSubscriber`) passes cleanly.
            lesson.write_text(
                "# 4.5 Tokio\n\n"
                "## تحدي تطبيقي\n\n"
                "طبّق مشتركًا يتعافى من فقدان رسائل `broadcast`.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "struct RingSubscriber { missed: u64 }\n"
                "impl RingSubscriber {\n"
                "    fn record_lag(&mut self, skipped: u64) { self.missed += skipped; }\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_lesson_exercise_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_recursive_todo_collectors_discover_nested_submodule_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nested_dir = root / "exercises" / "ex-05-web-db" / "src" / "rest_patterns"
            nested_dir.mkdir(parents=True)
            (root / "exercises" / "ex-05-web-db" / "src" / "lib.rs").write_text(
                "pub mod rest_patterns;\n",
                encoding="utf-8",
            )
            (nested_dir / "nested.rs").write_text(
                "pub fn nested_free_stub() -> u32 {\n"
                "    todo!()\n"
                "}\n\n"
                "pub struct NestedSvc;\n"
                "impl NestedSvc {\n"
                "    pub fn nested_impl_stub(&self) -> bool {\n"
                "        todo!()\n"
                "    }\n"
                "}\n\n"
                "pub trait NestedTrait {\n"
                "    fn nested_trait_stub(&self) -> usize {\n"
                "        todo!()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            src_dir = root / "exercises" / "ex-05-web-db" / "src"
            free_stubs = verify_course.collect_exercise_todo_free_fns(src_dir, repo_root=root)
            impl_stubs = verify_course.collect_exercise_todo_impl_methods(src_dir, repo_root=root)
            trait_stubs = verify_course.collect_exercise_todo_trait_methods(src_dir, repo_root=root)

            expected_rel = "exercises/ex-05-web-db/src/rest_patterns/nested.rs"
            self.assertEqual(free_stubs.get("nested_free_stub"), expected_rel)
            self.assertEqual(impl_stubs.get(("NestedSvc", "nested_impl_stub")), expected_rel)
            self.assertEqual(trait_stubs.get(("NestedTrait", "nested_trait_stub")), expected_rel)

class TestWave2B1ExerciseGuardrails(unittest.TestCase):
    def test_ast_150_line_fn_cap_rejects_oversized_prod_and_test_fns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            body_155 = "\n".join(f"    let x{i} = {i};" for i in range(155))
            src.write_text(
                f"pub fn too_long() -> usize {{\n{body_155}\n    0\n}}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                f"    fn long_test_rejected() {{\n{body_155}\n    }}\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_sloc_and_inline_test_guardrails(root, errors)
            fn_errors = [e for e in errors if "fn-sloc-budget lint" in e]
            self.assertEqual(len(fn_errors), 2, errors)
            self.assertTrue(any("too_long" in e for e in fn_errors), fn_errors)
            self.assertTrue(any("long_test_rejected" in e for e in fn_errors), fn_errors)

    def test_workspace_wide_zero_dep_claim_rejected_when_exercise_has_runtime_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-04-atomics" / "src").mkdir(parents=True)
            (root / "examples").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-atomics"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-04-atomics" / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-atomics"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\ntokio = "1"\n',
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "مساحة عمل بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ).\n",
                encoding="utf-8",
            )
            (root / "examples" / "README.md").write_text(
                "مختبرات البداية بصفر تبعيات خارجية وقت التشغيل في `exercises/README.md`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_zero_dependency_claims(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("exercises/README.md:1:" in e for e in errors), errors)
            self.assertTrue(any("examples/README.md:1:" in e for e in errors), errors)

class TestWave3BSeat2ExerciseHardening(unittest.TestCase):
    def test_max_non_test_fn_lines_ratchet_is_deleted(self) -> None:
        from verifier import exercise_checks

        self.assertFalse(hasattr(exercise_checks, "_MAX_NON_TEST_FN_LINES_RATCHET"))

    def test_ex11_hardening_expects_assert_newtype_private(self) -> None:
        from verifier import exercise_checks

        expected_map = dict(exercise_checks._EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS)
        self.assertIn("assert_newtype_private", expected_map["ex-11-hardening"])

    def test_verify_exercise_newtype_privacy_rejects_public_tuple_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-11-hardening" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub struct ExposedToken(pub String);\n"
                "pub struct SealedToken(String);\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_newtype_privacy(root, errors)
            self.assertTrue(
                any("ExposedToken" in e and "newtype-privacy lint" in e for e in errors),
                errors,
            )
            self.assertFalse(any("SealedToken" in e for e in errors), errors)

    def test_verify_level04_readme_parity_checks_durable_queue_and_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l4 = root / "level-04-concurrency-and-tokio"
            l4.mkdir(parents=True)
            ex04_src = root / "exercises" / "ex-04-atomics" / "src"
            ex04_src.mkdir(parents=True)
            (ex04_src / "durable_queue.rs").write_text("pub struct Queue;\n", encoding="utf-8")

            # Missing src/durable_queue.rs documentation
            (l4 / "README.md").write_text("# المستوى 4\n\n- [4.1](01-threads.md)\n", encoding="utf-8")
            bad_errs: list[str] = []
            verify_course.verify_level04_readme_parity(root, bad_errs)
            self.assertTrue(
                any("durable_queue.rs" in e and "level04-readme-parity lint" in e for e in bad_errs),
                bad_errs,
            )

            # Documenting src/durable_queue.rs passes
            (l4 / "README.md").write_text(
                "# المستوى 4\n\n- `exercises/ex-04-atomics/src/durable_queue.rs`\n",
                encoding="utf-8",
            )
            ok_errs: list[str] = []
            verify_course.verify_level04_readme_parity(root, ok_errs)
            self.assertEqual(ok_errs, [])

if __name__ == "__main__":
    unittest.main()
