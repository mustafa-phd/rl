#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 05)."""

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


class TestConsolidatedStdlibParserGuardrailsPart2(unittest.TestCase):
    """Regression tests for all 6 consolidated stdlib-parser guardrail subsystems."""

    def test_yaml_workflow_flow_mappings_malformed_fail_closed_and_cross_job_split(self) -> None:
        valid_verify = (
            "name: Verify\n"
            "on:\n"
            "  workflow_dispatch:\n"
            "jobs:\n"
            "  verify:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo ok\n"
        )
        valid_merge_flow = (
            "name: Instant Merge PRs\n"
            "on: { pull_request: { types: [opened, synchronize] } }\n"
            "jobs:\n"
            "  merge:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: write, pull-requests: write }\n"
            "    steps:\n"
            '      - run: gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
        )

        # 1. Valid flow-mapping instant-merge workflow passes
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(valid_verify, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

        # 2. Flow mapping `on: { workflow_dispatch: {}, pull_request: {} }` in verify-lessons.yml is rejected
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            bad_verify_flow = (
                "name: Verify\n"
                "on: { workflow_dispatch: {}, pull_request: {} }\n"
                "jobs:\n"
                "  verify:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: echo ok\n"
            )
            (wf_dir / "verify-lessons.yml").write_text(bad_verify_flow, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("workflow_dispatch`-only" in e and "pull_request" in e for e in errors),
                errors,
            )

        # 3. Cross-job permission split bypass: job A has write perms + guard, job B has gh pr merge + guard
        cross_job_split = (
            "name: Instant Merge PRs\n"
            "on:\n"
            "  pull_request:\n"
            "jobs:\n"
            "  perms_holder:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: write, pull-requests: write }\n"
            "    steps:\n"
            "      - run: echo noop\n"
            "  merge_runner:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    permissions: { contents: read }\n"
            "    steps:\n"
            '      - run: gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify-lessons.yml").write_text(valid_verify, encoding="utf-8")
            (wf_dir / "instant-merge.yml").write_text(cross_job_split, encoding="utf-8")
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("same job must hold" in e for e in errors),
                f"Expected cross-job permission split to be rejected, got {errors}",
            )

        # 4. Malformed / unsupported YAML constructs fail closed
        malformed_workflows = {
            "unterminated_flow": "on: { workflow_dispatch: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n",
            "tab_indent": "on:\n\tworkflow_dispatch:\n",
            "duplicate_key": "on:\n  workflow_dispatch:\non:\n  pull_request:\n",
            "yaml_anchor": "on: &trig\n  workflow_dispatch:\n",
            "yaml_merge_key": "on:\n  <<: *base\n  workflow_dispatch:\n",
        }
        for name, bad_yaml in malformed_workflows.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    wf_dir = root / ".github" / "workflows"
                    wf_dir.mkdir(parents=True)
                    (wf_dir / "verify-lessons.yml").write_text(bad_yaml, encoding="utf-8")
                    (wf_dir / "instant-merge.yml").write_text(valid_merge_flow, encoding="utf-8")
                    errors = []
                    verify_course.verify_workflow_policy(root, errors)
                    self.assertTrue(
                        any("failed to parse YAML workflow" in e for e in errors),
                        f"Expected fail-closed parse error for {name!r}, got {errors}",
                    )

class TestWaveBCiFeatureParity(unittest.TestCase):
    def test_missing_default_workspace_and_no_default_features_steps_fail_and_complete_passes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ttl-store", "secret-primitives"]\n',
                encoding="utf-8",
            )
            for crate in ("ttl-store", "secret-primitives"):
                (root / "examples" / crate / "src").mkdir(parents=True)
                (root / "examples" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\nversion = "0.1.0"\nedition = "2024"\n\n'
                    "[features]\ndefault = []\nextra = []\n",
                    encoding="utf-8",
                )
                (root / "examples" / crate / "src" / "lib.rs").write_text(
                    "pub fn ok() {}\n", encoding="utf-8"
                )

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            # Only --all-features workspace test, missing default workspace test and per-crate --no-default-features
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, missing_errors)
            self.assertTrue(
                any("missing default-features workspace test step" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("-p ttl-store --no-default-features" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("-p secret-primitives --no-default-features" in e for e in missing_errors),
                missing_errors,
            )

            # Complete workflow passes with 0 errors
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml -p ttl-store --no-default-features\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml -p secret-primitives --no-default-features\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

class TestWave2AntiRegressionGuardrails(unittest.TestCase):
    def test_exercise_typestate_compile_fail_coverage_negative_and_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-99-demo" / "src"
            src.mkdir(parents=True)

            # Negative 1: sealed trait without any compile_fail doctest.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait GateState: sealed::Sealed {}\n"
                "pub struct Pending(());\n"
                "impl sealed::Sealed for Pending {}\n"
                "impl GateState for Pending {}\n",
                encoding="utf-8",
            )
            # Negative 2: generic typestate state-machine struct without any compile_fail doctest.
            (src / "fsm.rs").write_text(
                "use std::marker::PhantomData;\n"
                "pub trait PipeState {}\n"
                "pub struct Pipeline<S: PipeState> { _s: PhantomData<fn() -> S> }\n",
                encoding="utf-8",
            )

            neg_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, neg_errors)
            self.assertEqual(len(neg_errors), 2, neg_errors)
            self.assertTrue(
                any(
                    "ex-99-demo/src/lib.rs" in e
                    and "GateState" in e
                    and "exercise-typestate-compile-fail lint" in e
                    for e in neg_errors
                ),
                neg_errors,
            )
            self.assertTrue(
                any(
                    "ex-99-demo/src/fsm.rs" in e
                    and "Pipeline" in e
                    and "exercise-typestate-compile-fail lint" in e
                    for e in neg_errors
                ),
                neg_errors,
            )

            # Negative 3: bare (unpinned) compile_fail doctest does NOT satisfy coverage,
            # and an unrelated pinned doctest in lib.rs does NOT cover fsm.rs.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "/// ```compile_fail,E0277\n"
                "/// use ex_99_demo::GateState;\n"
                "/// struct Forged;\n"
                "/// impl GateState for Forged {}\n"
                "/// ```\n"
                "pub trait GateState: sealed::Sealed {}\n",
                encoding="utf-8",
            )
            (src / "fsm.rs").write_text(
                "use std::marker::PhantomData;\n"
                "/// ```compile_fail\n"
                "/// let _ = 1;\n"
                "/// ```\n"
                "pub struct Pipeline<S: PipeState> { _s: PhantomData<fn() -> S> }\n"
                "pub trait PipeState {}\n",
                encoding="utf-8",
            )
            partial_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, partial_errors)
            self.assertEqual(len(partial_errors), 1, partial_errors)
            self.assertIn("ex-99-demo/src/fsm.rs", partial_errors[0])

            # Positive: parent crate lib.rs referencing Pipeline in a pinned compile_fail,E0451
            # doctest covers fsm.rs cleanly.
            (src / "lib.rs").write_text(
                "pub mod fsm;\n"
                "mod sealed { pub trait Sealed {} }\n"
                "/// ```compile_fail,E0277\n"
                "/// use ex_99_demo::GateState;\n"
                "/// struct Forged;\n"
                "/// impl GateState for Forged {}\n"
                "/// ```\n"
                "pub trait GateState: sealed::Sealed {}\n"
                "/// ```compile_fail,E0451\n"
                "/// use ex_99_demo::fsm::Pipeline;\n"
                "/// let _ = Pipeline { _s: std::marker::PhantomData };\n"
                "/// ```\n"
                "pub fn doc_anchor() {}\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_exercise_typestate_compile_fail_coverage(root, pos_errors)
            self.assertEqual(pos_errors, [])

    def test_no_option_unwrap_or_default_in_typestate_builders_negative_and_positive(
        self,
    ) -> None:
        bad_builder = (
            "use std::marker::PhantomData;\n"
            "pub struct Unset;\n"
            "pub struct Set;\n"
            "pub struct Config { pub host: String }\n"
            "pub struct ConfigBuilder<H> {\n"
            "    host: Option<String>,\n"
            "    _state: PhantomData<fn() -> H>,\n"
            "}\n"
            "impl ConfigBuilder<Set> {\n"
            "    pub fn build(self) -> Config {\n"
            "        Config { host: self.host.unwrap_or_default() }\n"
            "    }\n"
            "}\n"
        )
        good_builder = (
            "pub struct Missing(());\n"
            "pub struct Set<T>(T);\n"
            "pub struct Config { pub host: String }\n"
            "pub struct ConfigBuilder<H> {\n"
            "    host: H,\n"
            "}\n"
            "impl ConfigBuilder<Set<String>> {\n"
            "    // Never use Option<T> + unwrap_or_default() here!\n"
            "    pub fn build(self) -> Config {\n"
            '        let _doc = "unwrap_or_default() is only in a string";\n'
            "        Config { host: self.host.0 }\n"
            "    }\n"
            "}\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "examples" / "demo-builder" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(bad_builder, encoding="utf-8")

            exercise_src = root / "exercises" / "ex-02-demo" / "src"
            exercise_src.mkdir(parents=True)
            (exercise_src / "lib.rs").write_text(bad_builder, encoding="utf-8")

            lesson_dir = root / "level-02-domain-and-abstractions"
            lesson_dir.mkdir(parents=True)
            (lesson_dir / "02b-demo.md").write_text(
                "# Demo\n\n"
                "```rust\n"
                + bad_builder
                + "fn main() {}\n"
                "```\n\n"
                "```rust,compile_fail\n"
                + bad_builder
                + "fn main() {}\n"
                "```\n",
                encoding="utf-8",
            )

            neg_errors: list[str] = []
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, neg_errors
            )
            self.assertEqual(len(neg_errors), 3, neg_errors)
            for expected_path in (
                "examples/demo-builder/src/lib.rs",
                "exercises/ex-02-demo/src/lib.rs",
                "level-02-domain-and-abstractions/02b-demo.md",
            ):
                self.assertTrue(
                    any(
                        expected_path in e
                        and "typestate-builder-option lint" in e
                        and "Set<T>(T)" in e
                        for e in neg_errors
                    ),
                    f"Missing expected error for {expected_path}: {neg_errors}",
                )

            # Replace all three with value-carrying Set<T>(T) builders -> 0 errors.
            (ex_src / "lib.rs").write_text(good_builder, encoding="utf-8")
            (exercise_src / "lib.rs").write_text(good_builder, encoding="utf-8")
            (lesson_dir / "02b-demo.md").write_text(
                "# Demo\n\n```rust\n" + good_builder + "fn main() {}\n```\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(
                root, pos_errors
            )
            self.assertEqual(pos_errors, [])

    def test_drill_comment_spoilers_negative_and_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_dir = root / "exercises" / "ex-99-demo" / "drills"
            drills_dir.mkdir(parents=True)

            # Negative: multiple spoiler classes across //! and // comments.
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 — اختبار (`E0038`).\n"
                "//! أضف `where Self: Sized` واستخدم `PhantomData<fn() -> S>`.\n"
                "//! وأيضًا `for<'a>` و `impl Iterator` و `Cow::Borrowed` و `#[repr(C)]`.\n"
                "fn main() {\n"
                "    // خطأ مقصود: هذا السطر يفضح الحل\n"
                "    // TODO: fix by adding #[repr(C)]\n"
                "}\n",
                encoding="utf-8",
            )
            neg_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, neg_errors)
            self.assertGreaterEqual(len(neg_errors), 4, neg_errors)
            self.assertTrue(
                any("where Self: Sized" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("خطأ مقصود" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("TODO:" in e for e in neg_errors),
                neg_errors,
            )
            self.assertTrue(
                any("for<'...>" in e for e in neg_errors),
                neg_errors,
            )

            # Negative: standalone Cow::Borrowed, impl Iterator, PhantomData<fn(, and #[repr(C)].
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 (`E0308`).\n"
                "// Use PhantomData<fn() -> S>\n"
                "// Return impl Iterator<Item = u8>\n"
                "// Return Cow::Borrowed(raw)\n"
                "// Add #[repr(C)]\n"
                "fn main() {}\n",
                encoding="utf-8",
            )
            neg2_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, neg2_errors)
            self.assertEqual(len(neg2_errors), 4, neg2_errors)

            # Positive: clean drill with E#### header, neutral goal, existing #[repr(C, packed)]
            # mentioned in //!, /// # Safety and // SAFETY: comments, and spoiler-like strings
            # inside string literals (must NOT trigger false positives).
            (drills_dir / "01_spoilers.rs").write_text(
                "//! تدريب 01 — قراءة حقل غير محاذٍ داخل `#[repr(C, packed)]` (`E0793`).\n"
                "//!\n"
                "//! الهدف: أصلح الدالة لتحقيق الثابت دون تكوين مرجع عادي غير محاذٍ.\n"
                "#[repr(C, packed)]\n"
                "struct Frame { len: u32 }\n"
                "/// # Safety\n"
                "/// Must pass a valid pointer (`read_unaligned` is documented in safety contract).\n"
                "unsafe fn read_len(p: *const u32) -> u32 {\n"
                "    // SAFETY: caller guarantees validity for read_unaligned\n"
                '    let _not_a_comment = "TODO: where Self: Sized خطأ مقصود Cow::Borrowed #[repr(C)]";\n'
                "    unsafe { p.read_unaligned() }\n"
                "}\n",
                encoding="utf-8",
            )
            pos_errors: list[str] = []
            verify_course.verify_drill_comment_spoilers(root, pos_errors)
            self.assertEqual(pos_errors, [])

    def test_real_repo_passes_wave2_anti_regression_guardrails(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_exercise_typestate_compile_fail_coverage(repo_root, errors)
        verify_course.verify_no_option_unwrap_or_default_in_typestate_builders(repo_root, errors)
        verify_course.verify_drill_comment_spoilers(repo_root, errors)
        self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
