#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 03)."""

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


class TestWorkspaceCargoCommandValidation(unittest.TestCase):
    def _create_workspaces(self, root: pathlib.Path) -> verify_course.WorkspaceCargoCatalog:
        ex_crate = root / "examples" / "demo-app"
        (ex_crate / "src").mkdir(parents=True)
        (ex_crate / "examples").mkdir(parents=True)
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["demo-app"]\n',
            encoding="utf-8",
        )
        (ex_crate / "Cargo.toml").write_text(
            '[package]\nname = "demo-app"\nversion = "0.1.0"\n\n'
            '[features]\ndefault = []\nserde = []\n',
            encoding="utf-8",
        )
        (ex_crate / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ex_crate / "examples" / "sim.rs").write_text("fn main() {}\n", encoding="utf-8")

        lab_crate = root / "exercises" / "ex-01-lab"
        (lab_crate / "src").mkdir(parents=True)
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["ex-01-lab"]\n',
            encoding="utf-8",
        )
        (lab_crate / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-lab"\nversion = "0.1.0"\n\n'
            '[features]\ndefault = []\naudit-tags = []\n',
            encoding="utf-8",
        )
        (lab_crate / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        return verify_course.collect_workspace_cargo_metadata(root)

    def test_valid_workspace_cargo_commands_and_scoped_cd_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --bin demo-app\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --example sim --features serde\n"
                "cargo test --manifest-path exercises/Cargo.toml -p ex-01-lab --features audit-tags\n"
                "# Generic illustrative snippets outside workspace must be ignored:\n"
                "cargo flamegraph --profile profiling --bin my-service\n"
                "RUSTFLAGS=\"-C force-frame-pointers=yes\" cargo build --profile profiling\n"
                "docker run --rm rust:1.100-bookworm bash -lc \"cargo test --manifest-path examples/Cargo.toml -p demo-app\"\n"
                "```\n\n"
                "```bash\n"
                "cd exercises\n"
                "cargo test -p ex-01-lab --features audit-tags\n"
                "```\n\n"
                "Inline: `cargo test --manifest-path exercises/Cargo.toml -p ex-01-lab` "
                "and `cargo test --manifest-path exercises/Cargo.toml -p <crate>`.\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(errors, [])

    def test_rejects_missing_manifest_path_outside_cd_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo asm --lib -p demo-app sum_squares\n"
                "```\n\n"
                "Inline: `cargo +nightly miri test -p ex-01-lab`.\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("demo-app" in e and "--manifest-path examples/Cargo.toml" in e for e in errors))
            self.assertTrue(any("ex-01-lab" in e and "--manifest-path exercises/Cargo.toml" in e for e in errors))

    def test_rejects_mismatched_manifest_and_unknown_package_target_feature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "cargo test --manifest-path examples/Cargo.toml -p ex-01-lab\n"
                "cargo test --manifest-path examples/Cargo.toml -p nonexistent-crate\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --example missing_ex\n"
                "cargo run --manifest-path examples/Cargo.toml -p demo-app --bin missing_bin\n"
                "cargo test --manifest-path examples/Cargo.toml -p demo-app --features missing_feat\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("belongs to 'exercises/Cargo.toml'" in e for e in errors))
            self.assertTrue(any("unknown workspace package 'nonexistent-crate'" in e for e in errors))
            self.assertTrue(any("unknown '--example missing_ex'" in e for e in errors))
            self.assertTrue(any("unknown '--bin missing_bin'" in e for e in errors))
            self.assertTrue(any("unknown '--features missing_feat'" in e for e in errors))

    def test_subshell_cd_does_not_leak_and_preserves_outer_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                "(cd examples && cargo test -p demo-app)\n"
                "cargo test -p demo-app\n"
                "```\n\n"
                "```bash\n"
                "cd exercises && (cd examples && cargo test -p demo-app) && cargo test -p ex-01-lab\n"
                "```\n\n"
                "```bash\n"
                "((cd examples && cargo test -p demo-app) && cargo test -p demo-app)\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("demo-app" in e and "--manifest-path examples/Cargo.toml" in e for e in errors))

    def test_quoted_and_escaped_separators_substitutions_and_unmatched_parens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            catalog = self._create_workspaces(root)
            doc = root / "guide.md"
            text = (
                "```bash\n"
                'RUSTFLAGS="a;b" cargo test --manifest-path exercises/Cargo.toml -p nonexistent-pkg\n'
                "RUSTFLAGS='a && b | c' cargo test --manifest-path exercises/Cargo.toml -p missing-single\n"
                "FOO=a\\;b cargo test --manifest-path exercises/Cargo.toml -p missing-escaped\n"
                "echo $(pwd) && cargo test --manifest-path exercises/Cargo.toml -p missing-after-subst\n"
                "cargo test --manifest-path examples/Cargo.toml -p demo-app )\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_workspace_cargo_commands(doc, text, root, catalog, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("nonexistent-pkg" in e for e in errors))
            self.assertTrue(any("missing-single" in e for e in errors))
            self.assertTrue(any("missing-escaped" in e for e in errors))
            self.assertTrue(any("missing-after-subst" in e for e in errors))

class TestWorkflowPolicyGuard(unittest.TestCase):
    _VALID_VERIFY_YML = (
        "name: Verify Course Lessons\n\n"
        "on:\n"
        "  workflow_dispatch:\n\n"
        "permissions:\n"
        "  contents: read\n\n"
        "jobs:\n"
        "  verify:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    _VALID_INSTANT_MERGE_YML = (
        "name: Instant Merge PRs\n\n"
        "on:\n"
        "  pull_request:\n"
        "    types: [opened, reopened, synchronize, ready_for_review]\n\n"
        "jobs:\n"
        "  merge:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: >-\n"
        "      !github.event.pull_request.draft &&\n"
        "      github.event.pull_request.head.repo.full_name == github.repository\n"
        "    permissions:\n"
        "      contents: write\n"
        "      pull-requests: write\n"
        "    steps:\n"
        "      - name: Merge PR\n"
        "        run: |\n"
        "          gh pr merge \"$PR_URL\" --squash --delete-branch --match-head-commit \"$HEAD_SHA\"\n"
    )

    def _write_workflows(
        self,
        root: pathlib.Path,
        verify_yml: str | None = None,
        instant_merge_yml: str | None = None,
    ) -> None:
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        if verify_yml is not None:
            (wf_dir / "verify-lessons.yml").write_text(verify_yml, encoding="utf-8")
        if instant_merge_yml is not None:
            (wf_dir / "instant-merge.yml").write_text(instant_merge_yml, encoding="utf-8")

    def test_valid_workflows_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, self._VALID_INSTANT_MERGE_YML)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_pull_request_or_push_in_verify_lessons(self) -> None:
        for bad_on in (
            "on:\n  workflow_dispatch:\n  pull_request:\n",
            "on: [workflow_dispatch, push]\n",
            "on:\n  - workflow_dispatch\n  - schedule\n",
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                bad_verify = self._VALID_VERIFY_YML.replace(
                    "on:\n  workflow_dispatch:\n", bad_on
                )
                self._write_workflows(root, bad_verify, self._VALID_INSTANT_MERGE_YML)
                errors: list[str] = []
                verify_course.verify_workflow_policy(root, errors)
                self.assertTrue(
                    any("workflow_dispatch`-only" in e for e in errors),
                    f"Expected workflow_dispatch-only failure for {bad_on!r}, got: {errors}",
                )

    def test_rejects_missing_or_weakened_instant_merge_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, None)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("instant-merge.yml" in e and "missing" in e for e in errors))

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            weak_if = self._VALID_INSTANT_MERGE_YML.replace(
                "!github.event.pull_request.draft &&", "true &&"
            )
            self._write_workflows(root, self._VALID_VERIFY_YML, weak_if)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("draft" in e for e in errors), errors)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            no_match_head = self._VALID_INSTANT_MERGE_YML.replace(
                "--match-head-commit \"$HEAD_SHA\"", ""
            )
            self._write_workflows(root, self._VALID_VERIFY_YML, no_match_head)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("--match-head-commit" in e for e in errors), errors)

    def test_rejects_unguarded_multi_job_and_commented_gh_merge_and_allows_line_continuation(
        self,
    ) -> None:
        # 1. Multi-job workflow where a second job has write perms without `if:` guard.
        multi_job_write = (
            self._VALID_INSTANT_MERGE_YML
            + "  helper:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, multi_job_write)
            errors: list[str] = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("helper" in e and "draft" in e for e in errors),
                errors,
            )

        # 2. Multi-job workflow where an unguarded job invokes `gh pr merge`.
        multi_job_merge = (
            "name: Instant Merge PRs\n\n"
            "on:\n"
            "  pull_request:\n\n"
            "jobs:\n"
            "  guard_only:\n"
            "    runs-on: ubuntu-latest\n"
            "    if: >-\n"
            "      !github.event.pull_request.draft &&\n"
            "      github.event.pull_request.head.repo.full_name == github.repository\n"
            "    steps:\n"
            "      - run: echo guarded\n"
            "  sneaky_merge:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "      pull-requests: write\n"
            "    steps:\n"
            "      - run: gh pr merge \"$PR_URL\" --squash --match-head-commit \"$HEAD_SHA\"\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, multi_job_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(
                any("sneaky_merge" in e and "draft" in e for e in errors),
                errors,
            )

        # 3. Commented `# gh pr merge --match-head-commit` must not satisfy policy.
        commented_merge = self._VALID_INSTANT_MERGE_YML.replace(
            'gh pr merge "$PR_URL" --squash --delete-branch --match-head-commit "$HEAD_SHA"',
            '# gh pr merge "$PR_URL" --squash --match-head-commit "$HEAD_SHA"\n'
            '          gh pr merge "$PR_URL" --squash --delete-branch',
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, commented_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertTrue(any("--match-head-commit" in e for e in errors), errors)

        # 4. Backslash line continuation with `--match-head-commit` on the next line passes.
        continued_merge = self._VALID_INSTANT_MERGE_YML.replace(
            'gh pr merge "$PR_URL" --squash --delete-branch --match-head-commit "$HEAD_SHA"',
            'gh pr merge "$PR_URL" \\\n'
            '            --squash --delete-branch \\\n'
            '            --match-head-commit "$HEAD_SHA"',
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write_workflows(root, self._VALID_VERIFY_YML, continued_merge)
            errors = []
            verify_course.verify_workflow_policy(root, errors)
            self.assertEqual(errors, [])

class TestSharedCrateMetadataDiscoveryAndCiParity(unittest.TestCase):
    def test_helper_crate_isolated_from_starter_fail_and_panics_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            (ex_dir / "ex-01-mini" / "src").mkdir(parents=True)
            (ex_dir / "ex-helper" / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-mini", "ex-helper"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-01-mini" / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-mini"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-helper" / "Cargo.toml").write_text(
                '[package]\nname = "ex-helper"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[package.metadata.rl]\nrole = "helper"\n',
                encoding="utf-8",
            )

            helpers = verify_course.discover_helper_exercise_crates(root)
            self.assertEqual([pkg for pkg, _ in helpers], ["ex-helper"])

            # 1. Passing helper + failing starter -> 0 errors, helper excluded from workspace run
            calls_ok: list[list[str]] = []

            def fake_run_ok(cmd, **kwargs):  # type: ignore[no-untyped-def]
                calls_ok.append(list(cmd))
                if "-p" in cmd and "ex-helper" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats_ok = verify_course.Stats()
            errors_ok: list[str] = []
            with mock.patch.object(verify_course.subprocess, "run", side_effect=fake_run_ok):
                verify_course.verify_starter_tests_fail(root, stats_ok, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(len(calls_ok), 3)
            self.assertIn("-p", calls_ok[0])
            self.assertIn("ex-helper", calls_ok[0])
            self.assertNotIn("--all-features", calls_ok[0])
            self.assertIn("-p", calls_ok[1])
            self.assertIn("ex-helper", calls_ok[1])
            self.assertIn("--all-features", calls_ok[1])
            self.assertIn("--exclude", calls_ok[2])
            self.assertIn("ex-helper", calls_ok[2])

            # 2. Panicking helper -> reported as hard error instead of being masked
            def fake_run_helper_panic(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if "-p" in cmd and "ex-helper" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="",
                        stderr="thread 'main' panicked at guard_kit_tests.rs:10: assertion failed\n",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    stderr="",
                )

            stats_panic = verify_course.Stats()
            errors_panic: list[str] = []
            with mock.patch.object(
                verify_course.subprocess, "run", side_effect=fake_run_helper_panic
            ):
                verify_course.verify_starter_tests_fail(root, stats_panic, errors_panic)
            self.assertEqual(len(errors_panic), 1)
            self.assertIn("helper-crate lint (ex-helper)", errors_panic[0])
            self.assertIn("panicked", errors_panic[0])

    def test_discover_miri_and_nostd_crates_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Miri-eligible unsafe crate (in ALLOWED_UNSAFE_CRATES)
            (root / "examples" / "rl-alloc-counter" / "src").mkdir(parents=True)
            (root / "examples" / "rl-alloc-counter" / "Cargo.toml").write_text(
                '[package]\nname = "rl-alloc-counter"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            # Miri opt-out unsafe crate
            (root / "examples" / "level-08-performance" / "src").mkdir(parents=True)
            (root / "examples" / "level-08-performance" / "Cargo.toml").write_text(
                '[package]\nname = "level-08-performance"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[package.metadata.rl]\nmiri = false\n",
                encoding="utf-8",
            )
            # Pure no_std crate with [features]
            (root / "examples" / "rl-test-utils" / "src").mkdir(parents=True)
            (root / "examples" / "rl-test-utils" / "Cargo.toml").write_text(
                '[package]\nname = "rl-test-utils"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nzeroize = []\n",
                encoding="utf-8",
            )
            (root / "examples" / "rl-test-utils" / "src" / "lib.rs").write_text(
                "#![no_std]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Conditional cfg_attr(not(test), no_std) crate without features
            (root / "exercises" / "ex-10-nostd-mmio" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-10-nostd-mmio" / "Cargo.toml").write_text(
                '[package]\nname = "ex-10-nostd-mmio"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs").write_text(
                "#![cfg_attr(not(test), no_std)]\npub fn ok() {}\n",
                encoding="utf-8",
            )
            # Doc-comment-only mention must NOT be discovered as no_std
            (root / "exercises" / "ex-guard-kit" / "src").mkdir(parents=True)
            (root / "exercises" / "ex-guard-kit" / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[package.metadata.rl]\nrole = "helper"\n',
                encoding="utf-8",
            )
            (root / "exercises" / "ex-guard-kit" / "src" / "lib.rs").write_text(
                "//! Mentions `#![cfg_attr(not(test), no_std)]` in docs only.\npub fn ok() {}\n",
                encoding="utf-8",
            )

            miri_found = verify_course.discover_miri_eligible_unsafe_crates(root)
            self.assertEqual([pkg for pkg, _ in miri_found], ["rl-alloc-counter"])

            nostd_found = verify_course.discover_nostd_crates(root)
            self.assertEqual(
                [(ws, pkg, has_feat) for ws, pkg, _p, has_feat in nostd_found],
                [
                    ("examples", "rl-test-utils", True),
                    ("exercises", "ex-10-nostd-mmio", False),
                ],
            )

            # Workflow parity reports all missing steps
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "steps:\n"
                "  - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                "  - run: cargo check --locked --manifest-path examples/Cargo.toml -p rl-test-utils\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, missing_errors)
            self.assertTrue(any("ex-guard-kit" in e for e in missing_errors), missing_errors)
            self.assertTrue(
                any("default Miri test step" in e and "rl-alloc-counter" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("Tree Borrows + Strict Provenance" in e and "rl-alloc-counter" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("rl-test-utils --no-default-features" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("ex-10-nostd-mmio" in e for e in missing_errors),
                missing_errors,
            )

            # Complete workflow passes with 0 errors
            wf.write_text(
                "steps:\n"
                "  - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-guard-kit\n"
                "  - run: cargo check --locked --manifest-path examples/Cargo.toml -p rl-test-utils --no-default-features\n"
                "  - run: cargo check --locked --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio\n"
                "  - run: cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p rl-alloc-counter\n"
                "  - env:\n"
                '      MIRIFLAGS: "-Zmiri-tree-borrows -Zmiri-strict-provenance"\n'
                "    run: cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p rl-alloc-counter\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

if __name__ == "__main__":
    unittest.main()
