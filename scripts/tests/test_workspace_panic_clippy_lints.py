"""Fast-tier unit tests for workspace panic/indexing Clippy lint hygiene and clippy gates."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
import verify_local_gate  # noqa: E402
from verifier import cargo_checks  # noqa: E402
from verifier.cargo_checks.workspace_lint_hygiene import (  # noqa: E402
    REQUIRED_CLIPPY_TOML_TEST_EXEMPTIONS,
    REQUIRED_WORKSPACE_PANIC_CLIPPY_LINTS,
)

CLIPPY_TOML_FULL = (
    "allow-unwrap-in-tests = true\n"
    "allow-expect-in-tests = true\n"
    "allow-panic-in-tests = true\n"
    "allow-indexing-slicing-in-tests = true\n"
)


def _write_workspace(
    root: pathlib.Path,
    ws_name: str,
    *,
    omit_lint: str | None = None,
    downgrade_lint: str | None = None,
    clippy_toml: str | None = CLIPPY_TOML_FULL,
) -> None:
    member = "sample-crate"
    (root / ws_name / member).mkdir(parents=True, exist_ok=True)
    lint_lines = [
        'undocumented_unsafe_blocks = "deny"',
        'missing_safety_doc = "deny"',
    ]
    for lint in REQUIRED_WORKSPACE_PANIC_CLIPPY_LINTS:
        if lint == omit_lint:
            continue
        level = "warn" if lint == downgrade_lint else "deny"
        lint_lines.append(f'{lint} = "{level}"')

    (root / ws_name / "Cargo.toml").write_text(
        '[workspace]\n'
        'resolver = "3"\n'
        f'members = ["{member}"]\n\n'
        '[workspace.package]\n'
        'edition = "2024"\n'
        'rust-version = "1.100.1"\n\n'
        '[workspace.lints.rust]\n'
        'unsafe_op_in_unsafe_fn = "deny"\n\n'
        '[workspace.lints.clippy]\n'
        + "\n".join(lint_lines)
        + "\n",
        encoding="utf-8",
    )
    (root / ws_name / member / "Cargo.toml").write_text(
        '[package]\n'
        f'name = "{member}"\n'
        'version = "0.1.0"\n'
        'edition.workspace = true\n'
        'rust-version.workspace = true\n\n'
        '[lints]\n'
        'workspace = true\n',
        encoding="utf-8",
    )
    if clippy_toml is not None:
        (root / ws_name / "clippy.toml").write_text(clippy_toml, encoding="utf-8")


class TestWorkspacePanicClippyLints(unittest.TestCase):
    def test_all_three_compliant_workspaces_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises", "capstones"):
                _write_workspace(root, ws)
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_removing_any_required_panic_lint_fails_across_all_workspaces(self) -> None:
        for ws in ("examples", "exercises", "capstones"):
            for omitted in REQUIRED_WORKSPACE_PANIC_CLIPPY_LINTS:
                with self.subTest(workspace=ws, omitted=omitted):
                    with tempfile.TemporaryDirectory() as tmp:
                        root = pathlib.Path(tmp)
                        for other in ("examples", "exercises", "capstones"):
                            _write_workspace(
                                root,
                                other,
                                omit_lint=omitted if other == ws else None,
                            )
                        errors: list[str] = []
                        verify_course.verify_workspace_manifest_hygiene(root, errors)
                        self.assertTrue(
                            any(f"{ws}/Cargo.toml" in e and omitted in e for e in errors),
                            f"Expected failure for {ws} omitting {omitted}, got {errors}",
                        )

    def test_downgrading_any_required_panic_lint_to_warn_fails(self) -> None:
        for downgraded in REQUIRED_WORKSPACE_PANIC_CLIPPY_LINTS:
            with self.subTest(downgraded=downgraded):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    _write_workspace(root, "examples", downgrade_lint=downgraded)
                    errors: list[str] = []
                    verify_course.verify_workspace_manifest_hygiene(root, errors)
                    self.assertTrue(
                        any("examples/Cargo.toml" in e and downgraded in e for e in errors),
                        f"Expected warn downgrade failure for {downgraded}, got {errors}",
                    )

    def test_missing_or_incomplete_clippy_toml_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_workspace(root, "examples", clippy_toml=None)
            errors: list[str] = []
            verify_course.verify_workspace_manifest_hygiene(root, errors)
            self.assertTrue(
                any("examples/clippy.toml" in e and "missing workspace `clippy.toml`" in e for e in errors),
                f"Expected missing clippy.toml failure, got {errors}",
            )

        for key in REQUIRED_CLIPPY_TOML_TEST_EXEMPTIONS:
            with self.subTest(missing_key=key):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    lines = [
                        f"{k} = true"
                        for k in REQUIRED_CLIPPY_TOML_TEST_EXEMPTIONS
                        if k != key
                    ]
                    _write_workspace(root, "capstones", clippy_toml="\n".join(lines) + "\n")
                    errors = []
                    verify_course.verify_workspace_manifest_hygiene(root, errors)
                    self.assertTrue(
                        any("capstones/clippy.toml" in e and key in e for e in errors),
                        f"Expected missing key {key} failure, got {errors}",
                    )

    def test_verify_workspace_clippy_invokes_all_three_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for ws in ("examples", "exercises", "capstones"):
                _write_workspace(root, ws)

            seen_cmds: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_cmds.append(cmd)
                if "capstones" in " ".join(cmd):
                    return subprocess.CompletedProcess(
                        cmd, 101, stdout="", stderr="error: used `unwrap()` on an `Option` value"
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            errors: list[str] = []
            with mock.patch.object(cargo_checks.subprocess, "run", side_effect=fake_run):
                passed = verify_course.verify_workspace_clippy(root, errors)

            self.assertEqual(passed, 2)
            self.assertEqual(len(seen_cmds), 3)
            for ws, cmd in zip(("examples", "exercises", "capstones"), seen_cmds):
                self.assertIn("--all-targets", cmd)
                self.assertIn("warnings", cmd)
                self.assertTrue(any(f"{ws}/Cargo.toml" in arg for arg in cmd))
            self.assertEqual(len(errors), 1)
            self.assertIn("capstones/Cargo.toml", errors[0])
            self.assertIn("workspace-clippy lint", errors[0])

    def test_local_gate_includes_all_three_workspace_clippy_steps(self) -> None:
        steps = verify_local_gate.build_gate_steps(
            python_exe=sys.executable,
            include_cargo=True,
        )
        by_name = {step.name: step.cmd for step in steps}
        for name, ws in (
            ("cargo-examples-clippy", "examples/Cargo.toml"),
            ("cargo-exercises-clippy", "exercises/Cargo.toml"),
            ("cargo-capstones-clippy", "capstones/Cargo.toml"),
        ):
            self.assertIn(name, by_name)
            cmd = by_name[name]
            self.assertIn(ws, cmd)
            self.assertIn("--all-targets", cmd)
            self.assertIn("warnings", cmd)


if __name__ == "__main__":
    unittest.main()
