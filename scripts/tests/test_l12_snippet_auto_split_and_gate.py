#!/usr/bin/env python3
"""Fast-tier unit tests for library-only extern artifact resolution and local snippet gating."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_local_gate  # noqa: E402
from verifier.cargo_checks.classify_external_rust import _collect_cargo_artifacts  # noqa: E402


class TestL12SnippetAutoSplitAndGate(unittest.TestCase):
    """Verify extern artifact collection skips integration tests and default gate runs lesson_snippets."""

    def test_collect_cargo_artifacts_omits_all_targets_and_records_lib_rlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = root / "examples" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('[workspace]\nmembers = ["demo"]\n', encoding="utf-8")
            demo_dir = root / "examples" / "demo"
            (demo_dir / "src").mkdir(parents=True)
            (demo_dir / "src" / "lib.rs").write_text("", encoding="utf-8")
            (demo_dir / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n[dev-dependencies]\ntrybuild = "1"\n',
                encoding="utf-8",
            )
            fake_rlib = root / "target" / "debug" / "deps" / "libdemo.rlib"
            fake_rlib.parent.mkdir(parents=True)
            fake_rlib.write_bytes(b"")

            artifact_msg = json.dumps(
                {
                    "reason": "compiler-artifact",
                    "package_id": "path+file:///tmp/demo#0.1.0",
                    "target": {"kind": ["lib"], "name": "demo"},
                    "filenames": [str(fake_rlib)],
                    "profile": {"debuginfo": 0},
                    "features": [],
                }
            )
            captured_cmds: list[list[str]] = []

            def fake_run(cmd, **_kwargs):
                captured_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout=artifact_msg + "\n", stderr="")

            dep_dirs: set[str] = set()
            candidates: dict[str, list[object]] = {}
            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                _collect_cargo_artifacts(
                    manifest,
                    need_rlib=True,
                    ws_priority=1,
                    dep_dirs=dep_dirs,
                    candidates=candidates,
                    packages=("demo",),
                )

            self.assertEqual(len(captured_cmds), 2)
            for cmd in captured_cmds:
                self.assertNotIn("--all-targets", cmd)
                self.assertNotIn("--tests", cmd)
                self.assertIn("--locked", cmd)
            self.assertIn("build", captured_cmds[0])
            self.assertIn("--lib", captured_cmds[1])
            self.assertIn("--no-run", captured_cmds[1])
            self.assertIn("demo", candidates)
            self.assertIn(str(fake_rlib.parent), dep_dirs)

    def test_verify_local_gate_includes_lesson_snippets_in_default_non_fast_mode(self) -> None:
        default_steps = verify_local_gate.build_gate_steps(python_exe=sys.executable)
        by_name = {step.name: step.cmd for step in default_steps}
        self.assertIn("cargo-examples-lesson-snippets-test", by_name)
        snippet_cmd = by_name["cargo-examples-lesson-snippets-test"]
        self.assertIn("--test", snippet_cmd)
        self.assertIn("lesson_snippets", snippet_cmd)
        self.assertIn("level-12-verification", snippet_cmd)
        self.assertIn("examples/Cargo.toml", snippet_cmd)

        fast_steps = verify_local_gate.build_gate_steps(
            python_exe=sys.executable, fast_only=True
        )
        fast_names = {step.name for step in fast_steps}
        self.assertNotIn("cargo-examples-lesson-snippets-test", fast_names)


if __name__ == "__main__":
    unittest.main()
