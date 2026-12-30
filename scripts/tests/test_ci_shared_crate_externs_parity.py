"""Unit tests for `_verify_externs_workspace_parity` in `ci_shared_crate.py`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.ci_shared_crate import (
    _verify_externs_workspace_parity,
    verify_ci_shared_crate_parity,
)
from verifier.cargo_checks.externs_features import RL_SNIPPET_EXTERNS_LEVEL_FEATURES

_MANIFEST = "tools/rl-snippet-externs/Cargo.toml"

_ALL_EXTERNS_COMMANDS: dict[str, list[str]] = {
    "fmt --all": ["cargo", "fmt", "--manifest-path", _MANIFEST, "--all", "--", "--check"],
    "check --workspace": ["cargo", "check", "--locked", "--manifest-path", _MANIFEST, "--workspace"],
    "check --no-default-features": [
        "cargo",
        "check",
        "--locked",
        "--manifest-path",
        _MANIFEST,
        "--no-default-features",
    ],
    **{
        f"check --no-default-features --features {level}": [
            "cargo",
            "check",
            "--locked",
            "--manifest-path",
            _MANIFEST,
            "--no-default-features",
            "--features",
            level,
        ]
        for level in sorted(RL_SNIPPET_EXTERNS_LEVEL_FEATURES)
    },
    "clippy --workspace": [
        "cargo",
        "clippy",
        "--locked",
        "--manifest-path",
        _MANIFEST,
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ],
    "test --workspace": ["cargo", "test", "--locked", "--manifest-path", _MANIFEST, "--workspace"],
}


class CiSharedCrateExternsParityTests(unittest.TestCase):
    def test_real_repo_passes_ci_and_local_gate_externs_parity(self) -> None:
        errors: list[str] = []
        verify_ci_shared_crate_parity(_REPO_ROOT, errors)
        externs_errors = [e for e in errors if _MANIFEST in e]
        self.assertEqual(externs_errors, [])

    def test_externs_workspace_parity_requires_base_and_per_level_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest_path = root / _MANIFEST
            manifest_path.parent.mkdir(parents=True)
            manifest_path.write_text('[workspace]\nmembers = []\n', encoding="utf-8")

            # Complete command set passes cleanly.
            full_cmds = [({}, cmd) for cmd in _ALL_EXTERNS_COMMANDS.values()]
            ok_errors: list[str] = []
            _verify_externs_workspace_parity(root, ".github/workflows/verify-lessons.yml", full_cmds, ok_errors)
            self.assertEqual(ok_errors, [])

            # Removing any single required command fails with a targeted error.
            for label in _ALL_EXTERNS_COMMANDS:
                subset = [({}, cmd) for k, cmd in _ALL_EXTERNS_COMMANDS.items() if k != label]
                for source_rel in (
                    ".github/workflows/verify-lessons.yml",
                    "scripts/verify_local_gate.py",
                ):
                    errs: list[str] = []
                    _verify_externs_workspace_parity(root, source_rel, subset, errs)
                    self.assertTrue(
                        any(source_rel in e and "missing required externs workspace step" in e for e in errs),
                        f"expected missing-step error when removing {label} from {source_rel}, got: {errs}",
                    )

            # Empty command list fails for all 5 base + 9 per-level commands (no silent pass).
            empty_errors: list[str] = []
            _verify_externs_workspace_parity(root, ".github/workflows/verify-lessons.yml", [], empty_errors)
            self.assertEqual(len(empty_errors), 5 + len(RL_SNIPPET_EXTERNS_LEVEL_FEATURES), empty_errors)


if __name__ == "__main__":
    unittest.main()
