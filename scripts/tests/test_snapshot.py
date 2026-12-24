#!/usr/bin/env python3
"""Unit tests for the single-pass immutable `RepoSnapshot` in `scripts/verifier/snapshot.py`."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    use_snapshot,
)


class TestRepoSnapshot(unittest.TestCase):
    def test_single_pass_walk_caches_files_skips_target_and_git_and_is_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "README.md").write_text("# Course\n", encoding="utf-8")
            (root / "مصادر.txt").write_text("source\n", encoding="utf-8")
            (root / "level-01-foundations").mkdir()
            (root / "level-01-foundations" / "README.md").write_text("# L1\n", encoding="utf-8")
            (root / "level-01-foundations" / "01-intro.md").write_text("# Intro\n", encoding="utf-8")
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (root / "examples" / "demo" / "Cargo.toml").write_text('[package]\nname="demo"\n', encoding="utf-8")
            (root / "examples" / "demo" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "examples" / "target" / "debug").mkdir(parents=True)
            (root / "examples" / "target" / "debug" / "ignored.rs").write_text("fn bad() {}\n", encoding="utf-8")
            (root / ".git").mkdir()
            (root / ".git" / "ignored.rs").write_text("fn git_bad() {}\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
            (root / "tools").mkdir()
            (root / "tools" / "check.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            real_walk = os.walk
            walk_calls = 0

            def counting_walk(*args, **kwargs):
                nonlocal walk_calls
                walk_calls += 1
                return real_walk(*args, **kwargs)

            with mock.patch("verifier.snapshot.os.walk", side_effect=counting_walk):
                snap = RepoSnapshot.build(root)

            self.assertEqual(walk_calls, 1)
            self.assertEqual(snap.lesson_files, (root / "level-01-foundations" / "01-intro.md",))
            self.assertEqual(
                snap.doc_files,
                (root / "README.md", root / "level-01-foundations" / "README.md"),
            )
            self.assertEqual(snap.rs_files, (root / "examples" / "demo" / "src" / "lib.rs",))
            self.assertEqual(
                snap.cargo_manifests,
                (root / "examples" / "Cargo.toml", root / "examples" / "demo" / "Cargo.toml"),
            )
            self.assertEqual(snap.sh_files, (root / "tools" / "check.sh",))
            self.assertEqual(snap.workflow_files, (root / ".github" / "workflows" / "ci.yml",))

            # Immutability: cannot mutate dataclass attributes or text_by_rel mapping
            with self.assertRaises(AttributeError):
                snap.repo_root = root  # type: ignore[misc]
            with self.assertRaises(TypeError):
                snap.text_by_rel["README.md"] = "mutated"  # type: ignore[index]

            # Active snapshot serves reads and directory listings from memory without touching disk
            with use_snapshot(snap):
                self.assertIs(get_active_snapshot(root), snap)
                with mock.patch.object(pathlib.Path, "read_text", side_effect=AssertionError("disk read")):
                    self.assertEqual(snapshot_read_text(root / "README.md"), "# Course\n")
                    self.assertEqual(
                        snapshot_read_text(root / "examples" / "demo" / "src" / "lib.rs"),
                        "pub fn ok() {}\n",
                    )
                with mock.patch("verifier.snapshot.os.walk", side_effect=AssertionError("disk walk")):
                    self.assertEqual(
                        snapshot_iter_rs_files(root / "examples"),
                        [root / "examples" / "demo" / "src" / "lib.rs"],
                    )
                    self.assertEqual(
                        snapshot_iter_manifests(root / "examples"),
                        [root / "examples" / "Cargo.toml", root / "examples" / "demo" / "Cargo.toml"],
                    )
                    self.assertEqual(
                        snapshot_iter_sh_files(root),
                        [root / "tools" / "check.sh"],
                    )
            self.assertIsNone(get_active_snapshot(root))

    def test_check_modules_do_not_call_rglob_or_read_text_directly(self) -> None:
        verifier_dir = SCRIPTS_DIR / "verifier"
        for mod_name in (
            "core.py",
            "markdown_checks.py",
            "cargo_checks.py",
            "security_checks.py",
            "exercise_checks.py",
            "cli.py",
        ):
            text = (verifier_dir / mod_name).read_text(encoding="utf-8")
            self.assertNotIn(".rglob(", text, f"{mod_name} should use RepoSnapshot helpers")
            self.assertNotIn(".read_text(", text, f"{mod_name} should use snapshot_read_text")


if __name__ == "__main__":
    unittest.main()
