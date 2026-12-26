#!/usr/bin/env python3
"""Unit tests for the single-pass immutable `RepoSnapshot` in `scripts/verifier/snapshot.py`."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock
import weakref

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
        for pkg_name in (
            "core",
            "markdown_checks",
            "cargo_checks",
            "security_checks",
            "exercise_checks",
            "cli",
        ):
            for py_file in sorted((verifier_dir / pkg_name).rglob("*.py")):
                rel_name = py_file.relative_to(verifier_dir).as_posix()
                text = py_file.read_text(encoding="utf-8")
                self.assertNotIn(".rglob(", text, f"{rel_name} should use RepoSnapshot helpers")
                self.assertNotIn(".read_text(", text, f"{rel_name} should use snapshot_read_text")

    def test_under_queries_skip_relative_to_on_cached_entries_and_avoid_double_rel_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = pathlib.Path(tmp).resolve()
            outside = pathlib.Path(outside_tmp).resolve()

            (root / "README.md").write_text("# Root\n", encoding="utf-8")
            (root / "tools").mkdir()
            (root / "tools" / "root.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            for crate in ("demo", "demo-extra", "demo_2"):
                (root / "examples" / crate / "src" / "sub").mkdir(parents=True)
                (root / "examples" / crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\n', encoding="utf-8"
                )
                (root / "examples" / crate / "src" / "lib.rs").write_text("pub fn a() {}\n", encoding="utf-8")
                (root / "examples" / crate / "src" / "sub" / "mod.rs").write_text("pub fn b() {}\n", encoding="utf-8")
                (root / "examples" / crate / "README.md").write_text(f"# {crate}\n", encoding="utf-8")
                (root / "examples" / crate / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            (outside / "ext.rs").write_text("pub fn ext() {}\n", encoding="utf-8")
            (outside / "Cargo.toml").write_text('[package]\nname = "ext"\n', encoding="utf-8")
            (outside / "ext.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            cached_entries = set(snap.rs_files) | set(snap.cargo_manifests) | set(snap.sh_files) | set(snap.md_files)

            real_relative_to = pathlib.Path.relative_to
            relative_to_targets: list[pathlib.Path] = []

            def tracking_relative_to(self_path: pathlib.Path, *args, **kwargs):
                relative_to_targets.append(self_path)
                return real_relative_to(self_path, *args, **kwargs)

            demo_dir = root / "examples" / "demo"
            demo_extra_dir = root / "examples" / "demo-extra"
            with mock.patch.object(pathlib.Path, "relative_to", autospec=True, side_effect=tracking_relative_to):
                self.assertEqual(
                    snap.rs_files_under(demo_dir),
                    (demo_dir / "src" / "lib.rs", demo_dir / "src" / "sub" / "mod.rs"),
                )
                self.assertEqual(
                    snap.rs_files_under(demo_extra_dir),
                    (demo_extra_dir / "src" / "lib.rs", demo_extra_dir / "src" / "sub" / "mod.rs"),
                )
                self.assertEqual(snap.rs_files_under(root), snap.rs_files)
                self.assertEqual(snap.rs_files_under(outside), ())

                self.assertEqual(snap.manifests_under(demo_dir), (demo_dir / "Cargo.toml",))
                self.assertEqual(snap.manifests_under(root), snap.cargo_manifests)
                self.assertEqual(snap.sh_files_under(demo_dir), (demo_dir / "run.sh",))
                self.assertEqual(snap.sh_files_under(root), snap.sh_files)
                self.assertEqual(snap.md_files_under(demo_dir), (demo_dir / "README.md",))
                self.assertEqual(snap.md_files_under(root), snap.md_files)

            # Zero Path.relative_to calls on any cached entry path
            self.assertEqual(
                [p for p in relative_to_targets if p in cached_entries],
                [],
            )

            # snapshot_iter_* calls _rel_posix once per query (not twice) and preserves fallbacks
            with use_snapshot(snap):
                with mock.patch.object(RepoSnapshot, "_rel_posix", wraps=snap._rel_posix) as rel_spy:
                    self.assertEqual(
                        snapshot_iter_rs_files(demo_dir),
                        [demo_dir / "src" / "lib.rs", demo_dir / "src" / "sub" / "mod.rs"],
                    )
                    self.assertEqual(rel_spy.call_count, 1)
                    rel_spy.reset_mock()

                    self.assertEqual(snapshot_iter_manifests(demo_dir), [demo_dir / "Cargo.toml"])
                    self.assertEqual(rel_spy.call_count, 1)
                    rel_spy.reset_mock()

                    self.assertEqual(snapshot_iter_sh_files(demo_dir), [demo_dir / "run.sh"])
                    self.assertEqual(rel_spy.call_count, 1)

                # Outside repo_root falls back to disk walk
                self.assertEqual(snapshot_iter_rs_files(outside), [outside / "ext.rs"])
                self.assertEqual(snapshot_iter_manifests(outside), [outside / "Cargo.toml"])
                self.assertEqual(snapshot_iter_sh_files(outside), [outside / "ext.sh"])

            # Without active snapshot, falls back to disk walk
            self.assertEqual(
                snapshot_iter_rs_files(demo_dir),
                [demo_dir / "src" / "lib.rs", demo_dir / "src" / "sub" / "mod.rs"],
            )

            # RepoSnapshot is usable as a WeakKeyDictionary key and GC-friendly
            wk: weakref.WeakKeyDictionary[RepoSnapshot, str] = weakref.WeakKeyDictionary()
            wk[snap] = "cached"
            self.assertEqual(wk[snap], "cached")

    def test_auto_discovers_learner_markdown_docs_and_excludes_internal_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "README.md").write_text("# Course\n", encoding="utf-8")
            (root / "GLOSSARY.md").write_text("# Glossary\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (root / ".github").mkdir()
            (root / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text("# PR\n", encoding="utf-8")
            (root / "scripts" / "verifier").mkdir(parents=True)
            (root / "scripts" / "README.md").write_text("# Scripts\n", encoding="utf-8")
            (root / "scripts" / "verifier" / "NOTES.md").write_text("# Notes\n", encoding="utf-8")
            (root / "capstones" / "mini-cms").mkdir(parents=True)
            (root / "capstones" / "mini-cms" / "README.md").write_text("# Mini CMS\n", encoding="utf-8")
            (root / "principal-judgment").mkdir()
            (root / "principal-judgment" / "README.md").write_text("# PJ\n", encoding="utf-8")
            (root / "principal-judgment" / "03-principal-code-review.md").write_text("# Review\n", encoding="utf-8")
            (root / "guides").mkdir()
            (root / "guides" / "onboarding.md").write_text("# Guide\n", encoding="utf-8")
            (root / "level-01-foundations").mkdir()
            (root / "level-01-foundations" / "README.md").write_text("# L1\n", encoding="utf-8")
            (root / "level-01-foundations" / "01-intro.md").write_text("# Intro\n", encoding="utf-8")

            snap = RepoSnapshot.build(root)
            doc_rels = [p.relative_to(root).as_posix() for p in snap.doc_files]
            lesson_rels = [p.relative_to(root).as_posix() for p in snap.lesson_files]

            self.assertEqual(
                doc_rels,
                [
                    "GLOSSARY.md",
                    "README.md",
                    "capstones/mini-cms/README.md",
                    "guides/onboarding.md",
                    "level-01-foundations/README.md",
                    "principal-judgment/03-principal-code-review.md",
                    "principal-judgment/README.md",
                ],
            )
            self.assertEqual(lesson_rels, ["level-01-foundations/01-intro.md"])
            self.assertNotIn("AGENTS.md", doc_rels)
            self.assertNotIn(".github/PULL_REQUEST_TEMPLATE.md", doc_rels)
            self.assertNotIn("scripts/README.md", doc_rels)
            self.assertNotIn("scripts/verifier/NOTES.md", doc_rels)

        # Verify against the real repository so future changes cannot drop learner docs
        repo_root = SCRIPTS_DIR.parent
        repo_snap = RepoSnapshot.build(repo_root)
        repo_doc_rels = {p.relative_to(repo_root).as_posix() for p in repo_snap.doc_files}
        self.assertIn("GLOSSARY.md", repo_doc_rels)
        self.assertIn("capstones/mini-cms/README.md", repo_doc_rels)
        for pj_name in (
            "principal-judgment/README.md",
            "principal-judgment/01-adr-writing.md",
            "principal-judgment/02-tradeoff-analysis.md",
            "principal-judgment/03-principal-code-review.md",
            "principal-judgment/04-incident-postmortem.md",
        ):
            self.assertIn(pj_name, repo_doc_rels)
        self.assertNotIn("AGENTS.md", repo_doc_rels)


if __name__ == "__main__":
    unittest.main()
